#!/usr/bin/env node
// 布局标准几何守卫（设计规范 §27.28，2026-11-26 实测 12 组问题的机械判据）。
//
// 为什么不是 spec：这些判据是「渲染后的几何量」（表头是否被裁切、说明左缘是否等于
// 字段列、标签与控件中心差、筛选行末行是否填满、同排卡片高度差）。静态源码读不到，
// 必须在真实 Chromium 里量 rect。静态部分（令牌/单源/结构）在 tests/dsLayout12.spec.ts。
//
// 用法（先起 dev server 或指向容器实例）：
//   node scripts/check-layout-standards.mjs \
//     --base http://127.0.0.1:8010 --user uiaudit --password '…' \
//     [--token-file /tmp/lb-token.txt] [--cdp http://127.0.0.1:9333] [--lang zh|en]
//     [--json /tmp/layout.json] [--settle 1800] [--only 名称子串]
//
// 判定：exit 0 全部通过；1 有违例；2 环境/驱动错误。缺数据（无行、无触发器）记 skipped，
// 不记通过——报告里必须能看到「哪些面这次没验到」。
//
// 判据（每条对应 §27.28）：
//   TB-18 每个可见表：表头单元格不得被裁切（scrollWidth ≤ clientWidth+1）；
//         表头与数据单元格 text-align 一致（数值列同为 right）。
//   TB-19 操作列：表头右对齐；.row-actions 右缘与单元格内容右缘差 ≤1px。
//   TB-20 表格列宽铺满：无横向滚动（body 区 scrollWidth ≤ clientWidth+1）、
//         最后一列右缘贴表右缘（≤20px gutter）；已声明省略（.cell.el-tooltip）
//         之外的截断=违例。
//   TB-26 规则表中/宽档（档位读表格 data-tier，与 utils/rulesTableLayout.ts 同源）：操作列单行、
//         表头单行不裁；紧凑档（按钮两行、长表头折行）是登记在案的取舍，记 skipped 不判。
//   DG-2 弹框正文说明/说明块左缘 = 字段内容列左缘（左标签表单）；无左标签时为正文内缘。
//   DG-3 弹框首子元素距 header ≥16；末子元素距正文底 ≥16。
//   FM-1 每个带标签的字段行：标签中心与首个控件中心差 ≤0.5px（多行控件除外）。
//   FM-5 两列网格内不得出现无标签控件（DOM 兜底；静态 AST 已钉）。
//   FT-10 筛选行：末行用满整行（右缘差 ≤40px）；多行时不得有单控件孤儿行。
//   C-6  同排卡片高度差 ≤0.5px。
//   P-8  一级页页头：标题/描述左缘一致、字号 18/13、页头→首区块 20。
//   COL-4 页面说明文字与页面底色对比度 ≥4.5:1。

import { argv, exit } from 'node:process'
import { readFileSync, writeFileSync } from 'node:fs'
// 规则表列宽单源（与页面同源）：TB-23 取弹性列基准、TB-26 按档位判定。
import { rulesTableColumnWidths, rulesTableTier } from '../src/utils/rulesTableLayout.ts'

const args = new Map()
for (let i = 2; i < argv.length; i++) {
  const a = argv[i]
  if (!a.startsWith('--')) continue
  const next = argv[i + 1]
  if (next && !next.startsWith('--')) {
    args.set(a.slice(2), next)
    i++
  } else args.set(a.slice(2), 'true')
}

const BASE = (args.get('base') || 'http://localhost:5173').replace(/\/$/, '')
const CDP = (args.get('cdp') || 'http://127.0.0.1:9333').replace(/\/$/, '')
const USER = args.get('user')
const PASSWORD = args.get('password')
const TOKEN_FILE = args.get('token-file')
const LANG = args.get('lang') || 'zh'
const JSON_OUT = args.get('json')
const SETTLE_MS = Number(args.get('settle') || 1800)
const MAX_DY = 0.5
const ONLY = args.get('only')
const MIN_GAP = 16

if (!TOKEN_FILE && (!USER || !PASSWORD)) {
  console.error('参数不足：需要 --user/--password，或 --token-file（隔离实例的会话令牌）')
  exit(2)
}

// ── CDP 传输（原生 fetch + WebSocket，零第三方依赖） ────────────────────────

const httpJson = async (path) => {
  const res = await fetch(`${CDP}${path}`)
  if (!res.ok) throw new Error(`CDP ${path} → HTTP ${res.status}`)
  return res.json()
}

const connect = (wsUrl) =>
  new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl)
    const pending = new Map()
    let seq = 0
    ws.addEventListener('open', () =>
      resolve({
        send(method, params = {}) {
          const id = ++seq
          ws.send(JSON.stringify({ id, method, params }))
          return new Promise((res, rej) => pending.set(id, { res, rej }))
        },
        close: () => ws.close(),
      }),
    )
    ws.addEventListener('error', (e) => reject(new Error(`WebSocket 错误: ${e?.message || e}`)))
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : '')
      if (!msg.id || !pending.has(msg.id)) return
      const { res, rej } = pending.get(msg.id)
      pending.delete(msg.id)
      if (msg.error) rej(new Error(`${msg.error.message} (${msg.error.code})`))
      else res(msg.result)
    })
  })

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

const main = async () => {
  const version = await httpJson('/json/version')
  // 独占一个 target：共享无头浏览器可能同时被其它门禁/代理驱动（它们会改当前页 URL），
  // 复用现有 target 会出现「导航后被别人切走」的假失败。用完即关，不影响用户标签页。
  const created = await (await fetch(`${CDP}/json/new?${encodeURIComponent(`${BASE}/`)}`, { method: 'PUT' })).json()
  const page = created?.webSocketDebuggerUrl ? created : (await httpJson('/json/list')).find((t) => t.type === 'page')
  if (!page) throw new Error('无法创建/获取 page target（先确认 --cdp 可用）')
  const cdp = await connect(page.webSocketDebuggerUrl)
  await cdp.send('Page.enable')
  await cdp.send('Runtime.enable')

  const evaluate = async (expression) => {
    const result = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
    if (result.exceptionDetails) {
      const text = result.exceptionDetails.exception?.description || result.exceptionDetails.text
      throw new Error(`页面内异常: ${text}`)
    }
    return result.result.value
  }

  const goto = async (url) => {
    await cdp.send('Page.navigate', { url })
    for (let i = 0; i < 40; i++) {
      await sleep(150)
      if ((await evaluate('document.readyState').catch(() => 'loading')) === 'complete') break
    }
    await sleep(SETTLE_MS)
  }

  const nav = async (pageId) => {
    await goto(`${BASE}/#/${pageId}`)
    await cdp.send('Page.reload', {})
    await sleep(SETTLE_MS)
  }

  /** 等待选择器出现（异步数据渲染的稳定点；超时返回 false，由判据记 skipped）。 */
  const waitFor = async (selector, timeoutMs = 6000) => {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (await evaluate(`!!document.querySelector(${JSON.stringify(selector)})`).catch(() => false)) return true
      await sleep(200)
    }
    return false
  }

  const clickTab = (words) => evaluate(`(() => {
    const n = (s) => (s || '').replace(/\\s+/g, ' ').trim()
    const els = [...document.querySelectorAll('.el-tabs__item, [role="tab"]')].filter((e) => e.offsetParent)
    const hit = els.find((e) => ${JSON.stringify(words)}.some((w) => n(e.innerText) === w || n(e.innerText).startsWith(w)))
    if (!hit) return 'NOTFOUND'
    hit.click()
    return 'OK'
  })()`)

  const clickText = (words, selector = 'button, .el-button, .el-link, a, .el-step') =>
    evaluate(`(() => {
      const words = ${JSON.stringify(words)}
      const els = [...document.querySelectorAll(${JSON.stringify(selector)})].filter((e) => e.offsetParent)
      const hit = els.find((e) => words.some((w) => (e.innerText || '').trim() === w) || words.some((w) => (e.innerText || '').includes(w)))
      if (!hit) return 'NOTFOUND'
      hit.click()
      return 'OK'
    })()`)

  // 登录：令牌文件优先（隔离实例），否则走 API 登录。
  await goto(`${BASE}/`)
  const login = await evaluate(
    TOKEN_FILE
      ? `(() => { localStorage.setItem('token', ${JSON.stringify(readFileSync(TOKEN_FILE, 'utf8').trim())}); localStorage.setItem('lb_locale', ${JSON.stringify(LANG)}); return 'OK' })()`
      : `(async () => {
          const res = await fetch('/api/v1/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: ${JSON.stringify(USER)}, password: ${JSON.stringify(PASSWORD)} }),
          })
          const body = await res.json().catch(() => ({}))
          if (!body.token) return 'FAIL ' + res.status
          localStorage.setItem('token', body.token)
          localStorage.setItem('lb_locale', ${JSON.stringify(LANG)})
          return 'OK'
        })()`,
  )
  if (login !== 'OK') {
    console.error(`登录失败：${login}`)
    cdp.close()
    if (created?.id) await fetch(`${CDP}/json/close/${created.id}`).catch(() => {})
    exit(2)
  }

  const violations = []
  const skipped = []
  const uncovered = []
  const details = {}

  const run = async (name, fn) => {
    if (ONLY && !name.includes(ONLY)) {
      console.log(`- ${name}（--only 过滤）`)
      return
    }
    try {
      const result = await fn()
      details[name] = result
      // 「缺数据/入口不可达」与「违例」是两件事：skipped / uncovered 只记账、不算失败，
      // 末尾单独列出；exit 只由真违例决定。
      if (result?.skipped) skipped.push({ check: name, reason: result.skipped })
      for (const u of result?.uncovered ?? []) uncovered.push({ check: name, name: u })
      for (const v of result?.violations ?? []) {
        // 说明类检查组（D-*）返回的是纯字符串；直接展开会把字符当成数字键、reason 变
        // undefined（日志只见「D-1 …：undefined」）。统一收敛成 { reason }。
        violations.push(typeof v === 'string' ? { check: name, reason: v } : { check: name, ...v })
      }
      const extra = result?.skipped ? `（跳过：${result.skipped}）` : (result?.uncovered?.length ? `（未采样 ${result.uncovered.length} 个入口，见末尾）` : '')
      console.log(`${result?.violations?.length ? '✗' : '✓'} ${name}${extra}`)
    } catch (err) {
      violations.push({ check: name, reason: `驱动失败：${err.message}` })
      console.log(`✗ ${name}：${err.message}`)
    }
  }

  // ── 页面内通用度量 ────────────────────────────────────────────────────────

  const HELPERS = `
    const R = (el) => { const r = el.getBoundingClientRect(); return { l: +r.left.toFixed(1), t: +r.top.toFixed(1), r: +r.right.toFixed(1), b: +r.bottom.toFixed(1), w: +r.width.toFixed(1), h: +r.height.toFixed(1), cy: +(r.top + r.height / 2).toFixed(2) } }
    const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' }
    /* 真实滚动容器：表体结构是 body-wrapper > .el-scrollbar > .el-scrollbar__wrap，外层 body-wrapper 自身不滚动（scrollWidth 恒等于 clientWidth）。 */
    const scroller = (tb) => tb.querySelector('.el-table__body-wrapper .el-scrollbar__wrap') ?? tb.querySelector('.el-table__body-wrapper')
  `

  const MEASURE_TABLE = `(index) => {
    ${HELPERS}
    const tables = [...document.querySelectorAll('.el-table')].filter(vis)
    const tb = tables[index]
    if (!tb) return null
    const heads = [...tb.querySelectorAll('.el-table__header-wrapper th.el-table__cell')].filter(vis)
    const bodyWrap = scroller(tb)
    const row = [...tb.querySelectorAll('.el-table__body tr.el-table__row')].find(vis)
    const cells = row ? [...row.querySelectorAll('td.el-table__cell')].filter(vis) : []
    const cols = heads.map((th, i) => {
      const thCell = th.querySelector('.cell')
      const td = cells[i]
      const tdCell = td ? td.querySelector('.cell') : null
      return {
        label: (th.innerText || '').trim().slice(0, 12),
        thRight: +R(th).r.toFixed(1),
        thAlign: thCell ? getComputedStyle(thCell).textAlign : null,
        tdAlign: tdCell ? getComputedStyle(tdCell).textAlign : null,
        thClipped: thCell ? thCell.scrollWidth > thCell.clientWidth + 1 : false,
        tdClipped: tdCell ? tdCell.scrollWidth > tdCell.clientWidth + 1 : false,
        tdDeclared: tdCell ? tdCell.classList.contains('el-tooltip') || !!td?.querySelector('.el-tooltip__trigger') : false,
        actions: td ? !!td.querySelector('.row-actions') : false,
        actionRightGap: td ? +(R(td).r - (td.querySelector('.row-actions') ? R(td.querySelector('.row-actions')).r : R(td).r)).toFixed(1) : null,
      }
    })
    const tbR = R(tb)
    return {
      cols,
      fixedCols: heads.filter((th) => getComputedStyle(th).position === 'sticky').length,
      rows: tb.querySelectorAll('.el-table__body tr.el-table__row').length,
      tableRight: tbR.r,
      lastColRight: cols.length ? Math.max(...cols.map((c) => c.thRight)) : tbR.r,
      overflowX: bodyWrap ? bodyWrap.scrollWidth > bodyWrap.clientWidth + 1 : false,
      scrollW: bodyWrap ? bodyWrap.scrollWidth : 0,
      clientW: bodyWrap ? bodyWrap.clientWidth : 0,
    }
  }`

  /** 表格判定：返回违例列表。 */
  const tableViolations = (m, label) => {
    const out = []
    if (!m) return { violations: [{ reason: `${label}: 表格不存在` }] }
    for (const c of m.cols) {
      if (c.thClipped) out.push({ reason: `${label}: 表头「${c.label}」被裁切（列宽 < 内容）` })
      if (m.rows > 0 && c.thAlign !== c.tdAlign) out.push({ reason: `${label}: 列「${c.label}」表头 ${c.thAlign} ≠ 单元格 ${c.tdAlign}` })
      if (c.tdClipped && !c.tdDeclared) out.push({ reason: `${label}: 列「${c.label}」内容被截断且无 tooltip 声明` })
      if (c.actions && m.rows > 0) {
        // 2026-11-26 约定：操作列表头与单元格同左对齐；动作按内容定宽，
        // 整列完整可见（tdClipped 已在上一分支覆盖被裁文字）。
        if (c.thAlign !== 'left') out.push({ reason: `${label}: 操作列表头未左对齐（${c.thAlign}）` })
      }
    }
    if (m.overflowX && m.fixedCols > 0) out.push({ reason: `${label}: 横向滚动 (${m.scrollW} > ${m.clientW}) 且有 ${m.fixedCols} 个固定列——固定列会盖住被裁的列` })
    if (m.tableRight - m.lastColRight > 21) out.push({ reason: `${label}: 最后一列右侧空白 ${(m.tableRight - m.lastColRight).toFixed(1)}px` })
    return { violations: out, ...(m.rows === 0 ? { skipped: `${label}: 无数据行，单元格对齐/截断未验` } : {}) }
  }

  const MEASURE_DIALOG = `() => {
    ${HELPERS}
    const dlgs = [...document.querySelectorAll('.el-dialog')].filter(vis)
    const d = dlgs[dlgs.length - 1]
    if (!d) return null
    const head = d.querySelector('.el-dialog__header')
    const body = d.querySelector('.el-dialog__body')
    if (!head || !body) return null
    const bodyR = R(body), headR = R(head)
    const bodyStyle = getComputedStyle(body)
    const padL = Number.parseFloat(bodyStyle.paddingLeft) || 0
    const kids = [...body.children].filter(vis)
    const firstContent = [...body.querySelectorAll('.el-form-item__content')].find(vis)
    const labelPosTop = !!body.querySelector('.el-form--label-top')
    const items = [...body.querySelectorAll('.el-form-item')].filter(vis).map((it) => {
      const lab = [...it.querySelectorAll('.el-form-item__label')].find((l) => l.closest('.el-form-item') === it)
      const content = it.querySelector(':scope > .el-form-item__content')
      if (!lab || !content) return null
      const KNOWN = '.el-switch, .el-input, .el-select, .el-input-number, .el-date-editor, .el-checkbox-group, .el-radio-group, .el-button, .el-cascader'
      let ctrl = [...content.children].find((c) => vis(c) && !c.className?.toString().includes('form-hint') && !c.className?.toString().includes('form-note') && getComputedStyle(c).display !== 'contents')
      if (!ctrl) return null
      // 包裹层（div.custom-upstream-toggle 等）：取其中首个真实控件，避免用容器中心当控件中心。
      // 多行控件块（权限开关网格、行为统计分组等多排控件，或控件不在包裹层首行）：标签按
      // 规范顶对齐——不取内层单排控件比中线（内层控件位于块内第二排时会读出 26/53px 假偏移）。
      let stacked = false
      if (!ctrl.matches(KNOWN)) {
        const inners = [...(ctrl.querySelectorAll?.(KNOWN) ?? [])].filter(vis)
        const tops = new Set(inners.map((x) => Math.round(R(x).t)))
        stacked = R(ctrl).h > 40 && (tops.size >= 2 || (inners.length > 0 && R(inners[0]).t - R(ctrl).t > 4))
        const inner = inners[0]
        if (!stacked && inner && R(inner).h <= 40) ctrl = inner
      }
      const multiline = !!content.querySelector('textarea') || stacked || R(ctrl).h > 40
      return {
        label: (lab.innerText || '').trim().slice(0, 16),
        dy: multiline || labelPosTop ? null : +(R(ctrl).cy - R(lab).cy).toFixed(2),
        multiline,
        hasLabel: true,
      }
    }).filter(Boolean)
    // 说明块两档（§26-5 三次修订）：分区级=正文内边距左缘、≥90% 内容宽；
    // 字段级=控件列左缘。行内/下置说明单独校验位置与控件档一致。
    const bodyPadR = Number.parseFloat(bodyStyle.paddingRight) || 0
    if (Math.abs(padL - bodyPadR) > 0.5) {
      // 左侧留白与右侧不等会让内容整体偏左/偏右（2026-11-26 实测）。
      ;(window.__dlgPadMismatch ||= []).push('padding ' + padL + '/' + bodyPadR)
    }
    const bodyContentLeft = +(bodyR.l + padL).toFixed(1)
    const bodyContentW = +(bodyR.w - padL - (Number.parseFloat(bodyStyle.paddingRight) || 0)).toFixed(1)
    const notes = [...body.querySelectorAll('.form-note-block, .info-note-bar, .autoban-section-desc')].filter(vis).map((k) => {
      const cls = String(k.className)
      const formItem = k.closest('.el-form-item')
      const content = formItem ? formItem.querySelector(':scope > .el-form-item__content') : null
      // 分区级说明的左缘基准 = 同一容器内的分区标题左缘（无标题时取正文内缘）
      const host = k.parentElement
      const heading = host
        ? [...host.children].find((x) => x !== k && /dsh-head|step-title|form-section-head|section-title/.test(String(x.className)))
        : null
      return {
        cls: cls.split(' ')[0],
        scope: cls.includes('is-field') ? 'field' : cls.includes('is-section') ? 'section' : (formItem ? 'field' : 'section'),
        inFormItem: !!formItem,
        l: R(k).l,
        w: R(k).w,
        contentLeft: content ? +R(content).l.toFixed(1) : null,
        sectionLeft: heading ? +R(heading).l.toFixed(1) : bodyContentLeft,
        hostW: host ? +(R(host).w - (Number.parseFloat(getComputedStyle(host).paddingLeft) || 0) - (Number.parseFloat(getComputedStyle(host).paddingRight) || 0)).toFixed(1) : bodyContentW,
      }
    })
    // 横向溢出：任何可见后代右缘越过正文内容右缘 >1px（#1/#2/#4/#6）
    const limitRight = bodyR.r - (Number.parseFloat(bodyStyle.paddingRight) || 0)
    const overflow = [...body.querySelectorAll('*')].filter(vis).map((el) => {
      const r = R(el)
      return r.r > limitRight + 1 ? { tag: el.tagName.toLowerCase(), cls: String(el.className).split(' ').slice(0, 2).join('.'), over: +(r.r - limitRight).toFixed(1) } : null
    }).filter(Boolean)
    // FormRow 行（自绘行的唯一形态）：标签与首控件同带居中；说明位置交给 FormNote
    // （§27.32：行内只允许单行，放不下自动下置），这里只抓「满宽控件还用了行内说明」。
    const formRows = [...body.querySelectorAll('.form-row')].filter(vis).map((row) => {
      const lab = row.querySelector(':scope > .fr-label')
      const ctrl = row.querySelector(':scope > .fr-field > .fr-line .fr-control > *')
      const full = !!row.querySelector(':scope > .fr-field > .fr-line .fr-control.is-full')
      const inline = !!row.querySelector(':scope > .fr-field > .fr-line .form-hint-inline')
      const below = !!row.querySelector(':scope > .fr-field > .fr-line .form-hint-below, :scope > .fr-field > .form-hint-below')
      return { label: (lab?.innerText || '').trim().slice(0, 14), dy: lab && ctrl ? +(R(ctrl).cy - R(lab).cy).toFixed(2) : null, full, inline, below }
    })
    // 自绘开关行：不在 el-form-item / 表格 / FormRow 内的 el-switch，且同行有文字标签
    const nakedSwitches = [...body.querySelectorAll('.el-switch')].filter(vis).filter((sw) => {
      if (sw.closest('.el-form-item') || sw.closest('td') || sw.closest('.form-row')) return false
      if (sw.closest('.autoban-dryrun-inline')) return false // 约定：预设说明行内紧凑开关（已居中）
      const row = sw.parentElement
      if (!row) return false
      const siblings = [...row.children].filter((x) => x !== sw && vis(x) && (x.innerText || '').trim())
      if (!siblings.length) return false
      // 自绘开关行：标签与开关中线偏差 >1px 才算违例（居中者视为既有紧凑形态）
      return siblings.some((x) => Math.abs(R(sw).cy - R(x).cy) > 1)
    }).map((sw) => ({ rowCls: String(sw.parentElement.className).slice(0, 40), dy: +(R(sw).cy - R(sw.parentElement).cy).toFixed(2) }))
    // 字段列左缘
    const contentLeft = firstContent ? R(firstContent).l : null
    const expectedNoteLeft = labelPosTop || contentLeft === null ? +(bodyR.l + padL).toFixed(1) : +contentLeft.toFixed(1)
    const last = kids[kids.length - 1]
    const lastBottomInScroll = last ? R(last).b - bodyR.t + body.scrollTop : null
    const tailGap = lastBottomInScroll === null ? null : +(body.scrollHeight - lastBottomInScroll).toFixed(1)
    return {
      bodyContentLeft,
      bodyContentW,
      scrollW: body.scrollWidth,
      clientW: body.clientWidth,
      overflow,
      nakedSwitches,
      formRows,
      title: (d.querySelector('.el-dialog__title')?.innerText || body.innerText.slice(0, 20)).trim().slice(0, 20),
      headBottom: headR.b,
      bodyTop: bodyR.t,
      bodyBottom: bodyR.b,
      bodyLeft: bodyR.l,
      scrollable: body.scrollHeight > body.clientHeight + 1,
      padTop: Number.parseFloat(bodyStyle.paddingTop) || 0,
      padBottom: Number.parseFloat(bodyStyle.paddingBottom) || 0,
      topGap: kids[0] ? +(R(kids[0]).t - headR.b).toFixed(1) : null,
      bottomGap: tailGap,
      lastCls: last ? String(last.className).slice(0, 30) : null,
      notes,
      expectedNoteLeft,
      contentLeft,
      items,
    }
  }`

  const dialogViolations = (m, label) => {
    const out = []
    if (!m) return { skipped: `${label}: 弹框未打开`, violations: [] }
    if (m.topGap !== null && m.topGap < MIN_GAP - 0.5) out.push({ reason: `${label}: 首元素距标题 ${m.topGap}px（<16，贴头）` })
    if (m.bottomGap !== null && m.bottomGap < MIN_GAP - 0.5) out.push({ reason: `${label}: 末元素距正文底 ${m.bottomGap}px（<16，贴底）` })
    for (const n of m.notes) {
      if (n.scope === 'field') {
        if (n.contentLeft !== null && Math.abs(n.l - n.contentLeft) > 1) out.push({ reason: `${label}: 字段级说明 ${n.cls} 左缘 ${n.l} ≠ 控件列 ${n.contentLeft}` })
      } else if (n.scope === 'section') {
        if (Math.abs(n.l - n.sectionLeft) > 1) out.push({ reason: `${label}: 分区级说明 ${n.cls} 左缘 ${n.l} ≠ 分区标题左缘 ${n.sectionLeft}` })
        if (n.w < n.hostW * 0.9 - 1) out.push({ reason: `${label}: 分区级说明 ${n.cls} 宽 ${n.w} < 容器 90%（${(n.hostW * 0.9).toFixed(0)}）` })
        if (n.inFormItem) out.push({ reason: `${label}: 分区级说明 ${n.cls} 位于 el-form-item 内（应移出为整宽块）` })
      }
    }
    if (m.scrollW > m.clientW + 1) out.push({ reason: `${label}: 正文横向溢出 ${m.scrollW - m.clientW}px（${m.scrollW} > ${m.clientW}）` })
    for (const o of m.overflow.slice(0, 3)) out.push({ reason: `${label}: 溢出元素 ${o.tag}.${o.cls} 超出正文 ${o.over}px` })
    for (const sw of m.nakedSwitches) out.push({ reason: `${label}: 自绘开关行 ${sw.rowCls}（不在 el-form-item/FormRow 内）` })
    for (const r of m.formRows ?? []) {
      if (r.dy !== null && Math.abs(r.dy) > 1) out.push({ reason: `${label}: FormRow「${r.label}」控件中线偏 ${r.dy}px` })
      if (r.full && r.inline) out.push({ reason: `${label}: FormRow「${r.label}」满宽控件用了行内说明（应下置）` })
      // 短/中控件的下置不再判违例：§27.32 由 FormNote 实测「单行才允许行内」，长说明下置是正确形态。
    }
    for (const it of m.items) {
      if (it.dy === null) continue
      if (Math.abs(it.dy) > MAX_DY) out.push({ reason: `${label}: 字段「${it.label}」控件中心偏 ${it.dy}px` })
    }
    return { violations: out }
  }

  // 关闭弹框：ESC（与用户操作一致；不删 DOM 节点，避免污染后续渲染）
  const closeDialog = async () => {
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
    await sleep(400)
  }

  // ── TB-18/19/20：规则表 / 事件表 ─────────────────────────────────────────

  await run('TB 规则表列宽/对齐/省略', async () => {
    await nav('rules')
    const m = await evaluate(`(${MEASURE_TABLE})(0)`)
    return tableViolations(m, '规则表')
  })

  await run('TB-21 规则表 1568/1280 零横向滚动', async () => {
    const out = []
    for (const width of [1568, 1280]) {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: false })
      await nav('rules')
      const m = await evaluate(`(${MEASURE_TABLE})(0)`)
      if (!m) { out.push({ reason: `规则表 ${width}: 表格不存在` }); continue }
      if (m.overflowX) out.push({ reason: `规则表 ${width}: 横向滚动 ${m.scrollW} > ${m.clientW}` })
      const act = m.cols.find((c) => c.actions)
      if (act && act.tdClipped) out.push({ reason: `规则表 ${width}: 操作列被裁（scrollWidth > clientWidth）` })
      if (act && act.thAlign !== 'left') out.push({ reason: `规则表 ${width}: 操作列表头非左对齐` })
    }
    await cdp.send('Emulation.clearDeviceMetricsOverride')
    return { violations: out }
  })

  // ── TB-26：规则表中/宽档——操作列单行、表头单行不裁（DS-TB-26） ──────────
  // 档位读表格根节点 data-tier（与 utils/rulesTableLayout.ts 同源）。紧凑档是登记在案的取舍
  // （按钮两行、英文长表头在空格处折成两行），不在此判，记 skipped。
  await run('TB-26 规则表中/宽档：操作列单行 + 表头单行不裁', async () => {
    const out = []
    const skipped = []
    for (const width of [1600, 1568, 1536]) {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: false })
      await nav('rules')
      const m = await evaluate(`(() => {
        ${HELPERS}
        const tb = [...document.querySelectorAll('.rules-table')].find(vis)
        if (!tb) return null
        const row = [...tb.querySelectorAll('tr.el-table__row')].find(vis)
        const lineCount = (cell) => {
          const rg = document.createRange()
          rg.selectNodeContents(cell)
          return new Set(Array.from(rg.getClientRects()).filter((x) => x.width > 0.5).map((x) => Math.round(x.top))).size
        }
        const headers = [...tb.querySelectorAll('th.el-table__cell')].filter(vis).map((th) => {
          const c = th.querySelector('.cell')
          return { label: (th.innerText || '').trim(), lines: lineCount(c), clipped: c.scrollWidth > c.clientWidth + 1 }
        })
        const act = row ? [...row.querySelectorAll('td.el-table__cell')].filter(vis).pop() : null
        const btns = act ? [...act.querySelectorAll('.row-actions > *')] : []
        return {
          tier: tb.dataset.tier || '',
          headers,
          actionLines: new Set(btns.map((b) => Math.round(b.getBoundingClientRect().top))).size,
          rowH: row ? R(row).h : null,
        }
      })()`)
      await cdp.send('Emulation.clearDeviceMetricsOverride')
      if (!m) { skipped.push(`规则表 ${width}: 表格不存在`); continue }
      const expect = rulesTableTier(width, LANG === 'en')
      if (m.tier !== expect) out.push({ reason: `规则表 ${width}(${LANG}): data-tier「${m.tier}」与单源不符（应为 ${expect}）` })
      if (expect === 'compact') { skipped.push(`规则表 ${width}(${LANG}) 紧凑档（按钮两行、长表头折行是登记在案的取舍），不判`); continue }
      if (!m.actionLines) { skipped.push(`规则表 ${width}(${LANG}): 无数据行，操作列未验`); continue }
      if (m.actionLines > 1) out.push({ reason: `规则表 ${width}(${LANG}): 操作列按钮排成 ${m.actionLines} 行（中/宽档必须单行）` })
      if (m.rowH > 53) out.push({ reason: `规则表 ${width}(${LANG}): 行高 ${m.rowH}（有单元格折行）` })
      for (const h of m.headers) {
        if (h.clipped) out.push({ reason: `规则表 ${width}(${LANG}): 表头「${h.label}」被裁切` })
        if (h.lines > 1) out.push({ reason: `规则表 ${width}(${LANG}): 表头「${h.label}」折成 ${h.lines} 行（中/宽档必须单行）` })
      }
    }
    return { violations: out, ...(skipped.length ? { skipped: skipped.join('；') } : {}) }
  })

  // ── TB-22：时间/日期列不截断（2026-11-26 约定：时间/日期列禁止截断） ──
  // 结构契约（is-time + 宽度预算）由 tests/dsTable.spec.ts 钉住；这里量真实渲染：
  // 每个 .is-time 单元格都不得出现 scrollWidth > clientWidth（截断或折行都会被宽度预算判红）。
  await run('TB-22 时间/日期列不截断', async () => {
    const out = []
    for (const page of ['rules', 'security-events', 'audit-log', 'users', 'settings-tasks']) {
      await nav(page)
      const cells = await evaluate(`(() => {
        ${HELPERS}
        return [...document.querySelectorAll('.el-table .is-time .cell')].filter(vis).map((c) => ({
          text: (c.innerText || '').trim().slice(0, 24),
          clipped: c.scrollWidth > c.clientWidth + 1,
          w: +R(c).w.toFixed(1),
        }))
      })()`)
      for (const r of cells.filter((x) => x.clipped)) out.push({ reason: `${page}: 时间单元格「${r.text}」被截断（宽 ${r.w}）` })
    }
    return { violations: out }
  })

  // ── TB-23：规则表时间列按内容自适应（2026-11-26 约定 #1） ──────────
  // 判据：时间列「列宽 -（文本自然宽 + 单元格左右内边距）」≤24（无多余留白）；
  // 域名列吃掉 ≥60% 的剩余宽度（定宽列之和之外的差额）。
  await run('TB-23 规则表时间列自适应 + 域名吸收剩余宽', async () => {
    const out = []
    for (const width of [1568, 1280]) {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width, height: 1000, deviceScaleFactor: 1, mobile: false })
      await nav('rules')
      const m = await evaluate(`(() => {
        ${HELPERS}
        const tb = [...document.querySelectorAll('.rules-table')].find(vis)
        if (!tb) return null
        const heads = [...tb.querySelectorAll('th.el-table__cell')].filter(vis)
        const row = [...tb.querySelectorAll('tr.el-table__row')].find(vis)
        const tds = row ? [...row.querySelectorAll('td')].filter(vis) : []
        const timeIdx = heads.findIndex((h) => /更新时间|Updated/.test((h.innerText || '').trim()))
        const domainIdx = heads.findIndex((h) => /域名|Domain/.test((h.innerText || '').trim()))
        const cell = tds[timeIdx]?.querySelector('.cell')
        if (!cell || domainIdx < 0) return null
        const cs = getComputedStyle(cell)
        const range = document.createRange()
        range.selectNodeContents(cell)
        const textW = range.getBoundingClientRect().width
        const pad = (Number.parseFloat(cs.paddingLeft) || 0) + (Number.parseFloat(cs.paddingRight) || 0)
        const cells = tds.map((td) => +R(td).w.toFixed(1))
        return {
          tier: tb.dataset.tier || '',
          tableW: +R(tb).w.toFixed(1),
          timeW: cells[timeIdx],
          textW: +textW.toFixed(1),
          pad,
          domainW: cells[domainIdx],
          nameW: cells[0],
          slack: +(cells[timeIdx] - textW - pad).toFixed(1),
        }
      })()`)
      await cdp.send('Emulation.clearDeviceMetricsOverride')
      if (!m) { out.push({ reason: `规则表 ${width}: 无数据行/表不存在` }); continue }
      if (m.slack > 24) out.push({ reason: `规则表 ${width}: 时间列留白 ${m.slack}px（>24；列宽 ${m.timeW}，文本 ${m.textW}+内边距 ${m.pad}）` })
      if (m.slack < -1) out.push({ reason: `规则表 ${width}: 时间列被压缩 ${m.slack}px（文本溢出）` })
      // 域名列吃掉 ≥60% 的剩余宽度：基准 = 当前档位的弹性列最小宽（单源 utils/rulesTableLayout.ts，
      // 与页面同源；档位读表格根节点 data-tier）。旧写法按 1562 一刀切取宽档基准，英文态窄表必假红。
      const expectTier = rulesTableTier(width, LANG === 'en')
      if (m.tier !== expectTier) out.push({ reason: `规则表 ${width}: data-tier「${m.tier}」与单源不符（应为 ${expectTier}）` })
      const base = rulesTableColumnWidths(expectTier, LANG === 'en')
      // 剩余宽 <24px 时不判：紧凑档在 1280 只剩几像素，Element Plus 按 min-width 等比分配后逐列取整，
      // 比例被取整误差主导（zh 实测剩余 4px 时域名只拿到 2px）。
      const extra = +(m.domainW - base.domain + m.nameW - base.name).toFixed(1)
      const domainShare = extra >= 24 ? +(((m.domainW - base.domain) / extra) * 100).toFixed(1) : null
      if (domainShare !== null && domainShare < 60) out.push({ reason: `规则表 ${width}: 域名列只吃掉剩余宽的 ${domainShare}%（应 ≥60%）` })
    }
    return { violations: out }
  })

  // ── RAD-0：全站零圆角（2026-11-26 约定 #12/#14） ──────────────────
  await run('RAD-0 零圆角（12 类元素 computed radius=0）', async () => {
    await nav('dashboard')
    const m = await evaluate(`(() => {
      const pick = [
        ['number', '.stat-card .sc-value'],
        ['switch', '.el-switch__action'],
        ['switch-core', '.el-switch__core'],
        ['progress-outer', '.el-progress-bar__outer'],
        ['progress-inner', '.el-progress-bar__inner'],
        ['card', '.ds-card'],
        ['kpi-card', '.stat-card'],
        ['skeleton', '.el-skeleton__item'],
      ]
      const out = []
      for (const [k, sel] of pick) {
        const el = document.querySelector(sel)
        if (!el) { out.push({ k, sel, missing: true }); continue }
        out.push({ k, sel, radius: getComputedStyle(el).borderRadius })
      }
      const dot = document.querySelector('.status-dot, .tm-dot, .proto-dot')
      if (dot) {
        const r = dot.getBoundingClientRect()
        out.push({ k: 'dot', sel: String(dot.className), radius: getComputedStyle(dot).borderRadius, w: r.width, h: r.height })
      }
      const avatar = document.querySelector('.user-avatar')
      if (avatar) out.push({ k: 'avatar', radius: getComputedStyle(avatar).borderRadius })
      return out
    })()`)
    const out = []
    for (const x of m) {
      if (x.missing) continue
      if (x.radius !== '0px') out.push({ reason: `RAD-0 ${x.k}（${x.sel}）border-radius=${x.radius}（应 0px）` })
      if (x.k === 'dot' && (Math.abs(x.w - 8) > 0.5 || Math.abs(x.h - 8) > 0.5)) out.push({ reason: `RAD-0 状态点 ${x.w}×${x.h}px（应 8×8）` })
    }
    return { violations: out, metrics: m }
  })

  // ── SC-1：KPI 三层字号（2026-11-26 约定 #11；2026-11-30 7dfb6669 指标名降为 12/400） ──
  await run('SC-1 KPI 三层字号（20/600 · 13/600 · 12/400 · 12）', async () => {
    await nav('dashboard')
    const m = await evaluate(`(() => {
      const g = (sel, prop) => { const el = document.querySelector(sel); return el ? getComputedStyle(el)[prop] : null }
      return {
        valueFs: g('.sc-value', 'fontSize'), valueFw: g('.sc-value', 'fontWeight'), valueFv: g('.sc-value', 'fontVariantNumeric'),
        labelFs: g('.sc-label', 'fontSize'), labelFw: g('.sc-label', 'fontWeight'),
        hintFs: g('.sc-hint', 'fontSize'),
      }
    })()`)
    const out = []
    if (m.valueFs !== '20px') out.push({ reason: `数值字号 ${m.valueFs}（应 20px）` })
    if (Number(m.valueFw) < 600) out.push({ reason: `数值字重 ${m.valueFw}（应 600）` })
    if (m.labelFs !== '12px') out.push({ reason: `指标名字号 ${m.labelFs}（应 12px）` })
    if (Number(m.labelFw) < 400) out.push({ reason: `指标名字重 ${m.labelFw}（应 400）` })
    if (m.hintFs !== '12px') out.push({ reason: `辅助说明字号 ${m.hintFs}（应 12px）` })
    return { violations: out, metrics: m }
  })

  await run('TB 事件表列宽/对齐/省略', async () => {
    await nav('security-events')
    const m = await evaluate(`(${MEASURE_TABLE})(0)`)
    return tableViolations(m, '事件表')
  })

  // ── TB 备份表（弹框内） ────────────────────────────────────────────────
  await run('TB 备份表铺满/操作列', async () => {
    await nav('settings-basic')
    const opened = await clickText(['备份与还原', 'Backup & restore', 'Backup'])
    if (opened === 'NOTFOUND') return { skipped: '未找到「备份与还原」入口', violations: [] }
    await sleep(1500)
    const m = await evaluate(`(() => {
      ${HELPERS}
      const tables = [...document.querySelectorAll('.el-dialog .el-table')].filter(vis)
      const tb = tables[tables.length - 1]
      if (!tb) return null
      const heads = [...tb.querySelectorAll('th.el-table__cell')].filter(vis)
      const row = [...tb.querySelectorAll('tr.el-table__row')].find(vis)
      const tds = row ? [...row.querySelectorAll('td')] : []
      const tbR = R(tb)
      return {
        cols: heads.map((th, i) => ({ label: (th.innerText || '').trim(), thRight: R(th).r, thAlign: getComputedStyle(th.querySelector('.cell')).textAlign, tdAlign: tds[i] ? getComputedStyle(tds[i].querySelector('.cell')).textAlign : null, thClipped: th.querySelector('.cell').scrollWidth > th.querySelector('.cell').clientWidth + 1 })),
        tableRight: tbR.r,
        lastColRight: heads.length ? Math.max(...heads.map((h) => R(h).r)) : tbR.r,
        overflowX: false,
        rows: tb.querySelectorAll('tr.el-table__row').length,
        guttered: tbR.w - heads.reduce((s, h) => s + R(h).w, 0),
      }
    })()`)
    await closeDialog()
    if (!m) return { skipped: '备份弹框无表格', violations: [] }
    const res = tableViolations(m, '备份表')
    const out = res.violations ?? []
    if (res.skipped) return { skipped: res.skipped, violations: out }
    if (m.guttered > 21) out.push({ reason: `备份表固定列合计后仍留 ${m.guttered.toFixed(1)}px 空白（内容列应吸收剩余宽度）` })
    return { violations: out, metrics: m }
  })

  // ── TB-24 封禁与累犯弹框（双 tab 两张表）：1920×1080 零横滚 + 单元格不折行 + 表头不裁切 ──
  // 2026-12-04 实测：累犯前科表「上次封禁 / 最近事件」时间折行、当前状态列留白过多
  //（约定：列宽按内容分配，1920×1080 下不折行；确实放不下才换其他方式）。
  // 列声明预算由 tests/recidivismTableLayout.spec.ts 钉住；这里量真实渲染：
  //   · 行高 > 53 = 有单元格折行（单行行高恒 52 + 1 边框；.cell 单行 ≈ 43.5，折行 ≥ 63）；
  //   · body 区横向滚动 = 列宽之和超出弹框表宽；
  //   · 表头/单元格截断且无 tooltip 声明、表头与单元格对齐一致（复用 tableViolations）。
  await run('TB-24 封禁与累犯弹框两表：零横滚/不折行/表头不裁切', async () => {
    const out = []
    const skipped = []
    const metrics = {}
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1920, height: 1080, deviceScaleFactor: 1, mobile: false })
    try {
      await nav('security-events')
      const opened = await clickText(['封禁与累犯', 'Bans & recidivism'])
      if (opened === 'NOTFOUND') return { skipped: '「封禁与累犯」入口未找到', violations: [] }
      await sleep(1500)
      for (const words of [['当前封禁', 'Current bans'], ['累犯前科', 'Recidivism']]) {
        if ((await clickTab(words)) === 'NOTFOUND') {
          out.push({ reason: `封禁与累犯弹框: 找不到页签「${words[0]}」` })
          continue
        }
        await sleep(1600)
        const m = await evaluate(`(() => {
          ${HELPERS}
          const dlgs = [...document.querySelectorAll('.el-dialog')].filter(vis)
          const d = dlgs[dlgs.length - 1]
          const tb = d ? [...d.querySelectorAll('.el-table')].find(vis) : null
          if (!tb) return null
          const bodyWrap = scroller(tb)
          const heads = [...tb.querySelectorAll('th.el-table__cell')].filter(vis)
          const rows = [...tb.querySelectorAll('tr.el-table__row')].filter(vis)
          const cellOf = (td) => td.querySelector('.cell')
          return {
            cols: heads.map((th, i) => {
              const thCell = cellOf(th)
              const tds = rows.map((tr) => tr.querySelectorAll('td.el-table__cell')[i]).filter(Boolean)
              const clipped = tds.filter((td) => { const c = cellOf(td); return c && c.scrollWidth > c.clientWidth + 1 && !td.querySelector('.ip-cell') }).length
              return {
                label: (th.innerText || '').trim().slice(0, 12),
                thRight: +R(th).r.toFixed(1),
                thAlign: thCell ? getComputedStyle(thCell).textAlign : null,
                tdAlign: tds[0] && cellOf(tds[0]) ? getComputedStyle(cellOf(tds[0])).textAlign : null,
                thClipped: thCell ? thCell.scrollWidth > thCell.clientWidth + 1 : false,
                tdClipped: clipped > 0,
                tdDeclared: !!tds[0]?.querySelector('.el-tooltip__trigger'),
                actions: !!tds[0]?.querySelector('.row-actions'),
                wrapped: tds.filter((td) => !td.querySelector('.el-button, .el-tag, .ip-cell') && cellOf(td) && R(cellOf(td)).h > 48).length,
              }
            }),
            fixedCols: heads.filter((th) => getComputedStyle(th).position === 'sticky').length,
            rows: rows.length,
            tallRows: rows.filter((tr) => R(tr).h > 53).length,
            tableRight: R(tb).r,
            lastColRight: heads.length ? Math.max(...heads.map((h) => R(h).r)) : R(tb).r,
            overflowX: bodyWrap ? bodyWrap.scrollWidth > bodyWrap.clientWidth + 1 : false,
            scrollW: bodyWrap ? bodyWrap.scrollWidth : 0,
            clientW: bodyWrap ? bodyWrap.clientWidth : 0,
          }
        })()`)
        if (!m) { skipped.push(`${words[0]}: 弹框内无表格`); continue }
        metrics[words[0]] = m
        const res = tableViolations(m, `封禁与累犯弹框「${words[0]}」`)
        out.push(...(res.violations ?? []))
        if (res.skipped) skipped.push(res.skipped)
        if (m.overflowX) out.push({ reason: `封禁与累犯弹框「${words[0]}」1920 视口横向滚动（${m.scrollW} > ${m.clientW}）` })
        if (m.rows > 0 && m.tallRows > 0) {
          const where = m.cols.filter((c) => c.wrapped > 0).map((c) => `「${c.label}」×${c.wrapped}`).join('、')
          out.push({ reason: `封禁与累犯弹框「${words[0]}」${m.tallRows}/${m.rows} 行折行（行高 > 53）${where ? `：${where}` : ''}` })
        }
      }
      await closeDialog()
    } finally {
      await cdp.send('Emulation.clearDeviceMetricsOverride')
    }
    return { violations: out, metrics, ...(skipped.length ? { skipped: skipped.join('；') } : {}) }
  })

  // ── DG-2/3 + FM-1/5：6 个弹框 ───────────────────────────────────────────

  await run('DG 弹框留白/说明归属/表单中线（DNS 配置）', async () => {
    await nav('settings-certificates')
    const opened = await clickText(['添加', 'Add'])
    if (opened === 'NOTFOUND') return { skipped: 'DNS 配置入口未找到', violations: [] }
    await sleep(1400)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, 'DNS 配置弹框')
  })

  await run('DG 弹框留白/说明归属/表单中线（自动封禁配置）', async () => {
    await nav('security-events')
    const opened = (await clickText(['启用', 'Enable'])) === 'OK' ? 'OK' : await clickText(['编辑', 'Edit'])
    if (opened === 'NOTFOUND') return { skipped: '自动封禁配置入口未找到', violations: [] }
    await sleep(1500)
    // 展开高级参数（折叠内是两列网格与字段级说明）
    await evaluate(`(() => { const h = [...document.querySelectorAll('.el-collapse-item__header')].find((x) => /高级参数|Advanced/.test(x.innerText)); h?.click(); return !!h })()`)
    await sleep(600)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, '自动封禁配置弹框')
  })

  await run('DG 弹框留白/说明归属/表单中线（拦截页预览）', async () => {
    await nav('security-block-pages')
    const opened = await clickText(['预览', 'Preview'])
    if (opened === 'NOTFOUND') return { skipped: '无拦截页可预览', violations: [] }
    await sleep(1400)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, '拦截页预览弹框')
  })

  await run('DG 弹框留白/说明归属/表单中线（基础配置步骤）', async () => {
    await nav('rules')
    const opened = await clickText(['新建规则', 'New rule', '新建', 'New'])
    if (opened === 'NOTFOUND') return { skipped: '新建规则入口未找到', violations: [] }
    await sleep(1400)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    // 取消未保存向导：若弹框仍在，再按一次 ESC 并确认丢弃（按钮文案 zh/en）
    await sleep(300)
    if (await evaluate(`!![...document.querySelectorAll('.el-dialog')].filter((d) => d.offsetParent)[0]`)) {
      await clickText(['放弃', 'Discard', '确定', 'OK', '离开', 'Leave'])
      await sleep(400)
    }
    return dialogViolations(m, '规则向导（基本配置）')
  })

  await run('DG 弹框留白/说明归属/表单中线（代理超时/高级选项）', async () => {
    await nav('rules')
    const edited = await clickText(['编辑', 'Edit'])
    if (edited === 'NOTFOUND') return { skipped: '无规则可编辑（高级选项仅编辑态可跳）', violations: [] }
    await sleep(1600)
    const jumped = await clickText(['高级选项', 'Advanced'])
    if (jumped === 'NOTFOUND') return { skipped: '高级选项步骤不可达', violations: [] }
    await sleep(1200)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, '规则向导（高级选项/代理超时）')
  })

  // ── D-1…D-6：全弹框说明布局（设计规范 §27.33，2026-11-26 全量审计）────────
  // 判据（与 tests/dsDialogDescriptions.spec.ts 的静态部分互补）：
  //   D-1 形态与选择：行内只允许单行且必须紧邻控件（8px）；下置紧贴控件（4-8px）且宽≈控件；
  //       分区级块用满容器（≥90%）、不得塞在字段壳内；字段级块占控件列。
  //   D-2 左缘归属：行内=控件右缘；下置/字段块=控件左缘；分区块=分区标题或面板内缘。
  //   D-3 行数上限：行内 1 行；下置 ≤3 行；字段块 ≤6 行；分区块不限但不得截断。
  //   D-4 禁截断：scrollWidth/Height ≤ client+2（禁 ellipsis/line-clamp/限高）。
  //   D-5 禁重叠：说明矩形与任何可见控件/其它说明不得相交（屏外元素不计）。
  //   D-6 label 必填 + 同弹框表单形态唯一。

  const MEASURE_DESC = `() => {
    ${HELPERS}
    const dlgs = [...document.querySelectorAll('.el-dialog')].filter(vis)
    const d = dlgs[dlgs.length - 1]
    if (!d) return null
    const body = d.querySelector('.el-dialog__body')
    if (!body) return null
    const bs = getComputedStyle(body)
    const padL = parseFloat(bs.paddingLeft) || 0, padR = parseFloat(bs.paddingRight) || 0
    const br = R(body)
    const contentLeft = +(br.l + padL).toFixed(1), contentRight = +(br.r - padR).toFixed(1)
    const contentW = +(contentRight - contentLeft).toFixed(1)
    const forms = [...d.querySelectorAll('.el-form')].filter(vis).map((f) => ({
      top: f.classList.contains('el-form--label-top'),
      left: /label-width/.test(f.getAttribute('style') || '') || !!f.querySelector(':scope > .el-form-item:not(.el-form-item--label-top)') && !f.classList.contains('el-form--label-top'),
    }))
    const canonical = '.form-hint-inline, .form-hint-below, .form-note-block, .info-note-bar, .el-alert, .dsh-copy p'
    const ADHOC = 'autoban-section-desc, autoban-preset-desc, crs-rule-suggestion-desc, exclusion-empty-tip, ip-list-preset-value--desc, service-control-card-desc, tcp-warn-note, preview-meta-desc, preview-stage-footnote, cert-fact-note, import-v1-hint, import-waf-hint, bind-tip, bind-helper, profile-readonly-note, rebind-note, strategy-card-desc, defaults-disabled-tip, defaults-done-tip, mcp-table-scroll-hint'
    const adhoc = ADHOC.split(',').map((c) => '.' + c.trim()).join(',')
    const notes = [...d.querySelectorAll(canonical)].filter((el) => vis(el) && el.closest('.el-dialog') === d)
      .concat([...d.querySelectorAll(adhoc)].filter((el) => vis(el) && el.closest('.el-dialog') === d && !el.matches(canonical) && (el.innerText || '').trim().length > 4))
      .map((el) => {
        const cls = String(el.className)
        // form-note-block 内的 <p><FormNote/></p> 段落：随外层整块判定（块的宽/左缘/行数
        // 已按 field/section-block 判），自身不再按独立下置提示判间距——否则块内段落流
        // 会被误判「未紧贴控件」（nullpx 修出几何后暴露的假阳性）。
        const kind = (cls.includes('form-hint-inline') || cls.includes('form-hint-below')) && el.closest('.form-note-block')
          ? 'block-para'
          : cls.includes('form-hint-inline') ? 'inline'
          : cls.includes('form-hint-below') ? 'below'
          : cls.includes('form-note-block') ? (el.classList.contains('is-field') ? 'field-block' : 'section-block')
          : cls.includes('info-note-bar') ? 'info-bar'
          : cls.includes('el-alert') ? 'alert'
          : el.matches('.dsh-copy p') ? 'dsh-desc'
          : cls.includes('preview-meta-desc') ? 'meta-line'
          : 'custom-desc'
        const s = getComputedStyle(el), r = R(el)
        const lh = parseFloat(s.lineHeight) || 16
        const fi = el.closest('.el-form-item')
        const content = fi ? fi.querySelector(':scope > .el-form-item__content') : null
        const cr = content ? R(content) : null
        // 首行 32px 行高带（main.css 的 .el-form-item > .el-form-item__content::before 高 32：
        // 开关/按钮/紧凑控件在带内居中）：下置间距从带底量起，不是控件自身矩形——
        // 16px 开关底边距带底 8px，按控件量会把规范的 4px 读成 12px。无字段壳取 0。
        const bandH = content ? (Number.parseFloat(getComputedStyle(content, '::before').height) || 0) : 0
        const KNOWN = '.el-input, .el-select, .el-input-number, .el-switch, .el-radio-group, .el-checkbox-group, .el-cascader, .el-date-editor, .el-button, .el-textarea'
        // 「前一个控件」：说明可能被 <p>/FormNote 块等纯文本包装层包住（块内无控件），
        // previousElementSibling 在包装内断链曾取不到几何（D-1 报 nullpx）。沿包装层向上
        // 找最近的、带真实控件（或 .el-text 同排文本）的前兄弟；只在当前包装链内找，
        // 不越过 .el-form-item / .form-row / body 边界拿无关字段。
        const isNoteLike = (x) => /form-hint|form-note|takeover-badge/.test(String(x.className))
        const hasCtrl = (x) => x.matches(KNOWN + ', .el-text') || !!x.querySelector(KNOWN)
        // 只装说明/字段的包装层（<p><FormNote/> 等）：既无控件自身也不是行内元素 → 跳过。
        const isWrapOnly = (x) => !!x.querySelector('.form-hint, .form-note, .el-form-item')
        const accept = (x) => vis(x) && !isNoteLike(x) && (hasCtrl(x) || !isWrapOnly(x))
        const resolveCtrl = (sib) => {
          if (sib.matches(KNOWN)) return sib
          const inner = [...sib.querySelectorAll(KNOWN)].filter(vis).find((x) => R(x).w < R(sib).w * 0.97)
          return inner || sib
        }
        let ctrl = null
        for (let host = el, hop = 0; host && hop < 5; hop++) {
          const hc = String(host.className)
          if (hop > 0 && (/el-form-item/.test(hc) || /form-row/.test(hc) || host === body)) break
          let sib = host.previousElementSibling
          while (sib && !accept(sib)) sib = sib.previousElementSibling
          if (sib) { ctrl = resolveCtrl(sib); break }
          host = host.parentElement
        }
        const kr = ctrl ? R(ctrl) : null
        let heading = null, host = el.parentElement
        for (let hop = 0; hop < 4 && host && host !== body; hop++) {
          const h = host.querySelector(':scope > .dsh-head, :scope > .step-title')
          if (h && R(h).t <= r.t + 2) { heading = R(h); break }
          host = host.parentElement
        }
        let panelLeft = contentLeft, panelW = contentW, host2 = el.parentElement
        while (host2 && host2 !== body) {
          if (/(dialog-panel|step-content|form-section|section-card|settings-card|oidc-step-body|el-card)/.test(String(host2.className))) {
            const cs2 = getComputedStyle(host2)
            panelLeft = +(R(host2).l + (parseFloat(cs2.paddingLeft) || 0)).toFixed(1)
            panelW = +(R(host2).w - (parseFloat(cs2.paddingLeft) || 0) - (parseFloat(cs2.paddingRight) || 0)).toFixed(1)
            break
          }
          host2 = host2.parentElement
        }
        let parentLeft = contentLeft, parentW = contentW
        if (el.parentElement && el.parentElement !== body) {
          const ph = el.parentElement, pcs = getComputedStyle(ph)
          parentLeft = +(R(ph).l + (parseFloat(pcs.paddingLeft) || 0)).toFixed(1)
          parentW = +(R(ph).w - (parseFloat(pcs.paddingLeft) || 0) - (parseFloat(pcs.paddingRight) || 0)).toFixed(1)
        }
        return {
          kind, cls: cls.split(' ')[0], text: (el.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 60),
          l: r.l, t: r.t, r: r.r, b: r.b, w: r.w, h: r.h, lines: Math.max(1, Math.round(r.h / lh)),
          // 只有「实际被裁」（overflow 非 visible 且内容超出）才算截断：行内排版的
          // scrollWidth 会多算尾随空白/字距，肉眼并未截断。
          truncated: ((s.overflowX !== 'visible' && el.scrollWidth > el.clientWidth + 2) || (s.overflowY !== 'visible' && el.scrollHeight > el.clientHeight + 2) || (s.whiteSpace === 'nowrap' && el.scrollWidth > el.clientWidth + 2)),
          inFormItem: !!fi || !!el.closest('.form-row'),
          inFieldBar: cls.includes('form-item-note-bar'),
          contentLeft: cr ? cr.l : null, contentW: cr ? cr.w : null,
          ctrlLeft: kr ? kr.l : null, ctrlRight: kr ? kr.r : null,
          gap: kr ? +(r.l - kr.r).toFixed(1) : null,
          belowGap: kr ? +(r.t - Math.max(kr.b, (cr ? cr.t : kr.t) + bandH)).toFixed(1) : null,
          headingLeft: heading ? heading.l : null,
          panelLeft, panelW, parentLeft, parentW,
          offscreen: r.b < br.t - 1 || r.t > br.b + 1,
          // :title 携带全文的元素（preview-meta-desc 单行省略 + hover 全文，ADHOC 冻结类）
          // 文本可达，不算「被裁」。豁免只认「元信息行 + title 归一化后包含该元素
          // 的完整可见文本（innerText 不受 CSS 截断影响）」——任意 title（如「详情」）
          // 不得让真实截断免检。
          titled: kind === 'meta-line' && (el.innerText || '').trim() !== '' &&
            (el.getAttribute('title') || '').replace(/\\s+/g, ' ').trim().includes((el.innerText || '').replace(/\\s+/g, ' ').trim()),
        }
      })
    const ctrlSel = '.el-input, .el-select, .el-input-number, .el-switch, .el-radio-group, .el-checkbox-group, .el-cascader, .el-table, .el-textarea, .el-date-editor, .el-button'
    const controls = [...d.querySelectorAll(ctrlSel)].filter((el) => vis(el) && el.closest('.el-dialog') === d)
    const overlaps = []
    for (const n of notes.filter((x) => !x.offscreen)) {
      // 只比较「正文可视区」内的部分：超出 body 滚动区的布局位置不构成可见重叠。
      const nr = { l: Math.max(n.l, br.l), r: Math.min(n.r, br.r), t: Math.max(n.t, br.t), b: Math.min(n.b, br.b) }
      if (nr.b - nr.t < 2 || nr.r - nr.l < 2) continue
      for (const c of controls) {
        if (String(c.className).includes('form-hint')) continue
        const cr = R(c)
        if (!(nr.r <= cr.l + 0.5 || cr.r <= nr.l + 0.5 || nr.b <= cr.t + 0.5 || cr.b <= nr.t + 0.5)) {
          const owner = c.closest('.el-form-item, .form-row, .el-dialog__footer, .dialog-footer')
          if (owner && owner.querySelector('.form-hint-inline, .form-hint-below, .form-note-block, .info-note-bar') === null) overlaps.push({ note: n.text.slice(0, 24), ctrl: String(c.className).split(' ').slice(0, 2).join('.') })
        }
      }
    }
    const noLabel = [...body.querySelectorAll('.el-form-item')].filter(vis).filter((it) => {
      // 按 .el-form-item 容器配对：EP 会在 item 与 label 之间插包装层（label-wrap/兼容
      // hack，label 不带 for），:scope > 直取曾把 45 个有标签字段误判为「无标签」。
      // 同一 item 内存在「可见且非空」的 .el-form-item__label 即视为有标签（27.33.3 D-6）。
      if (!it.querySelector(':scope > .el-form-item__content')) return false
      // 标签必须属于本 item：嵌套 el-form-item 时外层不得借内层标签判「有标签」。
      const lab = [...it.querySelectorAll('.el-form-item__label')].find((l) => l.closest('.el-form-item') === it)
      return !lab || !vis(lab) || !(lab.innerText || '').trim()
    }).map((it) => (it.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 30))
    const steps = [...d.querySelectorAll('.el-steps .el-step')].filter(vis).map((s) => (s.querySelector('.el-step__title')?.innerText || '').trim())
    return {
      title: (d.querySelector('.dh-title')?.innerText || body.innerText || '').trim().slice(0, 24),
      contentLeft, contentRight, contentW, scrollW: body.scrollWidth, clientW: body.clientWidth,
      posTop: forms.filter((f) => f.top).length, posLeft: forms.filter((f) => f.left).length,
      notes, overlaps, noLabel, steps,
    }
  }`

  /** 弹框采样 recipe：每条 = 页面 + 打开文案（可选步进/展开）。 */
  const DESC_RECIPES = [
    { id: '规则向导（编辑）', page: 'rules', open: [['编辑', 'Edit']], steps: true },
    { id: '策略向导（编辑）', page: 'security-policies', open: [['编辑', 'Edit']], steps: true },
    { id: '场景强度', page: 'security-scenarios', open: [['调整', 'Adjust']] },
    { id: '场景设置', page: 'security-scenarios', open: [['设置', 'Settings']] },
    { id: '自定义规则', page: 'security-rules', tab: ['自定义规则', 'Custom Rules', 'Custom rules'], open: [['新建规则', 'New rule']] },
    { id: 'IP 名单', page: 'security-rules', tab: ['IP 名单', 'IP Lists', 'IP lists'], open: [['新建 IP 名单', 'New list', '新建', 'New']] },
    { id: '拦截页编辑', page: 'security-block-pages', open: [['新建', 'New']] },
    { id: '拦截页预览', page: 'security-block-pages', open: [['预览', 'Preview']] },
    { id: '自动封禁配置', page: 'security-events', open: [['启用', 'Enable'], ['编辑', 'Edit']], expand: true },
    { id: '事件详情', page: 'security-events', open: [['详情', 'Detail']] },
    { id: '通知渠道', page: 'notifications', tab: ['通道管理', 'Channels'], open: [['编辑', 'Edit']] },
    { id: '消息模板', page: 'notifications', tab: ['通知规则', 'Rules', 'Notification rules'], open: [['编辑模板', 'Edit template']], expand: true },
    { id: 'OIDC 登录认证', page: 'users', open: [['登录认证', 'OIDC']] },
    { id: '备份与还原', page: 'settings-basic', open: [['备份与还原', 'Backup']] },
    { id: 'DNS 提供商', page: 'settings-certificates', open: [['添加', 'Add']] },
    { id: 'CA 提供商', page: 'settings-certificates', open: [['编辑', 'Edit']] },
    { id: 'MCP 接入文档', page: 'settings-apikeys', open: [['MCP 接入文档', 'MCP docs', 'MCP']] },
    { id: '创建 API 密钥', page: 'settings-apikeys', open: [['创建', 'Create']] },
    { id: '任务详情', page: 'settings-tasks', open: [['详情', 'Detail']] },
    { id: '任务日志', page: 'settings-tasks', open: [['日志', 'Logs']] },
  ]
  let descSamples = null
  const collectDescSamples = async () => {
    if (descSamples) return descSamples
    const samples = []
    const closeAll = async () => {
      await closeDialog()
      await evaluate(`(() => { const b = [...document.querySelectorAll('.el-message-box button')].filter((x) => x.offsetParent); const t = b.find((x) => /放弃|离开|Discard|Leave/.test(x.innerText)); if (t) t.click(); return !!t })()`)
      await sleep(250)
    }
    for (const rec of DESC_RECIPES) {
      await nav(rec.page)
      if (rec.tab) { await waitFor('.el-tabs__item', 4000); await clickTab(rec.tab) }
      await sleep(600)
      let opened = 'NOTFOUND'
      for (const words of rec.open) {
        opened = await clickText(words)
        if (opened === 'OK') break
      }
      if (opened === 'NOTFOUND') {
        console.log(`  · 弹框入口未找到：${rec.id}（${rec.page}）`)
        samples.push({ id: rec.id, skipped: '入口未找到' }); continue
      }
      await sleep(1600)
      const grab = async (label) => {
        const m = await evaluate(`(${MEASURE_DESC})()`)
        if (m) samples.push({ id: rec.id + label, ...m })
      }
      if (rec.expand) {
        await evaluate(`(() => { const hs = [...document.querySelectorAll('.el-dialog .el-collapse-item__header')].filter((e) => e.offsetParent); hs.forEach((h) => { if (!h.classList.contains('is-active')) h.click() }); return hs.length })()`)
        await sleep(500)
      }
      await grab('')
      if (rec.steps) {
        const count = await evaluate(`[...document.querySelectorAll('.el-dialog .el-steps .el-step')].filter((e) => e.offsetParent).length`)
        for (let s = 1; s < count; s++) {
          await evaluate(`(() => { const st = [...document.querySelectorAll('.el-dialog .el-steps .el-step')].filter((e) => e.offsetParent)[${s}]; if (!st) return false; st.dispatchEvent(new MouseEvent('click', { bubbles: true })); return true })()`)
          await sleep(600)
          await grab(' · 步骤' + s)
        }
      }
      await closeAll()
    }
    descSamples = samples
    return samples
  }

  const descViol = (s, code) => {
    const out = []
    if (!s || s.skipped) return out
    for (const n of s.notes) {
      if (code === 'D-1') {
        if (n.kind === 'inline') {
          if (n.lines > 1) out.push(`${s.id}: 行内说明折 ${n.lines} 行（只允许单行）：「${n.text}」`)
          if (n.ctrlLeft === null || n.ctrlRight - n.ctrlLeft < 4) out.push(`${s.id}: 行内说明旁无控件：「${n.text}」`)
        }
        if (n.kind === 'below') {
          if (n.belowGap === null || n.belowGap < 1 || n.belowGap > 10) out.push(`${s.id}: 下置说明未紧贴控件（${n.belowGap}px）：「${n.text}」`)
          // 下置形态占满控件列（FormNote 的 basis 100%）：宽度下限 240 或控件列 90% 取小者。
          const floor = Math.min(240, (n.contentW ?? 240) * 0.9)
          if (n.w < floor) out.push(`${s.id}: 下置说明宽 ${n.w} < 下限 ${floor.toFixed(0)}（应占控件列）：「${n.text}」`)
        }
        if (n.kind === 'section-block' || n.kind === 'info-bar') {
          if (n.inFormItem && !n.inFieldBar) out.push(`${s.id}: 分区级说明位于字段壳内：「${n.text}」`)
          const hostW = Math.min(s.contentW, n.panelW ?? s.contentW)
          if (n.w < hostW * 0.9 - 1) out.push(`${s.id}: 分区级说明宽 ${n.w} < 容器 90%（${(hostW * 0.9).toFixed(0)}）：「${n.text}」`)
        }
        if (n.kind === 'field-block' && n.contentW && n.w < n.contentW * 0.9 - 1) out.push(`${s.id}: 字段级说明宽 ${n.w} < 控件列 90%（${(n.contentW * 0.9).toFixed(0)}）：「${n.text}」`)
      }
      if (code === 'D-2') {
        if (n.kind === 'inline' && n.gap !== null && (n.gap < 5 || n.gap > 11)) out.push(`${s.id}: 行内说明距控件 ${n.gap}px（应 8）：「${n.text}」`)
        // 元信息行（preview-meta-desc）：值随行内流式布局（名称+标签+说明），按与前一元素的
        // 行内间距判（同 inline 令牌 8），不与容器内缘比。
        if (n.kind === 'meta-line' && n.gap !== null && (n.gap < 5 || n.gap > 11)) out.push(`${s.id}: 元信息说明距前元素 ${n.gap}px（应 8）：「${n.text}」`)
        if (n.kind === 'below' && n.ctrlLeft !== null && Math.abs(n.l - n.ctrlLeft) > 1) out.push(`${s.id}: 下置说明左缘 ${n.l} ≠ 控件左缘 ${n.ctrlLeft}：「${n.text}」`)
        if (n.kind === 'field-block' && n.contentLeft !== null && Math.abs(n.l - n.contentLeft) > 1) out.push(`${s.id}: 字段级说明左缘 ${n.l} ≠ 控件列 ${n.contentLeft}：「${n.text}」`)
        if (n.kind === 'section-block' || n.kind === 'info-bar') {
          if (n.inFormItem && n.inFieldBar) continue
          const exp = n.headingLeft ?? n.panelLeft
          if (Math.abs(n.l - exp) > 1.5) out.push(`${s.id}: 分区级说明左缘 ${n.l} ≠ ${n.headingLeft !== null ? '分区标题' : '面板内缘'} ${exp}：「${n.text}」`)
        }
        // DS-CC-2：TCP 说明与协议徽标同左缘（13px 缩进）——按徽标列对齐，不与容器内缘比。
        if (n.kind === 'custom-desc' && n.cls !== 'tcp-warn-note' && Math.abs(n.l - n.parentLeft) > 1.5) out.push(`${s.id}: 局部说明左缘 ${n.l} ≠ 容器内缘 ${n.parentLeft}：「${n.text}」`)
        if (n.kind === 'dsh-desc' && n.headingLeft !== null && Math.abs(n.l - (n.headingLeft + 11)) > 2) out.push(`${s.id}: 分区标题说明左缘 ${n.l} ≠ 标题文字列 ${(n.headingLeft + 11).toFixed(1)}`)
      }
      if (code === 'D-3') {
        if (n.kind === 'inline' && n.lines > 1) out.push(`${s.id}: 行内说明 ${n.lines} 行（上限 1）：「${n.text}」`)
        if (n.kind === 'below' && n.lines > 3) out.push(`${s.id}: 下置说明 ${n.lines} 行（上限 3，超出改分区级块）：「${n.text}」`)
        if (n.kind === 'field-block' && n.lines > 6) out.push(`${s.id}: 字段级说明 ${n.lines} 行（上限 6）：「${n.text}」`)
      }
      if (code === 'D-4' && n.truncated && !n.titled) out.push(`${s.id}: 说明被截断：「${n.text}」`)
      if (code === 'D-8' && n.r > s.contentRight + 1) out.push(`${s.id}: 说明右缘 ${n.r} 超出正文 ${s.contentRight}：「${n.text}」`)
    }
    if (code === 'D-5') for (const o of s.overlaps.slice(0, 3)) out.push(`${s.id}: 说明「${o.note}」与控件 ${o.ctrl} 重叠`)
    if (code === 'D-6') {
      for (const x of s.noLabel.slice(0, 3)) out.push(`${s.id}: 字段无标签「${x}」`)
      if (s.posTop > 0 && s.posLeft > 0) out.push(`${s.id}: 同弹框混用标签在上/在左（${s.posTop}/${s.posLeft}）`)
    }
    return out
  }

  const descGroup = (code, label) => async () => {
    const samples = await collectDescSamples()
    const usable = samples.filter((s) => !s.skipped)
    const out = []
    for (const s of usable) for (const reason of descViol(s, code)) out.push({ reason })
    const miss = samples.filter((s) => s.skipped).map((s) => s.id)
    const res = { violations: out, metrics: { dialogs: usable.length, uncovered: miss.length } }
    // 只有「一个弹框都没采到」才记 skipped（该组无验证力）；部分入口缺失记 uncovered，
    // 不降低已验部分的结论，也不把缺数据伪装成通过。
    if (!usable.length) res.skipped = `${label}: 没有可采样的弹框`
    else if (miss.length) res.uncovered = miss
    return res
  }

  await run('D-1 说明形态与选择', descGroup('D-1', 'D-1'))
  await run('D-2 说明左缘归属', descGroup('D-2', 'D-2'))
  await run('D-3 说明行数上限', descGroup('D-3', 'D-3'))
  await run('D-4 说明禁截断', descGroup('D-4', 'D-4'))
  await run('D-5 说明禁重叠', descGroup('D-5', 'D-5'))
  await run('D-6 字段标签与同弹框形态唯一', descGroup('D-6', 'D-6'))
  await run('D-8 弹框正文禁横向溢出（说明）', descGroup('D-8', 'D-8'))

  // ── FT-12：筛选行单行（2026-11-26 约定：1568 视口必须一行） ────────
  // 判据：1568 下「筛选行数 == 1」且各控件宽+间距 ≤ 内容宽；1280 下换行后末行
  // 不得出现单个孤儿控件（行数不设上限——条款正文 DS-TB-24 只钉孤儿判据，2026-12-03
  // 按约定删除检查器自设的「≤2 行」）。覆盖事件日志与操作日志两页（其余页无 .filter-bar）。
  const FT_PAGES = ['security-events', 'audit-log']
  const MEASURE_FILTER_ROWS = `(() => {
    ${HELPERS}
    const bar = document.querySelector('.filter-bar')
    if (!bar || !vis(bar)) return null
    const barR = R(bar)
    const kids = [...bar.children].filter(vis)
    const rows = []
    for (const k of kids) {
      const r = R(k)
      // 按垂直中心聚类：多选/标签类控件更高（58 vs 28），用 top 会把同一行误判成两行。
      const cy = r.t + r.h / 2
      const row = rows.find((x) => Math.abs(x.cy - cy) <= Math.max(6, r.h / 2))
      const item = { cls: String(k.className).split(' ')[0], w: +r.w.toFixed(1), l: +r.l.toFixed(1), r: +r.r.toFixed(1) }
      if (row) row.items.push(item)
      else rows.push({ cy, items: [item] })
    }
    const sumW = kids.reduce((n, k) => n + R(k).w, 0)
    const gaps = Math.max(0, kids.length - 1) * 8
    return { barW: +barR.w.toFixed(1), rows: rows.map((r) => r.items.map((i) => i.cls)), rowCount: rows.length, sumW: +sumW.toFixed(1), budget: +(sumW + gaps).toFixed(1) }
  })()`
  for (const pageId of FT_PAGES) {
    await run(`FT-12 筛选行单行（${pageId} @1568）`, async () => {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1568, height: 1000, deviceScaleFactor: 1, mobile: false })
      await nav(pageId)
      const m = await evaluate(MEASURE_FILTER_ROWS)
      await cdp.send('Emulation.clearDeviceMetricsOverride')
      if (!m) return { skipped: '筛选行不存在', violations: [] }
      const out = []
      if (m.rowCount !== 1) out.push({ reason: `${pageId}: 筛选行 ${m.rowCount} 行（1568 必须单行）` })
      if (m.budget > m.barW + 1) out.push({ reason: `${pageId}: 控件总宽 ${m.budget} > 内容宽 ${m.barW}` })
      return { violations: out, metrics: m }
    })
    await run(`FT-12 筛选行换行（${pageId} @1280：末行无孤儿）`, async () => {
      await cdp.send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 1000, deviceScaleFactor: 1, mobile: false })
      await nav(pageId)
      const m = await evaluate(MEASURE_FILTER_ROWS)
      await cdp.send('Emulation.clearDeviceMetricsOverride')
      if (!m) return { skipped: '筛选行不存在', violations: [] }
      const out = []
      const last = m.rows[m.rows.length - 1] ?? []
      const lastCtrls = last.filter((c) => c !== 'filter-actions')
      if (m.rowCount > 1 && lastCtrls.length === 1) out.push({ reason: `${pageId}@1280: 末行只有 1 个控件（孤儿）` })
      return { violations: out, metrics: m }
    })
  }

  // ── C-6：接入方式两卡等高 ───────────────────────────────────────────────
  await run('C 接入方式两卡等高', async () => {
    await nav('settings-apikeys')
    const m = await evaluate(`(() => {
      ${HELPERS}
      const row = document.querySelector('.keys-mcp-block')
      if (!row) return null
      const cards = [...row.querySelectorAll(':scope > .el-col .el-card')].filter(vis)
      return { heights: cards.map((c) => +R(c).h.toFixed(1)) }
    })()`)
    if (!m || m.heights.length < 2) return { skipped: '接入方式卡不足两张', violations: [] }
    const diff = Math.max(...m.heights) - Math.min(...m.heights)
    return { violations: diff > 0.5 ? [{ reason: `同排卡片高度差 ${diff.toFixed(1)}px` }] : [], metrics: m }
  })

  // ── P-8 / DS-P-9：页头一致性 + 标题/副标题左缘（全页面） ────────────────
  await run('P 页头一致性 + 标题/描述左缘（全页面）', async () => {
    const measure = async (pageId) => {
      await nav(pageId)
      return evaluate(`(() => {
        ${HELPERS}
        const h = document.querySelector('.ds-page-head')
        const t = document.querySelector('.ds-page-title')
        const d = document.querySelector('.ds-page-desc')
        if (!h || !t || !d) return null
        const page = [...document.querySelectorAll('.page')].filter(vis)
        const first = [...h.parentElement.children].find((c) => c !== h && vis(c))
        const icon = h.querySelector('.ds-page-icon')
        return {
          titleLeft: R(t).l,
          descLeft: R(d).l,
          titleFs: getComputedStyle(t).fontSize,
          descFs: getComputedStyle(d).fontSize,
          gap: first ? +(R(first).t - R(h).b).toFixed(1) : null,
          pageRoots: page.length,
          hasIcon: !!icon,
          iconRight: icon ? R(icon).r : null,
          descMarginLeft: getComputedStyle(d).marginLeft,
        }
      })()`)
    }
    const PAGES = ['dashboard', 'rules', 'security-policies', 'security-events', 'security-rules', 'users', 'audit-log', 'notifications', 'settings-basic', 'settings-apikeys', 'settings-tasks']
    const metrics = {}
    const out = []
    for (const pageId of PAGES) {
      const m = await measure(pageId)
      if (!m) { out.push({ reason: `${pageId}: 页头元素缺失` }); continue }
      metrics[pageId] = m
      if (m.titleFs !== '18px') out.push({ reason: `${pageId}: 标题字号 ${m.titleFs}（应 18）` })
      if (m.descFs !== '13px') out.push({ reason: `${pageId}: 描述字号 ${m.descFs}（应 13）` })
      if (m.gap !== null && Math.abs(m.gap - 20) > 1) out.push({ reason: `${pageId}: 页头→首区块 ${m.gap}px（应 20）` })
      if (m.pageRoots !== 1) out.push({ reason: `${pageId}: .page 根数量 ${m.pageRoots}（应 1）` })
      // DS-P-9（2026-11-26 约定）：副标题左缘 = 标题文字左缘（≤1px）。
      // 带图标时两者同在 .ds-page-copy 内（图标 20 + gap 8 之后），不得再叠缩进。
      if (Math.abs(m.descLeft - m.titleLeft) > 1) {
        out.push({ reason: `${pageId}: 副标题左缘 ${m.descLeft} ≠ 标题左缘 ${m.titleLeft}（差 ${(m.descLeft - m.titleLeft).toFixed(1)}px，margin-left=${m.descMarginLeft}）` })
      }
      if (m.hasIcon && !(m.titleLeft >= m.iconRight - 1)) out.push({ reason: `${pageId}: 标题未在图标右侧（icon right ${m.iconRight} / title ${m.titleLeft}）` })
    }
    return { violations: out, metrics }
  })

  await run('COL 说明文字对比度（≥4.5）', async () => {
    await nav('settings-apikeys')
    const m = await evaluate(`(() => {
      const lum = (c) => {
        const [r, g, b] = c.map((v) => { const x = v / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4 })
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
      }
      const parse = (s) => (s.match(/[\\d.]+/g) || []).slice(0, 3).map(Number)
      const ratio = (a, b) => { const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05) }
      const d = document.querySelector('.ds-page-desc')
      if (!d) return null
      const fg = parse(getComputedStyle(d).color)
      const bg = parse(getComputedStyle(document.body).backgroundColor)
      return { ratio: +ratio(fg, bg).toFixed(2), fg: getComputedStyle(d).color, bg: getComputedStyle(document.body).backgroundColor }
    })()`)
    if (!m) return { skipped: '页面描述不存在', violations: [] }
    return { violations: m.ratio < 4.5 ? [{ reason: `页面说明对比度 ${m.ratio}:1（<4.5）` }] : [], metrics: m }
  })


  // ── 说明作用域 / 开关行 / 溢出：API 密钥、注册从节点、OIDC ─────────────
  await run('DG 说明作用域+溢出（创建 API 密钥）', async () => {
    await nav('settings-apikeys')
    await clickText(['密钥', 'Keys'], '.el-tabs__item')
    await sleep(900)
    const opened = await clickText(['创建密钥', 'Create key'])
    if (opened === 'NOTFOUND') return { skipped: '创建密钥入口未找到', violations: [] }
    await sleep(1200)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, '创建 API 密钥弹框')
  })

  await run('DG 说明作用域+溢出（注册为从节点）', async () => {
    await nav('settings-cluster')
    // 入口=集群模式卡的单选「从节点」（选中即打开注册弹框），不是按钮文案
    let opened = await clickText(['从节点', 'Slave node', 'Slave'], '.el-radio, .el-radio-button')
    if (opened === 'NOTFOUND') opened = await clickText(['注册为从节点', 'Register as slave'])
    if (opened === 'NOTFOUND') return { skipped: '注册从节点入口未找到', violations: [] }
    await sleep(1400)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, '注册为从节点弹框')
  })

  await run('DG 说明作用域+溢出（OIDC）', async () => {
    await nav('users')
    const opened = await clickText(['OIDC 配置', '配置 OIDC', 'OIDC 设置', 'Configure OIDC', 'OIDC settings'])
    if (opened === 'NOTFOUND') return { skipped: 'OIDC 入口未找到', violations: [] }
    await sleep(1400)
    const m = await evaluate(`(${MEASURE_DIALOG})()`)
    await closeDialog()
    return dialogViolations(m, 'OIDC 配置弹框')
  })

  await run('DG 说明作用域+溢出（策略向导 · 阶段3 / 拦截页）', async () => {
    await nav('security-policies')
    const opened = await clickText(['新建策略', 'New policy', '新建', 'New'])
    if (opened === 'NOTFOUND') return { skipped: '新建策略入口未找到', violations: [] }
    await sleep(1400)
    await evaluate(`(() => {
      const rs = [...document.querySelectorAll('.policy-type-radio-list .el-radio')].filter((r) => r.offsetParent)
      const hit = rs.find((r) => /阶段 3|Stage 3/.test(r.innerText || ''))
      hit?.click()
      return !!hit
    })()`)
    await sleep(500)
    await evaluate(`(() => {
      const dlg = [...document.querySelectorAll('.el-dialog')].filter((d) => d.offsetParent)[0]
      const inp = dlg && dlg.querySelector('.el-form input.el-input__inner')
      if (!inp) return false
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set
      setter.call(inp, 'audit-probe'); inp.dispatchEvent(new Event('input', { bubbles: true }))
      return true
    })()`)
    const out = []
    const metrics = []
    // 依次进入后续步骤（步骤条点击 + 下一步兜底），每步量正文溢出/说明作用域
    for (let i = 1; i <= 3; i++) {
      await evaluate(`(() => { const s=[...document.querySelectorAll('.wizard-steps .el-step')][${i}]; s?.click(); return !!s })()`)
      await sleep(200)
      await clickText(['下一步', 'Next'])
      await sleep(1100)
      const m = await evaluate(`(${MEASURE_DIALOG})()`)
      metrics.push({ step: i, title: m?.title, scrollW: m?.scrollW, clientW: m?.clientW, notes: m?.notes?.map((n) => `${n.cls}:${n.scope}`) })
      const res = dialogViolations(m, `策略向导步 ${i}`)
      out.push(...(res.violations ?? []))
    }
    await closeDialog()
    return { violations: out, metrics }
  })

  // ── FM-6：设置页开关行中线 + 自绘开关行 ────────────────────────────────
  await run('FM 设置页开关/控件中线（无自绘行）', async () => {
    const pages = ['settings-basic', 'settings-certificates', 'settings-cluster', 'settings-apikeys', 'settings-tasks', 'users', 'security-policies', 'security-events']
    const out = []
    const metrics = {}
    for (const pageId of pages) {
      await nav(pageId)
      const m = await evaluate(`(() => {
        const R = (el) => { const r = el.getBoundingClientRect(); return { cy: +(r.top + r.height / 2).toFixed(2), h: +r.height.toFixed(2) } }
        const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' }
        const boxCy = (el) => { const r = el.getBoundingClientRect(); return +(r.top + r.height / 2).toFixed(2) }
        const misaligned = []
        for (const it of [...document.querySelectorAll('.el-form-item')].filter(vis)) {
          const lab = [...it.querySelectorAll('.el-form-item__label')].find((l) => l.closest('.el-form-item') === it)
          const c = it.querySelector(':scope > .el-form-item__content')
          if (!lab || !c) continue
          // 首个真实控件：跳过包裹层（div.trusted-toggle 等容器内含说明块，其中心不是控件中心）
          const CTRL_SEL = ':scope > .el-switch, :scope > .el-input, :scope > .el-select, :scope > .el-input-number, :scope > .el-date-editor, :scope > .el-checkbox-group, :scope > .el-radio-group, :scope > .el-button, :scope > .el-cascader'
          const ctrl = c.querySelector(CTRL_SEL) || [...c.children].find((x) => vis(x))
          if (!ctrl) continue
          if (c.querySelector('textarea') || c.querySelector('.el-table') || R(ctrl).h > 40) continue
          const lt = boxCy(lab)
          const dy = +(R(ctrl).cy - lt).toFixed(2)
          if (Math.abs(dy) > 1) misaligned.push({ label: (lab.innerText || '').trim().slice(0, 14), dy, ctrl: String(ctrl.className).split(' ')[0] })
        }
        const naked = [...document.querySelectorAll('.el-switch')].filter(vis).filter((sw) => {
          if (sw.closest('.el-form-item') || sw.closest('td') || sw.closest('.form-row')) return false
          if (sw.closest('.autoban-dryrun-inline')) return false
          const row = sw.parentElement
          if (!row) return false
          return [...row.children].some((x) => x !== sw && vis(x) && (x.innerText || '').trim() && Math.abs(R(sw).cy - R(x).cy) > 1)
        }).length
        // 卡片内说明块铺满（#12）：分区级说明宽 ≥ 卡片内容 90%，且不横向溢出
        const cardNotes = []
        for (const card of [...document.querySelectorAll('.ds-card')].filter(vis)) {
          const body = card.querySelector('.el-card__body')
          if (!body) continue
          const bs = getComputedStyle(body)
          const innerW = R(body).h && (body.getBoundingClientRect().width - (Number.parseFloat(bs.paddingLeft) || 0) - (Number.parseFloat(bs.paddingRight) || 0))
          for (const n of [...body.querySelectorAll('.form-note-block')].filter(vis)) {
            if (!n.classList.contains('is-section')) continue
            const nr = n.getBoundingClientRect()
            const lh = Number.parseFloat(getComputedStyle(n).lineHeight) || (Number.parseFloat(getComputedStyle(n).fontSize) || 12) * 1.6
            const lines = Math.round(nr.height / lh)
            cardNotes.push({ w: +nr.width.toFixed(1), innerW: +innerW.toFixed(1), lines, len: (n.innerText || '').trim().length, over: +(nr.right - (body.getBoundingClientRect().right - (Number.parseFloat(bs.paddingRight) || 0))).toFixed(1) })
          }
        }
        return { misaligned, naked, cardNotes }
      })()`)
      metrics[pageId] = m
      for (const x of m.misaligned) out.push({ reason: `${pageId}: 字段「${x.label}」控件中线偏 ${x.dy}px（${x.ctrl}）` })
      if (m.naked) out.push({ reason: `${pageId}: ${m.naked} 个自绘开关行（应走 el-form-item / FormRow）` })
      for (const n of m.cardNotes ?? []) {
        if (n.over > 1) out.push({ reason: `${pageId}: 卡片说明块横向溢出 ${n.over}px` })
        if (n.innerW >= 480 && n.w < n.innerW * 0.9 - 1) out.push({ reason: `${pageId}: 卡片说明块宽 ${n.w} < 卡片内容 90%（${(n.innerW * 0.9).toFixed(0)}）` })
        if (n.innerW >= 480 && n.len <= 60 && n.lines > 2) out.push({ reason: `${pageId}: 短说明（${n.len} 字）在 ${n.w}px 容器折成 ${n.lines} 行` })
      }
    }
    return { violations: out, metrics }
  })

  // ── FT-11：筛选行槽位（定宽不拉伸，URI 占余） ─────────────────────────
  // 槽位识别用 classList（EP 根类恒在 class 首位、用户槽类被 fallthrough 追加在后，
  // split(' ')[0] 曾使三组槽位断言永不触发）；期望值读该元素现行 CSS 规则
  // （computed flex-basis / min-width，源自 --filter-*-w/-min 令牌与 <1440 媒体查询，
  // DS-TB-24），不写死数字——测量视口不同（如媒体查询把文本槽基准调到 250）也自然跟随。
  await run('FT 筛选行槽位定宽（事件日志）', async () => {
    await nav('security-events')
    if (!(await waitFor('.filter-bar'))) return { skipped: '筛选行未渲染（异步数据未完成）', violations: [] }
    const m = await evaluate(`(() => {
      const R = (el) => { const r = el.getBoundingClientRect(); return { l: +r.left.toFixed(1), r: +r.right.toFixed(1), w: +r.width.toFixed(1) } }
      const bar = document.querySelector('.filter-bar')
      if (!bar) return null
      const slots = ['filter-range', 'filter-select', 'filter-input', 'filter-uri']
      const kids = [...bar.children].map((k) => {
        const cs = getComputedStyle(k)
        return {
          slots: slots.filter((c) => k.classList.contains(c)),
          tag: k.tagName.toLowerCase(),
          basis: Number.isFinite(parseFloat(cs.flexBasis)) ? parseFloat(cs.flexBasis) : null,
          minw: Number.isFinite(parseFloat(cs.minWidth)) ? parseFloat(cs.minWidth) : null,
          ...R(k),
        }
      })
      const uri = bar.querySelector('.filter-uri')
      const uriMin = uri ? parseFloat(getComputedStyle(uri).minWidth) : null
      return { barRight: +R(bar).r.toFixed(1), kids, uriW: uri ? +R(uri).w.toFixed(1) : null, uriMin: Number.isFinite(uriMin) ? uriMin : null }
    })()`)
    if (!m) return { skipped: '筛选行不存在', violations: [] }
    const out = []
    // DS-TB-24：日期区间定宽；下拉/文本基准内不拉伸、可压缩到 min（单行预算）；URI ≥min 且占余。
    // 存活面：槽位类缺席或期望值不可度量时，断言不得静默跳过（原缺陷形态=
    // 「断言从不触发」）；range/select/input 任一缺席即报违例，uri 槽缺席见下。
    const seen = new Set(m.kids.flatMap((k) => k.slots))
    for (const need of ['filter-range', 'filter-select', 'filter-input']) {
      if (!seen.has(need)) out.push({ reason: `缺 ${need} 槽（断言空转防护）` })
    }
    for (const k of m.kids) {
      for (const slot of k.slots) {
        if (slot === 'filter-range') {
          // flex 简写里的 var() 在 computed flex-basis 可能取不到（auto）→ 退回 min-width
          // （.filter-range 的 min-width 同钉 --filter-datetime-w，定宽槽两者相等）。
          const exp = k.basis ?? k.minw
          if (exp === null) out.push({ reason: '日期区间基准宽不可度量（断言空转防护）' })
          else if (Math.abs(k.w - exp) > 1) out.push({ reason: `日期区间宽 ${k.w}px（应 ${exp}）` })
        } else if (slot === 'filter-select' || slot === 'filter-input') {
          if (k.basis === null) out.push({ reason: `筛选槽 ${slot} 基准宽不可度量（断言空转防护）` })
          if (k.minw === null) out.push({ reason: `筛选槽 ${slot} 最小宽不可度量（断言空转防护）` })
          if (k.basis !== null && k.w > k.basis + 1) out.push({ reason: `筛选槽 ${slot} 宽 ${k.w}px（>${k.basis}，超基准宽）` })
          if (k.minw !== null && k.w < k.minw - 1) out.push({ reason: `筛选槽 ${slot} 宽 ${k.w}px（<${k.minw}，被过度压缩）` })
        }
      }
    }
    if (m.uriW === null) out.push({ reason: '缺 .filter-uri 槽' })
    else if (m.uriMin !== null && m.uriW < m.uriMin - 1) out.push({ reason: `URI 槽宽 ${m.uriW}px（<${m.uriMin}）` })
    return { violations: out, metrics: m }
  })

  // ── TB-21：全页面表格操作列不裁 / 无横向滚动 ─────────────────────────
  await run('TB 全页面表格操作列/横向滚动', async () => {
    const pages = ['rules', 'security-events', 'security-policies', 'security-rules', 'security-scenarios', 'users', 'settings-tasks', 'audit-log']
    const out = []
    for (const pageId of pages) {
      await nav(pageId)
      const m = await evaluate(`(() => {
        const R = (el) => { const r = el.getBoundingClientRect(); return { w: +r.width.toFixed(1) } }
        const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' }
        const res = []
        for (const tb of [...document.querySelectorAll('.el-table')].filter(vis)) {
          const heads = [...tb.querySelectorAll('.el-table__header-wrapper th.el-table__cell')].filter(vis)
          if (!heads.length) continue
          const bw = tb.querySelector('.el-table__body-wrapper .el-scrollbar__wrap') ?? tb.querySelector('.el-table__body-wrapper')
          const row = [...tb.querySelectorAll('.el-table__body tr.el-table__row')].find(vis)
          const tds = row ? [...row.querySelectorAll('td.el-table__cell')].filter(vis) : []
          const act = heads.findIndex((h) => /操作|Actions/i.test(h.innerText || ''))
          const ra = act >= 0 && tds[act] ? tds[act].querySelector('.row-actions') : null
          res.push({
            actIdx: act,
            actClip: ra ? ra.scrollWidth - ra.clientWidth : null,
            actW: ra ? +R(ra).w.toFixed(1) : null,
            over: bw ? bw.scrollWidth - bw.clientWidth : 0,
            minSum: heads.reduce((sum, h) => sum + (Number.parseFloat(getComputedStyle(h).minWidth) || 0), 0),
          })
        }
        return res
      })()`)
      for (const [i, t] of m.entries()) {
        if (t.actClip !== null && t.actClip > 1) out.push({ reason: `${pageId} 表${i}: 操作列被裁 ${t.actClip}px` })
        if (t.over > 1 && t.minSum === 0) out.push({ reason: `${pageId} 表${i}: 横向滚动 ${t.over}px（列宽未超出，应铺满）` })
      }
    }
    return { violations: out }
  })

  // ── NOTE：行内优先 / 下置例外 / 卡片内文本不相交（§27.29.8） ────────────
  const NOTE_PAGES = ['settings-certificates', 'settings-basic', 'settings-cluster', 'notifications']
  for (const pageId of NOTE_PAGES) {
    await run(`NOTE 行内说明与重叠（${pageId}）`, async () => {
      await nav(pageId)
      const res = await evaluate(`(() => {
        ${HELPERS}
        const out = []
        const cards = [...document.querySelectorAll('.el-card')].filter(vis)
        for (const card of cards) {
          const boxes = []
          for (const item of [...card.querySelectorAll('.el-form-item')].filter(vis)) {
            const lab = item.querySelector('.el-form-item__label')
            const content = item.querySelector('.el-form-item__content')
            if (!content) continue
            const control = [...content.children].find((c) => vis(c) && !/form-hint|form-note/.test(String(c.className)))
            const note = content.querySelector(':scope > .form-hint-inline, :scope > .form-hint-below')
            // 行内间距的参考右缘 = 说明前最近的可见同排元素：多元素行（开关+配置按钮+状态文本+说明）
            // 与帮助角标行（FieldHelpIcon 是 2026-11-30 实测约定的合法间隔元素）说明紧随其后，
            // 取「上一个元素」而非首控件；无前兄弟时退回首控件。
            let gapRef = control
            for (let s = note ? note.previousElementSibling : null; s; s = s.previousElementSibling) {
              if (vis(s) && !/form-hint|form-note/.test(String(s.className))) { gapRef = s; break }
            }
            if (lab) boxes.push({ k: 'label', e: lab })
            if (control) boxes.push({ k: 'control', e: control })
            if (note) boxes.push({ k: 'note', e: note })
            if (!note || !control) continue
            const cR = R(control), nR = R(note), contentR = R(content)
            const isBelow = note.classList.contains('form-hint-below')
            if (note.classList.contains('form-hint-inline')) {
              const gap = nR.l - R(gapRef).r
              if (gap < 6.5 || gap > 10.5) out.push({ reason: '行内说明左缘与前一元素右缘差 ' + gap.toFixed(1) + 'px（应为 8）' })
              const lh = Number.parseFloat(getComputedStyle(note).lineHeight) || 16
              const lines = Math.round(nR.h / lh)
              // §27.32：行内只允许单行——折到第 2 行就应该下置为整宽块。
              if (lines > 1) out.push({ reason: '行内说明折行 ' + lines + ' 行（>1 应下置为整宽块）' })
            } else if (isBelow) {
              // 下置只允许：满宽控件 或 行内可用宽度下会折行（>1 行）。
              const full = cR.w >= contentR.w * 0.95
              let wouldLines = 1
              if (!full) {
                // 说明之后的同排兄弟（el-link 等）也占宽：不减会把可用宽度估大。
                let trailing = 0
                for (let sib = note.nextElementSibling; sib; sib = sib.nextElementSibling) {
                  const sr = sib.getBoundingClientRect()
                  const ss = getComputedStyle(sib)
                  const ownLine = /form-note-block|form-hint-below/.test(String(sib.className)) || ss.flexBasis === '100%' || ss.display === 'block'
                  if (sr.width > 0 && !ownLine) trailing += sr.width + 8
                }
                const avail = contentR.r - cR.r - 8 - trailing
                const probe = note.cloneNode(true)
                probe.className = 'form-hint-inline'
                probe.style.cssText = 'position:absolute;visibility:hidden;pointer-events:none;width:' + Math.max(0, avail) + 'px;max-width:none;flex:none;margin:0;min-width:0'
                content.appendChild(probe)
                const lh = Number.parseFloat(getComputedStyle(probe).lineHeight) || 16
                wouldLines = Math.max(1, Math.round(probe.getBoundingClientRect().height / lh))
                probe.remove()
              }
              if (!full && wouldLines <= 1) out.push({ reason: '可用宽度可容单行却下置（' + cR.w.toFixed(0) + '/' + contentR.w.toFixed(0) + '）' })
            }
          }
          for (let i = 0; i < boxes.length; i++) {
            for (let j = i + 1; j < boxes.length; j++) {
              const a = R(boxes[i].e), b = R(boxes[j].e)
              const inter = !(a.r <= b.l + 1 || b.r <= a.l + 1 || a.b <= b.t + 1 || b.b <= a.t + 1)
              if (inter) out.push({ reason: '卡片内文本矩形相交：' + boxes[i].k + ' × ' + boxes[j].k })
            }
          }
        }
        return out
      })()`)
      return { violations: res }
    })
  }

  cdp.close()
  if (created?.id) await fetch(`${CDP}/json/close/${created.id}`).catch(() => {})
  if (JSON_OUT) writeFileSync(JSON_OUT, JSON.stringify({ lang: LANG, violations, skipped, uncovered, details }, null, 1))

  // 跳过的组与未采到的入口单独成段（不参与退出码）：报告里必须能看到「哪些面没验到」。
  if (skipped.length) {
    console.log(`\n跳过 ${skipped.length} 组（缺数据，不计失败）：`)
    for (const s of skipped) console.log(`  · ${s.check}：${s.reason}`)
  }
  if (uncovered.length) {
    const names = [...new Set(uncovered.map((u) => u.name))]
    console.log(`\n未采样入口 ${names.length} 个（入口依赖数据，不计失败）：${names.join('、')}`)
  }

  if (violations.length) {
    console.error(`\n违例 ${violations.length} 条：`)
    for (const v of violations) console.error(`  ✗ ${v.check}：${v.reason}`)
    exit(1)
  }
  console.log(`\n全部通过（${LANG}）：${Object.keys(details).length} 组几何判据${skipped.length ? `；跳过 ${skipped.length} 组（缺数据，不计失败）` : ''}${uncovered.length ? `；未采样入口 ${new Set(uncovered.map((u) => u.name)).size} 个（不计失败）` : ''}`)
}

/** 行右缘到筛选栏右缘的距离（浮点容差）。 */
const barRightGap = (m, right) => Math.max(0, m.barRight - right)

main().catch((err) => {
  console.error(`驱动失败：${err.message}`)
  exit(2)
})
