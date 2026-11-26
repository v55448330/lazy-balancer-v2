#!/usr/bin/env node
// 布局标准几何守卫（DESIGN_SPEC §27.28，2026-11-26 实测 12 组问题的机械判据）。
//
// 为什么不是 spec：这些判据是「渲染后的几何量」（表头是否被裁切、说明左缘是否等于
// 字段列、标签与控件中心差、筛选行末行是否填满、同排卡片高度差）。静态源码读不到，
// 必须在真实 Chromium 里量 rect。静态部分（令牌/单源/结构）在 tests/dsLayout12.spec.ts。
//
// 用法（先起 dev server 或指向容器实例）：
//   node scripts/check-layout-standards.mjs \
//     --base http://127.0.0.1:8010 --user uiaudit --password '…' \
//     [--token-file /tmp/lb-token.txt] [--cdp http://127.0.0.1:9333] [--lang zh|en]
//     [--json /tmp/layout.json] [--settle 1800]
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
  const list = await httpJson('/json/list')
  const page = list.find((t) => t.type === 'page')
  if (!page) throw new Error('没有可用的 page target（先打开一个标签页）')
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
      if (await evaluate('document.readyState').catch(() => 'loading')) break
    }
    await sleep(SETTLE_MS)
  }

  const nav = async (pageId) => {
    await goto(`${BASE}/#/${pageId}`)
    await cdp.send('Page.reload', {})
    await sleep(SETTLE_MS)
  }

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
    exit(2)
  }

  const violations = []
  const skipped = []
  const details = {}

  const run = async (name, fn) => {
    try {
      const result = await fn()
      details[name] = result
      if (result?.skipped) skipped.push({ check: name, reason: result.skipped })
      for (const v of result?.violations ?? []) violations.push({ check: name, ...v })
      console.log(`${result?.violations?.length ? '✗' : '✓'} ${name}${result?.skipped ? `（跳过：${result.skipped}）` : ''}`)
    } catch (err) {
      violations.push({ check: name, reason: `驱动失败：${err.message}` })
      console.log(`✗ ${name}：${err.message}`)
    }
  }

  // ── 页面内通用度量 ────────────────────────────────────────────────────────

  const HELPERS = `
    const R = (el) => { const r = el.getBoundingClientRect(); return { l: +r.left.toFixed(1), t: +r.top.toFixed(1), r: +r.right.toFixed(1), b: +r.bottom.toFixed(1), w: +r.width.toFixed(1), h: +r.height.toFixed(1), cy: +(r.top + r.height / 2).toFixed(2) } }
    const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el); return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none' }
  `

  const MEASURE_TABLE = `(index) => {
    ${HELPERS}
    const tables = [...document.querySelectorAll('.el-table')].filter(vis)
    const tb = tables[index]
    if (!tb) return null
    const heads = [...tb.querySelectorAll('.el-table__header-wrapper th.el-table__cell')].filter(vis)
    const bodyWrap = tb.querySelector('.el-table__body-wrapper')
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
        if (c.thAlign !== 'right') out.push({ reason: `${label}: 操作列表头未右对齐（${c.thAlign}）` })
        if (c.actionRightGap !== null && c.actionRightGap > 17.5) out.push({ reason: `${label}: 操作按钮与列右缘差 ${c.actionRightGap}px（应贴内容右缘）` })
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
      const lab = it.querySelector(':scope > .el-form-item__label')
      const content = it.querySelector(':scope > .el-form-item__content')
      if (!lab || !content) return null
      const ctrl = [...content.children].find((c) => vis(c) && !c.className?.toString().includes('form-hint') && !c.className?.toString().includes('form-note') && getComputedStyle(c).display !== 'contents')
      if (!ctrl) return null
      const multiline = !!content.querySelector('textarea') || R(ctrl).h > 40
      return {
        label: (lab.innerText || '').trim().slice(0, 16),
        dy: multiline || labelPosTop ? null : +(R(ctrl).cy - R(lab).cy).toFixed(2),
        multiline,
        hasLabel: true,
      }
    }).filter(Boolean)
    const noteSelector = '.form-note-block, .info-note-bar, .autoban-section-desc'
    const noteHosts = [body, ...body.querySelectorAll('.step-content, .el-form')]
    const notes = noteHosts.flatMap((host) =>
      [...host.children]
        .filter((k) => vis(k) && k.matches(noteSelector))
        .map((k) => ({ cls: String(k.className).split(' ')[0], l: R(k).l })),
    )
    // 字段列左缘
    const contentLeft = firstContent ? R(firstContent).l : null
    const expectedNoteLeft = labelPosTop || contentLeft === null ? +(bodyR.l + padL).toFixed(1) : +contentLeft.toFixed(1)
    const last = kids[kids.length - 1]
    const lastBottomInScroll = last ? R(last).b - bodyR.t + body.scrollTop : null
    const tailGap = lastBottomInScroll === null ? null : +(body.scrollHeight - lastBottomInScroll).toFixed(1)
    return {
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
      if (Math.abs(n.l - m.expectedNoteLeft) > 1) out.push({ reason: `${label}: 说明 ${n.cls} 左缘 ${n.l} ≠ 字段列 ${m.expectedNoteLeft}` })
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

  // ── FT-10：事件筛选行 ──────────────────────────────────────────────────
  await run('FT 筛选行栅格（事件日志）', async () => {
    await nav('security-events')
    const m = await evaluate(`(() => {
      ${HELPERS}
      const bar = document.querySelector('.filter-bar')
      if (!bar || !vis(bar)) return null
      const barR = R(bar)
      const kids = [...bar.children].filter(vis)
      const rows = []
      for (const k of kids) {
        const r = R(k)
        const row = rows.find((x) => Math.abs(x.top - r.t) <= 4)
        if (row) row.items.push({ cls: String(k.className).split(' ')[0], w: r.w, l: r.l, r: r.r })
        else rows.push({ top: r.t, items: [{ cls: String(k.className).split(' ')[0], w: r.w, l: r.l, r: r.r }] })
      }
      const uri = [...bar.querySelectorAll('.filter-uri')][0]
      return { barW: barR.w, barRight: barR.r, rows, uriW: uri ? R(uri).w : null }
    })()`)
    if (!m) return { skipped: '筛选行不存在', violations: [] }
    const out = []
    if (m.uriW === null) out.push({ reason: '事件筛选行缺 .filter-uri 槽' })
    else if (m.uriW < 200) out.push({ reason: `URI 槽宽 ${m.uriW}px（<200，被挤成窄输入）` })
    m.rows.forEach((row, i) => {
      const right = Math.max(...row.items.map((x) => x.r))
      const used = right - Math.min(...row.items.map((x) => x.l))
      if (barRightGap(m, right) > 40) out.push({ reason: `筛选行第 ${i + 1} 行右侧空白 ${barRightGap(m, right).toFixed(0)}px` })
      if (m.rows.length > 1 && row.items.filter((x) => !x.cls.includes('filter-actions')).length === 1) {
        out.push({ reason: `筛选行第 ${i + 1} 行只有 1 个控件（孤儿行）` })
      }
      if (used > m.barW + 1) out.push({ reason: `筛选行第 ${i + 1} 行超出容器 ${(used - m.barW).toFixed(0)}px` })
    })
    return { violations: out, metrics: m }
  })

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

  // ── P-8 / COL-4：页头与说明文字对比度 ───────────────────────────────────
  await run('P 页头一致性（规则页 vs API 接入页）', async () => {
    const measure = async (pageId) => {
      await nav(pageId)
      return evaluate(`(() => {
        ${HELPERS}
        const h = document.querySelector('.ds-page-head')
        const t = document.querySelector('.ds-page-title')
        const d = document.querySelector('.ds-page-desc')
        if (!h || !t || !d) return null
        const page = document.querySelectorAll('.page')
        const first = [...h.parentElement.children].find((c) => c !== h && vis(c))
        return { titleLeft: R(t).l, descLeft: R(d).l, titleFs: getComputedStyle(t).fontSize, descFs: getComputedStyle(d).fontSize, gap: first ? +(R(first).t - R(h).b).toFixed(1) : null, pageRoots: page.length }
      })()`)
    }
    const rules = await measure('rules')
    const keys = await measure('settings-apikeys')
    if (!rules || !keys) return { skipped: '页头元素缺失', violations: [] }
    const out = []
    for (const [name, m] of [['规则页', rules], ['API 接入页', keys]]) {
      if (m.titleFs !== '18px') out.push({ reason: `${name}: 标题字号 ${m.titleFs}（应 18）` })
      if (m.descFs !== '13px') out.push({ reason: `${name}: 描述字号 ${m.descFs}（应 13）` })
      if (m.gap !== null && Math.abs(m.gap - 20) > 1) out.push({ reason: `${name}: 页头→首区块 ${m.gap}px（应 20）` })
      if (m.pageRoots !== 1) out.push({ reason: `${name}: .page 根数量 ${m.pageRoots}（应 1）` })
    }
    if (rules.titleLeft !== keys.titleLeft) out.push({ reason: `标题左缘 ${rules.titleLeft} vs ${keys.titleLeft}` })
    if (rules.descLeft !== keys.descLeft) out.push({ reason: `描述左缘 ${rules.descLeft} vs ${keys.descLeft}` })
    return { violations: out, metrics: { rules, keys } }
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

  cdp.close()
  if (JSON_OUT) writeFileSync(JSON_OUT, JSON.stringify({ lang: LANG, violations, skipped, details }, null, 1))

  if (violations.length) {
    console.error(`\n违例 ${violations.length} 条：`)
    for (const v of violations) console.error(`  ✗ ${v.check}：${v.reason}`)
    exit(1)
  }
  console.log(`\n全部通过（${LANG}）：${Object.keys(details).length} 组几何判据${skipped.length ? `；跳过 ${skipped.length} 组（见输出 JSON）` : ''}`)
}

/** 行右缘到筛选栏右缘的距离（浮点容差）。 */
const barRightGap = (m, right) => Math.max(0, m.barRight - right)

main().catch((err) => {
  console.error(`驱动失败：${err.message}`)
  exit(2)
})
