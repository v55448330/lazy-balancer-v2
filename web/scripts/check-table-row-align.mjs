#!/usr/bin/env node
// 表格行内垂直居中 + 表单折行行数的真浏览器度量（设计规范 §26-16 / §26-14 R7）。
//
// 为什么不是 spec：这两条判据是「渲染后的几何量」（元素相对行中心线的 y 偏差、
// 文本实际行盒数），静态读源码量不到。本脚本直接驱动真实 Chromium，用 CDP
// 在页面里量 rect，因此必须在有浏览器 + 有实例的环境跑（CI 外本地复跑）。
//
// 用法（先起 dev server 或指向容器实例）：
//   node scripts/check-table-row-align.mjs \
//     --base http://localhost:5173 --user uiaudit --password '…' \
//     [--cdp http://127.0.0.1:9333] [--pages rules,security-events,…] [--lang zh|en]
//
// 退出码：0 全部通过；1 有断言失败；2 环境/驱动错误（起不来、登录失败）。
//
// 判据：
//   A. 表格：同一行内所有可交互元素（按钮 / tag / switch / 输入壳）的中心线与
//      行中心线偏差 ≤ 0.5px（历史事故：tooltip 包裹层让「日志」比同级按钮偏 1-3px）。
//   B. 表单：`.el-form-item__label` 与行内说明 `.form-hint-inline` 的文本行盒数
//      ≤ 2（英文超长靠折行到 2 行解决；超过 2 行应改为标签上置 / 分区级说明块）。

import { argv, exit } from 'node:process'
import { readFileSync } from 'node:fs'

const args = new Map()
for (let i = 2; i < argv.length; i++) {
  const a = argv[i]
  if (!a.startsWith('--')) continue
  const key = a.slice(2)
  const next = argv[i + 1]
  if (next && !next.startsWith('--')) {
    args.set(key, next)
    i++
  } else {
    args.set(key, 'true')
  }
}

const BASE = (args.get('base') || 'http://localhost:5173').replace(/\/$/, '')
const CDP = (args.get('cdp') || 'http://127.0.0.1:9333').replace(/\/$/, '')
const USER = args.get('user')
const PASSWORD = args.get('password')
const TOKEN_FILE = args.get('token-file')
const MAX_DY = Number(args.get('max-dy') || 0.5)
const MAX_LINES = Number(args.get('max-lines') || 2)
// 语言：zh（默认）或 en。英文标签/说明更长，是折行判据的主要目标场景。
const LANG = args.get('lang') || 'zh'
const PAGES = (args.get('pages') || 'rules,security-policies,security-rules,security-scenarios,security-events,users,audit-log,settings-tasks,settings-apikeys')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)
const SETTLE_MS = Number(args.get('settle') || 1800)

if (!TOKEN_FILE && (!USER || !PASSWORD)) {
  console.error('参数不足：需要 --user / --password（隔离实例的账号），或 --token-file（会话令牌）')
  exit(2)
}

// ── CDP 传输（原生 fetch + WebSocket，无第三方依赖） ────────────────────────

const httpJson = async (path) => {
  const res = await fetch(`${CDP}${path}`)
  if (!res.ok) throw new Error(`CDP ${path} → HTTP ${res.status}`)
  return res.json()
}

const pickTarget = async () => {
  const version = await httpJson('/json/version')
  // 独占 target（共享无头浏览器可能同时被其它门禁驱动改 URL）；用完即关。
  const created = await (await fetch(`${CDP}/json/new?${encodeURIComponent(`${BASE}/`)}`, { method: 'PUT' })).json()
  const page = created?.webSocketDebuggerUrl ? created : (await httpJson('/json/list')).find((t) => t.type === 'page')
  if (!page) throw new Error('无法创建/获取 page target')
  return { wsUrl: page.webSocketDebuggerUrl, browser: version.Browser, id: page.id }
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

const evaluate = async (cdp, expression) => {
  const result = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise: true,
    returnByValue: true,
  })
  if (result.exceptionDetails) {
    const text = result.exceptionDetails.exception?.description || result.exceptionDetails.text
    throw new Error(`页面内异常: ${text}`)
  }
  return result.result.value
}

const goto = async (cdp, url) => {
  await cdp.send('Page.navigate', { url })
  for (let i = 0; i < 40; i++) {
    await sleep(150)
    const ready = await evaluate(cdp, 'document.readyState').catch(() => 'loading')
    if (ready === 'complete') break
  }
  await sleep(SETTLE_MS)
}

// ── 页面内度量（字符串形式：在页面世界执行） ────────────────────────────────

const MEASURE_TABLE = `(() => {
  const rows = [...document.querySelectorAll('.el-table__body tr.el-table__row')]
  const samples = []
  rows.forEach((row, ri) => {
    const rr = row.getBoundingClientRect()
    if (!rr.height) return
    const cy = rr.top + rr.height / 2
    ;[...row.querySelectorAll('td')].forEach((td, ci) => {
      const scope = td.querySelector('.row-actions') || td
      const targets = [...scope.querySelectorAll('button, .el-tag, .el-switch, .el-input__wrapper, .el-select__wrapper')]
      targets.forEach((t) => {
        const tr = t.getBoundingClientRect()
        if (!tr.height) return
        samples.push({
          row: ri,
          cell: ci,
          text: (t.textContent || t.className || '').toString().trim().replace(/\\s+/g, ' ').slice(0, 16),
          dy: +((tr.top + tr.height / 2) - cy).toFixed(2),
        })
      })
    })
  })
  const bad = samples.filter((s) => Math.abs(s.dy) > ${MAX_DY})
  return {
    rows: rows.length,
    samples: samples.length,
    rowActions: document.querySelectorAll('.el-table__body .row-actions').length,
    maxAbs: samples.reduce((m, s) => Math.max(m, Math.abs(s.dy)), 0),
    worst: bad.slice(0, 10),
    badCount: bad.length,
  }
})()`

const MEASURE_FORM = `(() => {
  const lines = (el) => {
    const r = document.createRange()
    r.selectNodeContents(el)
    return [...r.getClientRects()].filter((x) => x.width > 0).length
  }
  const labels = [...document.querySelectorAll('.el-form-item__label')].filter((l) => l.getBoundingClientRect().height > 0)
  const notes = [...document.querySelectorAll('.form-hint-inline')].filter((n) => n.getBoundingClientRect().height > 0)
  const over = [
    ...labels.map((l) => ({ what: 'label', n: lines(l), text: (l.textContent || '').trim().slice(0, 24) })),
    ...notes.map((n) => ({ what: 'note', n: lines(n), text: (n.textContent || '').trim().slice(0, 24) })),
  ].filter((x) => x.n > ${MAX_LINES})
  return {
    labels: labels.length,
    notes: notes.length,
    maxLabel: labels.reduce((m, l) => Math.max(m, lines(l)), 0),
    maxNote: notes.reduce((m, n) => Math.max(m, lines(n)), 0),
    over: over.slice(0, 10),
    badCount: over.length,
  }
})()`

// ── 主流程 ────────────────────────────────────────────────────────────────

const main = async () => {
  const { wsUrl, browser, id: targetId } = await pickTarget()
  console.log(`CDP: ${CDP} (${browser}) · 语言 ${LANG}`)
  const cdp = await connect(wsUrl)
  await cdp.send('Page.enable')
  await cdp.send('Runtime.enable')

  // 登录：在页面源内直接打 API，令牌写 localStorage['token']（与 stores/auth 同键）
  await goto(cdp, `${BASE}/`)
  const login = await evaluate(
    cdp,
    TOKEN_FILE
      ? `(() => { localStorage.setItem('token', ${JSON.stringify(readFileSync(TOKEN_FILE, 'utf8').trim())}); localStorage.setItem('lb_locale', ${JSON.stringify(LANG)}); return 'OK' })()`
      : `(async () => {
      const res = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: ${JSON.stringify(USER)}, password: ${JSON.stringify(PASSWORD)} }),
      })
      const body = await res.json().catch(() => ({}))
      if (!body.token) return 'FAIL ' + res.status + ' ' + JSON.stringify(body).slice(0, 160)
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

  const failures = []
  for (const page of PAGES) {
    await goto(cdp, `${BASE}/#/${page}`)
    // SPA: hash 变更不重载文档；再显式 reload 一次确保路由与数据都到位
    await cdp.send('Page.reload', {})
    await sleep(SETTLE_MS)
    const table = await evaluate(cdp, MEASURE_TABLE)
    const form = await evaluate(cdp, MEASURE_FORM)
    const ok = table.badCount === 0 && form.badCount === 0
    console.log(
      `${ok ? '✓' : '✗'} ${page.padEnd(20)} 表格行 ${String(table.rows).padStart(3)} · 元素 ${String(table.samples).padStart(3)}` +
        ` · 行中心最大偏差 ${table.maxAbs.toFixed(2)}px · row-actions ${table.rowActions}` +
        ` | 标签行 ${form.maxLabel} · 说明行 ${form.maxNote}`,
    )
    for (const w of table.worst) console.log(`    ✗ 行中心偏差 row#${w.row} cell#${w.cell} ${w.text} dy=${w.dy}px`)
    for (const o of form.over) console.log(`    ✗ ${o.what} 折成 ${o.n} 行: ${o.text}`)
    if (!ok) failures.push({ page, table, form })
  }

  cdp.close()
  if (targetId) await fetch(`${CDP}/json/close/${targetId}`).catch(() => {})
  if (failures.length) {
    console.error(`\n失败 ${failures.length}/${PAGES.length} 个页面（判据：行中心偏差 ≤ ${MAX_DY}px，标签/说明折行 ≤ ${MAX_LINES} 行）`)
    exit(1)
  }
  console.log(`\n全部通过：${PAGES.length} 个页面（行中心偏差 ≤ ${MAX_DY}px，标签/说明折行 ≤ ${MAX_LINES} 行）`)
}

main().catch((err) => {
  console.error(`驱动失败：${err.message}`)
  exit(2)
})
