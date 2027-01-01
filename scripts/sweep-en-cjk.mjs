#!/usr/bin/env node
// 英文界面汉字残留运行期扫描（2026-11-25 约定：英文界面不得出现中文）。
//
// 与静态守卫的分工：
//   - web/tests/noHardcodedCjk.spec.ts 管「源码里有没有中文字面量」；
//   - 本脚本管「真实浏览器里英文界面渲染出了多少行中文」——后端下发的正文、
//     数据库存量内容、模板预设、第三方数据只有在这里才看得见。
//   两者互补：静态绿 + 运行期绿才算英文界面干净。
//
// 零依赖：只用 Node 内置 fetch + WebSocket，直接说 CDP（Chrome DevTools
// Protocol），不装 playwright/puppeteer。需要先起一个带调试端口的 Chromium：
//   <chromium> --headless=new --remote-debugging-port=9222 --user-data-dir=$(mktemp -d)
//
// 用法：
//   node scripts/sweep-en-cjk.mjs --base http://127.0.0.1:8012 \
//     --cdp http://127.0.0.1:9222 --user admin --pass 'secret' \
//     --out /tmp/sweep-en-cjk.json [--template-roundtrip]
//
// 环境变量与命令行等价：SWEEP_BASE / SWEEP_CDP / SWEEP_USER / SWEEP_PASS /
// SWEEP_TOKEN / SWEEP_OUT。
//
// 输出：JSON（stdout 与 --out 文件）。退出码：0 = 英文界面 0 行中文；1 = 有
// 残留；2 = 环境/登录/CDP 故障（扫描没跑成，不等于干净）。
//
// --apply-defaults（写操作，需显式开启）：先 POST 一次「默认策略」创建（幂等：
// 已存在项复用），再扫策略列表页与 IP 名单页签——预置内容只有创建出来之后才
// 会以真实数据行的形式出现在列表/绑定面，这条流程是那两处的唯一实测入口。
//
// 边界：
//   - 只读：不改业务数据。唯一写操作是 --template-roundtrip 里创建一个临时
//     webhook 通道用于验证「中文模板正文不被翻译」，结束时删除。
//   - "中文行"含用户内容（规则名/用户名/模板正文/审计历史），报告按页面列出
//     原文，人工判断哪些是内容、哪些是漏译。

import { setTimeout as sleep } from 'node:timers/promises'

// 页面清单单源：直接读 web/src/utils/pageIds.ts 的 PAGE_IDS（含 settings-* 分页）。
// 该模块只 import 另一个纯 TS 模块，Node 的类型擦除能直接加载；失败时回落到下面
// 的静态清单（与 PAGE_IDS 同序），并在报告里标 pageListSource。
const FALLBACK_PAGES = [
  'dashboard',
  'rules',
  'security-policies',
  'security-rules',
  'security-block-pages',
  'security-overview',
  'security-events',
  'threat-screen',
  'caddy',
  'users',
  'audit-log',
  'notifications',
]

const loadPageIds = async () => {
  try {
    const mod = await import(new URL('../web/src/utils/pageIds.ts', import.meta.url).href)
    if (Array.isArray(mod.PAGE_IDS) && mod.PAGE_IDS.length > FALLBACK_PAGES.length) {
      return { ids: mod.PAGE_IDS, source: 'web/src/utils/pageIds.ts' }
    }
  } catch { /* 回落到静态清单 */ }
  return { ids: FALLBACK_PAGES, source: 'scripts/sweep-en-cjk.mjs:FALLBACK_PAGES' }
}

const argOf = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`)
  if (i >= 0 && i + 1 < process.argv.length) return process.argv[i + 1]
  const env = process.env[`SWEEP_${name.toUpperCase()}`]
  return env ?? fallback
}
const flag = (name) => process.argv.includes(`--${name}`)

const BASE = argOf('base', 'http://127.0.0.1:8010').replace(/\/$/, '')
const CDP = argOf('cdp', 'http://127.0.0.1:9222').replace(/\/$/, '')
const USER = argOf('user', '')
const PASS = argOf('pass', '')
const OUT = argOf('out', '')

const die = (message) => {
  console.error(`[sweep] ${message}`)
  process.exit(2)
}

// ── CDP 最小客户端 ────────────────────────────────────────────────────────

class Cdp {
  constructor(ws) {
    this.ws = ws
    this.nextId = 1
    this.pending = new Map()
  }

  static async attach(wsUrl) {
    const ws = new WebSocket(wsUrl)
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true })
      ws.addEventListener('error', () => reject(new Error(`CDP 连接失败: ${wsUrl}`)), { once: true })
    })
    const client = new Cdp(ws)
    ws.addEventListener('message', (event) => {
      const msg = JSON.parse(event.data)
      if (msg.id === undefined) return
      const pending = client.pending.get(msg.id)
      if (!pending) return
      client.pending.delete(msg.id)
      if (msg.error) pending.reject(new Error(`${pending.method}: ${msg.error.message}`))
      else pending.resolve(msg.result)
    })
    return client
  }

  send(method, params = {}, sessionId) {
    const id = this.nextId++
    const payload = { id, method, params }
    if (sessionId) payload.sessionId = sessionId
    this.ws.send(JSON.stringify(payload))
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method })
      setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error(`${method} 超时`))
      }, 30000)
    })
  }

  close() {
    this.ws.close()
  }
}

// ── 登录 ──────────────────────────────────────────────────────────────────

const apiFetch = async (path, { token, method = 'GET', body } = {}) => {
  const headers = { 'Content-Type': 'application/json' }
  if (token) headers.Authorization = `Bearer ${token}`
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await res.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { /* 非 JSON 响应按原文处理 */ }
  return { status: res.status, json, text }
}

const login = async () => {
  const preset = argOf('token', '')
  if (preset) {
    const me = await apiFetch('/api/v1/users/me', { token: preset })
    if (me.status !== 200) die(`--token 无效（/users/me 返回 ${me.status}）`)
    return { token: preset, me: me.json?.data ?? me.json?.user ?? null }
  }
  if (!USER || !PASS) die('缺少登录凭据：给 --user/--pass 或 --token')
  const res = await apiFetch('/api/v1/auth/login', { method: 'POST', body: { username: USER, password: PASS } })
  // 登录响应把 token 放在顶层（models.APIResponse.data 与顶层两种形态都认）。
  const token = res.json?.token ?? res.json?.data?.token
  if (res.status !== 200 || !token) {
    die(`登录失败（HTTP ${res.status}）：${res.text.slice(0, 200)}`)
  }
  const me = await apiFetch('/api/v1/users/me', { token })
  return { token, me: me.json?.data ?? me.json?.user ?? null }
}

// ── 页面扫描 ──────────────────────────────────────────────────────────────

// 在页面里执行：收集 root 的 innerText 里含汉字的行（去重、限量）。
// rootExpr 是页面内表达式（默认 document.body）；弹框探针传可见遮罩层，
// 让「弹框内中文」与「页面中文」分开计数、定位到具体弹框。
const collectHanLinesExpr = (rootExpr) => `(() => {
  const HAN = /\\p{Script=Han}/u;
  const root = ${rootExpr};
  const lines = root ? root.innerText.split('\\n') : [];
  const seen = new Set();
  const out = [];
  for (const raw of lines) {
    const line = raw.replace(/\\s+/g, ' ').trim();
    if (!line || !HAN.test(line) || seen.has(line)) continue;
    seen.add(line);
    out.push(line.slice(0, 200));
    if (out.length >= 200) break;
  }
  const plain = lines.map((l) => l.replace(/\s+/g, ' ').trim()).filter(Boolean);
  return { url: location.href, title: document.title, lines: out, textLength: root ? root.innerText.length : 0, head: plain.slice(0, 6) };
})()`
const collectHanLines = collectHanLinesExpr('document.body')

const evaluate = async (cdp, sessionId, expression) => {
  const res = await cdp.send('Runtime.evaluate', {
    expression,
    returnByValue: true,
    awaitPromise: true,
  }, sessionId)
  if (res.exceptionDetails) {
    throw new Error(`页面求值失败: ${res.exceptionDetails.text} ${res.exceptionDetails.exception?.description ?? ''}`)
  }
  return res.result.value
}

const waitReady = async (cdp, sessionId, timeoutMs = 20000) => {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const state = await evaluate(cdp, sessionId, 'document.readyState')
      if (state === 'complete') return
    } catch { /* 导航中求值会失败，重试 */ }
    await sleep(150)
  }
  die(`页面 ${timeoutMs}ms 内未就绪`)
}

// 等 SPA 挂载完成：readyState complete 只说明文档到了，Vue 还没渲染。判据是
// #app 下有子节点且正文长度超过一个下限（登录页/骨架屏都不满 600 字符）。
const waitAppMounted = async (cdp, sessionId, timeoutMs = 20000) => {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      // 判据：Vue 已挂载且正文有内容。登录态由主流程单独确认（见 waitLoggedIn），
      // 不在这里按密码框判定——设置页自身就有密码输入框。
      const mounted = await evaluate(cdp, sessionId, `(() => {
        const app = document.querySelector('#app');
        if (!app || app.children.length === 0) return false;
        return (document.body.innerText || '').trim().length > 150;
      })()`)
      if (mounted) return true
    } catch { /* 导航中求值会失败，重试 */ }
    await sleep(200)
  }
  return false
}

// 确认已登录：主界面有左侧导航容器（登录页没有）。在种入 token 并 reload 后判一次，
// 之后每页不再重复判（页面自身字段可能含密码框）。
const waitLoggedIn = async (cdp, sessionId, timeoutMs = 15000) => {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      const ok = await evaluate(cdp, sessionId, `(() => !!document.querySelector('.el-menu, aside.el-aside, [class*="sidebar"]'))()`)
      if (ok) return true
    } catch { /* 重试 */ }
    await sleep(200)
  }
  return false
}

// 等页面正文稳定：连续两次采样相同即认为渲染完成。
const waitStableText = async (cdp, sessionId, timeoutMs = 8000) => {
  const deadline = Date.now() + timeoutMs
  let last = ''
  while (Date.now() < deadline) {
    const snapshot = await evaluate(cdp, sessionId, 'document.body ? document.body.innerText.length : 0')
    if (snapshot === last && snapshot > 0) return
    last = snapshot
    await sleep(300)
  }
}

const openTarget = async (cdp) => {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' })
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true })
  await cdp.send('Page.enable', {}, sessionId)
  await cdp.send('Runtime.enable', {}, sessionId)
  return { targetId, sessionId }
}

// ── 弹框探针 ──────────────────────────────────────────────────────────────
//
// 页面扫描只读 body.innerText，弹框未打开时里面的文案扫不到。这些弹框是「产品
// 预置内容」的展示面，英文界面是否漏译必须由探针打开弹框后才能判定：
//   - security-policies：默认策略目录（地址列表/阶段策略的预置名称/用途/内容）；
//   - security-rules：规则库更新弹框（威胁情报库/爬虫地址库的内置源展示名）与
//     IP 名单只读弹框（内置系统名单的名称/描述/分类）。
// 探针只读：打开→等就绪→采样→关闭，不点任何写按钮。
//
// 可见遮罩层表达式：Element Plus 用 v-show 切 display，关闭中的弹框仍在 DOM。
// 采样限定在可见遮罩层内，弹框内中文与页面中文分开计数、定位到具体弹框。
const VISIBLE_OVERLAY_EXPR = `([...document.querySelectorAll('.el-overlay')].filter((el) => getComputedStyle(el).display !== 'none').pop())`
const CLOSE_VISIBLE_DIALOG = `(() => {
  const overlay = ${VISIBLE_OVERLAY_EXPR};
  const btn = overlay ? overlay.querySelector('.el-dialog__headerbtn') : null;
  if (btn) btn.click();
  return true;
})()`

const DIALOG_PROBES = {
  'security-policies': [
    {
      name: 'default-policies',
      // 触发器=页头第一个按钮（MagicStick 图标 + 默认策略文案）。只读角色下
      // header-actions 不渲染：探针报告 opened=false（扫描没跑成≠干净）。
      open: `(() => {
        const btn = document.querySelector('.header-actions button');
        if (!btn) return false;
        btn.click();
        return true;
      })()`,
      ready: `(() => {
        const overlay = ${VISIBLE_OVERLAY_EXPR};
        return !!(overlay && overlay.querySelector('.defaults-panel .defaults-row'));
      })()`,
      root: VISIBLE_OVERLAY_EXPR,
      close: CLOSE_VISIBLE_DIALOG,
    },
  ],
  'security-rules': [
    {
      // 规则库表格「更新详情」按钮带 data-lib-key=库键（threat/crawler）；
      // 弹框里的源名单元格只有打开后才在 DOM 里。
      name: 'threat-lib-update',
      open: `(() => {
        const btn = document.querySelector('[data-lib-key="threat"]');
        if (!btn) return false;
        btn.click();
        return true;
      })()`,
      ready: `(() => {
        const overlay = ${VISIBLE_OVERLAY_EXPR};
        return !!(overlay && overlay.querySelector('.threat-source-table .el-table__row'));
      })()`,
      root: VISIBLE_OVERLAY_EXPR,
      close: CLOSE_VISIBLE_DIALOG,
    },
    {
      name: 'crawler-lib-update',
      open: `(() => {
        const btn = document.querySelector('[data-lib-key="crawler"]');
        if (!btn) return false;
        btn.click();
        return true;
      })()`,
      ready: `(() => {
        const overlay = ${VISIBLE_OVERLAY_EXPR};
        return !!(overlay && overlay.querySelector('.threat-source-table .el-table__row'));
      })()`,
      root: VISIBLE_OVERLAY_EXPR,
      close: CLOSE_VISIBLE_DIALOG,
    },
    {
      // IP 名单页签 → 第一行内置系统名单（system=1，非自动封禁）的只读弹框：
      // 名称/描述/分类按预置显示码渲染。表格行类由 SecurityRules 的
      // ipListRowClassName 提供（ip-list-row--system / --autoban）。
      name: 'ip-list-system-detail',
      open: `(async () => {
        const tab = document.querySelector('#tab-ip-lists');
        if (!tab) return false;
        tab.click();
        await new Promise((resolve) => setTimeout(resolve, 600));
        const rows = [...document.querySelectorAll('.ip-list-row--system:not(.ip-list-row--autoban)')];
        const link = rows[0] ? rows[0].querySelector('.el-link') : null;
        if (!link) return false;
        link.click();
        return true;
      })()`,
      ready: `(() => {
        const overlay = ${VISIBLE_OVERLAY_EXPR};
        return !!(overlay && overlay.querySelector('.ip-list-dialog .ip-list-preset-value'));
      })()`,
      root: VISIBLE_OVERLAY_EXPR,
      close: CLOSE_VISIBLE_DIALOG,
    },
  ],
}

const runDialogProbe = async (cdp, sessionId, probe) => {
  const opened = await evaluate(cdp, sessionId, probe.open)
  if (!opened) {
    return { name: probe.name, opened: false, error: '触发器不存在（只读角色或页面结构变化）', hanCount: 0, lines: [] }
  }
  const deadline = Date.now() + 12000
  let ready = false
  while (Date.now() < deadline) {
    try {
      if (await evaluate(cdp, sessionId, probe.ready)) { ready = true; break }
    } catch { /* 渲染中求值会失败，重试 */ }
    await sleep(150)
  }
  if (!ready) {
    await evaluate(cdp, sessionId, probe.close).catch(() => {})
    return { name: probe.name, opened: true, error: '弹框未渲染出内容行', hanCount: 0, lines: [] }
  }
  await sleep(400)
  const result = await evaluate(cdp, sessionId, collectHanLinesExpr(probe.root ?? 'document.body'))
  await evaluate(cdp, sessionId, probe.close).catch(() => {})
  await sleep(500)
  return { name: probe.name, opened: true, hanCount: result.lines.length, lines: result.lines }
}

// ── 预置内容创建流程探测（--apply-defaults） ──────────────────────────────
//
// 「默认策略」目录里的预置名称在创建后会以真实数据行出现在策略列表与 IP 名单
// 页签：这两处的 name_key 渲染只有走完「创建 → 回列表」才看得见。写操作需显式
// --apply-defaults（apply 幂等：已存在项复用，不删不重建）。
const waitForSelector = async (cdp, sessionId, selector, timeoutMs = 8000) => {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    try {
      if (await evaluate(cdp, sessionId, `(() => !!document.querySelector(${JSON.stringify(selector)}))()`)) return true
    } catch { /* 渲染中求值会失败，重试 */ }
    await sleep(150)
  }
  return false
}

const collectPageHan = async (cdp, sessionId) => {
  await sleep(400)
  return evaluate(cdp, sessionId, collectHanLines)
}

const presetCreateFlow = async (cdp, sessionId, token) => {
  const apply = await apiFetch('/api/v1/security/policies/apply-defaults', { token, method: 'POST', body: {} })
  const created = Array.isArray(apply.json?.data) ? apply.json.data : []
  const result = {
    apply: { status: apply.status, items: created.length, ok: apply.status === 200 },
    policiesPage: null,
    defaultsDialog: null,
    ipListsTab: null,
  }
  // 1) 策略列表页（表格行名 = 预置策略真实行）
  await cdp.send('Page.navigate', { url: `${BASE}/?flow=${Date.now()}#/security-policies` }, sessionId)
  await waitReady(cdp, sessionId)
  const policyMounted = await waitAppMounted(cdp, sessionId)
  await waitStableText(cdp, sessionId)
  const policyPage = await collectPageHan(cdp, sessionId)
  result.policiesPage = { mounted: policyMounted, hanCount: policyPage.lines.length, lines: policyPage.lines }
  // 2) 同一页的默认策略弹框（创建后应全部「已存在」）
  const [dialogProbe] = DIALOG_PROBES['security-policies']
  result.defaultsDialog = await runDialogProbe(cdp, sessionId, dialogProbe)
  // 3) IP 名单页签（预置地址列表 + 内置系统名单行）
  await cdp.send('Page.navigate', { url: `${BASE}/?flow=${Date.now()}#/security-rules` }, sessionId)
  await waitReady(cdp, sessionId)
  await waitAppMounted(cdp, sessionId)
  await waitStableText(cdp, sessionId)
  const tabClicked = await evaluate(cdp, sessionId, `(() => {
    const tab = document.querySelector('#tab-ip-lists');
    if (!tab) return false;
    tab.click();
    return true;
  })()`)
  const tabReady = tabClicked && await waitForSelector(cdp, sessionId, '.ip-list-toolbar')
  const ipLists = await collectPageHan(cdp, sessionId)
  result.ipListsTab = { tabFound: tabClicked, ready: tabReady, hanCount: ipLists.lines.length, lines: ipLists.lines }
  return result
}

const sweepPages = async (cdp, sessionId, token, pageIds) => {
  // 打开面板 → 种入令牌与英文语言（lb_locale=en；首访跟随浏览器时以显式值覆盖）。
  await cdp.send('Page.navigate', { url: `${BASE}/` }, sessionId)
  await waitReady(cdp, sessionId)
  await evaluate(cdp, sessionId, `(() => {
    localStorage.setItem('token', ${JSON.stringify(token)});
    localStorage.setItem('lb_locale', 'en');
    return true;
  })()`)
  await cdp.send('Page.reload', {}, sessionId)
  await waitReady(cdp, sessionId)
  if (!await waitAppMounted(cdp, sessionId) || !await waitLoggedIn(cdp, sessionId)) {
    die('登录后 SPA 未挂载或仍在登录页（前端产物或登录态有问题）：先手工打开面板确认能进主界面')
  }

  const lang = await evaluate(cdp, sessionId, 'document.documentElement.lang || ""')
  const pages = []
  for (const page of pageIds) {
    // 整页导航：页面键由 auth store 在启动时从 URL hash 读出（运行期改 hash
    // 不会切页——App.vue 按 store.currentPage 分支渲染）。查询串加随机项是为了
    // 让每次导航成为「不同 URL」的真加载：只改 fragment 属同文档导航，不重启应用。
    await cdp.send('Page.navigate', { url: `${BASE}/?sweep=${Date.now()}#/${page}` }, sessionId)
    await waitReady(cdp, sessionId)
    const mounted = await waitAppMounted(cdp, sessionId)
    await waitStableText(cdp, sessionId)
    const result = await evaluate(cdp, sessionId, collectHanLines)
    if (!mounted) {
      // 单页没挂载不冒充"干净"：记一条 error 继续扫其余页面，退出码走非 0。
      pages.push({ page, mounted: false, error: 'SPA 未挂载', hanCount: result.lines.length, textLength: result.textLength, lines: result.lines })
      continue
    }
    const dialogs = []
    for (const probe of DIALOG_PROBES[page] ?? []) {
      dialogs.push(await runDialogProbe(cdp, sessionId, probe))
    }
    pages.push({
      mounted: true,
      page,
      url: result.url,
      textLength: result.textLength,
      head: result.head,
      hanCount: result.lines.length,
      lines: result.lines,
      dialogs,
    })
  }
  return { htmlLang: lang, pages }
}

// ── 反向断言：中文模板正文在英文环境下不得被翻译/键化 ──────────────────────

const templateRoundtrip = async (token) => {
  // webhook 通道的日报正文槽位是 daily_payload_template（JSON 载荷模板字符串）；
  // QQ/飞书才是 daily_content_template。中文放在 JSON 的值里，落库后原样回读。
  const zhBody = '{"text":"中文正文：这是模板正文，不得翻译"}'
  // style_config 是对象（后端按 map 解析；传字符串会被拒为样式解析失败）。
  const style = { daily_payload_template: zhBody }
  const created = await apiFetch('/api/v1/notification/channels', {
    token,
    method: 'POST',
    body: { type: 'webhook', name: 'sweep-en-cjk temporary channel', target: JSON.stringify({ url: 'https://example.com/sweep' }), style_config: style },
  })
  if (created.status !== 200) {
    return { ok: false, step: 'create', status: created.status, detail: created.text.slice(0, 300) }
  }
  const id = created.json?.data?.id
  try {
    const list = await apiFetch('/api/v1/notification/channels', { token })
    const row = (list.json?.data?.channels ?? []).find((ch) => ch.id === id)
    if (!row) return { ok: false, step: 'list', detail: '创建后列表里找不到该通道' }
    let style = {}
    try { style = JSON.parse(row.style_config || '{}') } catch { style = {} }
    const stored = style.daily_payload_template ?? ''
    return {
      ok: stored === zhBody,
      step: 'readback',
      expected: zhBody,
      stored,
      note: '中文模板正文按原样落库并原样回读（豁免不是把功能改坏：正文语言=消息语言）',
    }
  } finally {
    await apiFetch(`/api/v1/notification/channels/${id}`, { token, method: 'DELETE' })
  }
}

// ── 主流程 ────────────────────────────────────────────────────────────────

const main = async () => {
  const { token, me } = await login()
  const wsUrl = await fetch(`${CDP}/json/version`).then((r) => r.json()).then((j) => j.webSocketDebuggerUrl).catch(() => null)
  if (!wsUrl) die(`连不上 CDP（${CDP}/json/version）——先起带 --remote-debugging-port 的 Chromium`)
  const cdp = await Cdp.attach(wsUrl)
  try {
    const { ids: pageIds, source: pageListSource } = await loadPageIds()
    const { sessionId } = await openTarget(cdp)
    const sweep = await sweepPages(cdp, sessionId, token, pageIds)
    const presetFlow = flag('apply-defaults') ? await presetCreateFlow(cdp, sessionId, token) : null
    // 弹框文案与页面文案同口径计入：弹框未开成（触发器缺失/未渲染）也算扫描缺口。
    const dialogs = sweep.pages.flatMap((page) => page.dialogs ?? [])
    const flowHanLines = presetFlow
      ? (presetFlow.policiesPage?.hanCount ?? 0) + (presetFlow.defaultsDialog?.hanCount ?? 0) + (presetFlow.ipListsTab?.hanCount ?? 0)
      : 0
    const totalHanLines = sweep.pages.reduce(
      (sum, page) => sum + page.hanCount + (page.dialogs ?? []).reduce((s, d) => s + d.hanCount, 0),
      flowHanLines,
    )
    const report = {
      base: BASE,
      cdp: CDP,
      identity: { username: me?.username ?? null, role: me?.role ?? null },
      htmlLang: sweep.htmlLang,
      pageListSource,
      generatedAt: new Date().toISOString(),
      totalHanLines,
      dialogProbes: dialogs.length,
      dialogProbeFailures: dialogs.filter((d) => d.error).length,
      presetCreateFlow: presetFlow,
      pages: sweep.pages,
      templateRoundtrip: flag('template-roundtrip') ? await templateRoundtrip(token) : null,
    }
    const json = JSON.stringify(report, null, 2)
    if (OUT) {
      const { writeFileSync } = await import('node:fs')
      writeFileSync(OUT, json)
    }
    console.log(json)
    const unmounted = sweep.pages.filter((page) => page.mounted === false).length
    const probeFailures = dialogs.filter((d) => d.error).length
    const flowFailed = presetFlow !== null && (
      !presetFlow.apply.ok
      || presetFlow.policiesPage?.mounted === false
      || presetFlow.ipListsTab?.ready !== true
      || presetFlow.defaultsDialog?.opened !== true
    )
    const templateFailed = report.templateRoundtrip !== null && !report.templateRoundtrip.ok
    if (templateFailed) {
      console.error(`模板正文回读探针失败（step=${report.templateRoundtrip.step}）：中文模板正文未按原样落库回读`)
    }
    process.exitCode = totalHanLines === 0 && unmounted === 0 && probeFailures === 0 && !flowFailed && !templateFailed ? 0 : 1
  } finally {
    cdp.close()
  }
}

main().catch((error) => die(error?.stack ?? String(error)))
