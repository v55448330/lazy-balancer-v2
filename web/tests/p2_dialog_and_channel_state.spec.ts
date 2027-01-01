// 行为测试：封禁名单弹框失败态、QQ 重绑离开恢复、飞书配对在途取消、场景应用结果徽标。
// 运行：cd web && node --test tests/p2_dialog_and_channel_state.spec.ts

import { test } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { createRequire } from 'node:module'

type Loose = any
type LooseMap = Record<string, Loose>

const WEB_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const webRequire = createRequire(path.join(WEB_ROOT, 'package.json'))
const ts = webRequire('typescript')
const { parse, compileScript } = webRequire('@vue/compiler-sfc')
const vue = webRequire('vue')

// —— 宿主最小 window/localStorage（自定义渲染器不依赖 DOM，仅页面深链与存储工具读取）——
const memStorage = (() => {
  const map = new Map<string, string>()
  return {
    getItem: (k: string) => (map.has(k) ? map.get(k)! : null),
    setItem: (k: string, v: unknown) => { map.set(k, String(v)) },
    removeItem: (k: string) => { map.delete(k) },
    clear: () => { map.clear() },
  }
})()
const hostWindow = {
  location: { search: '', pathname: '/', origin: 'http://localhost', href: 'http://localhost/' },
  history: { replaceState() {}, pushState() {} },
  open() {},
  addEventListener() {},
  removeEventListener() {},
  localStorage: memStorage,
  sessionStorage: memStorage,
}
Object.defineProperty(globalThis, 'window', { value: hostWindow, configurable: true, writable: true })
Object.defineProperty(globalThis, 'localStorage', { value: memStorage, configurable: true, writable: true })

interface VNodeTree {
  tag: string
  props: LooseMap
  children: VNodeTree[]
  text?: string
  parent?: VNodeTree | null
}

// 真实中文词条表（供 t / tSafe 返回用户实际看到的文案）
const zhSecurityMod = (() => {
  const f = path.join(WEB_ROOT, 'src/locales/zh/security.ts')
  const out = ts.transpileModule(fs.readFileSync(f, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText
  const mod: { exports: LooseMap } = { exports: {} }
  new Function('exports', 'module', out)(mod.exports, mod)
  return mod.exports.default || mod.exports
})()
const ZH_MAP: Record<string, string> = {}
const flattenLocale = (obj: Loose, prefix: string): void => {
  if (!obj || typeof obj !== 'object') return
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (typeof v === 'string') ZH_MAP[key] = v
    else if (v && typeof v === 'object') flattenLocale(v, key)
  }
}
flattenLocale(zhSecurityMod, '')

const translate = (key: string, params?: Record<string, unknown>): string => {
  let s = Object.prototype.hasOwnProperty.call(ZH_MAP, key) ? ZH_MAP[key] : key
  if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) s = s.split(`{${k}}`).join(String(v))
  }
  return s
}

function slotNodes(slots: Loose, withScopedDefault = true): Loose[] {
  if (!slots) return []
  const out: Loose[] = []
  void withScopedDefault
  const keys = ['header', 'default', 'footer', 'title', 'notes']
  for (const key of keys) {
    const fn = slots[key]
    if (typeof fn !== 'function') continue
    const res = key === 'default' && withScopedDefault ? fn({ row: {}, index: 0, $index: 0 }) : fn()
    if (Array.isArray(res)) out.push(...res)
    else if (res !== null && res !== undefined) out.push(res)
  }
  return out
}

const defaultChildStub = (name: string) => (props: Loose, ctx: Loose) =>
  vue.h('imported:' + name, props, slotNodes(ctx.slots, false))

function loadTsModule(file: string, mocks: LooseMap, cache: Map<string, Loose>): Loose {
  if (cache.has(file)) return cache.get(file).exports
  const out = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file,
  }).outputText
  const mod: { exports: LooseMap } = { exports: {} }
  cache.set(file, mod)
  const fn = new Function('require', 'exports', 'module', '__filename', '__dirname', out)
  fn((spec: string) => loadDependency(spec, file, mocks, cache), mod.exports, mod, file, path.dirname(file))
  return mod.exports
}

function resolveLocal(spec: string, fromFile: string): string | null {
  const raw = spec.startsWith('@/') ? path.join(WEB_ROOT, 'src', spec.slice(2)) : path.resolve(path.dirname(fromFile), spec)
  const candidates = [raw, raw + '.ts', path.join(raw, 'index.ts'), raw + '.js']
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) return c
  }
  return null
}

function loadDependency(spec: string, fromFile: string, mocks: LooseMap, cache: Map<string, Loose>): Loose {
  if (Object.prototype.hasOwnProperty.call(mocks, spec)) return mocks[spec]
  if (spec === 'vue') return vue
  if (spec === 'vue-i18n') {
    return { useI18n: () => ({ t: translate, te: (k: string) => k in ZH_MAP, tm: () => ({}), locale: vue.ref('zh-CN') }) }
  }
  if (spec === '@element-plus/icons-vue') return new Proxy({}, { get: (_t, k) => 'icon:' + String(k) })
  if (spec.endsWith('.css')) return {}
  const local = spec.startsWith('@/') || spec.startsWith('.') ? resolveLocal(spec, fromFile) : null
  if (local) {
    if (local.endsWith(path.join('src', 'i18n', 'index.ts'))) {
      return { i18n: { global: { t: translate, te: () => true, tm: () => ({}) } }, tSafe: translate }
    }
    if (local.endsWith(path.join('src', 'i18n', 'tSafe.ts'))) return { tSafe: translate }
    if (local.endsWith('.json')) return JSON.parse(fs.readFileSync(local, 'utf8'))
    if (local.endsWith('.vue')) {
      return { __esModule: true, default: defaultChildStub(path.basename(local, '.vue')) }
    }
    return loadTsModule(local, mocks, cache)
  }
  if (spec.endsWith('.vue')) return { __esModule: true, default: { render: () => null } }
  try {
    return webRequire(spec)
  } catch {
    return new Proxy({}, { get: (_t, key) => (key === '__esModule' ? false : function () { return null }) })
  }
}

function loadSfcComponent(relPath: string, mocks: LooseMap): Loose {
  const file = path.join(WEB_ROOT, relPath)
  const { descriptor, errors } = parse(fs.readFileSync(file, 'utf8'), { filename: file })
  if (errors && errors.length) throw errors[0]
  const compiled = compileScript(descriptor, { id: 'p2-state-behavior', inlineTemplate: true })
  const out = ts.transpileModule(compiled.content, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file + '.ts',
  }).outputText
  const mod: { exports: LooseMap } = { exports: {} }
  const fn = new Function('require', 'exports', 'module', '__filename', '__dirname', out)
  fn((spec: string) => loadDependency(spec, file, mocks, new Map()), mod.exports, mod, file, path.dirname(file))
  return mod.exports.default || mod.exports
}

const makeNodeOps = () => ({
  createElement: (tag: string): VNodeTree => ({ tag, props: {}, children: [] }),
  createText: (text: string): VNodeTree => ({ tag: '#text', text, props: {}, children: [] }),
  createComment: (text: string): VNodeTree => ({ tag: '#comment', text, props: {}, children: [] }),
  setText: (node: VNodeTree, text: string) => { node.text = text },
  setElementText: (node: VNodeTree, text: string) => {
    node.children = text ? [{ tag: '#text', text, props: {}, children: [] }] : []
  },
  parentNode: (node: VNodeTree) => node.parent || null,
  nextSibling: () => null,
  insert: (child: VNodeTree, parent: VNodeTree, anchor?: VNodeTree | null) => {
    child.parent = parent
    parent.children = (parent.children || []).filter((c) => c !== child)
    const idx = anchor ? parent.children.indexOf(anchor) : -1
    if (idx >= 0) parent.children.splice(idx, 0, child)
    else parent.children.push(child)
  },
  remove: (child: VNodeTree) => {
    if (child.parent?.children) child.parent.children = child.parent.children.filter((c) => c !== child)
  },
  insertStaticContent: (content: string, parent: VNodeTree) => {
    const el: VNodeTree = { tag: 'static-html', props: {}, children: [], text: content, parent }
    parent.children.push(el)
    return [el, el]
  },
  patchProp: (el: VNodeTree, key: string, _prev: Loose, next: Loose) => { el.props[key] = next },
})

function createBareApp(comp: Loose, props: LooseMap) {
  const renderer = vue.createRenderer(makeNodeOps())
  const root: VNodeTree = { tag: '#root', props: {}, children: [] }
  const app = renderer.createApp(comp, props)
  app.config.warnHandler = () => {}
  app.mount(root)
  return { app, root }
}

function mountWithCustomRenderer(comp: Loose, props: LooseMap) {
  const renderer = vue.createRenderer(makeNodeOps())
  const root: VNodeTree = { tag: '#root', props: {}, children: [] }
  const tagStub = (tag: string) => (p: Loose, ctx: Loose) =>
    vue.h('tag:' + tag, p, slotNodes(ctx.slots, tag !== 'el-table-column'))
  const app = renderer.createApp(comp, props)
  app.config.warnHandler = () => {}
  app.directive('loading', {})
  for (const t of [
    'el-button', 'el-input', 'el-select', 'el-option', 'el-table-column', 'el-tooltip', 'el-tabs',
    'el-tab-pane', 'el-switch', 'el-checkbox', 'el-checkbox-group', 'el-form', 'el-form-item', 'el-tag',
    'el-radio', 'el-radio-group', 'el-popover', 'el-dropdown', 'el-dropdown-menu', 'el-dropdown-item',
    'el-badge', 'el-card', 'el-icon', 'el-divider', 'el-pagination', 'el-alert', 'el-date-picker',
  ]) app.component(t, tagStub(t))
  app.component('el-dialog', (p: Loose, ctx: Loose) => {
    const open = p.modelValue !== undefined ? p.modelValue : p['model-value']
    return open ? vue.h('tag:el-dialog', p, slotNodes(ctx.slots, true)) : null
  })
  app.component('el-table', (p: Loose, ctx: Loose) => {
    const rows = Array.isArray(p.data) ? p.data : []
    const kids = rows.length === 0 && ctx.slots.empty ? ctx.slots.empty() : []
    return vue.h('tag:el-table', p, kids)
  })
  app.mount(root)

  const findAll = (pred: (n: VNodeTree) => boolean, out: VNodeTree[] = [], node: VNodeTree = root): VNodeTree[] => {
    if (pred(node)) out.push(node)
    for (const c of node.children || []) findAll(pred, out, c)
    return out
  }
  return { app, root, findAll }
}

function textsOf(node: VNodeTree | undefined, out: string[] = []): string[] {
  if (!node) return out
  if (node.tag !== '#comment' && node.text !== undefined && String(node.text).trim() !== '') out.push(String(node.text).trim())
  for (const c of node.children || []) textsOf(c, out)
  return out
}

function classOf(n: VNodeTree): string {
  return typeof n.props?.class === 'string' ? n.props.class : ''
}

const flushAsync = async (): Promise<void> => {
  for (let i = 0; i < 4; i++) {
    await new Promise<void>((resolve) => { setImmediate(resolve) })
    await vue.nextTick()
  }
}

// ============================================================================
// 一、事件页「封禁与累犯」弹框：名单接口失败不得伪装成「当前无封禁条目」
// ============================================================================

function mountBanConsoleHarness() {
  const state = { bansFail: false, bansEntries: [] as LooseMap[] }
  const gets: string[] = []
  const toasts: string[] = []
  const request = {
    get: async (url: string) => {
      gets.push(url)
      if (url === '/security/autoban/status') {
        return {
          data: {
            enabled: true, dry_run: false, threshold: 100, window_minutes: 10, duration: '1h',
            scope: 'blocked', banned_today: 2, list_entries: state.bansEntries.length,
            ban_effective: true, suggestions: [], list_id: 42, is_master: true, tracked_ips: 2,
            feed_degraded: false, feed_degraded_reason: '',
          },
        }
      }
      if (url === '/security/autoban') return { data: {} }
      if (url.startsWith('/security/events')) return { data: { events: [], total: 0 } }
      if (url.startsWith('/security/ip-lists/42')) {
        if (state.bansFail) throw new Error('HTTP 500 Internal Server Error')
        return { data: { entries: state.bansEntries } }
      }
      return { data: {} }
    },
    post: async () => ({ data: {} }),
    put: async () => ({ data: {} }),
    delete: async () => ({ data: {} }),
  }
  const comp = loadSfcComponent('src/views/security/SecurityEvents.vue', {
    'element-plus': { ElMessageBox: { confirm: async () => 'confirm', alert: async () => 'confirm' } },
    '@/utils/api': { request, mfaAwareSuccess: () => {} },
    '@/utils/feedback': { toast: { success() {}, error: (m: unknown) => toasts.push(String(m)), warning() {}, info() {} } },
    '@/stores/auth': {
      useAuthStore: () => ({
        user: { id: 1, role: 'admin' }, isAdmin: true, readOnlyReason: null, readOnlyMessage: '', isSlaveNode: false,
      }),
    },
    '@/utils/crsRuleMsg': { crsRuleMsgDisplay: (s: string) => s, refreshCrsRuleMsgZh: async () => {} },
    '@/utils/crsRuleMsg.ts': { crsRuleMsgDisplay: (s: string) => s, refreshCrsRuleMsgZh: async () => {} },
    '@/composables/useIpListAdd': { useIpListAdd: () => ({ addIpToList: async () => {} }) },
  })
  const m = mountWithCustomRenderer(comp, {})
  const banDialog = (): VNodeTree | undefined =>
    m.findAll((n) => n.tag === 'tag:el-dialog' && classOf(n).includes('ban-console-dialog'))[0]
  const ipListGetCount = (): number => gets.filter((u) => u.startsWith('/security/ip-lists/42')).length
  const isErrorAlert = (n: VNodeTree): boolean => {
    if (n.tag !== 'tag:el-alert') return false
    return n.props.type === 'error' || /error-banner|polling-error/.test(classOf(n))
  }
  const openDialog = async (): Promise<void> => {
    await flushAsync()
    const btn = m.findAll((n) => n.tag === 'tag:el-button' && textsOf(n).join('').includes('封禁与累犯'))[0]
    assert.ok(btn, '前提：页面存在「封禁与累犯」入口按钮')
    await btn.props.onClick()
    await flushAsync()
    assert.ok(banDialog(), '前提：点击后「封禁与累犯」弹框已打开')
  }
  return { state, m, banDialog, openDialog, ipListGetCount, isErrorAlert, toasts }
}

test('封禁与累犯弹框名单拉取失败显性化', async (t: TestContext) => {
  await t.test('对照：名单接口 200 返回空数组时显示当前无封禁条目且无错误条', async () => {
    const h = mountBanConsoleHarness()
    h.state.bansFail = false
    h.state.bansEntries = []
    try {
      await h.openDialog()
      const dlg = h.banDialog()!
      const emptyDescs = h.m.findAll((n) => n.tag === 'imported:EmptyState', [], dlg).map((n) => n.props.description)
      assert.ok(emptyDescs.includes('当前无封禁条目'), `接口成功且为空应显示空名单文案，实际 ${JSON.stringify(emptyDescs)}`)
      assert.equal(h.m.findAll(h.isErrorAlert, [], dlg).length, 0, '名单成功返回空数组时不应显示错误条')
    } finally {
      h.m.app.unmount()
    }
  })

  await t.test('对照：名单接口 200 返回封禁行时表格展示数据且不显示空态', async () => {
    const h = mountBanConsoleHarness()
    h.state.bansFail = false
    h.state.bansEntries = [{ value: '198.51.100.10', remark: 'cc', automatic: true, created_at: '', expires_at: '' }]
    try {
      await h.openDialog()
      const dlg = h.banDialog()!
      const table = h.m.findAll((n) => n.tag === 'tag:el-table', [], dlg)[0]
      assert.equal((table.props.data as LooseMap[]).length, 1)
      assert.equal(h.m.findAll((n) => n.tag === 'imported:EmptyState', [], dlg).length, 0)
      assert.equal(h.m.findAll(h.isErrorAlert, [], dlg).length, 0)
    } finally {
      h.m.app.unmount()
    }
  })

  await t.test('首次打开名单接口失败时显示错误提示与重试入口且不显示当前无封禁条目', async () => {
    const h = mountBanConsoleHarness()
    h.state.bansFail = true
    h.state.bansEntries = []
    try {
      await h.openDialog()
      const dlg = h.banDialog()!
      const problems: string[] = []
      const errAlerts = h.m.findAll(h.isErrorAlert, [], dlg)
      if (errAlerts.length === 0) problems.push('名单接口失败（silent 请求无全局 toast）后弹框内未渲染错误提示条（el-alert error / error-banner）')
      const emptyDescs = h.m.findAll((n) => n.tag === 'imported:EmptyState', [], dlg).map((n) => String(n.props.description ?? ''))
      const hasFakeEmpty = emptyDescs.some((d) => d.includes('当前无封禁条目') || d.includes('bansEmpty'))
        || textsOf(dlg).some((tx) => tx.includes('当前无封禁条目'))
      if (hasFakeEmpty) problems.push(`接口失败仍显示假空态「当前无封禁条目」（EmptyState description=${JSON.stringify(emptyDescs)}）`)

      let retryBtn = errAlerts.length > 0
        ? h.m.findAll((n) => n.tag === 'tag:el-button' && typeof n.props.onClick === 'function', [], errAlerts[0])[0]
        : undefined
      if (!retryBtn) {
        retryBtn = h.m.findAll(
          (n) => n.tag === 'tag:el-button' && typeof n.props.onClick === 'function'
            && !textsOf(n).join('').includes('关闭') && !textsOf(n).join('').includes('封禁与累犯'),
          [], dlg,
        )[0]
      }
      const before = h.ipListGetCount()
      if (retryBtn) {
        await retryBtn.props.onClick()
        await flushAsync()
      }
      const after = h.ipListGetCount()
      if (!retryBtn || after <= before) {
        problems.push(`失败态未提供可用的重试入口触发重新拉取名单（找到按钮=${Boolean(retryBtn)}，请求数 ${before}→${after}）`)
      }
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      h.m.app.unmount()
    }
  })

  await t.test('已有封禁数据后刷新名单失败时给出错误提示且不篡改已有行', async () => {
    const h = mountBanConsoleHarness()
    h.state.bansFail = false
    h.state.bansEntries = [{ value: '198.51.100.11', remark: '', automatic: true, created_at: '', expires_at: '' }]
    try {
      await h.openDialog()
      let dlg = h.banDialog()!
      const tableBefore = h.m.findAll((n) => n.tag === 'tag:el-table', [], dlg)[0]
      assert.equal((tableBefore.props.data as LooseMap[]).length, 1, '前提：首次加载已有 1 条封禁数据')
      assert.equal(h.m.findAll(h.isErrorAlert, [], dlg).length, 0, '前提：首次成功时不显示错误条')

      h.state.bansFail = true
      const toolbar = h.m.findAll((n) => classOf(n).includes('recid-toolbar'), [], dlg)[0]
      const refreshBtn = toolbar
        ? h.m.findAll((n) => n.tag === 'tag:el-button' && typeof n.props.onClick === 'function', [], toolbar)[0]
        : undefined
      assert.ok(refreshBtn, '前提：找到名单刷新按钮')
      const before = h.ipListGetCount()
      await refreshBtn.props.onClick()
      await flushAsync()
      dlg = h.banDialog()!

      const problems: string[] = []
      if (h.ipListGetCount() <= before) problems.push('点击刷新未发起名单请求')
      if (h.m.findAll(h.isErrorAlert, [], dlg).length === 0) problems.push('已有数据后刷新失败未显示错误提示条，旧列表冒充最新事实')
      const tableAfter = h.m.findAll((n) => n.tag === 'tag:el-table', [], dlg)[0]
      if (!tableAfter || (tableAfter.props.data as LooseMap[]).length !== 1) problems.push('刷新失败篡改了上次成功的封禁行')
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      h.m.app.unmount()
    }
  })
})

// ============================================================================
// 二、通知中心 ChannelCards：QQ 重绑离开恢复 + 飞书配对在途取消
// 直接执行真实 <script setup> 主体并挂载到真实 Vue 实例（真实 onUnmounted / watch 生命周期）
// ============================================================================

interface ChannelCall { method: string; url: string; body?: Loose; config?: Loose }

async function mountChannelCards(opts: {
  onFeishuPairPost?: (body: Loose, config: Loose) => Promise<Loose>
} = {}) {
  const calls: ChannelCall[] = []
  const serverChannel: Record<string, Loose> = {
    id: 7, user_id: 1, type: 'qq', name: 'qq-bot', target: '{"openid":"old-openid"}',
    enabled: true, target_masked: false, last_test_ok: true, link_connected: true, style_config: '',
  }
  const request = {
    get: async (url: string, config?: Loose) => {
      calls.push({ method: 'GET', url, config })
      if (url.startsWith('/notification/channels')) return { data: { channels: [{ ...serverChannel }] } }
      if (url.startsWith('/notification/feishu/pair')) return { data: { has_task: true, bound: false } }
      if (url.startsWith('/notification/qq/bind-code')) return { data: { bound: false, has_task: true } }
      if (url.startsWith('/notification/bind-session')) return { data: { phase: 'scanning', connected: false } }
      return { data: {} }
    },
    post: async (url: string, body?: Loose, config?: Loose) => {
      calls.push({ method: 'POST', url, body, config })
      if (url === '/notification/feishu/pair' && opts.onFeishuPairPost) return opts.onFeishuPairPost(body, config)
      if (url === '/notification/qq/bind-code') return { data: { qr_content: 'https://qm.qq.com/test-code', expires_in: 120 } }
      return { data: {} }
    },
    put: async (url: string, body?: Loose, config?: Loose) => {
      calls.push({ method: 'PUT', url, body, config })
      if (url === '/notification/channels/7') {
        if (body && body.enabled !== undefined) serverChannel.enabled = body.enabled
        if (body && body.target !== undefined) serverChannel.target = body.target
      }
      return { data: {} }
    },
    delete: async (url: string, config?: Loose) => {
      calls.push({ method: 'DELETE', url, config })
      return { data: {} }
    },
  }
  const sfcFile = path.join(WEB_ROOT, 'src/views/notifications/ChannelCards.vue')
  const raw = fs.readFileSync(sfcFile, 'utf8')
  const m = raw.match(/<script setup lang="ts">([\s\S]*?)<\/script>/)
  assert.ok(m, 'ChannelCards.vue 必须存在 script setup')
  const out = ts.transpileModule(m![1], {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: sfcFile,
  }).outputText
  const mocks: LooseMap = {
    'element-plus': { ElMessageBox: { confirm: async () => 'confirm' } },
    '@/utils/api': { request, mfaAwareSuccess: () => {}, ApiRequestError: class ApiRequestError extends Error {} },
    '@/stores/auth': { useAuthStore: () => ({ user: { id: 1, role: 'admin' }, isSlaveNode: false, readOnlyReason: null }) },
    '@/composables/useVisibilityIntervals': { createVisibilityIntervals: () => ({ start() {}, stop() {} }) },
    '@/utils/copy': { copyText: async () => true },
    '@/utils/feedback': { toast: { success() {}, error() {}, warning() {}, info() {} } },
    qrcode: { __esModule: true, default: { toDataURL: async () => 'data:image/png;base64,stub' } },
  }
  const cache = new Map<string, Loose>()
  const req = (spec: string): Loose => loadDependency(spec, sfcFile, mocks, cache)
  const returnKeys = [
    'startFeishuPair', 'resetDrawer', 'drawerForm', 'drawerVisible', 'fsPairPhase', 'fsPairCode',
    'fsPairLoading', 'rebind', 'openEdit', 'startRebind', 'cancelFeishuPair', 'rebindIncompleteIds',
  ]
  const runScript = new Function(
    'require', 'exports', 'module', 'defineExpose',
    out + `\nreturn { ${returnKeys.map((k) => `${k}: typeof ${k} !== 'undefined' ? ${k} : undefined`).join(', ')} };\n`,
  )
  let api: Loose = null
  const Wrapped = {
    setup() {
      api = runScript(req, {}, { exports: {} }, () => {})
      return () => vue.h('div')
    },
  }
  const { app } = createBareApp(Wrapped, {})
  await flushAsync()
  return {
    api: (): Loose => api,
    calls,
    serverChannel,
    unmount: () => { app.unmount() },
  }
}

test('QQ 机器人重绑中途离开页面时恢复原启用状态', async (t: TestContext) => {
  await t.test('重绑已暂停投递后组件因切页/后退卸载，自动中止重绑并恢复通道启用与旧 target', async (st: TestContext) => {
    st.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] })
    memStorage.removeItem('lb.notification.rebind_incomplete')
    const h = await mountChannelCards()
    try {
      const a = h.api()
      a.openEdit({ ...h.serverChannel })
      await vue.nextTick()
      void a.startRebind()
      await flushAsync()
      assert.equal(h.serverChannel.enabled, false, '前提：startRebind 已把服务端通道 PUT 为 enabled=false 暂停投递')
      const putsBeforeUnmount = h.calls.filter((c) => c.method === 'PUT').length

      // 模拟侧栏切页 / 浏览器后退直接卸载组件（不经 el-dialog @close）。
      h.unmount()
      await flushAsync()

      const putsAfterUnmount = h.calls.filter((c) => c.method === 'PUT')
      const rollbackPuts = putsAfterUnmount.length - putsBeforeUnmount
      const problems: string[] = []
      const enabledAfterUnmount: unknown = h.serverChannel.enabled
      if (enabledAfterUnmount !== true) {
        problems.push(`组件卸载离开后通道停留在停用态（serverChannel.enabled=${String(enabledAfterUnmount)}），告警持续静默中断`)
      }
      if (rollbackPuts < 1) problems.push(`卸载后未执行重绑回滚 PUT（卸载后 PUT 数=${rollbackPuts}）`)
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      h.unmount()
      st.mock.timers.reset()
    }
  })

  await t.test('对照：弹框正常关闭（@close 触发 resetDrawer）中途取消重绑恢复原启用状态', async (st: TestContext) => {
    st.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] })
    memStorage.removeItem('lb.notification.rebind_incomplete')
    const h = await mountChannelCards()
    try {
      const a = h.api()
      a.openEdit({ ...h.serverChannel })
      await vue.nextTick()
      void a.startRebind()
      await flushAsync()
      assert.equal(h.serverChannel.enabled, false, '前提：重绑已暂停投递')
      a.resetDrawer()
      await flushAsync()
      assert.equal(h.serverChannel.enabled, true, '正常关框回滚后服务端通道应恢复 enabled=true')
      assert.equal(h.serverChannel.target, '{"openid":"old-openid"}')
    } finally {
      h.unmount()
      st.mock.timers.reset()
    }
  })
})

test('飞书配对请求在途期间取消后不得复活轮询或遗留会话', async (t: TestContext) => {
  const runInflightCase = async (st: TestContext, mode: 'close' | 'switch' | 'unmount') => {
    st.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] })
    const { promise, resolve: resolvePost } = Promise.withResolvers<Loose>()
    let postSignal: Loose = null
    const h = await mountChannelCards({
      onFeishuPairPost: (_body, config) => {
        postSignal = config?.signal ?? null
        return promise
      },
    })
    const countPairGets = () => h.calls.filter((c) => c.method === 'GET' && c.url.startsWith('/notification/feishu/pair')).length
    const countPairDeletes = () => h.calls.filter((c) => c.method === 'DELETE' && c.url === '/notification/feishu/pair').length
    try {
      const a = h.api()
      a.drawerVisible.value = true
      a.drawerForm.value = { type: 'feishu', name: '', targetValue: '', fsAppId: 'cli_test', fsAppSecret: 'secret_test', fsReceiverType: 'open_id' }
      await vue.nextTick()
      void a.startFeishuPair()
      await flushAsync()
      assert.ok(h.calls.some((c) => c.method === 'POST' && c.url === '/notification/feishu/pair'), '前提：已发起在途 POST /notification/feishu/pair')

      if (mode === 'close') {
        a.drawerVisible.value = false
        a.resetDrawer()
      } else if (mode === 'switch') {
        a.drawerForm.value.type = 'webhook'
      } else {
        h.unmount()
      }
      await flushAsync()
      const indexAfterCancel = h.calls.length
      const deletesAtCancel = countPairDeletes()

      // 晚到的配对响应返回，随后推进时间检查是否有轮询定时器被重新拉起。
      resolvePost({ data: { code: '654321', expires_in: 120 } })
      await flushAsync()
      for (const step of [900, 2600, 2600]) {
        st.mock.timers.tick(step)
        await flushAsync()
      }

      const phaseAfter = a.fsPairPhase.value
      const codeAfter = a.fsPairCode.value
      const pollGetsAfterCancel = h.calls.slice(indexAfterCancel).filter((c) => c.method === 'GET' && c.url.startsWith('/notification/feishu/pair')).length
      const deletesTotal = countPairDeletes()
      const aborted = Boolean(postSignal?.aborted)
      const label = mode === 'close' ? '关闭弹框' : mode === 'switch' ? '切换通道类型' : '离开页面卸载'

      const problems: string[] = []
      if (phaseAfter === 'awaiting') problems.push(`${label}后晚到响应把配对相位复活为 awaiting`)
      if (codeAfter === '654321') problems.push(`${label}后晚到配对码仍写入 fsPairCode`)
      if (pollGetsAfterCancel > 0 || countPairGets() > 0) {
        problems.push(`${label}后启动了配对轮询定时器（取消后轮询 GET=${pollGetsAfterCancel}，总计=${countPairGets()}）`)
      }
      if (deletesAtCancel === 0 && deletesTotal === 0 && !aborted) {
        problems.push(`${label}后既未在取消时也未在晚到响应后调用 DELETE 取消服务端配对会话，留下孤儿会话`)
      }
      assert.equal(problems.length, 0, problems.join('\n'))
    } finally {
      h.unmount()
      st.mock.timers.reset()
    }
  }

  await t.test('生成配对码请求在途时关闭弹框，响应晚到不启动轮询且清理服务端会话', async (st: TestContext) => {
    await runInflightCase(st, 'close')
  })
  await t.test('生成配对码请求在途时切换通道类型为 webhook，响应晚到不启动轮询且清理服务端会话', async (st: TestContext) => {
    await runInflightCase(st, 'switch')
  })
  await t.test('生成配对码请求在途时离开页面卸载组件，响应晚到不启动轮询且清理服务端会话', async (st: TestContext) => {
    await runInflightCase(st, 'unmount')
  })
  await t.test('对照：配对码正常返回进入等待态后关闭弹框，停止轮询并取消服务端会话', async (st: TestContext) => {
    st.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] })
    const h = await mountChannelCards({
      onFeishuPairPost: async () => ({ data: { code: '556677', expires_in: 120 } }),
    })
    try {
      const a = h.api()
      a.drawerForm.value.type = 'feishu'
      a.drawerForm.value.fsAppId = 'cli_ok'
      a.drawerForm.value.fsAppSecret = 'sec_ok'
      await vue.nextTick()
      await a.startFeishuPair()
      await flushAsync()
      assert.equal(a.fsPairPhase.value, 'awaiting', '前提：配对码正常返回后进入 awaiting')
      assert.equal(a.fsPairCode.value, '556677')
      st.mock.timers.tick(900)
      await flushAsync()
      const pairGetsBeforeClose = h.calls.filter((c) => c.method === 'GET' && c.url.startsWith('/notification/feishu/pair')).length
      assert.ok(pairGetsBeforeClose >= 1, '前提：等待态正常轮询')

      a.resetDrawer()
      await flushAsync()
      const indexAtClose = h.calls.length
      st.mock.timers.tick(6000)
      await flushAsync()
      const pairGetsAfterClose = h.calls.slice(indexAtClose).filter((c) => c.method === 'GET' && c.url.startsWith('/notification/feishu/pair')).length
      assert.equal(a.fsPairPhase.value, 'idle')
      assert.equal(a.fsPairCode.value, '')
      assert.equal(pairGetsAfterClose, 0, '关闭等待态弹框后不得继续轮询')
      assert.ok(h.calls.some((c) => c.method === 'DELETE' && c.url === '/notification/feishu/pair'), 'awaiting 态关闭应发出 DELETE 取消服务端会话')
    } finally {
      h.unmount()
      st.mock.timers.reset()
    }
  })
})

// ============================================================================
// 三、场景防护应用结果弹框：动作结论互斥、提示行不误挂「跳过」
// ============================================================================

async function renderScenarioResultRows(result: LooseMap) {
  const comp = loadSfcComponent('src/views/security/scenarios/ScenarioApplyDialog.vue', {
    'element-plus': {},
    '@/utils/api': { request: { get: async () => ({ data: {} }) }, mfaAwareSuccess: () => {} },
  })
  const m = mountWithCustomRenderer(comp, {
    visible: true, mode: 'result', result, summary: [], sites: [{ site_id: 1, name: 'example.com' }],
  })
  try {
    const syncToggle = m.findAll((n) => n.tag === 'tag:el-button' && classOf(n).includes('scenario-apply-sync-toggle'))[0]
    if (syncToggle) {
      syncToggle.props.onClick()
      await vue.nextTick()
    }
    const rowNodes = m.findAll((n) => classOf(n).split(/\s+/).includes('scenario-apply-row'))
    return rowNodes.map((row) => {
      const statusSpans = m.findAll((n) => classOf(n).split(/\s+/).includes('scenario-apply-status'), [], row)
      const statusSpan = statusSpans[0]
      const badgeNodes = statusSpan ? m.findAll((n) => n.tag === 'imported:StatusTag' || n.tag === 'tag:StatusTag', [], statusSpan) : []
      const badges = badgeNodes.map((b) => ({ tone: b.props.tone, text: textsOf(b).join('') }))
      const allTexts = textsOf(row)
      const badgeTexts = badges.map((b) => b.text)
      const textOnly = allTexts.filter((tx) => !badgeTexts.includes(tx)).join(' ')
      return { text: textOnly, badges, badgeTexts }
    })
  } finally {
    m.app.unmount()
  }
}

test('场景防护应用结果弹框标签互斥与提示语义', async (t: TestContext) => {
  await t.test('重载失败时动作行不同时标成功与未生效，且重载失败提示不挂跳过徽标', async () => {
    const rows = await renderScenarioResultRows({
      dry_run: false, applied: true, reloaded: false,
      actions: [
        { op: 'update_policy', scenario: 'webAttack', name: 'Web 攻击防护', policy_id: 11, site_id: 1, direct: true },
        { op: 'retemplate_policy', scenario: 'webAttack', name: 'Web 攻击防护', policy_id: 12, site_id: 1, direct: false },
      ],
      notices: [
        { code: 'reload_failed', scenario: '', site_id: 0, policy_id: 0, detail: 'dial tcp 127.0.0.1:2019: connect: connection refused' },
        { code: 'customized_overwritten', scenario: 'webAttack', site_id: 1, policy_id: 55, detail: '' },
      ],
    })
    const problems: string[] = []
    for (const pid of [11, 12]) {
      const actionRow = rows.find((r) => r.text.includes(`#${pid}`) && !r.text.includes('自定义改动'))
      if (!actionRow) {
        problems.push(`未找到动作 #${pid} 的结果行（rows=${JSON.stringify(rows)}）`)
        continue
      }
      const hasSuccess = actionRow.badgeTexts.includes('成功')
      const hasIneffective = actionRow.badgeTexts.includes('未生效')
      if (hasSuccess && hasIneffective) problems.push(`重载失败时动作 #${pid} 同时渲染「成功」与「未生效」徽标：${JSON.stringify(actionRow.badges)}`)
      if (!hasIneffective) problems.push(`重载失败（reloaded=false）时动作 #${pid} 未标「未生效」：${JSON.stringify(actionRow.badges)}`)
    }
    const reloadRow = rows.find((r) => r.text.includes('配置重载失败'))
    if (!reloadRow) problems.push(`未找到「配置重载失败」提示行（rows=${JSON.stringify(rows)}）`)
    else if (reloadRow.badgeTexts.includes('跳过')) problems.push(`「配置重载失败」提示行误挂「跳过」徽标：${JSON.stringify(reloadRow.badges)}`)

    assert.equal(problems.length, 0, problems.join('\n'))
  })

  await t.test('自定义覆盖提示不挂跳过徽标', async () => {
    const rows = await renderScenarioResultRows({
      dry_run: false, applied: true, reloaded: true,
      actions: [
        { op: 'update_policy', scenario: 'webAttack', name: 'Web 攻击防护', policy_id: 21, site_id: 1, direct: true },
      ],
      notices: [
        { code: 'customized_overwritten', scenario: 'webAttack', site_id: 1, policy_id: 55, detail: '' },
      ],
    })
    const customRow = rows.find((r) => r.text.includes('自定义改动将被模板覆盖'))
    assert.ok(customRow, '前提：找到自定义改动覆盖提示行')
    assert.ok(!customRow.badgeTexts.includes('跳过'), `自定义覆盖提示（customized_overwritten）误挂「跳过」徽标：${JSON.stringify(customRow.badges)}`)
  })

  await t.test('对照：重载成功且已应用的动作行仅标成功而不标未生效', async () => {
    const rows = await renderScenarioResultRows({
      dry_run: false, applied: true, reloaded: true,
      actions: [
        { op: 'update_policy', scenario: 'webAttack', name: 'Web 攻击防护', policy_id: 22, site_id: 1, direct: true },
      ],
      notices: [],
    })
    const actionRow = rows.find((r) => r.text.includes('#22'))
    assert.ok(actionRow, '前提：找到重载成功的动作结果行')
    assert.deepEqual(actionRow.badgeTexts, ['成功'])
  })
})
