// 行为测试：自动封禁未生效黄条 libs 分支、累犯搜索防抖与关闭清理、通知开关守卫回拨。
// 运行：cd web && node --test tests/p3_lb035_ui_batch.spec.ts

import { test } from 'node:test'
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

// 真实中文词条表：测试翻译函数按词条键查真实文案并替换插值参数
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

function translate(key: string, params?: Record<string, unknown>): string {
  let s = Object.prototype.hasOwnProperty.call(ZH_MAP, key) ? ZH_MAP[key] : String(key ?? '')
  if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) s = s.split(`{${k}}`).join(String(v))
  }
  return s
}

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
    if (local.endsWith('.vue')) return { __esModule: true, default: { render: () => null } }
    return loadTsModule(local, mocks, cache)
  }
  if (spec.endsWith('.vue')) return { __esModule: true, default: { render: () => null } }
  try {
    return webRequire(spec)
  } catch {
    return new Proxy({}, { get: (_t, key) => (key === '__esModule' ? false : function () { return null }) })
  }
}

function loadSfcScriptSetup(relPath: string, mocks: LooseMap): Loose {
  const file = path.join(WEB_ROOT, relPath)
  const { descriptor, errors } = parse(fs.readFileSync(file, 'utf8'), { filename: file })
  if (errors && errors.length) throw errors[0]
  const compiled = compileScript(descriptor, { id: 'p3-behavior-suite' })
  const out = ts.transpileModule(compiled.content, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
    fileName: file + '.ts',
  }).outputText
  const mod: { exports: LooseMap } = { exports: {} }
  const fn = new Function('require', 'exports', 'module', '__filename', '__dirname', out)
  fn((spec: string) => loadDependency(spec, file, mocks, new Map()), mod.exports, mod, file, path.dirname(file))
  return mod.exports.default || mod.exports
}

function mountHeadless(comp: Loose): { app: Loose } {
  const ops = {
    createElement: (tag: string) => ({ tag, children: [] as unknown[], props: {} as LooseMap }),
    createText: (text: string) => ({ tag: '#text', text, children: [] as unknown[] }),
    createComment: (text: string) => ({ tag: '#comment', text, children: [] as unknown[] }),
    setText: (node: Loose, text: string) => { node.text = text },
    setElementText: (node: Loose, text: string) => { node.text = text },
    parentNode: () => null,
    nextSibling: () => null,
    insert: () => {},
    remove: () => {},
    insertStaticContent: () => [{}, {}],
    patchProp: (el: Loose, key: string, _prev: Loose, next: Loose) => { el.props[key] = next },
  }
  const renderer = vue.createRenderer(ops)
  const root = { tag: '#root', children: [], props: {} }
  const app = renderer.createApp(comp)
  app.config.warnHandler = () => {}
  app.mount(root)
  return { app }
}

const delay = async (ms: number): Promise<void> => {
  const { promise, resolve } = Promise.withResolvers<void>()
  setTimeout(resolve, ms)
  await promise
}

const flushAsync = async (): Promise<void> => {
  for (let i = 0; i < 4; i++) {
    await new Promise<void>((resolve) => { setImmediate(resolve) })
    await vue.nextTick()
  }
}

// ============================================================================
// 1. 自动封禁黄条：ban_missing='libs' 必须给安全库缺失文案而非「未被策略引用」
// ============================================================================

test('自动封禁 ban_missing=libs 黄条返回缺库词条且不指引改策略，policy 对照不变', async (t) => {
  const { useAutobanStatus } = loadTsModule(
    path.join(WEB_ROOT, 'src/composables/useAutobanStatus.ts'),
    {},
    new Map(),
  )
  const keys = {
    ineffective: 'K.ineffective',
    ineffectiveBinding: 'K.ineffectiveBinding',
    ineffectiveBound: 'K.ineffectiveBound',
    ineffectiveLibs: 'K.ineffectiveLibs',
  }
  const makeWith = (statusPayload: Loose) => {
    const api = {
      get: async (url: string) => {
        if (url === '/security/autoban/status') return { data: statusPayload }
        return { data: { bindings: [] } }
      },
    }
    const scope = vue.effectScope()
    const comp = scope.run(() => useAutobanStatus({
      api,
      t: (key: string, params?: Record<string, unknown>) => params ? `${key}?${JSON.stringify(params)}` : key,
      keys,
      initialStatus: null,
    }))!
    return { comp, stop: () => scope.stop() }
  }
  const base = {
    enabled: true, dry_run: false, threshold: 100, window_minutes: 10, duration: '1h',
    scope: 'blocked', banned_today: 0, list_entries: 3, suggestions: [],
    feed_degraded: false, feed_degraded_reason: '', tracked_ips: 3, is_master: true, list_id: 42,
  }

  await t.test('安全库缺失：黄条为 ineffectiveLibs，不给策略定位入口', async () => {
    const { comp, stop } = makeWith({ ...base, ban_effective: false, ban_missing: 'libs', policy_id: null })
    try {
      await comp.fetchAutobanStatus()
      assert.equal(comp.ineffective.value, true, '库缺失且 ban_effective=false 时应展示未生效黄条')
      assert.equal(comp.bindingPolicyId.value, null, '库缺失不应给前往绑定策略入口')
      assert.equal(comp.ineffectiveText.value, keys.ineffectiveLibs, 'libs 原因码必须映射到缺库专用词条 ineffectiveLibs')
    } finally {
      stop()
    }
  })

  await t.test('对照：名单未被策略引用仍返回原引用提示词条', async () => {
    const { comp, stop } = makeWith({ ...base, ban_effective: false, ban_missing: 'policy', policy_id: null })
    try {
      await comp.fetchAutobanStatus()
      assert.equal(comp.ineffective.value, true)
      assert.equal(comp.ineffectiveText.value, keys.ineffective)
    } finally {
      stop()
    }
  })

  await t.test('对照：策略就绪未关联规则仍返回 binding 词条', async () => {
    const { comp, stop } = makeWith({ ...base, ban_effective: false, ban_missing: 'binding', policy_id: 7 })
    try {
      await comp.fetchAutobanStatus()
      assert.equal(comp.ineffectiveText.value, keys.ineffectiveBinding)
    } finally {
      stop()
    }
  })
})

// ============================================================================
// 2. 累犯列表：第 2 页后搜索只发一次请求；关闭清理未触发防抖
// ============================================================================

test('累犯列表非首页输入搜索词只发一次首页搜索请求', async () => {
  const { useRecidivismList } = loadTsModule(
    path.join(WEB_ROOT, 'src/composables/useRecidivismList.ts'),
    {},
    new Map(),
  )
  const calls: LooseMap[] = []
  const fetchPage = async (params: LooseMap) => {
    calls.push(params)
    return { records: [{ identity: params.ip || '198.51.100.1', offense_count: 2, last_ban_at: '2026-12-30', escalated_duration: '1h' }], total: 100 }
  }
  let list: Loose
  const appComp = {
    setup() {
      list = useRecidivismList(fetchPage)
      return {}
    },
    render: () => null,
  }
  const mounted = mountHeadless(appComp)
  try {
    await list!.open()
    await flushAsync()
    list!.page.value = 3
    await flushAsync()
    assert.equal(list!.page.value, 3)
    assert.equal(list!.total.value, 100)

    const before = calls.length
    list!.ipQuery.value = '45.33'
    await vue.nextTick()
    assert.equal(calls.length, before, '300ms 防抖窗口内不应立即发请求')
    await delay(360)
    await flushAsync()

    const newCalls = calls.slice(before)
    assert.equal(list!.page.value, 1, '搜索后页码重置为第 1 页')
    assert.deepEqual(newCalls, [
      { hidePermanent: true, ip: '45.33', page: 1, pageSize: 20 },
    ], '非首页搜索一个防抖周期只能发一次携最终 page=1 与 ip 的请求，不得与 watch 双发')
  } finally {
    mounted.app.unmount()
  }
})

test('累犯列表输入后 100ms 关闭弹框（invalidate）不再发延迟查询也不改数据状态', async () => {
  const { useRecidivismList } = loadTsModule(
    path.join(WEB_ROOT, 'src/composables/useRecidivismList.ts'),
    {},
    new Map(),
  )
  const calls: LooseMap[] = []
  const fetchPage = async (params: LooseMap) => {
    calls.push(params)
    return {
      records: [{ identity: '203.0.113.9', offense_count: 1, last_ban_at: '2026-12-30', escalated_duration: '1h' }],
      total: 60,
    }
  }
  let list: Loose
  const mounted = mountHeadless({
    setup() {
      list = useRecidivismList(fetchPage)
      return {}
    },
    render: () => null,
  })
  try {
    await list!.open()
    await flushAsync()
    const snapshotRecords = JSON.parse(JSON.stringify(list!.records.value))

    list!.ipQuery.value = '198.51'
    await vue.nextTick()
    await delay(100)
    assert.equal(calls.length, 1, '100ms 时防抖定时器尚未触发')

    list!.invalidate()
    const callsAtClose = calls.length
    const loadingAtClose = list!.loading.value
    await delay(350)
    await flushAsync()

    assert.equal(calls.length, callsAtClose, '弹框关闭后防抖定时器必须已取消，不得在后台再发查询请求')
    assert.equal(list!.loading.value, loadingAtClose, '关闭后 loading 不得被迟到的防抖请求改回 true')
    assert.deepEqual(list!.records.value, snapshotRecords, '关闭后列表数据不得被后台延迟查询改写')
  } finally {
    mounted.app.unmount()
  }
})

// ============================================================================
// 3. 通知中心：通道加载失败守卫拦截开关时回拨 v-model，正常确认路径对照
// ============================================================================

async function mountNotificationCenterHarness() {
  const posts: Array<{ url: string; body: Loose }> = []
  const toasts: Array<{ kind: string; msg: string }> = []
  const state = { confirmCalls: 0, confirmShouldReject: false }

  const request = {
    get: async (url: string) => {
      if (url.startsWith('/notification/channels')) return { data: { channels: [{ id: 1, type: 'webhook', name: 'ch1', enabled: true }] } }
      if (url.startsWith('/notification/rules')) return { data: { rules: [], channels: [] } }
      return { data: {} }
    },
    post: async (url: string, body: Loose) => { posts.push({ url, body }); return { code: 0, data: {} } },
    put: async () => ({ code: 0, data: {} }),
  }
  class FakeApiRequestError extends Error {}
  const mocks: LooseMap = {
    'element-plus': {
      ElMessageBox: {
        confirm: async () => {
          state.confirmCalls++
          if (state.confirmShouldReject) throw new Error('cancel')
          return 'confirm'
        },
      },
    },
    'vue-echarts': { __esModule: true, default: { render: () => null } },
    'echarts': {},
    '@/utils/echarts': {},
    '@/utils/chartBase': { axisChartBase: () => ({}), barSeries: () => ({}), chartPalette: ['#1'], horizontalAxisChartBase: () => ({}), lineSeries: () => ({}), pieChartBase: () => ({}), valueAxis: () => ({}) },
    '@/utils/chartTheme': { securityActionColors: { detected: '#1', blocked: '#2' } },
    '@/utils/mailTheme': { mailTheme: { line: '#000', canvas: '#fff', card: '#fff', title: '#000', accent: '#f00', footnote: '#999' } },
    '@/utils/api': { request, mfaAwareSuccess: () => {}, ApiRequestError: FakeApiRequestError },
    '@/stores/auth': { useAuthStore: () => ({ user: { id: 1, role: 'admin' } }) },
    '@/utils/hasOwn': { hasOwn: (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k) },
    '@/utils/notificationEventTitle': { notificationEventTitle: (_tm: Loose, ev: string, fb: string) => fb || ev },
    '@/utils/mdPreview': { mdToHtml: (s: string) => s, dailyMultiValueMd: (s: string) => s },
    '@/utils/eventDefaultTemplates': { defaultEventTpl: () => 'tpl' },
    '@/utils/channelStyle': { dailyBodyTplKey: (t: string) => 'tpl_' + t, effectiveDailyMode: () => 'modules', parseStyleConfig: () => ({}), planDailyChannelStyle: () => ({ changed: false }) },
    '@/utils/notificationOverview': { overviewDeliveryStats: () => ({ deliveries: 0, successRate: 1 }) },
    '@/utils/dailySamples': { renderDailySamples: (s: Loose) => s },
    '@/utils/notificationDrafts': { channelTemplateByteLimit: () => 2000, mergeChannelTemplateDrafts: () => ({}), ruleTemplateIsHtml: () => false, toggleDailyModules: (x: Loose) => x, utf8ByteLength: (s: string) => new TextEncoder().encode(s).length },
    '@/utils/channelType': { channelTypeLabel: () => 'type' },
    '@/utils/date': { formatDate: (d: string) => d || '' },
    '@/utils/feedback': {
      toast: {
        error: (m: unknown) => toasts.push({ kind: 'error', msg: String(m) }),
        warning: (m: unknown) => toasts.push({ kind: 'warning', msg: String(m) }),
        success: (m: unknown) => toasts.push({ kind: 'success', msg: String(m) }),
        info: (m: unknown) => toasts.push({ kind: 'info', msg: String(m) }),
      },
    },
  }

  const rawComp = loadSfcScriptSetup('src/views/notifications/NotificationCenter.vue', mocks)
  let captured: LooseMap = {}
  const origSetup = rawComp.setup
  const comp = {
    ...rawComp,
    render: () => null,
    setup(props: Loose, ctx: Loose) {
      const bindings = origSetup(props, ctx)
      captured = bindings
      return bindings
    },
  }
  const mounted = mountHeadless(comp)
  await flushAsync()

  captured.rules.value = [
    { id: 'grp-sec', trigger: 'event', title: 'security', enabled: true, events: ['e1'], channels: [], channel_ids: [1], body_template: '', event_min_levels: {} },
    { id: 'daily-grp', trigger: 'daily', title: 'daily', enabled: true, send_time: '09:00', events: [], channels: [], channel_ids: [1], body_template: '', items: [] },
  ]
  captured.channelsLoadError.value = true
  await vue.nextTick()

  return { app: mounted.app, captured, posts, toasts, state }
}

test('通知中心通道加载失败期间点击事件规则开关：不发写请求且开关回拨原值并提示错误', async () => {
  const h = await mountNotificationCenterHarness()
  try {
    const row = h.captured.rules.value.find((r: Loose) => r.id === 'grp-sec')
    assert.equal(row.enabled, true)
    // 模拟 Element Plus v-model 先行写入再触发 @change 的真实顺序
    row.enabled = false
    await h.captured.toggleRule(row)
    await flushAsync()

    assert.equal(h.posts.length, 0, '守卫拦截时不得发出保存 POST')
    assert.equal(h.state.confirmCalls, 0, '守卫拦截时不得弹确认框')
    assert.equal(h.toasts.some((t) => t.kind === 'error'), true, '守卫拦截必须给出错误提示')
    assert.equal(row.enabled, true, '守卫拦截返回后开关 enabled 必须回拨到原值 true，不得停留在未保存的假状态')
  } finally {
    h.app.unmount()
  }
})

test('通知中心通道加载失败期间点击日报开关：日报 enabled 回拨原值', async () => {
  const h = await mountNotificationCenterHarness()
  try {
    const daily = h.captured.dailyRule.value
    assert.ok(daily, 'dailyRule 应存在')
    assert.equal(daily.enabled, true)
    daily.enabled = false
    await h.captured.toggleRule(daily)
    await flushAsync()

    assert.equal(h.posts.length, 0)
    assert.equal(daily.enabled, true, '日报开关在通道加载失败守卫拦截后必须回拨到 true')
  } finally {
    h.app.unmount()
  }
})

test('对照：通道加载正常时通知开关确认取消与确认保存行为不变', async (t) => {
  await t.test('确认取消回拨原值', async () => {
    const h = await mountNotificationCenterHarness()
    try {
      h.captured.channelsLoadError.value = false
      h.state.confirmShouldReject = true
      const row = h.captured.rules.value.find((r: Loose) => r.id === 'grp-sec')
      row.enabled = false
      await h.captured.toggleRule(row)
      await flushAsync()
      assert.equal(h.state.confirmCalls, 1)
      assert.equal(h.posts.length, 0)
      assert.equal(row.enabled, true)
    } finally {
      h.app.unmount()
    }
  })

  await t.test('确认通过后发送 POST 且保持新开关状态', async () => {
    const h = await mountNotificationCenterHarness()
    try {
      h.captured.channelsLoadError.value = false
      const row = h.captured.rules.value.find((r: Loose) => r.id === 'grp-sec')
      row.enabled = false
      await h.captured.toggleRule(row)
      await flushAsync()
      assert.equal(h.posts.length, 1)
      assert.ok(h.posts[0].url.startsWith('/notification/rules/grp-sec'))
      assert.deepEqual(h.posts[0].body, { enabled: false })
    } finally {
      h.app.unmount()
    }
  })
})
