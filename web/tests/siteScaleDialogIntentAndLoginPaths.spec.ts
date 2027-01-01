// 场景站点规模显示、CC 站点规模确认时的本地意图保留、登录路径不静默丢弃的行为契约。
//
// 运行：cd web && node --test tests/siteScaleDialogIntentAndLoginPaths.spec.ts
//
// 被测组件均通过真实 SFC 编译 + 真实 Element Plus / i18n 挂载到 jsdom 渲染后驱动，
// 断言落在真实 DOM 文本、emit 载荷、toast 告警与父页本地 intent 状态上，不做源码正则钉。

import { test } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { pathToFileURL, fileURLToPath } from 'node:url'
import type { App, VNode } from 'vue'
import { JSDOM } from 'jsdom'

interface I18nLike {
  global: {
    locale: { value: string }
    t: (key: string, params?: Record<string, unknown>) => string
  }
}

interface ToastRecord {
  type: string
  args: unknown[]
}

interface ApiMockHandlers {
  getSecurityScenarios: () => Promise<unknown>
  applySecurityScenarios: () => Promise<Record<string, unknown>>
  resetSecurityScenario: () => Promise<Record<string, unknown>>
  previewScenarioScale: () => Promise<unknown[]>
  getTrafficAutotune: () => Promise<Record<string, unknown>>
  updateTrafficAutotuneMode: (mode: string) => Promise<Record<string, unknown>>
  applyTrafficAutotuneAction: () => Promise<Record<string, unknown>>
  requestGet: (url: string) => Promise<{ code: number; data: unknown[] }>
}

const globalBox = globalThis as unknown as {
  __specToastLog: ToastRecord[]
  __specApi: ApiMockHandlers
}
globalBox.__specToastLog = []

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = pathToFileURL(path.join(webDir, 'node_modules/vue/dist/vue.runtime.esm-bundler.js')).href
const requireFromWeb = createRequire(webPkgUrl)
const { parse, compileScript, compileTemplate } = requireFromWeb('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Record<string, any>; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: Record<string, unknown>) => { content: string; bindings: Record<string, unknown> }
  compileTemplate: (opts: Record<string, unknown>) => { code: string; errors?: unknown[] }
}

const emptyModuleUrl = 'data:text/javascript,' + encodeURIComponent('export default {}')
const STUB_BASENAMES: Record<string, true> = {
  'DialogHeader.vue': true,
  'FormNote.vue': true,
  'StatusTag.vue': true,
  'DialogSectionHeader.vue': true,
  'AccessibleLink.vue': true,
  'PageHeader.vue': true,
  'ScenarioSiteBindingDialog.vue': true,
  'ScenarioRulesDialog.vue': true,
  'ScenarioSiteConfigDialog.vue': true,
  'ScenarioApplyDialog.vue': true,
  'ScenarioRulePacksDialog.vue': true,
  'ScenarioCard.vue': true,
  'ScenarioIpListEditor.vue': true,
  'QueueLiveDialog.vue': true,
}

const VIRTUAL_SOURCES: Record<string, string> = {
  'virtual:spec-auth-store': `export function useAuthStore() { return { readOnlyReason: null, readOnlyMessage: '', user: { role: 'admin', id: 1 }, token: 'spec-token', currentPage: '' } }`,
  'virtual:spec-crs-index': `import { ref } from 'vue'
export function useCrsRuleIndex() { return { options: ref([]), ensureForDialog: async () => {} } }
export function issueCrsIndexSession() { return 'spec-session-1' }`,
  'virtual:spec-leave-guard': `export function isScenarioDirty() { return false }
export function registerScenarioDiscard(fn) { return () => {} }
export function setScenarioDirty(flag) {}`,
  'virtual:spec-feedback': `const push = (type, args) => { globalThis.__specToastLog.push({ type, args }) }
export const toast = new Proxy({}, { get: (_target, key) => (...args) => push(String(key), args) })
export default toast`,
  'virtual:spec-utils-api': `export const request = {
  get(url, cfg) { return globalThis.__specApi.requestGet(url, cfg) },
  post(url, body, cfg) { return globalThis.__specApi.requestGet(url, cfg) },
}
export default request`,
  'virtual:spec-api-scenarios': `const pick = (name) => {
  const api = globalThis.__specApi
  if (!api || typeof api[name] !== 'function') throw new Error('未安装的接口夹具: ' + name)
  return api[name]
}
export function getSecurityScenarios(...args) { return pick('getSecurityScenarios')(...args) }
export function applySecurityScenarios(...args) { return pick('applySecurityScenarios')(...args) }
export function resetSecurityScenario(...args) { return pick('resetSecurityScenario')(...args) }
export function previewScenarioScale(...args) { return pick('previewScenarioScale')(...args) }
export function getTrafficAutotune(...args) { return pick('getTrafficAutotune')(...args) }
export function updateTrafficAutotuneMode(...args) { return pick('updateTrafficAutotuneMode')(...args) }
export function applyTrafficAutotuneAction(...args) { return pick('applyTrafficAutotuneAction')(...args) }`,
}

const hasFile = (candidate: string): boolean => fs.existsSync(candidate) && fs.statSync(candidate).isFile()
const sfcCache: Record<string, string> = {}

registerHooks({
  load(url, context, nextLoad) {
    if (url.startsWith('virtual:')) {
      return { format: 'module', source: VIRTUAL_SOURCES[url], shortCircuit: true }
    }
    if (url.endsWith('.css') || url.includes('/style/css') || url.includes('/style/index')) {
      return { format: 'module', source: 'export default {}', shortCircuit: true }
    }
    if (url.endsWith('.vue')) {
      const filePath = fileURLToPath(url)
      const base = path.basename(filePath)
      if (base === 'PanelTlsSettings.vue') {
        return {
          format: 'module',
          source: `import { defineComponent } from 'vue'
export default defineComponent({ setup(_, { expose }) { expose({ saveIfDirty: async () => true, currentDesiredEnabled: () => false }); return () => null } })`,
          shortCircuit: true,
        }
      }
      if (STUB_BASENAMES[base]) {
        return {
          format: 'module',
          source: `import { defineComponent, h } from 'vue'
export default defineComponent({ inheritAttrs: false, setup(_, { slots, attrs }) { return () => h('div', { class: 'stub-child' }, [attrs.text || attrs.description || '', slots.default ? slots.default() : null]) } })`,
          shortCircuit: true,
        }
      }
      if (sfcCache[url] === undefined) {
        const raw = fs.readFileSync(filePath, 'utf8')
        const parsed = parse(raw, { filename: filePath })
        if (parsed.errors.length > 0) throw new Error(`SFC 解析失败 ${base}: ${JSON.stringify(parsed.errors)}`)
        const id = 'spec' + Math.abs([...filePath].reduce((acc, ch) => ((acc << 5) - acc + ch.charCodeAt(0)) | 0, 0)).toString(36)
        const script = compileScript(parsed.descriptor, {
          id,
          fs: { fileExists: hasFile, readFile: (file: string) => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : undefined) },
        })
        const scriptJs = stripTypeScriptTypes(script.content, { mode: 'strip' }).replace('export default', 'const __sfcComp =')
        const tpl = compileTemplate({
          source: (parsed.descriptor.template as { content: string }).content,
          filename: filePath,
          id,
          compilerOptions: { bindingMetadata: script.bindings },
        })
        if (tpl.errors && tpl.errors.length > 0) throw new Error(`模板编译失败 ${base}: ${JSON.stringify(tpl.errors)}`)
        const tplJs = stripTypeScriptTypes(tpl.code, { mode: 'strip' }).replace('export function render', 'function render')
        sfcCache[url] = scriptJs + '\n' + tplJs + '\n__sfcComp.render = render;\nexport default __sfcComp;\n'
      }
      return { format: 'module', source: sfcCache[url], shortCircuit: true }
    }
    return nextLoad(url, context)
  },
  resolve(specifier, context, nextResolve) {
    if (specifier === 'vue') {
      return { url: vueModuleUrl, shortCircuit: true }
    }
    if (specifier.endsWith('.css') || specifier.includes('/style/css') || specifier.includes('/style/index')) {
      return { url: emptyModuleUrl, shortCircuit: true }
    }
    if (specifier === '@/stores/auth' || specifier === '@/stores/auth.ts') {
      return { url: 'virtual:spec-auth-store', shortCircuit: true }
    }
    if (specifier.startsWith('@/composables/useCrsRuleIndex')) {
      return { url: 'virtual:spec-crs-index', shortCircuit: true }
    }
    if (specifier === '@/composables/useScenarioLeaveGuard') {
      return { url: 'virtual:spec-leave-guard', shortCircuit: true }
    }
    if (specifier === '@/utils/feedback') {
      return { url: 'virtual:spec-feedback', shortCircuit: true }
    }
    if (specifier === '@/utils/api') {
      return { url: 'virtual:spec-utils-api', shortCircuit: true }
    }
    if (specifier === '@/api/securityScenarios') {
      return { url: 'virtual:spec-api-scenarios', shortCircuit: true }
    }
    if (specifier.startsWith('@/')) {
      const target = specifier.slice(2)
      for (const candidate of [path.join(srcDir, target), `${path.join(srcDir, target)}.ts`, `${path.join(srcDir, target)}.vue`, path.join(srcDir, target, 'index.ts')]) {
        if (hasFile(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
      }
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL?.startsWith('file://')) {
      const base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier)
      for (const candidate of [base, `${base}.ts`, `${base}.vue`, path.join(base, 'index.ts')]) {
        if (hasFile(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
      }
    }
    if (context.parentURL?.startsWith('virtual:')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    if (!specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.includes(':')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    return nextResolve(specifier, context)
  },
})

// —— jsdom 宿主（必须早于 element-plus / SFC 动态加载）——
const dom = new JSDOM('<!doctype html><html><body></body></html>', {
  url: 'https://localhost/',
  pretendToBeVisual: true,
})
const win = dom.window as unknown as Record<string, any>
for (const key of [
  'window', 'document', 'navigator', 'HTMLElement', 'HTMLInputElement', 'HTMLTextAreaElement', 'HTMLSelectElement',
  'SVGElement', 'Element', 'Node', 'Event', 'MouseEvent', 'KeyboardEvent', 'CustomEvent', 'FocusEvent', 'PointerEvent',
  'MutationObserver', 'getComputedStyle', 'localStorage', 'sessionStorage', 'DOMParser', 'DocumentFragment', 'Text', 'Comment',
  'location', 'history',
]) {
  if (win[key]) Object.defineProperty(globalThis, key, { value: win[key], writable: true, configurable: true })
}
globalThis.requestAnimationFrame = (cb: FrameRequestCallback): number => setTimeout(() => cb(performance.now()), 0) as unknown as number
globalThis.cancelAnimationFrame = (id: number): void => clearTimeout(id)
win.requestAnimationFrame = globalThis.requestAnimationFrame
win.cancelAnimationFrame = globalThis.cancelAnimationFrame
globalThis.ResizeObserver = class { observe(): void {} unobserve(): void {} disconnect(): void {} } as unknown as typeof ResizeObserver
win.ResizeObserver = globalThis.ResizeObserver
globalThis.IntersectionObserver = class { observe(): void {} unobserve(): void {} disconnect(): void {} } as unknown as typeof IntersectionObserver
win.matchMedia = () => ({ matches: false, media: '', addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {}, onchange: null, dispatchEvent: () => false })
globalThis.matchMedia = win.matchMedia as unknown as typeof matchMedia
win.HTMLElement.prototype.scrollIntoView = function (): void {}
win.Element.prototype.scrollIntoView = function (): void {}
if (!win.CSS) win.CSS = { supports: () => false, escape: (s: string) => s }
globalThis.CSS = win.CSS
win.localStorage.setItem('token', 'spec-token')

const autotuneFixture = (mode: string): Record<string, unknown> => ({
  licensed: true, mode, stored_mode: mode, license_fallback: false, last_eval_at: '', stats_available: false,
  summary: { personal: 0, business: 1, heavy: 0, pending: 0 }, sites: [], history: [],
  timeline: { points: [], current_rps_limit: 40, suggested_rps_limit: 40 },
})
const scaleRowsFixture = [{ window: 10, min_requests: 20, rps_limit: 40, base_rps_limit: 40, queue_wait_sec: 0, ratio_4xx: 80, count_4xx: 30, ua_threshold: 8, session_anomaly: true }]

globalBox.__specApi = {
  getSecurityScenarios: async () => { throw new Error('未安装 getSecurityScenarios 夹具') },
  applySecurityScenarios: async () => ({ dry_run: false, applied: true, reloaded: true, actions: [], notices: [] }),
  resetSecurityScenario: async () => ({ dry_run: false, applied: true, reloaded: true, actions: [], notices: [] }),
  previewScenarioScale: async () => scaleRowsFixture,
  getTrafficAutotune: async () => autotuneFixture('off'),
  updateTrafficAutotuneMode: async (mode: string) => autotuneFixture(mode),
  applyTrafficAutotuneAction: async () => autotuneFixture('off'),
  requestGet: async () => ({ code: 0, data: [] }),
}

// 模块加载边界说明：element-plus / i18n / SFC 在求值时会立即访问 DOM 或依赖上面的
// registerHooks（@/ 别名、.vue 内存编译、桩模块），静态 import 会被提升到宿主与钩子安装
// 之前执行，故这里必须在 jsdom 与钩子就绪后动态 import（测试模块加载边界的例外）。
const { createApp, h, nextTick, provide, inject } = await import('vue')
const { default: ElementPlus } = (await import('element-plus')) as { default: Record<string, unknown> }
const i18nMod = (await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)) as unknown as { i18n: I18nLike }
const i18n = i18nMod.i18n
i18n.global.locale.value = 'zh-CN'

const ScenarioSitesTable = ((await import(pathToFileURL(path.join(srcDir, 'views/security/scenarios/ScenarioSitesTable.vue')).href)) as { default: unknown }).default
const ScenarioSettingsDialog = ((await import(pathToFileURL(path.join(srcDir, 'views/security/scenarios/ScenarioSettingsDialog.vue')).href)) as { default: unknown }).default
const SecurityScenarios = ((await import(pathToFileURL(path.join(srcDir, 'views/security/SecurityScenarios.vue')).href)) as { default: unknown }).default
const vocab = (await import(pathToFileURL(path.join(srcDir, 'views/security/scenarios/scenarioVocabulary.ts')).href)) as unknown as {
  scenarioScaleLabel: (scale: string) => string
}

const sleep = async (ms: number): Promise<void> => { await new Promise((r) => setTimeout(r, ms)) }
const clone = <T,>(value: T): T => (value === undefined ? value : JSON.parse(JSON.stringify(value)) as T)

const ElTableStub = {
  props: ['data'],
  setup(props: { data?: Array<Record<string, unknown>> }, { slots }: { slots: Record<string, any> }) {
    provide('specTableRows', () => props.data || [])
    return () => h('div', { class: 'spec-table' }, slots.default ? slots.default() : [])
  },
}
const ElTableColStub = {
  setup(_: unknown, { slots }: { slots: Record<string, any> }) {
    const rowsFn = inject('specTableRows') as () => Array<Record<string, unknown>>
    return () => h('div', { class: 'spec-col' }, rowsFn().map((row, index) => h('div', { class: 'spec-cell', key: index }, slots.default ? slots.default({ row, $index: index }) : [])))
  },
}

interface Mounted {
  app: App<Element>
  host: HTMLElement
}

const mountWithPlugins = (comp: unknown, props?: Record<string, unknown>): Mounted => {
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp(comp as never, props)
  app.use(ElementPlus as never)
  app.use(i18n as never)
  const ctx = (app as unknown as { _context: { components: Record<string, unknown> } })._context
  ctx.components.ElTable = ElTableStub
  ctx.components.ElTableColumn = ElTableColStub
  app.mount(host)
  return { app, host }
}

const cleanupMount = (m: Mounted): void => {
  m.app.unmount()
  m.host.remove()
  document.querySelectorAll('.el-overlay, .el-message, .el-select__popper').forEach((el) => el.remove())
}

const findSetupByType = (rootVnode: unknown, compType: unknown): Record<string, any> | null => {
  let found: Record<string, any> | null = null
  const seen = new Set<object>()
  const walk = (node: unknown): void => {
    if (!node || typeof node !== 'object' || seen.has(node) || found) return
    seen.add(node)
    const vnode = node as VNode & { children?: unknown[]; dynamicChildren?: unknown[]; component?: { type?: unknown; subTree?: unknown; setupState?: Record<string, any> } }
    if (vnode.component) {
      if (!found && vnode.component.type === compType) {
        found = vnode.component.setupState ?? null
        return
      }
      walk(vnode.component.subTree)
    }
    if (Array.isArray(vnode.children)) vnode.children.forEach(walk)
    if (Array.isArray(vnode.dynamicChildren)) vnode.dynamicChildren.forEach(walk)
  }
  walk(rootVnode)
  return found
}

const rootSetup = (app: App<Element>): Record<string, any> =>
  (app as unknown as { _instance: { setupState: Record<string, any> } })._instance.setupState

// —— 夹具目录 ——
const CATALOG = [
  {
    key: 'webAttack', name: 'Web 攻击防护', tab: 'protect', has_card: true, has_strength: true, has_mode: true, has_trigger_action: false,
    settings: ['block_response_mode'], level_param_keys: ['anomaly_threshold'], default_params: { block_response_mode: 'auto' }, scale_effective: [],
  },
  {
    key: 'cc', name: 'CC 与异常防护', tab: 'traffic', has_card: true, has_strength: true, has_mode: false, has_trigger_action: true,
    settings: ['trigger_action', 'human_verify_type', 'scale_mode', 'cc_window_sec', 'cc_4xx_ratio', 'cc_min_requests', 'cc_ua_threshold', 'cc_session_anomaly', 'cc_4xx_count', 'exempt_paths', 'block_response_mode', 'block_page'],
    level_param_keys: ['cc_multiplier', 'cc_window_sec', 'cc_4xx_ratio', 'cc_min_requests', 'cc_ua_threshold', 'cc_4xx_count', 'cc_session_anomaly'],
    default_params: { trigger_action: 'challenge', human_verify_type: 'slider', cc_window_sec: 10, cc_4xx_ratio: 80, cc_min_requests: 20, cc_ua_threshold: 8, cc_session_anomaly: true, cc_4xx_count: 30, cc_multiplier: 1, block_page: 0, block_response_mode: 'auto', exempt_paths: [], scale_mode: 'manual' },
    scale_effective: scaleRowsFixture,
  },
  {
    key: 'loginProtect', name: '登录防爆破', tab: 'protect', has_card: true, has_strength: false, has_mode: false, has_trigger_action: false,
    settings: ['login_paths', 'block_response_mode', 'block_page'], level_param_keys: [],
    default_params: { login_paths: ['/login'], block_page: 0, block_response_mode: 'auto' }, scale_effective: [],
  },
]
const CC_LEVEL_DEFAULTS = {
  standard: { cc_multiplier: 1, cc_window_sec: 10, cc_4xx_ratio: 80, cc_min_requests: 20, cc_ua_threshold: 8, cc_4xx_count: 30, cc_session_anomaly: true },
}
const HEADERS_EFFECTIVE = { hsts_enabled: false, hsts_max_age: 0, csp_mode: '', csp_template: '', frame_ancestors: '' }

const makeSite = (overrides: Record<string, unknown>): Record<string, unknown> => ({
  caddy_id: 'site-alpha', name: '站点甲', domain: 'alpha.test', protocol: 'http',
  scale: 'personal', estimated_scale: 'personal', scale_source: 'auto',
  protected_count: 2, unsupported: [], requests_7d: 1200, requests_per_second: 1.5,
  stats_available: true, enabled: true, ...overrides,
})

const renderScaleCell = async (site: Record<string, unknown>, siteIntents: Record<string, Record<string, unknown>>): Promise<{ main: string; sub: string }> => {
  const m = mountWithPlugins(ScenarioSitesTable, {
    sites: [site], excludedKeys: [], siteIntents, canWrite: true, autotuneAllowed: true,
  })
  try {
    await nextTick()
    await sleep(40)
    await nextTick()
    const cells = m.host.querySelectorAll('.site-scale-cell')
    assert.equal(cells.length, 1, '应真实渲染出 1 个规模单元格')
    const main = cells[0].querySelector('.site-scale-name')?.textContent?.trim() ?? ''
    const sub = cells[0].querySelector('.site-scale-est-hint')?.textContent?.trim() ?? ''
    return { main, sub }
  } finally {
    cleanupMount(m)
  }
}

// —— 规模列主行与预估副行（LB045 规模显示错配）——

test('Given手动规模heavy且预估personalWhen渲染规模列Then主行显示生效大型且预估副行不拿手动档冒充', async () => {
  const cell = await renderScaleCell(
    makeSite({ scale: 'heavy', estimated_scale: 'personal', scale_source: 'manual' }),
    { 'site-alpha': { scale: 'heavy' } },
  )
  const expectedMain = vocab.scenarioScaleLabel('heavy')
  const expectedEstHint = i18n.global.t('app.security.scenarios.sites.autoCurrentHint', { scale: vocab.scenarioScaleLabel('personal') })
  assert.equal(cell.main, expectedMain, `主行应显示实际生效档（${expectedMain}）而非预估档，实际=${cell.main}，副行=${cell.sub}`)
  assert.ok(
    cell.sub === '' || cell.sub === expectedEstHint,
    `预估副行若显示必须标注真实预估档（${expectedEstHint}），不得把手动指定档标成「预估：」，实际副行=${cell.sub}`,
  )
})

test('Given无本地手动覆盖且生效business预估personalWhen渲染规模列Then主行显示中型生效档', async () => {
  const cell = await renderScaleCell(
    makeSite({ scale: 'business', estimated_scale: 'personal', scale_source: 'manual' }),
    {},
  )
  const expectedMain = vocab.scenarioScaleLabel('business')
  assert.equal(cell.main, expectedMain, `无本地覆盖时主行须用后端生效 scale（${expectedMain}），实际=${cell.main}，副行=${cell.sub}`)
})

test('Given本地未应用手动heavy意图且快照personalWhen渲染规模列Then主行立即显示本地意图大型', async () => {
  const cell = await renderScaleCell(
    makeSite({ scale: 'personal', estimated_scale: 'personal', scale_source: 'auto' }),
    { 'site-alpha': { scale: 'heavy' } },
  )
  const expectedMain = vocab.scenarioScaleLabel('heavy')
  assert.equal(cell.main, expectedMain, `本地手动意图优先于快照，主行应为${expectedMain}，实际=${cell.main}`)
})

test('Given自动预估生效与预估一致When渲染规模列Then主行精确显示该档位', async () => {
  const cell = await renderScaleCell(
    makeSite({ scale: 'personal', estimated_scale: 'personal', scale_source: 'auto' }),
    {},
  )
  assert.equal(cell.main, vocab.scenarioScaleLabel('personal'))
})

// —— 登录路径输入不静默丢弃（登录防爆破路径过滤）——

interface LoginSaveResult {
  saves: Array<Record<string, unknown>>
  warnings: number
  closed: boolean
}

const confirmLoginPaths = async (t: TestContext, inputPaths: string[]): Promise<LoginSaveResult> => {
  globalBox.__specToastLog = []
  const saves: Array<Record<string, unknown>> = []
  const visUpdates: boolean[] = []
  const params = { login_paths: ['/login'], block_page: 0, block_response_mode: 'auto' }
  const m = mountWithPlugins(ScenarioSettingsDialog, {
    visible: true,
    entry: clone(CATALOG[2]),
    params: clone(params),
    level: 'standard',
    levels: [{ level: 'standard', waf_anomaly_threshold: 5 }],
    scales: [{ key: 'personal' }, { key: 'business' }, { key: 'heavy' }],
    scaleEffective: [],
    mode: 'blocking',
    headersEffective: clone(HEADERS_EFFECTIVE),
    threatLists: [],
    currentParams: clone(params),
    sceneEnabled: true,
    autotuneAllowed: true,
    nodeCount: 1,
    levelDefaults: {},
    onSave: (p: Record<string, unknown>) => saves.push(clone(p)),
    'onUpdate:visible': (v: boolean) => visUpdates.push(v),
  })
  t.after(() => cleanupMount(m))
  await sleep(60)

  const setup = rootSetup(m.app)
  assert.ok(setup && setup.draft && typeof setup.confirmSettings === 'function', '应取得弹框 setup 绑定与 confirmSettings')
  const toastWarnBefore = globalBox.__specToastLog.filter((x) => x.type === 'warning').length
  const domWarnBefore = document.querySelectorAll('.el-message--warning').length

  ;(setup.draft as Record<string, unknown>).login_paths = [...inputPaths]
  await nextTick()
  await (setup.confirmSettings as () => Promise<void>)()
  await sleep(60)

  const toastWarnAfter = globalBox.__specToastLog.filter((x) => x.type === 'warning').length
  const domWarnAfter = document.querySelectorAll('.el-message--warning').length
  return {
    saves,
    warnings: (toastWarnAfter - toastWarnBefore) + (domWarnAfter - domWarnBefore),
    closed: visUpdates.includes(false),
  }
}

test('Given仅输入无前导斜杠登录路径admin-loginWhen点确定Then不静默丢成空列表', async (t) => {
  const r = await confirmLoginPaths(t, ['admin-login'])
  const normalizedKept = r.saves.length === 1
    && Array.isArray(r.saves[0].login_paths)
    && (r.saves[0].login_paths as string[]).includes('/admin-login')
  const warnedAndBlocked = r.saves.length === 0 && r.warnings > 0
  assert.ok(
    normalizedKept || warnedAndBlocked,
    `输入 admin-login 不得被静默删成空列表（会回落默认 /login）：应规范化为 /admin-login 保留或明确告警并中止保存；实际=${JSON.stringify(r)}`,
  )
})

test('Given混合输入合法与无前导斜杠登录路径When点确定Then不静默删改已输入标签', async (t) => {
  const r = await confirmLoginPaths(t, ['/custom-login', 'admin-login'])
  const allKept = r.saves.length === 1
    && JSON.stringify(r.saves[0].login_paths) === JSON.stringify(['/custom-login', '/admin-login'])
  const warnedAndBlocked = r.saves.length === 0 && r.warnings > 0
  assert.ok(
    allKept || warnedAndBlocked,
    `混输时不得静默滤掉 admin-login 只存部分标签：应完整保留（含补前导斜杠）或明确告警并中止；实际=${JSON.stringify(r)}`,
  )
})

test('Given输入合法带斜杠登录路径When点确定Then原样保存无告警且关闭弹框', async (t) => {
  const r = await confirmLoginPaths(t, ['/custom-login', '/login'])
  assert.equal(r.saves.length, 1)
  assert.deepEqual(r.saves[0].login_paths, ['/custom-login', '/login'])
  assert.equal(r.warnings, 0)
  assert.equal(r.closed, true)
})

// —— CC 站点规模切换：只改本地意图，不冲掉同页其它未应用改动（智能预估切换覆盖链）——

const CC_PARAMS = {
  ...clone(CATALOG[1].default_params),
  scale_mode: 'manual',
}

const runCcScaleSwitch = async (
  t: TestContext,
  opts: { initialScaleMode: 'manual' | 'smart'; initialAutoMode: 'off' | 'auto'; targetScaleMode: 'manual' | 'smart' },
): Promise<{ intent: Record<string, any>; changeCount: number; updateCalls: string[] }> => {
  globalBox.__specToastLog = []
  const server = {
    scaleMode: opts.initialScaleMode,
    autoMode: opts.initialAutoMode,
    updateCalls: [] as string[],
  }
  const buildServerIntent = (): Record<string, any> => {
    const ccParams: Record<string, unknown> = { ...clone(CC_PARAMS), scale_mode: server.scaleMode }
    if (server.autoMode !== 'off') ccParams.traffic_autotune_mode = server.autoMode
    return {
      strength: 'standard', strength_overrides: {}, mode: 'blocking', mode_overrides: {}, level_overrides: {},
      scope: { all: true, excluded: [] }, enabled: { cc: true, webAttack: true }, customize_allowed: {},
      params: { cc: ccParams, webAttack: {} }, sites: {},
    }
  }
  let serverIntent = buildServerIntent()
  const buildView = (): Record<string, any> => ({
    intent: clone(serverIntent),
    catalog: clone(CATALOG),
    scenarios: [
      { key: 'cc', enabled: true, scale_effective: scaleRowsFixture, threat_lists: [], current_params: {}, site_count: 0 },
      { key: 'webAttack', enabled: true, scale_effective: [], threat_lists: [], current_params: {}, site_count: 0 },
    ],
    strength_levels: [{ level: 'standard', waf_anomaly_threshold: 5 }],
    level_defaults_by_level: { cc: CC_LEVEL_DEFAULTS },
    scales: [{ key: 'personal' }, { key: 'business' }, { key: 'heavy' }],
    sites: [],
    autotune_allowed: true,
    node_count: 1,
    hsts_max_age_options: [],
  })

  globalBox.__specApi = {
    getSecurityScenarios: async () => {
      // 真实 HTTP GET 在网络 I/O 宏任务后才返回（晚于本地微任务 emit 写回）
      await sleep(30)
      return buildView()
    },
    applySecurityScenarios: async () => ({ dry_run: false, applied: true, reloaded: true, actions: [], notices: [] }),
    resetSecurityScenario: async () => ({ dry_run: false, applied: true, reloaded: true, actions: [], notices: [] }),
    previewScenarioScale: async () => scaleRowsFixture,
    getTrafficAutotune: async () => autotuneFixture(server.autoMode),
    updateTrafficAutotuneMode: async (mode: string) => {
      server.updateCalls.push(mode)
      await sleep(5)
      server.autoMode = mode === 'auto' ? 'auto' : 'off'
      serverIntent = buildServerIntent()
      return autotuneFixture(server.autoMode)
    },
    applyTrafficAutotuneAction: async () => autotuneFixture(server.autoMode),
    requestGet: async () => ({ code: 0, data: [] }),
  }

  const m = mountWithPlugins(SecurityScenarios)
  const vueErrors: string[] = []
  m.app.config.errorHandler = (err: unknown) => { vueErrors.push(String((err as Error)?.stack || err)) }
  t.after(() => cleanupMount(m))

  const page = rootSetup(m.app)
  for (let i = 0; i < 100 && !page.baseline; i++) await sleep(20)
  await sleep(50)
  assert.ok(page.baseline, '页面初始意图基线应加载完成')

  // 打开 CC 弹框前先制造另一场景未应用的本地开关改动（webAttack: true -> false）
  page.setEnabled('webAttack', false)
  await nextTick()
  assert.equal(page.intent.enabled.webAttack, false, '前置：本地 webAttack 改动已生效于本地意图')
  assert.ok(Number(page.changeCount) > 0, '前置：存在未应用本地变更')

  page.openSettings(clone(CATALOG[1]))
  await sleep(90)
  const inst = (m.app as unknown as { _instance: { vnode: unknown } })._instance
  const dialogSetup = findSetupByType(inst.vnode, ScenarioSettingsDialog)
  assert.ok(dialogSetup, '应挂载真实的 CC 设置子弹框')
  assert.equal(dialogSetup.scaleModeDraft, opts.initialScaleMode, '前置：弹框初始规模方式与意图一致')

  // 切换站点规模单选模型并点确定（confirmSettings 为确定按钮真实绑定函数）
  dialogSetup.scaleModeDraft = opts.targetScaleMode
  await nextTick()
  await (dialogSetup.confirmSettings as () => Promise<void>)()
  await sleep(200)

  assert.deepEqual(vueErrors, [], `挂载期间不得有未捕获 Vue 错误: ${vueErrors.join('\n')}`)
  return {
    intent: clone(page.intent),
    changeCount: Number(page.changeCount),
    updateCalls: server.updateCalls,
  }
}

test('Given页面已有webAttack未应用开关改动When CC站点规模从manual切到smart并确定Then其它本地改动与本次scale_mode都保留', async (t) => {
  const r = await runCcScaleSwitch(t, { initialScaleMode: 'manual', initialAutoMode: 'off', targetScaleMode: 'smart' })
  const webAttack = r.intent.enabled.webAttack
  const scaleMode = r.intent.params.cc?.scale_mode
  assert.ok(
    webAttack === false && scaleMode === 'smart' && r.changeCount > 0,
    `确认站点规模切换后，页面先前未应用的 webAttack=false 与本次确认的 scale_mode=smart 都必须保留在本地意图中（DS-SN-3 待应用不被后台重读整体覆盖），实际=${JSON.stringify({ webAttack, scaleMode, changeCount: r.changeCount, updateCalls: r.updateCalls })}`,
  )
})

test('Given页面已有webAttack未应用开关改动When CC站点规模从smart切到manual并确定Then其它本地改动与本次scale_mode都保留', async (t) => {
  const r = await runCcScaleSwitch(t, { initialScaleMode: 'smart', initialAutoMode: 'auto', targetScaleMode: 'manual' })
  const webAttack = r.intent.enabled.webAttack
  const scaleMode = r.intent.params.cc?.scale_mode
  assert.ok(
    webAttack === false && scaleMode === 'manual' && r.changeCount > 0,
    `从智能切回手动时，先前未应用的 webAttack=false 与本次确认的 scale_mode=manual 都必须保留，实际=${JSON.stringify({ webAttack, scaleMode, changeCount: r.changeCount, updateCalls: r.updateCalls })}`,
  )
})

test('Given页面已有webAttack未应用改动When CC弹框不改变规模方式直接确定Then保留其它改动且不旁路改自动开关', async (t) => {
  const r = await runCcScaleSwitch(t, { initialScaleMode: 'manual', initialAutoMode: 'off', targetScaleMode: 'manual' })
  assert.equal(r.intent.enabled.webAttack, false)
  assert.equal(r.intent.params.cc?.scale_mode, 'manual')
  assert.ok(r.changeCount > 0)
  assert.deepEqual(r.updateCalls, [], '规模方式未变时不应调用即时自动开关接口')
})
