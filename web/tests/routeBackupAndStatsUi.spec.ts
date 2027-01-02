import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { JSDOM } from 'jsdom'
import type { App } from 'vue'
import type * as VueNS from 'vue'

import type { McpStats } from '../src/types/notifications.ts'
import type { PathRule } from '../src/types/rules.ts'

// 真实 SFC 行为测试：经 @vue/compiler-sfc 编译并挂载 AccessStatsCards.vue /
// PathRulesEditor.vue / CloudBackupPanel.vue 到 jsdom，断言 DOM 渲染与点击交互结果。
// 不依赖纯源码正则断言。

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href

const MESSAGES: Record<string, string> = {
  'app.settings.cloudBackup.resetKeyBtn': '重置备份恢复密钥',
  'app.settings.cloudBackup.resetKeyConfirm': '确认重置备份恢复密钥？',
  'app.settings.cloudBackup.recoveryKeyFetchFailed': '恢复密钥读取未成功，可稍后重试或查看密钥重置选项。',
  'app.settings.cloudBackup.resetPendingRetainedNote': '轮换结果未确认，本机已安全暂存新恢复密钥。请立即取回并离线保存，或稍后重试。',
  'app.settings.cloudBackup.resetRetryFetchBtn': '立即取回恢复密钥',
  'common.app.rules.paths.customUpstreamStaticPoolHint': '自定义路径上游按静态地址转发，不随主规则动态上游解析',
}

interface SpecGlobalBindings {
  __specMessages: Record<string, string>
  __specT: (key: string, params?: Record<string, unknown>) => string
  __SpecApiRequestError: unknown
  __uiConfirm: (...args: unknown[]) => Promise<unknown>
  __uiAlert: (...args: unknown[]) => Promise<unknown>
  __apiCall: (method: string, url: string, body?: unknown, opts?: unknown) => Promise<unknown>
}
const specGlobal = globalThis as unknown as SpecGlobalBindings
specGlobal.__specMessages = MESSAGES
specGlobal.__specT = (key: string): string => MESSAGES[key] ?? key

class TestApiRequestError extends Error {
  readonly status?: number
  readonly data?: unknown
  readonly messageKey?: string
  constructor(message: string, status?: number, data?: unknown) {
    super(message)
    this.name = 'ApiRequestError'
    this.status = status
    this.data = data
    this.messageKey = data !== null && typeof data === 'object' && 'message_key' in data && typeof data.message_key === 'string' ? data.message_key : undefined
  }
}
specGlobal.__SpecApiRequestError = TestApiRequestError

const VIRTUAL_SOURCES: Record<string, string> = {
  'virtual:spec-i18n': `
import { ref } from 'vue'
export function useI18n() {
  return {
    t: (k, params) => {
      const base = globalThis.__specMessages[k] || k
      if (!params) return base
      return base.replace(/\\{(\\w+)\\}/g, (_, key) => String(params[key] ?? ''))
    },
    te: (k) => Object.prototype.hasOwnProperty.call(globalThis.__specMessages, k),
    locale: ref('zh-CN'),
    tm: () => ({}),
  }
}`,
  'virtual:spec-tsafe': `export const tSafe = (key, params) => globalThis.__specT(key, params)`,
  'virtual:spec-element-plus': `
export const ElMessageBox = {
  confirm: (...args) => globalThis.__uiConfirm(...args),
  alert: (...args) => globalThis.__uiAlert(...args),
}
`,
  'virtual:spec-icons': `
import { defineComponent, h } from 'vue'
const Icon = defineComponent({ setup() { return () => h('span', { class: 'icon-stub' }) } })
export { Icon as ArrowDown, Icon as ArrowUp, Icon as Delete, Icon as Plus, Icon as CircleCheck, Icon as Connection, Icon as DataAnalysis, Icon as Histogram, Icon as Key, Icon as List, Icon as Monitor, Icon as Pointer, Icon as TrendCharts, Icon as Warning, Icon as Download }
`,
  'virtual:spec-vchart': `
import { defineComponent, h } from 'vue'
export default defineComponent({
  props: ['option'],
  setup(props) { return () => h('div', { class: 'stub-vchart', 'data-option': JSON.stringify(props.option) }) },
})
`,
  'virtual:spec-echarts': `export default {}`,
  'virtual:spec-chart-base': `
export const chartColors = { blue: '#2563eb', purple: '#7c3aed' }
export const lineSeries = (name, color, data, opts) => ({ name, type: 'line', color, data, ...(opts || {}) })
export const axisChartBase = (legend, x, series, extra) => ({ legend: { data: legend }, xAxis: { type: 'category', data: x }, series, ...(extra || {}) })
`,
  'virtual:spec-utils-api': `
export const ApiRequestError = globalThis.__SpecApiRequestError
export const mfaAwareSuccess = () => {}
export const request = {
  get: (...args) => globalThis.__apiCall('get', ...args),
  post: (...args) => globalThis.__apiCall('post', ...args),
  put: (...args) => globalThis.__apiCall('put', ...args),
}
`,
  'virtual:spec-feedback': `
export const toast = { warning: () => {}, info: () => {}, success: () => {}, error: () => {} }
`,
  'virtual:spec-stored-message': `export const storedMessageText = (row) => (row && (row.message || row.message_key)) || ''`,
  'virtual:spec-date': `export const formatDate = (s) => s || ''`,
}

const VIRTUAL_ALIASES: Record<string, string> = {
  'element-plus': 'virtual:spec-element-plus',
  '@element-plus/icons-vue': 'virtual:spec-icons',
  'vue-echarts': 'virtual:spec-vchart',
  '@/utils/echarts': 'virtual:spec-echarts',
  '@/utils/chartBase': 'virtual:spec-chart-base',
  '@/utils/api': 'virtual:spec-utils-api',
  '@/utils/feedback': 'virtual:spec-feedback',
  '@/utils/storedMessage': 'virtual:spec-stored-message',
  '@/utils/date': 'virtual:spec-date',
  'vue-i18n': 'virtual:spec-i18n',
}

const SFC_SPECIAL_STUBS: Record<string, string> = {
  'EmptyState.vue': `import { defineComponent, h } from 'vue'; export default defineComponent({ props: ['description'], setup(p) { return () => h('div', { class: 'stub-empty-state' }, p.description) } })`,
  'FormNote.vue': `import { defineComponent, h } from 'vue'; export default defineComponent({ props: ['text'], setup(p) { return () => h('div', { class: 'stub-form-note' }, p.text) } })`,
  'StatCard.vue': `import { defineComponent, h } from 'vue'; export default defineComponent({ props: ['value'], setup(p) { return () => h('div', { class: 'stub-stat-card' }, String(p.value)) } })`,
  'StatusTag.vue': `import { defineComponent, h } from 'vue'; export default defineComponent({ setup(_, { slots }) { return () => h('span', { class: 'stub-status-tag' }, slots.default ? slots.default() : null) } })`,
}

const SFC_GENERIC_STUBS: Record<string, true> = {
  'SectionCard.vue': true,
  'DialogSectionHeader.vue': true,
  'DialogHeader.vue': true,
  'FieldHelpIcon.vue': true,
  'InlineErrorState.vue': true,
  'BackupHistoryTable.vue': true,
  'BackupPlanForm.vue': true,
  'CloudRestoreDialog.vue': true,
}

const hasFile = (candidate: string): boolean => fs.existsSync(candidate) && fs.statSync(candidate).isFile()
const sfcCache: Record<string, string> = {}
const bootstrapRequire = createRequire(webPkgUrl)
const vueCjsPath = bootstrapRequire.resolve('vue')
const vueCjsUrl = pathToFileURL(vueCjsPath).href
interface SfcDescriptorParts {
  template?: { content: string }
}
const { parse, compileScript, compileTemplate } = createRequire(webPkgUrl)('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: SfcDescriptorParts; errors: unknown[] }
  compileScript: (descriptor: SfcDescriptorParts, opts: Record<string, unknown>) => { content: string; bindings: Record<string, unknown> }
  compileTemplate: (opts: Record<string, unknown>) => { code: string; errors?: unknown[] }
}

registerHooks({
  load(url, _context, nextLoad) {
    if (url.startsWith('virtual:')) {
      const source = VIRTUAL_SOURCES[url] ?? 'export default {}'
      return { format: 'module', source, shortCircuit: true }
    }
    if (url.endsWith('.css') || url.includes('/style/css') || url.includes('/style/index')) {
      return { format: 'module', source: 'export default {}', shortCircuit: true }
    }
    if (url.endsWith('.vue')) {
      const filePath = fileURLToPath(url)
      const base = path.basename(filePath)
      if (SFC_SPECIAL_STUBS[base]) {
        return { format: 'module', source: SFC_SPECIAL_STUBS[base], shortCircuit: true }
      }
      if (SFC_GENERIC_STUBS[base]) {
        return {
          format: 'module',
          source: `import { defineComponent, h } from 'vue'; export default defineComponent({ setup(_, { slots }) { return () => h('div', slots.default ? slots.default() : null) } })`,
          shortCircuit: true,
        }
      }
      if (sfcCache[url] === undefined) {
        const raw = fs.readFileSync(filePath, 'utf8')
        const parsed = parse(raw, { filename: filePath })
        if (parsed.errors.length > 0) throw new Error(`SFC 解析失败 ${base}: ${JSON.stringify(parsed.errors)}`)
        const id = 'sfc' + Math.abs([...filePath].reduce((acc, ch) => ((acc << 5) - acc + ch.charCodeAt(0)) | 0, 0)).toString(36)
        const script = compileScript(parsed.descriptor, {
          id,
          fs: {
            fileExists(candidate: string) { return hasFile(candidate) },
            readFile(file: string) { return hasFile(file) ? fs.readFileSync(file, 'utf8') : undefined },
          },
        })
        const scriptJs = stripTypeScriptTypes(script.content, { mode: 'strip' }).replace('export default', 'const __sfcComp =')
        const tpl = compileTemplate({
          source: parsed.descriptor.template?.content ?? '',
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
    return nextLoad(url, _context)
  },
  resolve(specifier, context, nextResolve) {
    if (specifier === 'vue') {
      return { url: vueCjsUrl, shortCircuit: true }
    }
    if (VIRTUAL_ALIASES[specifier]) {
      return { url: VIRTUAL_ALIASES[specifier], shortCircuit: true }
    }
    if (specifier.endsWith('i18n/tSafe.ts') || specifier.endsWith('i18n/tSafe')) {
      return { url: 'virtual:spec-tsafe', shortCircuit: true }
    }
    if (specifier.startsWith('@/')) {
      const target = specifier.slice(2)
      const candidates = [
        path.join(srcDir, target),
        `${path.join(srcDir, target)}.ts`,
        `${path.join(srcDir, target)}.vue`,
        path.join(srcDir, target, 'index.ts'),
      ]
      for (const candidate of candidates) {
        if (hasFile(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
      }
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL?.startsWith('file://')) {
      const base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier)
      const candidates = [base, `${base}.ts`, `${base}.vue`, path.join(base, 'index.ts')]
      for (const candidate of candidates) {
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

const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: 'https://localhost/', pretendToBeVisual: true })
const win = dom.window as unknown as Record<string, any>
for (const key of [
  'window', 'document', 'navigator', 'HTMLElement', 'HTMLInputElement', 'SVGElement', 'Element', 'Node', 'Event', 'MouseEvent',
  'MutationObserver', 'getComputedStyle', 'localStorage', 'DOMParser', 'DocumentFragment', 'Text', 'Comment', 'location', 'history',
]) {
  if (win[key]) Object.defineProperty(globalThis, key, { value: win[key], writable: true, configurable: true })
}
globalThis.requestAnimationFrame = (cb: FrameRequestCallback): number => Number(setTimeout(() => cb(performance.now()), 0))
globalThis.cancelAnimationFrame = (id: number): void => clearTimeout(id)
globalThis.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver
win.ResizeObserver = globalThis.ResizeObserver
globalThis.matchMedia = () => ({ matches: false, media: '', addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, onchange: null, dispatchEvent: () => false }) as unknown as MediaQueryList
win.matchMedia = globalThis.matchMedia

const nodeRequire = bootstrapRequire
const { createApp, defineComponent, h, nextTick, reactive } = nodeRequire('vue') as typeof VueNS

const GLOBAL_TAGS: string[] = [
  'el-row', 'el-col', 'el-icon', 'el-card', 'el-select', 'el-option', 'el-input', 'el-input-number', 'el-text', 'el-switch', 'el-tooltip',
  'el-form', 'el-form-item', 'el-checkbox',
]

const ElAlertStub = defineComponent({
  inheritAttrs: true,
  setup(_, { slots }) {
    return () => h('div', { class: 'el-alert-stub' }, [slots.title ? slots.title() : null, slots.default ? slots.default() : null])
  },
})
const ElButtonStub = defineComponent({
  inheritAttrs: true,
  setup(_, { slots }) {
    return () => h('button', { type: 'button' }, slots.default ? slots.default() : undefined)
  },
})
const ElDialogStub = defineComponent({
  props: ['modelValue'],
  inheritAttrs: true,
  setup(props, { slots }) {
    return () => (props.modelValue ? h('div', { class: 'el-dialog-stub' }, [slots.default ? slots.default() : undefined, slots.footer ? slots.footer() : undefined]) : null)
  },
})
const ElTagStub = defineComponent({
  inheritAttrs: true,
  setup(_, { slots }) {
    return () => h('div', { class: 'el-tag-stub' }, slots.default ? slots.default() : undefined)
  },
})

const mountSFC = (comp: unknown, props: Record<string, unknown>): { app: App; root: HTMLElement } => {
  const root = document.createElement('div')
  document.body.appendChild(root)
  const app = createApp(comp as never, props)
  app.component('el-alert', ElAlertStub)
  app.component('el-button', ElButtonStub)
  app.component('el-dialog', ElDialogStub)
  for (const tag of GLOBAL_TAGS) app.component(tag, ElTagStub)
  app.config.warnHandler = () => {}
  app.mount(root)
  return { app, root }
}

const flushUi = async (): Promise<void> => {
  for (let i = 0; i < 12; i++) {
    await nextTick()
  }
}

test('AccessStatsCards 7 天全 0 趋势渲染空态而非假折线，今日柱与今日调用卡同源', async () => {
  const mod = nodeRequire(path.join(srcDir, 'views/settings/AccessStatsCards.vue')) as { default: unknown }
  const AccessStatsCards = mod.default
  const zeroTrend = Array.from({ length: 7 }, (_, i) => ({ date: `2027-01-0${i + 1}`, calls: 0 }))
  const mcpStats = {
    today_calls: 3, error_rate: 0, active_sessions: 1, top_tools: [],
    trend: [{ date: '2027-01-07', calls: 3 }],
  } as unknown as McpStats
  const state = reactive({
    restStats: {
      today_calls: 0, error_rate: 0,
      recent_calls: [] as { time: string; key_name: string; method: string; path: string; ip: string; status: number }[],
      trend: zeroTrend,
    },
  })
  const wrapper = defineComponent({
    setup() {
      return () => h(AccessStatsCards as never, { apiKeyStats: { total: 3, enabled: 2, active7d: 1 }, mcpStats, restStats: state.restStats })
    },
  })
  const { app, root } = mountSFC(wrapper, {})
  try {
    await flushUi()
    assert.equal(root.querySelectorAll('.stub-vchart').length, 1, 'REST 全 0 窗口不应渲染折线图（仅 MCP 非零图画图）')
    assert.ok(root.querySelector('.stub-empty-state'), 'REST 全 0 窗口必须显示 EmptyState 空态')

    state.restStats = {
      today_calls: 5000, error_rate: 0,
      recent_calls: [],
      trend: [
        { date: '2027-01-01', calls: 0 }, { date: '2027-01-02', calls: 0 }, { date: '2027-01-03', calls: 0 },
        { date: '2027-01-04', calls: 0 }, { date: '2027-01-05', calls: 0 }, { date: '2027-01-06', calls: 120 },
        { date: '2027-01-07', calls: 5000 },
      ],
    }
    await flushUi()
    const charts = Array.from(root.querySelectorAll('.stub-vchart'))
    assert.equal(charts.length, 2, 'REST 有真实调用后渲染折线图')
    const opt = JSON.parse(charts[0]!.getAttribute('data-option') || '{}') as { series?: Array<{ data?: number[] }> }
    assert.deepEqual(opt.series?.[0]?.data, [0, 0, 0, 0, 0, 120, 5000], '趋势末点必须与今日调用卡 5000 同源一致')
  } finally {
    app.unmount()
  }
})

test('PathRulesEditor 在 dynamicDns 开启且存在自定义路径池时提示静态转发，关闭时不显示', async () => {
  const mod = nodeRequire(path.join(srcDir, 'components/rules/PathRulesEditor.vue')) as { default: unknown }
  const PathRulesEditor = mod.default
  const pathRule: PathRule = {
    match_type: 'prefix', path: '/api', upstream_path: '', sort_order: 0,
    upstreams: [{ protocol: 'http', address: '10.0.0.8', port: 9008, weight: 100 }],
    response_mode: 'forward', response_status: 200, response_body: '', response_content_type: '', redirect_to: '',
  } as PathRule
  const state = reactive({ dynamicDns: true })
  const wrapper = defineComponent({
    setup() {
      return () => h(PathRulesEditor as never, { modelValue: [pathRule], dynamicDns: state.dynamicDns })
    },
  })
  const { app, root } = mountSFC(wrapper, {})
  const hint = MESSAGES['common.app.rules.paths.customUpstreamStaticPoolHint']!
  try {
    await flushUi()
    const notesOn = Array.from(root.querySelectorAll('.stub-form-note')).map((el) => el.textContent)
    assert.ok(notesOn.includes(hint), `dynamicDns=true 且自定义池非空应显示静态池说明: ${JSON.stringify(notesOn)}`)

    state.dynamicDns = false
    await flushUi()
    const notesOff = Array.from(root.querySelectorAll('.stub-form-note')).map((el) => el.textContent)
    assert.ok(!notesOff.includes(hint), 'dynamicDns=false 不应显示动态上游下的静态池提示')
  } finally {
    app.unmount()
  }
})

test('CloudBackupPanel 重置结果未知保留 pending 时展示取回入口，点击后取回密钥并进入向导', async () => {
  specGlobal.__uiConfirm = async () => true
  specGlobal.__uiAlert = async () => true
  let recoveryGetCalls = 0
  let postShouldFailWithPending = true
  let recoverShouldSucceed = true

  specGlobal.__apiCall = async (method: string, url: string) => {
    if (method === 'get' && url === '/settings/cloud-backup') {
      return {
        code: 0,
        data: {
          enabled: true, frequency: 'daily', time: '03:00', day: 1, keep: 14, sections: ['rules'],
          backups: [], licensed: true, state: {},
        },
      }
    }
    if (method === 'get' && url === '/settings/cloud-backup/recovery-key') {
      recoveryGetCalls++
      if (recoverShouldSucceed) {
        return { code: 0, data: { recovery_key: 'ABCD-EFGH-IJKL-MNOP' } }
      }
      throw new TestApiRequestError('shown once', 409, { code: 409, message_key: 'cloudbackup.recoveryKeyShownOnce' })
    }
    if (method === 'post' && url === '/settings/cloud-backup/recovery-key/reset') {
      if (postShouldFailWithPending) {
        throw new TestApiRequestError('reset failed', 502, { code: 502, message_key: 'cloudbackup.recoveryKeyResetFailed', data: { pending_retained: true } })
      }
      throw new TestApiRequestError('reset rejected', 502, { code: 502, message_key: 'cloudbackup.recoveryKeyResetFailed', data: { pending_retained: false } })
    }
    throw new Error(`unexpected request: ${method} ${url}`)
  }

  const mod = nodeRequire(path.join(srcDir, 'components/settings/CloudBackupPanel.vue')) as { default: unknown }
  const { app, root } = mountSFC(mod.default, { licensed: true, disabled: false })
  try {
    await flushUi()
    const rootWithApp = root as HTMLElement & { __vue_app__?: { _instance?: { exposed?: unknown } | null } }
    const internalExposed = rootWithApp.__vue_app__?._instance?.exposed
    const exposed = internalExposed as { showRecoveryKey?: () => Promise<void> } | null
    assert.ok(exposed && typeof exposed.showRecoveryKey === 'function', '面板应暴露 showRecoveryKey 方法')

    // 先走「查看恢复密钥」409 打开已存在密钥弹框，再点弹框内「重置备份恢复密钥」按钮。
    recoverShouldSucceed = false
    await exposed.showRecoveryKey()
    await flushUi()
    recoverShouldSucceed = true

    const findBtn = (container: ParentNode, text: string): HTMLButtonElement | undefined =>
      Array.from(container.querySelectorAll('button')).find((b) => (b.textContent || '').includes(text))

    const resetBtn = findBtn(root, MESSAGES['app.settings.cloudBackup.resetKeyBtn']!)
    assert.ok(resetBtn, 'keyExists 弹框内应有重置按钮')
    resetBtn.click()
    await flushUi()

    const alertBox = root.querySelector('.reset-key-recovery-alert')
    assert.ok(alertBox, '502 且 pending_retained=true 时必须显示常驻恢复密钥取回横幅')

    // 点击横幅内的「立即取回恢复密钥」按钮 → GET recovery-key 返回新密钥 → 进入向导弹出。
    recoverShouldSucceed = true
    const retryBtn = findBtn(alertBox, MESSAGES['app.settings.cloudBackup.resetRetryFetchBtn']!)
    assert.ok(retryBtn, '横幅内应有「立即取回恢复密钥」按钮')
    retryBtn.click()
    await flushUi()

    assert.equal(root.querySelector('.reset-key-recovery-alert'), null, '成功取回后横幅消失')
    const codeBox = root.querySelector('.license-code')
    assert.equal(codeBox?.textContent, 'ABCD-EFGH-IJKL-MNOP', '取回的恢复密钥必须进入密钥向导展示')
    assert.ok(recoveryGetCalls >= 2, '重试入口确实调用了 recovery-key GET 接口')

    // 反例：确认已回滚（pending_retained=false）不展示误导性的新密钥取回横幅。
    postShouldFailWithPending = false
    resetBtn.click()
    await flushUi()
    assert.equal(root.querySelector('.reset-key-recovery-alert'), null, '已确认回滚时不应显示 pending 取回横幅')
  } finally {
    app.unmount()
  }
})
