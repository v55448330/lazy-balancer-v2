// 备份开启恢复密钥引导、面板 HTTPS 不可信时的场景参数保护、Caddy 自定义 JSON 关闭清空提示链。
//
// 运行：cd web && node --test tests/backupConsentAndSettingsFlow.spec.ts
//
// 全部通过真实 SFC 编译 + 真实 Element Plus / i18n 挂载到 jsdom 后驱动（真实开关 DOM 点击、
// 真实组件方法调用、真实确认框文案捕获），请求层按接口契约 mock；Caddy 清空另用与后端
// resolveAccessLogFormatGate 同构的门模型验证「关开关保存后库中自定义映射被清掉」。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { pathToFileURL, fileURLToPath } from 'node:url'
import { JSDOM } from 'jsdom'

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = pathToFileURL(path.join(webDir, 'node_modules/vue/dist/vue.runtime.esm-bundler.js')).href
const realEpUrl = import.meta.resolve('element-plus')
const emptyModuleUrl = 'data:text/javascript,' + encodeURIComponent('export default {}')

type HttpHandler = (url: string, bodyOrCfg?: unknown, cfg?: unknown) => Promise<unknown>
interface SpecBox {
  api: { get: HttpHandler; put: HttpHandler; post: HttpHandler }
  confirm: (msg: unknown, title?: unknown, opts?: unknown) => Promise<unknown>
  confirmCalls: unknown[][]
  toastLog: Array<{ type: string; args: unknown[] }>
}
const box: SpecBox = {
  api: {
    get: async () => ({ code: 0, data: {} }),
    put: async () => ({ code: 0, data: {} }),
    post: async () => ({ code: 0, data: {} }),
  },
  confirm: async () => true,
  confirmCalls: [],
  toastLog: [],
}
;(globalThis as unknown as { __specBox: SpecBox }).__specBox = box

const STUB_COMPONENTS: Record<string, true> = {
  'DialogHeader.vue': true,
  'DialogSectionHeader.vue': true,
  'StatusTag.vue': true,
  'AccessibleLink.vue': true,
  'InlineErrorState.vue': true,
  'BackupHistoryTable.vue': true,
  'CloudRestoreDialog.vue': true,
  'ScenarioIpListEditor.vue': true,
  'QueueLiveDialog.vue': true,
  'LogToolbarActions.vue': true,
  'LogStorageBar.vue': true,
  'ProxyTimeoutFields.vue': true,
  'SectionCard.vue': true,
}

const VIRTUAL_SOURCES: Record<string, string> = {
  'virtual:spec-auth-store': `export function useAuthStore() { return { user: { id: 1, username: 'admin', role: 'admin' }, readOnlyReason: null, readOnlyMessage: '', token: 'spec-token' } }`,
  'virtual:spec-utils-api': `
export class ApiRequestError extends Error {
  constructor(message, status, messageKey) { super(message); this.status = status; this.messageKey = messageKey }
}
globalThis.__specApiErrorClass = ApiRequestError
export const request = {
  get(url, cfg) { return globalThis.__specBox.api.get(url, cfg) },
  put(url, body, cfg) { return globalThis.__specBox.api.put(url, body, cfg) },
  post(url, body, cfg) { return globalThis.__specBox.api.post(url, body, cfg) },
  delete(url, cfg) { return globalThis.__specBox.api.get(url, cfg) },
}
export const mfaAwareSuccess = (msg) => { globalThis.__specBox.toastLog.push({ type: 'success', args: [msg] }) }`,
  'virtual:spec-feedback': `
const push = (type, args) => { globalThis.__specBox.toastLog.push({ type, args }) }
export const toast = new Proxy({}, { get: (_t, key) => (...args) => push(String(key), args) })
export default toast`,
  'virtual:spec-element-plus': `export * from '${realEpUrl}';
export { default } from '${realEpUrl}';
export const ElMessageBox = {
  confirm(...args) { globalThis.__specBox.confirmCalls.push(args); return globalThis.__specBox.confirm(...args) },
  alert: async () => true,
}`,
  'virtual:spec-scenario-api': `
export const previewScenarioScale = async () => []
export const getTrafficAutotune = async () => ({ licensed: false, mode: 'off', sites: [], history: [] })`,
  'virtual:spec-leave-guard': `export function isScenarioDirty() { return false }`,
  'virtual:spec-log-tail': `import { ref } from 'vue'; export function useLogTailPolling() { return { loading: ref(false), refresh: async () => {}, start: () => {}, stop: () => {}, invalidate: () => {} } }`,
}

const hasFile = (candidate: string): boolean => fs.existsSync(candidate) && fs.statSync(candidate).isFile()
const sfcCache: Record<string, string> = {}
const { parse, compileScript, compileTemplate } = (await import('node:module')).createRequire(webPkgUrl)('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Record<string, any>; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: Record<string, unknown>) => { content: string; bindings: Record<string, unknown> }
  compileTemplate: (opts: Record<string, unknown>) => { code: string; errors?: unknown[] }
}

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
      if (STUB_COMPONENTS[base]) {
        return {
          format: 'module',
          source: `import { defineComponent, h } from 'vue'
export default defineComponent({ inheritAttrs: false, props: ['text'], setup(props, { slots }) { return () => h('section', { class: 'stub-section' }, [props.text ? h('span', { class: 'stub-text' }, props.text) : null, slots.default ? slots.default() : null, slots.actions ? slots.actions() : null]) } })`,
          shortCircuit: true,
        }
      }
      if (base === 'FormNote.vue') {
        return {
          format: 'module',
          source: `import { defineComponent, h } from 'vue'
export default defineComponent({ props: ['text'], setup(props, { slots }) { return () => h('div', { class: 'form-note-stub' }, [props.text || '', slots.default ? slots.default() : null]) } })`,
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
    if (specifier === 'vue') return { url: vueModuleUrl, shortCircuit: true }
    if (specifier === 'element-plus') return { url: 'virtual:spec-element-plus', shortCircuit: true }
    if (specifier === 'vue-echarts') return { url: emptyModuleUrl, shortCircuit: true }
    if (specifier.endsWith('.css') || specifier.includes('/style/css') || specifier.includes('/style/index')) {
      return { url: emptyModuleUrl, shortCircuit: true }
    }
    if (specifier === '@/stores/auth' || specifier === '@/stores/auth.ts') return { url: 'virtual:spec-auth-store', shortCircuit: true }
    if (specifier === '@/utils/api') return { url: 'virtual:spec-utils-api', shortCircuit: true }
    if (specifier === '@/utils/feedback') return { url: 'virtual:spec-feedback', shortCircuit: true }
    if (specifier === '@/api/securityScenarios') return { url: 'virtual:spec-scenario-api', shortCircuit: true }
    if (specifier === '@/composables/useScenarioLeaveGuard') return { url: 'virtual:spec-leave-guard', shortCircuit: true }
    if (specifier === '@/composables/useLogTailPolling') return { url: 'virtual:spec-log-tail', shortCircuit: true }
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

// —— jsdom 宿主 ——
const dom = new JSDOM('<!doctype html><html><body></body></html>', { url: 'https://localhost/', pretendToBeVisual: true })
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

const { createApp, nextTick } = await import('vue')
const { default: ElementPlus } = (await import('element-plus')) as { default: Record<string, unknown> }
const i18nMod = (await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)) as unknown as { i18n: { global: { locale: { value: string } } } }
i18nMod.i18n.global.locale.value = 'zh-CN'
const { buildCaddyConfigPayload } = (await import(pathToFileURL(path.join(srcDir, 'utils/caddyConfigPayload.ts')).href)) as unknown as {
  buildCaddyConfigPayload: (s: Record<string, unknown>, keys: readonly string[], savedFormat?: string) => { payload: Record<string, unknown>; accessLogFormatCleared: boolean }
}
const CloudBackupPanel = ((await import(pathToFileURL(path.join(srcDir, 'components/settings/CloudBackupPanel.vue')).href)) as { default: unknown }).default
const ScenarioSettingsDialog = ((await import(pathToFileURL(path.join(srcDir, 'views/security/scenarios/ScenarioSettingsDialog.vue')).href)) as { default: unknown }).default
const CaddyGlobalSettings = ((await import(pathToFileURL(path.join(srcDir, 'views/settings/CaddyGlobalSettings.vue')).href)) as { default: unknown }).default
const ApiRequestErrorClass = (globalThis as unknown as { __specApiErrorClass: new (msg: string, status: number, key: string) => Error }).__specApiErrorClass

const sleep = (ms: number): Promise<void> => {
  const d = Promise.withResolvers<void>()
  setTimeout(d.resolve, ms)
  return d.promise
}
const settle = async (ms = 40): Promise<void> => { await sleep(ms); await nextTick(); await sleep(10) }

const mountComp = (comp: unknown, props: Record<string, unknown>): { app: { unmount: () => void; _instance: { setupState: Record<string, any> } }; host: HTMLElement } => {
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp(comp as never, props) as never as { unmount: () => void; mount: (el: HTMLElement) => void; use: (p: unknown) => unknown; _instance: { setupState: Record<string, any> } }
  app.use(ElementPlus)
  app.use(i18nMod.i18n)
  app.mount(host)
  return { app, host }
}
const unmountAll: Array<() => void> = []
const track = <T extends { app: { unmount: () => void }; host: HTMLElement }>(m: T): T => {
  unmountAll.push(() => {
    m.app.unmount()
    m.host.remove()
    document.querySelectorAll('.el-overlay, .el-message, .el-select__popper').forEach((el) => el.remove())
  })
  return m
}
test.after(() => { for (const fn of unmountAll.reverse()) fn() })

const cloudStatus = (enabled: boolean): Record<string, unknown> => ({
  enabled, frequency: 'daily', time: '03:00', day: 1, keep: 14,
  sections: ['config', 'db'], licensed: true, running: false, backups: [],
})

// —— 首次开启云备份弹出恢复密钥向导；已开启普通保存与关闭保存不弹 ——
test('首次开启云备份保存后拉取恢复密钥并弹出向导，普通保存/关闭保存不重复弹', async () => {
  let serverEnabled = false
  let recoveryGetCount = 0
  box.toastLog = []
  box.api.get = async (url) => {
    if (url === '/settings/cloud-backup') return { code: 0, data: cloudStatus(serverEnabled) }
    if (url === '/settings/cloud-backup/recovery-key') {
      recoveryGetCount++
      return { code: 0, data: { recovery_key: 'RECOVERY-KEY-XYZ' } }
    }
    return { code: 0, data: {} }
  }
  box.api.put = async (url, body) => {
    if (url === '/settings/cloud-backup') {
      serverEnabled = (body as { enabled: boolean }).enabled === true
      return { code: 0, data: cloudStatus(serverEnabled) }
    }
    return { code: 0, data: {} }
  }

  const m = track(mountComp(CloudBackupPanel, { licensed: true, disabled: false }))
  await settle(60)
  assert.equal(serverEnabled, false)

  // 真实 DOM 点击 BackupPlanForm 里的启用开关（defineModel 原地改父对象 form.enabled）。
  const sw = m.host.querySelector('.el-switch') as HTMLElement
  assert.ok(sw, '云备份启用开关已渲染')
  sw.click()
  await nextTick()
  assert.equal(m.app._instance.setupState.form.enabled, true, '开关点击后草稿已变 true（服务端仍是 false）')

  await m.app._instance.setupState.saveSettings()
  await settle(60)
  assert.equal(serverEnabled, true, '开启已落库')
  assert.equal(recoveryGetCount, 1, '首次开启保存必须拉取一次恢复密钥')
  assert.ok(document.querySelector('.recovery-key-wizard-body'), '恢复密钥向导弹框必须真实弹出')
  assert.match(document.body.textContent || '', /RECOVERY-KEY-XYZ/)

  // 关闭向导（勾选确认后关闭）
  m.app._instance.setupState.keySavedAck = true
  m.app._instance.setupState.closeKeyWizard()
  await nextTick()

  // 已开启后再普通保存：不再拉取密钥
  await m.app._instance.setupState.saveSettings()
  await settle(40)
  assert.equal(recoveryGetCount, 1, '已开启后的普通保存不得重复拉取恢复密钥')

  // 关闭开关并保存：不弹首次开启向导
  const sw2 = m.host.querySelector('.el-switch') as HTMLElement
  sw2.click()
  await nextTick()
  await m.app._instance.setupState.saveSettings()
  await settle(40)
  assert.equal(serverEnabled, false)
  assert.equal(recoveryGetCount, 1, '关闭后保存不得触发首次开启密钥向导')
})

test('首次开启遇恢复密钥已生成 409 时弹出 keyExists 说明框', async () => {
  let serverEnabled = false
  box.api.get = async (url) => {
    if (url === '/settings/cloud-backup') return { code: 0, data: cloudStatus(serverEnabled) }
    if (url === '/settings/cloud-backup/recovery-key') throw new ApiRequestErrorClass('shown once', 409, 'cloudbackup.recoveryKeyShownOnce')
    return { code: 0, data: {} }
  }
  box.api.put = async (_url, body) => {
    const reqBody = body as { enabled: boolean }
    serverEnabled = reqBody.enabled === true
    return { code: 0, data: cloudStatus(serverEnabled) }
  }
  const m = track(mountComp(CloudBackupPanel, { licensed: true, disabled: false }))
  await settle(50)
  m.app._instance.setupState.form.enabled = true
  await m.app._instance.setupState.saveSettings()
  await settle(40)
  assert.equal(m.app._instance.setupState.keyExistsVisible, true, '409 必须打开 keyExists 弹框状态')
  assert.equal(m.app._instance.setupState.keyWizardVisible, false, '409 分支不打开密钥展示向导')
})

// —— admin-tls 不可信（降级/500/在途）时场景确认不得注入 panel_tls_enabled ——
const adminProtectEntry = {
  key: 'adminProtect', name: '后台保护', tab: 'protect', has_card: true, has_strength: false, has_mode: false, has_trigger_action: false,
  settings: ['mfa_write_guard'], level_param_keys: [], default_params: { mfa_write_guard: false }, scale_effective: [],
}
const headersEffective = { hsts_enabled: false, hsts_max_age: 0, csp_mode: '', csp_template: '', frame_ancestors: '' }

const runAdminProtectConfirm = async (mutateBeforeConfirm?: (setup: Record<string, any>) => void): Promise<{ params: Record<string, unknown> | null; saves: number; setup: Record<string, any> }> => {
  let savedParams: Record<string, unknown> | null = null
  let saves = 0
  const m = track(mountComp(ScenarioSettingsDialog, {
    visible: true,
    entry: adminProtectEntry,
    params: { mfa_write_guard: false },
    level: 'standard',
    levels: [{ level: 'standard' }],
    scales: [],
    scaleEffective: [],
    mode: 'blocking',
    headersEffective,
    threatLists: [],
    currentParams: { mfa_write_guard: false },
    sceneEnabled: true,
    autotuneAllowed: false,
    nodeCount: 1,
    levelDefaults: {},
    onSave: (p: Record<string, unknown>) => { saves++; savedParams = { ...p } },
  }))
  await settle(80)
  const setup = m.app._instance.setupState
  mutateBeforeConfirm?.(setup)
  await setup.confirmSettings()
  await settle(60)
  return { params: savedParams, saves, setup }
}

test('admin-tls 降级 200 (config_unavailable) 时改其它后台保护参数确认不携带 panel_tls_enabled', async () => {
  box.api.get = async (url) => {
    if (url === '/admin-tls') return { code: 0, data: { config_unavailable: true, enabled: false, mode: 'selfsigned' } }
    return { code: 0, data: {} }
  }
  box.api.put = async () => ({ code: 0, data: {} })
  const r = await runAdminProtectConfirm((setup) => {
    // 用户在读取不可信状态下修改其它后台保护设置（如允许地址或 MFA 写验证草稿）
    if (setup.draft) setup.draft.mfa_write_guard = true
  })
  assert.equal(r.saves, 1, '其它后台保护设置应正常确认提交')
  assert.equal(r.params !== null && 'panel_tls_enabled' in r.params, false, '不可信读取不得合成 panel_tls_enabled 意图参数')
})

test('admin-tls GET 500 失败与慢响应未返回时均不注入 panel_tls_enabled', async () => {
  box.api.get = async (url) => {
    if (url === '/admin-tls') throw new Error('HTTP 500')
    return { code: 0, data: {} }
  }
  const failed = await runAdminProtectConfirm()
  assert.equal(failed.saves, 1)
  assert.equal(failed.params !== null && 'panel_tls_enabled' in failed.params, false, '500 失败不得注入 panel_tls_enabled=false')

  let resolveLate: ((v: unknown) => void) | null = null
  const late = Promise.withResolvers<unknown>()
  resolveLate = late.resolve
  box.api.get = async (url) => {
    if (url === '/admin-tls') return late.promise
    return { code: 0, data: {} }
  }
  const slow = await runAdminProtectConfirm()
  assert.equal(slow.saves, 1, '慢响应未返回时确认其它设置不被阻塞')
  assert.equal(slow.params !== null && 'panel_tls_enabled' in slow.params, false, '慢响应未完成不得注入 panel_tls_enabled=false')
  ;(resolveLate as ((v: unknown) => void) | null)?.({ code: 0, data: { enabled: false, mode: 'selfsigned' } })
})

test('对照：admin-tls 可信加载后确认正常携带真实 panel_tls_enabled=true', async () => {
  box.api.get = async (url) => {
    if (url === '/admin-tls') return { code: 0, data: { config_unavailable: false, enabled: true, mode: 'selfsigned' } }
    return { code: 0, data: {} }
  }
  const r = await runAdminProtectConfirm()
  assert.equal(r.saves, 1)
  assert.equal(r.params?.panel_tls_enabled, true, '可信状态下必须按当前开关携带 panel_tls_enabled')
})

// —— 关闭自定义访问日志 JSON 保存 → 载荷省略格式键 + 确认提示 + 后端门清库模型 ——
test('载荷单源：传入已保存存量非空格式且开关关闭时省略格式键并标记清空', () => {
  const keys = ['access_log_json', 'access_log_format'] as const
  const { payload, accessLogFormatCleared } = buildCaddyConfigPayload(
    { access_log_json: false, access_log_format: '' },
    keys,
    'request>method -> m',
  )
  assert.equal('access_log_format' in payload, false, '关闭方向载荷不得显式带空串（否则后端门 storedFormat 提前判空）')
  assert.equal(accessLogFormatCleared, true, '关闭且库中有自定义格式时必须标记清空语义')
})

test('面板从开到关保存：确认框含清空说明，后端门按缺键清掉旧映射且返回清空键', async () => {
  const keysSavedFormat = 'request>method -> custom_method\nlevel -> delete'
  // 与 internal/handlers/caddy.go resolveAccessLogFormatGate 同构的门模型（只读对照契约）
  const gateModel = (body: Record<string, unknown>, storedFormat: string): { nextFormat: string; cleared: boolean } => {
    if (body.access_log_json === true) return { nextFormat: String(body.access_log_format ?? ''), cleared: false }
    if (body.access_log_format !== undefined && String(body.access_log_format).trim() !== '') throw new Error('400')
    const effective = body.access_log_format !== undefined ? String(body.access_log_format) : storedFormat
    if (effective === '') return { nextFormat: storedFormat, cleared: false }
    return { nextFormat: '', cleared: true }
  }

  const settings = {
    caddy_log_level: 'info', caddy_log_size_mb: 10, request_body_max_size_mb: 10,
    http_read_timeout: 60, http_write_timeout: 60, http_idle_timeout: 60, upstream_keepalive_timeout: 60,
    access_log_json: true, access_log_format: keysSavedFormat,
    proxy_dial_timeout: 30, proxy_response_header_timeout: 30, proxy_read_timeout: 60, proxy_write_timeout: 60,
    proxy_stream_timeout: 60, proxy_flush_interval: 0, proxy_stream_close_delay: 0,
  }
  box.confirmCalls = []
  box.confirm = async () => true
  let previewBody: Record<string, unknown> | null = null
  let putBody: Record<string, unknown> | null = null
  box.api.post = async (url, body) => {
    if (url === '/config/preview') {
      previewBody = body as Record<string, unknown>
      // 后端在门内将 req.AccessLogFormat 置空并 plan 展示清空
      const gate = gateModel(body as Record<string, unknown>, keysSavedFormat)
      return { code: 0, data: { changed: true, section: 'Caddy', changes: gate.cleared ? ['日志格式模板'] : [] } }
    }
    return { code: 0, data: {} }
  }
  box.api.put = async (url, body) => {
    if (url === '/config') {
      putBody = body as Record<string, unknown>
      const gate = gateModel(putBody, keysSavedFormat)
      return {
        code: 0,
        message: gate.cleared ? '配置已更新并应用（访问日志 JSON 已关闭，自定义格式已清空）' : '配置已更新并应用',
        messageKey: gate.cleared ? 'caddy.accessLogJsonOffFormatCleared' : 'caddy.configUpdatedAndApplied',
      }
    }
    return { code: 0, data: {} }
  }
  let dbFormatAfter = keysSavedFormat
  const m = track(mountComp(CaddyGlobalSettings, {
    settings,
    configLoaded: true,
    revision: 0,
    onSave: async () => {
      const gate = gateModel(putBody ?? {}, keysSavedFormat)
      dbFormatAfter = gate.nextFormat
      settings.access_log_format = dbFormatAfter
    },
  }))
  await settle(40)
  // 通过组件内暴露/绑定执行真实开关回调（真实 el-switch DOM change 同样走此函数）
  const setup = m.app._instance.setupState
  const sw = m.host.querySelectorAll('.el-switch')[0] as HTMLElement
  assert.ok(sw, '自定义 JSON 开关存在')
  sw.click()
  await settle(20)
  assert.equal(settings.access_log_json, false, '开关点击后 access_log_json 关闭')
  assert.equal(settings.access_log_format, '', '开关动作清空编辑器显示')

  await setup.handleSave()
  await settle(50)

  assert.ok(previewBody !== null && putBody !== null, '预览与保存请求均已发出')
  assert.equal('access_log_format' in (previewBody as Record<string, unknown>), false, '预览载荷省略格式键走缺键清空分支')
  assert.equal('access_log_format' in (putBody as Record<string, unknown>), false, '保存载荷省略格式键走缺键清空分支')
  assert.equal(box.confirmCalls.length, 1, '有变更时弹出保存确认框')
  const confirmMsg = String(box.confirmCalls[0][0])
  assert.ok(confirmMsg.includes('库中自定义字段映射将被清空'), `确认框必须显式告知库中自定义字段映射将被清空，实际：${confirmMsg}`)
  assert.equal(dbFormatAfter, '', '后端门缺键分支把库中旧映射清成空（NULL）')
  const successTexts = box.toastLog.filter((t) => t.type === 'success').flatMap((t) => t.args.map(String)).join(' | ')
  assert.ok(successTexts.includes('自定义格式已清空'), `保存成功提示须带清空说明，实际：${successTexts}`)
})
