// 行为契约：OIDC 精确邮箱本地预检与后端同口径；防盗链/CSRF 卡片显示生效处置档而非硬编码拦截。
// 运行：cd web && node --test tests/p3w3_01_oidc_hotlink_mode.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { pathToFileURL, fileURLToPath } from 'node:url'
import type { App } from 'vue'
import { JSDOM } from 'jsdom'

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
  'ScenarioCardStubNone.vue': true,
  'ScenarioIpListEditor.vue': true,
  'QueueLiveDialog.vue': true,
  'AutobanBansDialog.vue': true,
  'RecidivismDialog.vue': true,
  'ScenarioSettingsDialog.vue': true,
  'ScenarioSitesTable.vue': true,
}

const VIRTUAL_SOURCES: Record<string, string> = {
  'virtual:spec-auth-store': `export function useAuthStore() { return { readOnlyReason: null, readOnlyMessage: '', user: { role: 'admin', id: 1 }, token: 'spec-token', currentPage: '' } }`,
  'virtual:spec-crs-index': `import { ref } from 'vue'
export function useCrsRuleIndex() { return { options: ref([]), ensureForDialog: async () => {} } }
export function issueCrsIndexSession() { return 'spec-session-1' }`,
  'virtual:spec-leave-guard': `export function isScenarioDirty() { return false }
export function registerScenarioDiscard(fn) { return () => {} }
export function setScenarioDirty(flag) {}`,
  'virtual:spec-feedback': `export const toast = new Proxy({}, { get: () => () => {} })
export default toast`,
  'virtual:spec-utils-api': `export const request = {
  get(url, cfg) { return globalThis.__specApi.requestGet(url, cfg) },
  post(url, body, cfg) { return globalThis.__specApi.requestGet(url, cfg) },
}
export default request`,
  'virtual:spec-api-scenarios': `export function getSecurityScenarios(...args) { return globalThis.__specApi.getSecurityScenarios(...args) }
export function applySecurityScenarios(...args) { return globalThis.__specApi.applySecurityScenarios(...args) }
export function resetSecurityScenario(...args) { return globalThis.__specApi.resetSecurityScenario(...args) }
export function previewScenarioScale(...args) { return globalThis.__specApi.previewScenarioScale(...args) }
export function getTrafficAutotune(...args) { return globalThis.__specApi.getTrafficAutotune(...args) }
export function updateTrafficAutotuneMode(...args) { return globalThis.__specApi.updateTrafficAutotuneMode(...args) }
export function applyTrafficAutotuneAction(...args) { return globalThis.__specApi.applyTrafficAutotuneAction(...args) }`,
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
        if (parsed.errors.length > 0) throw new Error(`SFC parse failed ${base}: ${JSON.stringify(parsed.errors)}`)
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
        if (tpl.errors && tpl.errors.length > 0) throw new Error(`SFC template failed ${base}: ${JSON.stringify(tpl.errors)}`)
        const tplJs = stripTypeScriptTypes(tpl.code, { mode: 'strip' }).replace('export function render', 'function render')
        sfcCache[url] = scriptJs + '\n' + tplJs + '\n__sfcComp.render = render;\nexport default __sfcComp;\n'
      }
      return { format: 'module', source: sfcCache[url], shortCircuit: true }
    }
    return nextLoad(url, context)
  },
  resolve(specifier, context, nextResolve) {
    if (specifier === 'vue') return { url: vueModuleUrl, shortCircuit: true }
    if (specifier.endsWith('.css') || specifier.includes('/style/css') || specifier.includes('/style/index')) {
      return { url: emptyModuleUrl, shortCircuit: true }
    }
    if (specifier === '@/stores/auth' || specifier === '@/stores/auth.ts') return { url: 'virtual:spec-auth-store', shortCircuit: true }
    if (specifier.startsWith('@/composables/useCrsRuleIndex')) return { url: 'virtual:spec-crs-index', shortCircuit: true }
    if (specifier === '@/composables/useScenarioLeaveGuard') return { url: 'virtual:spec-leave-guard', shortCircuit: true }
    if (specifier === '@/utils/feedback') return { url: 'virtual:spec-feedback', shortCircuit: true }
    if (specifier === '@/utils/api') return { url: 'virtual:spec-utils-api', shortCircuit: true }
    if (specifier === '@/api/securityScenarios') return { url: 'virtual:spec-api-scenarios', shortCircuit: true }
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
win.IntersectionObserver = globalThis.IntersectionObserver
win.matchMedia = () => ({ matches: false, media: '', addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {}, onchange: null, dispatchEvent: () => false })
globalThis.matchMedia = win.matchMedia as unknown as typeof matchMedia
win.HTMLElement.prototype.scrollIntoView = function (): void {}
win.Element.prototype.scrollIntoView = function (): void {}
if (!win.CSS) win.CSS = { supports: () => false, escape: (s: string) => s }
globalThis.CSS = win.CSS
win.localStorage.setItem('token', 'spec-token')

// 动态 import 原因（模块加载边界）：须先安装 registerHooks 与 jsdom 宿主，再加载 SFC、element-plus 与 i18n。
const { typeOidcLoginRestriction } = (await import(pathToFileURL(path.join(srcDir, 'utils/oidcLoginRestriction.ts')).href)) as {
  typeOidcLoginRestriction: (input: Record<string, unknown>) => { ok: boolean; value?: Record<string, string[]>; error?: string }
}
const { createApp, nextTick, h } = await import('vue')
const { default: ElementPlus } = (await import('element-plus')) as { default: Record<string, unknown> }
const i18nMod = (await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)) as unknown as { i18n: { global: { locale: { value: string } } } }
i18nMod.i18n.global.locale.value = 'zh-CN'
const { scenarioModeLabel } = (await import(pathToFileURL(path.join(srcDir, 'views/security/scenarios/scenarioVocabulary.ts')).href)) as {
  scenarioModeLabel: (mode: string) => string
}

const baseForm = {
  allowAllUsers: false,
  allowedEmails: '',
  allowedEmailDomains: '',
  allowedGroups: '',
  deniedEmails: '',
  deniedEmailDomains: '',
  deniedGroups: '',
}

test('OIDC 精确邮箱本地预检对 allowedEmails 与 deniedEmails 均拒绝多 @ 畸形条目', () => {
  for (const field of ['allowedEmails', 'deniedEmails']) {
    for (const bad of ['a@b@example.com', 'x@y@z.example.com', '@example.com', 'a@']) {
      const r = typeOidcLoginRestriction({ ...baseForm, [field]: bad })
      assert.equal(r.ok, false, `${field} 本地应拦下 ${bad}（后端同样 400 拒绝），实际 ok=true`)
    }
  }
})

test('对照：OIDC 合法邮箱与大小写去重本地预检正常通过', () => {
  const r = typeOidcLoginRestriction({ ...baseForm, allowedEmails: 'Alice@Example.com, alice@example.com; bob@sub.example.com' })
  assert.equal(r.ok, true, `合法邮箱不应误拦: ${r.error ?? ''}`)
  assert.deepEqual(r.value?.allowedEmails, ['Alice@Example.com', 'bob@sub.example.com'])
  const r2 = typeOidcLoginRestriction({ ...baseForm, deniedEmails: 'carol@example.com' })
  assert.equal(r2.ok, true)
  assert.deepEqual(r2.value?.deniedEmails, ['carol@example.com'])
})

interface CatalogFixture {
  key: string
  hasMode: boolean
}

const makeCatalogEntry = (c: CatalogFixture): Record<string, unknown> => ({
  key: c.key,
  name: c.key,
  tab: 'protect',
  has_card: true,
  has_strength: false,
  has_mode: c.hasMode,
  has_trigger_action: false,
  settings: [],
  level_param_keys: [],
  default_params: {},
})

const buildScenarioView = (opts: { globalMode: string; overrides: Record<string, string>; hasMode: Record<string, boolean> }): Record<string, unknown> => {
  const keys = ['hotlink', 'csrf', 'sensitiveFiles']
  return {
    intent: {
      intent_version: 3,
      mode: opts.globalMode,
      strength: 'standard',
      enabled: { hotlink: true, csrf: true, sensitiveFiles: true },
      mode_overrides: opts.overrides,
      level_overrides: {},
      params: {},
      sites: {},
    },
    catalog: keys.map((key) => makeCatalogEntry({ key, hasMode: opts.hasMode[key] ?? false })),
    scenarios: keys.map((key) => ({ key, enabled: true, available: true, threat_lists: [], current_params: {}, site_count: 0 })),
    strength_levels: [{ level: 'standard', name: '标准' }],
    level_defaults_by_level: {},
    scales: [{ key: 'business' }],
    sites: [],
    conflicts: [],
    notices: [],
    autotune_allowed: true,
    node_count: 1,
    hsts_max_age_options: [],
  }
}

const sleep = async (ms: number): Promise<void> => { await new Promise((r) => setTimeout(r, ms)) }

const mountScenarioCards = async (viewData: Record<string, unknown>) => {
  ;(globalThis as unknown as Record<string, unknown>).__specApi = {
    getSecurityScenarios: async () => viewData,
    applySecurityScenarios: async () => ({ dry_run: false, applied: true, reloaded: true, actions: [], notices: [] }),
    resetSecurityScenario: async () => ({ dry_run: false, applied: true, reloaded: true, actions: [], notices: [] }),
    previewScenarioScale: async () => [],
    getTrafficAutotune: async () => ({ licensed: true, mode: 'off', stored_mode: 'off', sites: [], history: [] }),
    updateTrafficAutotuneMode: async () => ({}),
    applyTrafficAutotuneAction: async () => ({}),
    requestGet: async () => ({ code: 0, data: [] }),
  }
  const SecurityScenarios = ((await import(pathToFileURL(path.join(srcDir, 'views/security/SecurityScenarios.vue')).href)) as { default: unknown }).default
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp({
    render() {
      return h(SecurityScenarios as never)
    },
  }) as unknown as App<Element>
  app.use(ElementPlus as never)
  app.use(i18nMod.i18n as never)
  const mountErrors: string[] = []
  app.config.errorHandler = (err: unknown) => { mountErrors.push(String((err as Error)?.stack || err)) }
  app.mount(host)
  for (let i = 0; i < 60 && host.querySelectorAll('.scenario-act-text').length < 3; i++) {
    await sleep(30)
  }
  await nextTick()
  if (mountErrors.length > 0) console.error("MOUNT_ERRORS", JSON.stringify(mountErrors))
  return { app, host, cleanup: () => { app.unmount(); host.remove(); document.querySelectorAll('.el-overlay').forEach((el) => el.remove()) } }
}

const cardActionText = (host: HTMLElement, index: number): string => {
  const nodes = host.querySelectorAll('.scenario-act-text')
  assert.ok(nodes.length >= 3, `应渲染出 3 张场景卡，实际 ${nodes.length}`)
  return nodes[index].textContent ?? ''
}

test('防盗链与 CSRF 卡片在 mode_overrides=detection 下显示仅观察而非拦截（has_mode=false 目录现状下也不硬编码拦截）', async (t) => {
  const m = await mountScenarioCards(buildScenarioView({
    globalMode: 'blocking',
    overrides: { hotlink: 'detection', csrf: 'detection' },
    hasMode: { hotlink: false, csrf: false, sensitiveFiles: true },
  }))
  t.after(() => m.cleanup())

  const detLabel = scenarioModeLabel('detection')
  const blockLabel = scenarioModeLabel('blocking')
  assert.notEqual(detLabel, blockLabel)

  const hotlinkText = cardActionText(m.host, 0)
  const csrfText = cardActionText(m.host, 1)
  assert.ok(hotlinkText.includes(detLabel) && !hotlinkText.includes(blockLabel), `防盗链观察覆盖下卡片应显示「${detLabel}」，实际：${hotlinkText}`)
  assert.ok(csrfText.includes(detLabel) && !csrfText.includes(blockLabel), `CSRF 观察覆盖下卡片应显示「${detLabel}」，实际：${csrfText}`)
})

test('对照：无观察覆盖时防盗链与 CSRF 卡片显示拦截，敏感文件观察覆盖正常显示仅观察', async (t) => {
  const m = await mountScenarioCards(buildScenarioView({
    globalMode: 'blocking',
    overrides: { sensitiveFiles: 'detection' },
    hasMode: { hotlink: false, csrf: false, sensitiveFiles: true },
  }))
  t.after(() => m.cleanup())

  const detLabel = scenarioModeLabel('detection')
  const blockLabel = scenarioModeLabel('blocking')
  assert.ok(cardActionText(m.host, 0).includes(blockLabel), `对照：防盗链默认应显示拦截，实际：${cardActionText(m.host, 0)}`)
  assert.ok(cardActionText(m.host, 1).includes(blockLabel), `对照：CSRF 默认应显示拦截，实际：${cardActionText(m.host, 1)}`)
  assert.ok(cardActionText(m.host, 2).includes(detLabel), `对照：has_mode=true 的 sensitiveFiles 观察覆盖应显示仅观察，实际：${cardActionText(m.host, 2)}`)
})
