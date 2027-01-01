// 防护规则文件预览弹框内「按规则 ID 查看原文」：
// 同一次弹框会话内连续查多个规则 ID 时复用已加载的 CRS 索引缓存，不应每次回车/点「查看」
// 都重新 HTTP GET /security/crs/rule-index 全量索引。
// 运行：cd web && node --test tests/p3w3_12_rule_lookup_session.spec.ts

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
const targetSfcPath = path.join(srcDir, 'views/security/SecurityRules.vue')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = pathToFileURL(path.join(webDir, 'node_modules/vue/dist/vue.runtime.esm-bundler.js')).href
const requireFromWeb = createRequire(webPkgUrl)
const { parse, compileScript, compileTemplate } = requireFromWeb('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Record<string, any>; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: Record<string, unknown>) => { content: string; bindings: Record<string, unknown> }
  compileTemplate: (opts: Record<string, unknown>) => { code: string; errors?: unknown[] }
}

const emptyModuleUrl = 'data:text/javascript,' + encodeURIComponent('export default {}')

const VIRTUAL_SOURCES: Record<string, string> = {
  'virtual:p3w3-12-api': `
export class ApiRequestError extends Error {
  constructor(message, status, data) { super(message); this.status = status; this.data = data }
}
export const request = new Proxy({
  get(url, cfg) { return globalThis.__p3w3TwelveGet(url, cfg) },
}, {
  get(target, key) {
    if (key in target) return target[key]
    return (...args) => Promise.resolve({ data: {} })
  },
})
export const mfaAwareSuccess = () => {}
export const normalizeMfaCodeInput = (raw) => raw.trim().split(/\\s+/)[0] ?? ''
export const validateRecoveryOrTotpInput = () => true
export const sanitizeTotpDigits = (raw) => raw.replace(/\\D/g, '')
export const suspendSessionExpiredHandling = () => {}
export const isTokenExpired = () => false
export default request`,
  'virtual:p3w3-12-auth': `export function useAuthStore() { return { readOnlyReason: null, readOnlyMessage: '', isSlaveNode: false, currentPage: '', setCurrentPage() {} } }`,
  'virtual:p3w3-12-feedback': `export const toast = new Proxy({}, { get: () => () => {} }); export default toast`,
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
      if (filePath !== targetSfcPath) {
        return {
          format: 'module',
          source: `import { defineComponent, h } from 'vue'
export default defineComponent({ inheritAttrs: false, setup(_, { slots }) { return () => h('div', { class: 'child-stub' }, slots.default ? slots.default() : []) } })`,
          shortCircuit: true,
        }
      }
      if (sfcCache[url] === undefined) {
        const raw = fs.readFileSync(filePath, 'utf8')
        const parsed = parse(raw, { filename: filePath })
        if (parsed.errors.length > 0) throw new Error(`SFC parse failed: ${JSON.stringify(parsed.errors)}`)
        const id = 'p3w3twelve'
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
        if (tpl.errors && tpl.errors.length > 0) throw new Error(`SFC template failed: ${JSON.stringify(tpl.errors)}`)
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
    if (specifier === '@/utils/api') return { url: 'virtual:p3w3-12-api', shortCircuit: true }
    if (specifier === '@/stores/auth' || specifier === '@/stores/auth.ts') return { url: 'virtual:p3w3-12-auth', shortCircuit: true }
    if (specifier === '@/utils/feedback') return { url: 'virtual:p3w3-12-feedback', shortCircuit: true }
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
globalThis.IntersectionObserver = class { observe(): void {} unobserve(): void {} disconnect(): void {} } as unknown as typeof IntersectionObserver
win.matchMedia = () => ({ matches: false, media: '', addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {}, onchange: null, dispatchEvent: () => false })
globalThis.matchMedia = win.matchMedia as unknown as typeof matchMedia
win.HTMLElement.prototype.scrollIntoView = function (): void {}
win.Element.prototype.scrollIntoView = function (): void {}
globalThis.CSS = win.CSS ?? ({ supports: () => false, escape: (s: string) => s } as unknown as typeof CSS)

// 必须在 jsdom 宿主与模块钩子安装后再动态加载 SFC / ElementPlus / i18n。
const { createApp, h, nextTick } = await import('vue')
const { default: ElementPlus } = (await import('element-plus')) as { default: Record<string, unknown> }
const i18nMod = (await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)) as unknown as { i18n: { global: { locale: { value: string } } } }
i18nMod.i18n.global.locale.value = 'zh-CN'
const SecurityRules = (await import(pathToFileURL(targetSfcPath).href)).default

interface LookupState {
  ruleIdQuery: string
  lookedUpRule: { id: string; raw: string } | null
  ruleLookupState: string
  openRuleContent: (row: { filename: string }) => Promise<void>
  ruleLookup: () => Promise<void>
}

let indexFetchCount = 0
const getMock = async (url: string): Promise<unknown> => {
  if (url === '/security/crs/rule-index') {
    indexFetchCount++
    return {
      data: {
        version: 'v4.28.0',
        rules: [
          { id: '941160', msg: 'Cross-site Scripting', file: 'REQUEST-941-XSS.conf', category: 'ruleset.xss', raw: 'SecRule ARGS "@contains <script>" "id:941160"' },
          { id: '942100', msg: 'SQL Injection', file: 'REQUEST-942-SQLI.conf', category: 'ruleset.sqli', raw: 'SecRule REQUEST_URI "@contains union" "id:942100"' },
        ],
      },
    }
  }
  if (url.startsWith('/security/crs/rules/')) {
    return { data: { content: 'SecRule REQUEST_URI "@contains test" "id:942100"', size: 40 } }
  }
  return { data: [] }
}
;(globalThis as unknown as Record<string, unknown>).__p3w3TwelveGet = getMock

const mountView = async (): Promise<{ state: LookupState; app: App<Element>; cleanup: () => void }> => {
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp({ render: () => h(SecurityRules as never) }) as unknown as App<Element>
  app.use(ElementPlus as never)
  app.use(i18nMod.i18n as never)
  const mountErrors: unknown[] = []
  app.config.errorHandler = (err: unknown) => { mountErrors.push(err) }
  app.mount(host)
  await nextTick()
  const internal = (app._instance as unknown as { subTree: { component: { setupState: LookupState } } }).subTree.component
  const state = internal.setupState
  if (typeof state.openRuleContent !== 'function' || typeof state.ruleLookup !== 'function') {
    throw new Error(`SecurityRules setupState 未暴露 ruleLookup/openRuleContent：keys=${Object.keys(internal.setupState).slice(0, 10).join(',')}`)
  }
  return {
    state,
    app,
    cleanup: () => { app.unmount(); host.remove(); document.querySelectorAll('.el-overlay').forEach((el) => el.remove()) },
  }
}

test('规则预览按 ID 查原文对照：首次查询拉一次索引并命中对应规则原文', async () => {
  const view = await mountView()
  try {
    await view.state.openRuleContent({ filename: 'REQUEST-942-SQLI.conf' })
    await nextTick()
    const before = indexFetchCount
    view.state.ruleIdQuery = '942100'
    await view.state.ruleLookup()
    await nextTick()
    assert.equal(indexFetchCount - before, 1, '索引首次加载应恰好发起一次 GET /security/crs/rule-index')
    assert.equal(view.state.ruleLookupState, '')
    assert.ok(view.state.lookedUpRule, '首次查询应找到规则 942100')
    assert.equal(view.state.lookedUpRule!.id, '942100')
    assert.ok(view.state.lookedUpRule!.raw.includes('942100'), '应显示后端下发的规则原文 raw')
  } finally {
    view.cleanup()
  }
})

test('规则预览同一次弹框会话内连续按 ID 查找不得重复拉取全量索引', async () => {
  const view = await mountView()
  try {
    await view.state.openRuleContent({ filename: 'REQUEST-942-SQLI.conf' })
    await nextTick()
    const before = indexFetchCount
    view.state.ruleIdQuery = '942100'
    await view.state.ruleLookup()
    view.state.ruleIdQuery = '941160'
    await view.state.ruleLookup()
    view.state.ruleIdQuery = '941160'
    await view.state.ruleLookup()
    await nextTick()
    const fetched = indexFetchCount - before
    assert.equal(view.state.ruleLookupState, '')
    assert.ok(view.state.lookedUpRule && view.state.lookedUpRule.id === '941160', '最后一次查询应命中 941160')
    assert.ok(
      fetched <= 1,
      `同一次弹框会话内连续 3 次按 ID 查找应直接复用内存索引（最多 1 次 HTTP 拉索引），实际发起了 ${fetched} 次 GET /security/crs/rule-index`,
    )
  } finally {
    view.cleanup()
  }
})
