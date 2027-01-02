// 防护规则 CRS 分类服务端筛选（下拉全库分类、切换分类回第 1 页并带 category 请求、
// 翻页保留筛选、表格渲染服务端返回集）与规则分值危险分档单源的行为验收。
// 运行：cd web && node --test tests/crsCategoryFilterAndRuleScore.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { pathToFileURL, fileURLToPath } from 'node:url'
import type { App } from 'vue'
import { JSDOM } from 'jsdom'

import { anomalySeverity, overlayDetectionGrade, ANOMALY_SCORE_HIGH, ANOMALY_SCORE_MID } from '../src/utils/severityScale.ts'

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
  'virtual:crs-cat-api': `
export class ApiRequestError extends Error {
  constructor(message, status, data) { super(message); this.status = status; this.data = data }
}
export const request = new Proxy({
  get(url, cfg) { return globalThis.__crsCatSpecGet(url, cfg) },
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
  'virtual:crs-cat-auth': `export function useAuthStore() { return { readOnlyReason: null, readOnlyMessage: '', isSlaveNode: false, currentPage: '', setCurrentPage() {} } }`,
  'virtual:crs-cat-feedback': `export const toast = new Proxy({}, { get: () => () => {} }); export default toast`,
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
        const id = 'crscatspec'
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
    if (specifier === '@/utils/api') return { url: 'virtual:crs-cat-api', shortCircuit: true }
    if (specifier === '@/stores/auth' || specifier === '@/stores/auth.ts') return { url: 'virtual:crs-cat-auth', shortCircuit: true }
    if (specifier === '@/utils/feedback') return { url: 'virtual:crs-cat-feedback', shortCircuit: true }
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

// 必须先装 JSDOM 宿主与模块钩子再动态加载组件/ElementPlus/i18n，静态 import 会提前执行渲染器初始化。
const { createApp, h, nextTick } = await import('vue')
const { default: ElementPlus } = (await import('element-plus')) as { default: Record<string, unknown> }
const i18nMod = (await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)) as unknown as { i18n: { global: { locale: { value: string } } } }
i18nMod.i18n.global.locale.value = 'zh-CN'
const SecurityRules = (await import(pathToFileURL(targetSfcPath).href)).default
const { drainMicrotasks } = await import('./_helpers.ts')

const fullCategories = ['ruleset.lfi', 'ruleset.sqli', 'ruleset.xss', 'ruleset.rce']
const crsRequests: string[] = []

const getMock = async (url: string): Promise<unknown> => {
  if (url.startsWith('/security/crs/rules?')) {
    crsRequests.push(url)
    const u = new URL(url, 'https://localhost')
    const cat = u.searchParams.get('category') || ''
    const page = Number(u.searchParams.get('page') || '1')
    if (cat === 'ruleset.sqli') {
      // 第 2 页返回服务端空行形态（模拟跨页分类只在部分页出现）；第 1 页返回 1 行
      const rows = page === 1 ? [{ filename: 'REQUEST-942-SQLI.conf', category: 'ruleset.sqli', size: 100, updated_at: '' }] : []
      return { data: { rules: rows, total: 1, page, page_size: 10, categories: fullCategories } }
    }
    return {
      data: {
        rules: [{ filename: 'REQUEST-930-LFI.conf', category: 'ruleset.lfi', size: 200, updated_at: '' }],
        total: 27,
        page,
        page_size: 10,
        categories: fullCategories,
      },
    }
  }
  if (url === '/security/crs/rule-index') return { data: { version: '', rules: [] } }
  if (url.startsWith('/security/reconcile/stale')) return { data: { crs: [], geo: [], lists: [] } }
  if (url.startsWith('/security/threat-lib') || url.startsWith('/security/crawler-lib')) {
    return { data: { sources: [], auto_update: true, total_entries: 0, schedule_days: [1, 2, 3, 4, 5, 6, 7], schedule_time: '04:00' } }
  }
  return { data: [] }
}
;(globalThis as unknown as Record<string, unknown>).__crsCatSpecGet = getMock

interface CrsState {
  page: number
  pageSize: number
  total: number
  rules: Array<{ filename: string; category: string }>
  crsCategoryFilter: string
  crsCategoryOptions: string[]
  fetchRules: () => Promise<void>
}

const mountView = async (): Promise<{ state: CrsState; host: HTMLElement; mountErrors: unknown[]; cleanup: () => void }> => {
  crsRequests.length = 0
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp({ render: () => h(SecurityRules as never) }) as unknown as App<Element>
  app.use(ElementPlus as never)
  app.use(i18nMod.i18n as never)
  const mountErrors: unknown[] = []
  app.config.errorHandler = (err: unknown) => { mountErrors.push(err) }
  app.mount(host)
  await nextTick()
  await drainMicrotasks(120)
  const internal = (app._instance as unknown as { subTree: { component: { setupState: CrsState } } }).subTree.component
  return {
    state: internal.setupState,
    host,
    mountErrors,
    cleanup: () => { app.unmount(); host.remove(); document.querySelectorAll('.el-overlay').forEach((el) => el.remove()) },
  }
}

test('CRS 分类切换：重置回第 1 页并带 category 请求服务端，表格与 total 直接消费服务端结果，下拉含全库分类', async () => {
  const view = await mountView()
  try {
    assert.ok(view.state.crsCategoryOptions.includes('ruleset.xss'), '下拉候选应含不在当前页规则里的全库分类 ruleset.xss')
    view.state.page = 3
    crsRequests.length = 0
    view.state.crsCategoryFilter = 'ruleset.sqli'
    await nextTick()
    await drainMicrotasks(80)
    assert.equal(view.state.page, 1, '切换分类必须把页码重置为 1')
    assert.ok(crsRequests.length >= 1, '切换分类必须重新请求服务端')
    const lastUrl = crsRequests[crsRequests.length - 1]
    const u = new URL(lastUrl, 'https://localhost')
    assert.equal(u.searchParams.get('category'), 'ruleset.sqli', '请求必须带 category 参数')
    assert.equal(u.searchParams.get('page'), '1', '请求页码必须为 1')
    assert.equal(view.state.total, 1, '分页 total 必须取服务端过滤后 total')
    assert.equal(view.state.rules.length, 1, '表格行数直接等于服务端返回行数')

    // 翻页保留分类参数；清空筛选重新不带 category 回第 1 页
    crsRequests.length = 0
    view.state.page = 2
    await view.state.fetchRules()
    assert.equal(new URL(crsRequests[0], 'https://localhost').searchParams.get('page'), '2')
    assert.equal(new URL(crsRequests[0], 'https://localhost').searchParams.get('category'), 'ruleset.sqli')

    crsRequests.length = 0
    view.state.crsCategoryFilter = ''
    await nextTick()
    await drainMicrotasks(80)
    const clearedUrl = new URL(crsRequests[crsRequests.length - 1], 'https://localhost')
    assert.equal(clearedUrl.searchParams.get('category'), null, '清空分类后不得再带 category 参数')
    assert.equal(clearedUrl.searchParams.get('page'), '1')
    assert.deepEqual(view.mountErrors, [], 'CRS 筛选交互期间组件不得产生渲染/运行时异常')
    await drainMicrotasks(120)
  } finally {
    view.cleanup()
  }
})

test('规则分值危险分档单源：单规则配置分 3/5 为低、10 为中，翻倍后会跨档（后端修正分前前端映射一致）', () => {
  assert.equal(anomalySeverity(3), 'low')
  assert.equal(anomalySeverity(5), 'low')
  assert.equal(anomalySeverity(10), 'mid')
  assert.equal(anomalySeverity(20), 'high')
  assert.equal(anomalySeverity(ANOMALY_SCORE_MID), 'mid')
  assert.equal(anomalySeverity(ANOMALY_SCORE_HIGH), 'high')
  assert.equal(overlayDetectionGrade(anomalySeverity(10), 'blocked'), 'mid')
})
