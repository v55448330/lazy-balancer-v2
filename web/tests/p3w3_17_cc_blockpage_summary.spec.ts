// 关联规则底部拦截页归属汇总：阶段 2（CC/人机防护）由 lb_human 插件直接渲染，
// 不经错误路由逐策略归因/链首有页兜底。汇总行必须如实说明 CC 优先策略页与内置页口径，
// 不得对纯阶段 2 或混合策略的阶段 2 部分承诺「显示链上首个有页策略的兜底页」。
// 运行：cd web && node --test tests/p3w3_17_cc_blockpage_summary.spec.ts

import { test, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { JSDOM } from 'jsdom'
import { setTimeout as delay } from 'node:timers/promises'
import type { App, Component, SetupContext } from 'vue'
import type { Pinia } from 'pinia'

const requireFromWeb = createRequire(import.meta.url)
const { parse, compileScript } = requireFromWeb('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Parameters<typeof compileScript>[0]; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: { id: string }) => { content: string }
}

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = pathToFileURL(path.join(webDir, 'node_modules/vue/dist/vue.runtime.esm-bundler.js')).href

const server = http.createServer((req, res) => {
  const url = req.url ?? ''
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  if (url.startsWith('/api/v1/license')) {
    res.statusCode = 200
    res.end(JSON.stringify({ code: 0, data: { rule_packs: [] } }))
    return
  }
  res.statusCode = 200
  res.end(JSON.stringify({ code: 0, data: [] }))
})
const listenGate = Promise.withResolvers<void>()
server.listen(0, '127.0.0.1', () => listenGate.resolve())
await listenGate.promise
const serverAddress = server.address()
const serverPort = typeof serverAddress === 'object' && serverAddress !== null ? serverAddress.port : 0
after(() => server.close())

const dom = new JSDOM('<!doctype html><html><body></body></html>', {
  pretendToBeVisual: true,
  url: `http://127.0.0.1:${serverPort}/`,
})
const domWindow = dom.window as unknown as Record<string, unknown>
for (const key of [
  'window', 'document', 'navigator', 'HTMLElement', 'HTMLInputElement', 'SVGElement', 'Element', 'Node',
  'Event', 'MouseEvent', 'KeyboardEvent', 'CustomEvent', 'FocusEvent', 'MutationObserver', 'ResizeObserver',
  'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame', 'localStorage', 'sessionStorage',
  'FormData', 'XMLHttpRequest', 'Blob', 'File', 'FileReader', 'location', 'history', 'DOMRect',
]) {
  if (domWindow[key]) Object.defineProperty(globalThis, key, { value: domWindow[key], writable: true, configurable: true })
}
const winWithMedia = dom.window as unknown as { matchMedia: (q: string) => unknown }
winWithMedia.matchMedia = () => ({
  matches: false, addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {},
})
dom.window.localStorage.setItem('token', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDgwMDB9.fake')

const dataModule = (source: string): string => `data:text/javascript,${encodeURIComponent(source)}`
const stubComponentUrl = dataModule('export default { name: "StubChild", render: () => null }')
const emptyModuleUrl = dataModule('export default {}')
const stubChildTag = 'spec-p3w3-17-stub-child'

const hasFile = (candidate: string): boolean => fs.existsSync(candidate) && fs.statSync(candidate).isFile()

registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith('.css')) return { format: 'module', source: 'export default {}', shortCircuit: true }
    return nextLoad(url, context)
  },
  resolve(specifier, context, nextResolve) {
    if (specifier === 'vue') return { url: vueModuleUrl, shortCircuit: true }
    if (specifier === stubChildTag || specifier.endsWith('.vue') || specifier.includes('/style/css')) {
      return { url: specifier.includes('/style/css') ? emptyModuleUrl : stubComponentUrl, shortCircuit: true }
    }
    if (specifier.endsWith('.css')) return { url: emptyModuleUrl, shortCircuit: true }
    if (specifier.startsWith('@/')) {
      const target = specifier.slice(2)
      for (const candidate of [path.join(srcDir, target), `${path.join(srcDir, target)}.ts`, path.join(srcDir, target, 'index.ts')]) {
        if (hasFile(candidate)) {
          if (candidate.endsWith('.vue')) return { url: stubComponentUrl, shortCircuit: true }
          return { url: pathToFileURL(candidate).href, shortCircuit: true }
        }
      }
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL?.startsWith('file://')) {
      const base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier)
      for (const candidate of [base, `${base}.ts`, `${base}.vue`, path.join(base, 'index.ts')]) {
        if (hasFile(candidate)) {
          if (candidate.endsWith('.vue')) return { url: stubComponentUrl, shortCircuit: true }
          return { url: pathToFileURL(candidate).href, shortCircuit: true }
        }
      }
    }
    if (context.parentURL?.startsWith('data:') || context.parentURL?.startsWith('virtual:')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    if (!specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.includes(':')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    return nextResolve(specifier, context)
  },
})

const vueSpec = 'vue'
const piniaSpec = 'pinia'
const { createApp, nextTick } = await import(vueSpec) as typeof import('vue')
const { createPinia, setActivePinia } = await import(piniaSpec) as typeof import('pinia')
const { i18n } = await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href) as typeof import('../src/i18n/index.ts')

const sharedPinia = createPinia()
const piniaHostApp = createApp({ render: () => null })
piniaHostApp.use(sharedPinia)
piniaHostApp.mount(document.createElement('div'))
setActivePinia(sharedPinia)

const sleep = delay

const loadPolicyEditor = async (): Promise<{ bindings: Record<string, { value: unknown } & Record<string, unknown>>; app: App<Element> }> => {
  const sfcFile = path.join(srcDir, 'views/security/SecurityPolicies.vue')
  const parsed = parse(fs.readFileSync(sfcFile, 'utf8'), { filename: sfcFile })
  if (parsed.errors.length > 0) throw new Error('SecurityPolicies SFC parse failed')
  let compiledJs = stripTypeScriptTypes(compileScript(parsed.descriptor, { id: 'p3w3-seventeen' }).content, { mode: 'strip' })
  compiledJs = compiledJs.replace(/from\s+['"]([^'"]+\.vue)['"]/g, `from '${stubChildTag}'`)
  const loaded: { default: Record<string, unknown> & { setup?: (props: object, ctx: object) => Record<string, unknown> } } =
    await import(dataModule(compiledJs))
  const component = loaded.default
  const originalSetup = component.setup
  if (!originalSetup) throw new Error('SecurityPolicies compiled setup missing')
  let captured: Record<string, unknown> | null = null
  component.setup = (props: object, ctx: object): Record<string, unknown> => {
    const result = originalSetup(props, ctx)
    captured = result
    return result
  }
  const app = createApp(component as never)
  app.use(sharedPinia as Pinia)
  app.use(i18n as never)
  app.mount(document.createElement('div'))
  await sleep(200)
  if (!captured) throw new Error('SecurityPolicies setup did not run')
  return { bindings: captured as never, app: app as unknown as App<Element> }
}

const setupScenario = async (policyType: string, mode: string, selfBlockPageId: number) => {
  i18n.global.locale.value = 'zh-CN'
  const { bindings, app } = await loadPolicyEditor()
  const refVal = <T>(key: string): T => (bindings[key] as unknown as { value: T }).value
  bindings.editingId.value = 9
  bindings.editingPolicyType.value = policyType
  const defaultFormFn = bindings.defaultForm as unknown as () => Record<string, unknown>
  bindings.form.value = {
    ...defaultFormFn(),
    name: '当前策略',
    mode,
    block_page_id: selfBlockPageId,
    human_verify_mode: policyType === 'stage2' || policyType === 'mixed' ? 'auto' : 'off',
    cc_detect_enabled: policyType === 'stage2' || policyType === 'mixed',
  }
  refVal<unknown[]>('blockPages').splice(0, refVal<unknown[]>('blockPages').length,
    { id: 5, name: '品牌拦截页', content: '<html>brand</html>' },
    { id: 7, name: '本策略页', content: '<html>self</html>' },
  )
  bindings.blockPagesLoaded.value = true
  bindings.allRules.value = [{ caddy_id: 'r1', name: '规则一', protocol: 'http', domain: 'example.com', listen_port: 443, enable_tls: true }]
  bindings.securityBindings.value = {
    r1: [
      { policy_id: 1, name: '链首品牌策略', enabled: true, block_page_id: 5, block_status_code: 403 },
      { policy_id: 9, name: '当前策略', enabled: true, block_page_id: selfBlockPageId, block_status_code: 403 },
    ],
  }
  bindings.boundRules.value = ['r1']
  await nextTick()
  return { summary: () => String((bindings.bindingsSummaryLine as unknown as { value: unknown }).value), app }
}

const assertStage2ExceptionExplained = (text: string, label: string): void => {
  assert.match(text, /人机|挑战|CC/, `${label}汇总必须说明 CC/人机拦截页归属：${text}`)
  assert.match(text, /内置|默认|优先/, `${label}汇总必须说明优先策略页或内置页口径：${text}`)
}

test('纯阶段 2 策略汇总不得承诺逐策略页或链首有页兜底，须说明 CC 优先策略页/内置页规则', async (t) => {
  const view = await setupScenario('stage2', 'off', 0)
  t.after(() => view.app.unmount())
  const zh = view.summary()
  assert.ok(!zh.includes('首个启用拦截页'), `纯阶段 2 汇总不得承诺「首个启用拦截页」兜底：${zh}`)
  assert.ok(!zh.includes('分别显示该策略自己配置的拦截页'), `纯阶段 2 汇总不得承诺逐策略各自显示自己的页：${zh}`)
  assertStage2ExceptionExplained(zh, '纯阶段 2')

  i18n.global.locale.value = 'en'
  await nextTick()
  const en = view.summary()
  assert.ok(!/first page-enabled policy/i.test(en), `英文纯阶段 2 汇总不得承诺链首有页兜底：${en}`)
  assert.match(en, /CC|challenge|human/i, `英文纯阶段 2 汇总须说明 CC 渲染口径：${en}`)
})

test('混合策略汇总在阶段 1/3 说明之外补充阶段 2 例外规则', async (t) => {
  const view = await setupScenario('mixed', 'blocking', 7)
  t.after(() => view.app.unmount())
  const text = view.summary()
  assert.ok(text.includes('分别显示该策略自己配置的拦截页'), `混合策略仍保留阶段 1/3 归因说明：${text}`)
  assertStage2ExceptionExplained(text, '混合策略')
})

test('正常对照：纯阶段 3 与响应头策略的关联汇总保持原有语义', async (t) => {
  const stage3 = await setupScenario('stage3', 'blocking', 7)
  t.after(() => stage3.app.unmount())
  const stage3Text = stage3.summary()
  assert.ok(stage3Text.includes('已关联 1 条规则') && stage3Text.includes('分别显示该策略自己配置的拦截页'), `纯阶段 3 汇总保持原口径：${stage3Text}`)
  assert.ok(!/人机|挑战/.test(stage3Text), `纯阶段 3 汇总不应混入阶段 2 人机页说明：${stage3Text}`)

  const headers = await setupScenario('response_headers', 'off', 0)
  t.after(() => headers.app.unmount())
  assert.ok(!headers.summary().includes('首个启用拦截页'), `响应头策略走独立汇总文案：${headers.summary()}`)
})
