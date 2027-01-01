// 规则集页规则索引查询失败态 与 IP 地理库 IPv6 开关标签/确认语义 的行为测试。
//
// 1) 规则索引查询：真实 SecurityRules.vue 编译 setup() 绑定 + 真实 useCrsRuleIndex
//    组合子（单例 loaded 标志）。索引接口 500 时不得呈现「没有匹配的规则」或
//    「规则不在当前规则库里」假空态，须暴露加载失败/重试状态；接口 200 空结果时
//    正常显示无匹配。
// 2) IP 地理库弹框：真实 ip2regionSourceRows + 真实 RuleLibUpdateDialog.vue 编译
//    模板（真实 ElTable / ElSwitch 渲染到 jsdom）——IPv6 行开关若控制 IPv6 归属解析
//    启停，列归属/标签/可访问名称必须明示该语义，不得挂在无说明的「自动更新」列下
//    冒充库自动更新；切换 v6_enabled 前弹确认说明地域解析/拦截口径影响。

import { test, after } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { JSDOM } from 'jsdom'

const requireFromWeb = createRequire(import.meta.url)
const { parse, compileScript } = requireFromWeb('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Parameters<typeof compileScript>[0]; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: { id: string; inlineTemplate?: boolean }) => { content: string }
}

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = pathToFileURL(path.join(webDir, 'node_modules/vue/dist/vue.runtime.esm-bundler.js')).href

// —— jsdom 宿主（在动态装载 Vue SFC / element-plus 之前完成）——
const dom = new JSDOM('<!doctype html><html><body></body></html>', {
  pretendToBeVisual: true,
  url: 'https://panel.local/',
})
const domWindow = dom.window as unknown as Record<string, unknown>
for (const key of [
  'window', 'document', 'navigator', 'HTMLElement', 'HTMLInputElement', 'SVGElement', 'Element', 'Node',
  'Event', 'MouseEvent', 'KeyboardEvent', 'CustomEvent', 'FocusEvent', 'MutationObserver', 'ResizeObserver',
  'getComputedStyle', 'requestAnimationFrame', 'cancelAnimationFrame', 'localStorage', 'sessionStorage',
  'location', 'history', 'DOMRect',
]) {
  if (domWindow[key]) Object.defineProperty(globalThis, key, { value: domWindow[key], writable: true, configurable: true })
}
const winMatchMedia = dom.window as unknown as { matchMedia: (q: string) => unknown }
winMatchMedia.matchMedia = () => ({
  matches: false, addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {},
})

const dataModule = (source: string): string => `data:text/javascript,${encodeURIComponent(source)}`
const stubComponentUrl = dataModule('export default { name: "StubChild", render: () => null }')
const emptyModuleUrl = dataModule('export default {}')

// @/utils/api 替身：所有出站请求转入宿主可编程回调 globalThis.__specHttp（返回值结构按调用方契约给出）
const stubApiUrl = dataModule(`
export const request = new Proxy({}, { get: (_t, m) => (...args) => globalThis.__specHttp(m, ...args) })
export const mfaAwareSuccess = (m) => { if (globalThis.__specToast) globalThis.__specToast(m) }
export const normalizeMfaCodeInput = (s) => String(s).trim()
export const validateRecoveryOrTotpInput = () => true
export const sanitizeTotpDigits = (s) => String(s)
export const suspendSessionExpiredHandling = () => {}
export const isTokenExpired = () => false
export class ApiRequestError extends Error {}
`)

const hasFile = (candidate: string): boolean => fs.existsSync(candidate) && fs.statSync(candidate).isFile()

registerHooks({
  load(url, context, nextLoad) {
    if (url.endsWith('.css')) return { format: 'module', source: 'export default {}', shortCircuit: true }
    return nextLoad(url, context)
  },
  resolve(specifier, context, nextResolve) {
    if (specifier === 'vue') return { url: vueModuleUrl, shortCircuit: true }
    if (specifier.endsWith('.css') || specifier.includes('/style/css')) return { url: emptyModuleUrl, shortCircuit: true }
    if (specifier.endsWith('.vue')) return { url: stubComponentUrl, shortCircuit: true }
    if (specifier === '@/utils/api') return { url: stubApiUrl, shortCircuit: true }
    if (specifier.startsWith('@/')) {
      const target = specifier.slice(2)
      for (const candidate of [path.join(srcDir, target), `${path.join(srcDir, target)}.ts`, path.join(srcDir, target, 'index.ts')]) {
        if (hasFile(candidate)) {
          if (candidate.endsWith('.vue')) return { url: stubComponentUrl, shortCircuit: true }
          if (candidate.endsWith('/utils/api.ts')) return { url: stubApiUrl, shortCircuit: true }
          return { url: pathToFileURL(candidate).href, shortCircuit: true }
        }
      }
    }
    if ((specifier.startsWith('./') || specifier.startsWith('../')) && context.parentURL?.startsWith('file://')) {
      const base = path.resolve(path.dirname(fileURLToPath(context.parentURL)), specifier)
      for (const candidate of [base, `${base}.ts`, path.join(base, 'index.ts')]) {
        if (hasFile(candidate)) {
          if (candidate.endsWith('.vue')) return { url: stubComponentUrl, shortCircuit: true }
          if (candidate.endsWith('/utils/api.ts')) return { url: stubApiUrl, shortCircuit: true }
          return { url: pathToFileURL(candidate).href, shortCircuit: true }
        }
      }
    }
    const resolved = !specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.includes(':')
      ? nextResolve(specifier, { ...context, parentURL: webPkgUrl })
      : nextResolve(specifier, context)
    if (resolved.url.endsWith('/src/utils/api.ts')) return { url: stubApiUrl, shortCircuit: true }
    return resolved
  },
})

// 说明：必须在模块钩子与 jsdom 安装之后动态装载被测模块图（模块装载边界测试夹具）
const vueSpec = 'vue'
const piniaSpec = 'pinia'
const elementPlusSpec = 'element-plus'
const VueMod = await import(vueSpec)
const { createApp, h, nextTick, unref } = VueMod
const { createPinia } = await import(piniaSpec)
const ElementPlusMod = await import(elementPlusSpec)
const { i18n } = await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href)
const { useCrsRuleIndex } = await import(pathToFileURL(path.join(srcDir, 'composables/useCrsRuleIndex.ts')).href)

i18n.global.locale.value = 'zh-CN'

interface HttpCall {
  method: string
  url: string
  body?: unknown
}

type HttpBehavior = (method: string, url: string, body: unknown) => unknown | Promise<unknown>
const specHost = globalThis as unknown as { __specHttp: HttpBehavior }

const makeHttpHandler = (indexBehavior: 'fail-500' | 'ok-with-rule' | 'ok-empty', calls: HttpCall[]): HttpBehavior => {
  return async (method: string, url: string, body: unknown): Promise<unknown> => {
    calls.push({ method, url, body })
    if (method === 'put') return { messageKey: 'security.updated', data: {} }
    if (url === '/security/crs/rule-index') {
      if (indexBehavior === 'fail-500') {
        const failure = new Error('HTTP 500 Internal Server Error') as Error & { response?: { status: number } }
        failure.response = { status: 500 }
        throw failure
      }
      const rules = indexBehavior === 'ok-with-rule'
        ? [{ id: '942100', msg: 'SQL injection', file: 'REQUEST-942.conf', category: 'sqli', raw: 'SecRule ARGS "@rx attack" "id:942100"' }]
        : []
      return { data: { version: 'test-index', rules } }
    }
    return {
      data: {
        items: [], rules: [], list: [], total: 0, sources: [], version: '', auto_update: true,
        update_status: 'success', schedule_days: [1, 2], schedule_time: '04:00',
      },
    }
  }
}

// 挂载 SecurityRules.vue 的真实 setup()（保留返回绑定对象，渲染置空以便直接调用页面动作函数）
const mountSecurityRulesLogic = async (t: TestContext): Promise<Record<string, unknown>> => {
  const sfcFile = path.join(srcDir, 'views/security/SecurityRules.vue')
  const parsed = parse(fs.readFileSync(sfcFile, 'utf8'), { filename: sfcFile })
  assert.equal(parsed.errors.length, 0, 'SecurityRules.vue SFC 解析必须成功')
  const js = stripTypeScriptTypes(compileScript(parsed.descriptor, { id: 'security-rules-state-spec' }).content, { mode: 'strip' })
  const loaded: { default: Record<string, unknown> } = await import(dataModule(js))
  const component = loaded.default
  const setupFn = component.setup as (props: object, ctx: object) => Record<string, unknown>
  let captured: Record<string, unknown> | null = null
  const wrapped = {
    ...component,
    setup(props: object, ctx: object): () => null {
      captured = setupFn(props, ctx)
      return () => null
    },
  }
  const app = createApp(wrapped as never)
  app.use(createPinia())
  app.use(i18n)
  const host = document.createElement('div')
  document.body.appendChild(host)
  app.mount(host)
  t.after(() => { app.unmount(); host.remove() })
  await delay(80)
  if (!captured) throw new Error('SecurityRules setup 未执行')
  const bindings: Record<string, unknown> = captured
  return bindings
}

// 从页面 setup 暴露的状态中提取「规则查询/索引加载错误」信号（不绑定某个具体新增变量名）：
// 1) 名称含 lookup/index 且含 error/fail 的 ref/字符串值；
// 2) ruleLookupState / toolbarLookupState 进入非空且非 notfound/正常态 的新错误态。
const lookupErrorSignals = (bindings: Record<string, unknown>): unknown[] => {
  const signals: unknown[] = []
  for (const [key, raw] of Object.entries(bindings)) {
    if (!/(lookup|ruleindex|crsindex)/i.test(key) || !/error|fail/i.test(key)) continue
    const value = unref(raw)
    if (value === true || (typeof value === 'string' && value.trim() !== '')) signals.push(value)
  }
  for (const key of ['ruleLookupState', 'toolbarLookupState', 'toolbarRuleLookupState']) {
    const value = unref(bindings[key])
    if (typeof value === 'string' && value !== '' && value !== 'notfound' && !/^(idle|done|found|empty|ok)$/i.test(value)) {
      signals.push(value)
    }
  }
  return signals
}

const strArrayOf = (raw: unknown): string[] => {
  if (!Array.isArray(raw)) return []
  return raw.map((item: unknown) => {
    if (typeof item === 'object' && item !== null && 'id' in item) return String(item.id)
    return String(item)
  })
}

// —— LB 目标 1：规则索引接口故障不得误报无匹配 ——

test('规则索引接口 500 失败时工具栏与弹框查询均不显示假空态且给出加载失败/重试错误状态', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const calls: HttpCall[] = []
  specHost.__specHttp = makeHttpHandler('fail-500', calls)
  const bindings = await mountSecurityRulesLogic(t)

  const toolbarRuleQuery = bindings.toolbarRuleQuery as { value: string }
  const ruleIdQuery = bindings.ruleIdQuery as { value: string }
  toolbarRuleQuery.value = '942100'
  ruleIdQuery.value = '942100'
  await (bindings.runToolbarRuleLookup as () => Promise<void>)()
  await (bindings.ruleLookup as () => Promise<void>)()

  const composableIndex = useCrsRuleIndex() as { loaded: { value: boolean } }
  const toolbarDone = unref(bindings.toolbarLookupDone)
  const toolbarResults = unref(bindings.toolbarLookupResults) as unknown[]
  const lookupState = unref(bindings.ruleLookupState)

  assert.equal(composableIndex.loaded.value, false, '前提核对：索引接口失败后组合子 loaded 应为 false')
  assert.ok(calls.some((call) => call.url === '/security/crs/rule-index'), '前提核对：查询确实触发了规则索引请求')
  assert.notEqual(lookupState, 'notfound', '索引未加载成功时弹框查询不得置为 notfound（否则渲染「规则不在当前规则库里」）')
  assert.notEqual(Boolean(toolbarDone) && toolbarResults.length === 0, true, '索引加载失败时工具栏不得展示空结果「没有匹配的规则」')
  assert.ok(lookupErrorSignals(bindings).length > 0, '索引加载失败时须存在可展示的错误/重试状态（供模板渲染失败提示）')
})

test('对照：规则索引接口 200 正常返回但规则确实不存在时正常显示无匹配与不在库中', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const calls: HttpCall[] = []
  specHost.__specHttp = makeHttpHandler('ok-empty', calls)
  const bindings = await mountSecurityRulesLogic(t)

  ;(bindings.toolbarRuleQuery as { value: string }).value = '999999'
  ;(bindings.ruleIdQuery as { value: string }).value = '999999'
  await (bindings.runToolbarRuleLookup as () => Promise<void>)()
  await (bindings.ruleLookup as () => Promise<void>)()

  const composableIndex = useCrsRuleIndex() as { loaded: { value: boolean } }
  assert.equal(composableIndex.loaded.value, true, '索引 200 加载成功后 loaded 必须为 true')
  assert.equal(unref(bindings.ruleLookupState), 'notfound', '索引就绪且查不到时弹框正常显示「不在当前规则库里」')
  assert.equal(unref(bindings.toolbarLookupDone), true)
  assert.equal((unref(bindings.toolbarLookupResults) as unknown[]).length, 0)
  assert.equal(lookupErrorSignals(bindings).length, 0, '索引加载成功时不应出现索引错误标志')
})

test('对照：规则索引接口 200 正常返回含目标规则时工具栏与弹框均命中规则 942100', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const calls: HttpCall[] = []
  specHost.__specHttp = makeHttpHandler('ok-with-rule', calls)
  const bindings = await mountSecurityRulesLogic(t)

  ;(bindings.toolbarRuleQuery as { value: string }).value = '942100'
  ;(bindings.ruleIdQuery as { value: string }).value = '942100'
  await (bindings.runToolbarRuleLookup as () => Promise<void>)()
  await (bindings.ruleLookup as () => Promise<void>)()

  assert.deepEqual(strArrayOf(unref(bindings.toolbarLookupResults)), ['942100'])
  const lookedUp = unref(bindings.lookedUpRule) as { id?: string } | null
  assert.equal(lookedUp?.id, '942100')
  assert.equal(unref(bindings.ruleLookupState), '')
  assert.equal(lookupErrorSignals(bindings).length, 0)
})

// —— LB 目标 2：IP 地理库 IPv6 行开关标签与 v-model 语义一致 ——

interface SourceRowShape {
  key: string
  name: string
  autoUpdate?: boolean
  source?: unknown
}

const mountIp2RegionDialogTable = async (t: TestContext, rows: SourceRowShape[]): Promise<HTMLElement> => {
  const sfcFile = path.join(srcDir, 'components/RuleLibUpdateDialog.vue')
  const parsed = parse(fs.readFileSync(sfcFile, 'utf8'), { filename: sfcFile })
  assert.equal(parsed.errors.length, 0)
  const js = stripTypeScriptTypes(compileScript(parsed.descriptor, { id: 'rulelib-update-dlg-spec', inlineTemplate: true }).content, { mode: 'strip' })
  const loaded: { default: object } = await import(dataModule(js))
  const host = document.createElement('div')
  document.body.appendChild(host)

  // el-dialog 用轻量壳桩（避免 teleport 焦点陷阱干扰表格 DOM 查询），表格与开关用真实 Element Plus 组件
  const dialogStub = {
    setup(_props: Record<string, unknown>, ctx: { slots: { default?: () => unknown[] } }): () => unknown {
      return () => h('div', { class: 'spec-dialog-body' }, ctx.slots.default ? ctx.slots.default() : [])
    },
  }
  const root = {
    render: () => h(loaded.default, {
      visible: true,
      icon: {},
      title: 'IP 地理库更新详情',
      subtitle: '',
      sourcesTitle: '数据来源',
      rows,
      days: [1, 2],
      time: '04:00',
      logs: '',
      autoRefresh: false,
      logKey: 'ip2region',
      running: false,
    }),
  }
  const app = createApp(root as never)
  app.component('el-dialog', dialogStub as never)
  app.component('el-table', ElementPlusMod.ElTable as never)
  app.component('el-table-column', ElementPlusMod.ElTableColumn as never)
  app.component('el-switch', ElementPlusMod.ElSwitch as never)
  app.component('el-text', ElementPlusMod.ElText as never)
  app.use(i18n)
  app.mount(host)
  t.after(() => { app.unmount(); host.remove() })
  await nextTick()
  await delay(120)
  await nextTick()
  return host
}

interface V6SwitchInfo {
  element: Element
  header: string
  ariaLabel: string
  cellText: string
  checked: boolean
}

const collectV6RowSwitches = (host: HTMLElement, headerLabel: string): { headers: string[]; switches: V6SwitchInfo[] } => {
  const headers = Array.from(host.querySelectorAll('thead th')).map((th) => (th.textContent ?? '').trim())
  const bodyRows = Array.from(host.querySelectorAll('tbody tr'))
  const v6RowEl = bodyRows.find((tr) => (tr.textContent ?? '').includes('IPv6'))
  assert.ok(v6RowEl, '来源表必须渲染 IPv6 数据源行')
  const switches: V6SwitchInfo[] = []
  if (!v6RowEl) return { headers, switches }
  const cells = Array.from(v6RowEl.querySelectorAll('td'))
  for (const cell of cells) {
    const cellIndex = cells.indexOf(cell)
    for (const sw of cell.querySelectorAll('.el-switch')) {
      const innerInputAria = sw.querySelector('input')?.getAttribute('aria-label') ?? ''
      switches.push({
        element: sw,
        header: headers[cellIndex] ?? headerLabel,
        ariaLabel: sw.getAttribute('aria-label') || innerInputAria || sw.getAttribute('title') || '',
        cellText: (cell.textContent ?? '').trim(),
        checked: sw.classList.contains('is-checked'),
      })
    }
  }
  return { headers, switches }
}

test('IP 地理库弹框 IPv6 开关在 auto_update=false 时不以「自动更新」名义冒充展示且明示 IPv6 启停/解析语义', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  specHost.__specHttp = makeHttpHandler('ok-empty', [])
  const bindings = await mountSecurityRulesLogic(t)

  const infoRef = bindings.ip2regionInfo as { value: Record<string, unknown> }
  infoRef.value = {
    ...infoRef.value,
    auto_update: false,
    v6_enabled: true,
    update_status: 'success',
    v6_update_status: 'success',
    version: 'ipv4-v1',
    v6_version: 'ipv6-v1',
  }
  await nextTick()
  const rows = unref(bindings.ip2regionSourceRows) as SourceRowShape[]
  assert.equal(rows.find((row) => row.key === 'v4')?.autoUpdate, false, '前提核对：v4 行 autoUpdate 绑定库总 auto_update=false')
  assert.equal(rows.find((row) => row.key === 'v6')?.autoUpdate, true, '前提核对：v6 行开关模型值为 v6_enabled=true')

  const host = await mountIp2RegionDialogTable(t, rows)
  const colAutoUpdateText = String(i18n.global.t('common.app.views.secRules.lib.colAutoUpdate'))
  const { switches } = collectV6RowSwitches(host, colAutoUpdateText)
  assert.ok(switches.length > 0, 'IPv6 数据源行上应提供可操作的开关控件')

  // 任何一个落在「自动更新」列里的 v6 开关，若值是 v6_enabled，必须有明确的 IPv6 语义标签；
  // 若开关移到了独立列或名称旁，则列头/可访问名称/单元格文案须明示 IPv6 启停或解析语义。
  for (const sw of switches) {
    const inAutoUpdateColumn = sw.header === colAutoUpdateText
    const semanticLabel = `${sw.ariaLabel} ${sw.cellText} ${sw.header}`
    const explicitlyLabeled = /IPv6/.test(semanticLabel) && /启用|解析|开关|自动更新/.test(semanticLabel)
    if (inAutoUpdateColumn) {
      assert.ok(explicitlyLabeled, `「自动更新」列下的 v6 开关不得无区分标签（header=${sw.header}, aria=${sw.ariaLabel}, cell=${sw.cellText}）`)
      // 若仍在自动更新列且绑定 v6_enabled，在库 auto_update=false 时呈现 ON 即属误导——除非另有一致 auto_update 开关
      const autoUpdateConsistentSwitch = switches.some((other) => other.header === colAutoUpdateText && other.checked === false)
      assert.ok(explicitlyLabeled || autoUpdateConsistentSwitch, '自动更新列不得用 ON 态冒充库自动更新（库 auto_update=false）')
    } else {
      assert.ok(
        /IPv6/.test(semanticLabel) || /启用|解析/.test(`${sw.header} ${sw.ariaLabel} ${sw.cellText}`),
        `移出自动更新列的 v6 开关标签须对应 IPv6 启停/解析语义（header=${sw.header}, aria=${sw.ariaLabel}）`,
      )
    }
  }
  assert.ok(switches.some((sw) => sw.checked), 'v6_enabled=true 时对应的 IPv6 解析开关应呈开启态')
})

test('切换 IPv6 数据源启停开关前先弹确认说明地域解析/拦截口径变化，确认后写入 v6-enabled 接口', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const calls: HttpCall[] = []
  specHost.__specHttp = makeHttpHandler('ok-empty', calls)
  const bindings = await mountSecurityRulesLogic(t)

  const infoRef = bindings.ip2regionInfo as { value: Record<string, unknown> }
  infoRef.value = { ...infoRef.value, auto_update: true, v6_enabled: true }
  await nextTick()

  const originalConfirm = ElementPlusMod.ElMessageBox.confirm
  const confirmCalls: unknown[][] = []
  ElementPlusMod.ElMessageBox.confirm = ((...args: unknown[]) => {
    confirmCalls.push(args)
    return Promise.resolve('confirm')
  }) as typeof originalConfirm
  t.after(() => { ElementPlusMod.ElMessageBox.confirm = originalConfirm })

  const rows = unref(bindings.ip2regionSourceRows) as SourceRowShape[]
  const v6Row = rows.find((row) => row.key === 'v6')
  const v4Row = rows.find((row) => row.key === 'v4')
  assert.ok(v6Row && v4Row)

  await (bindings.toggleIP2RegionSourceAutoUpdate as (row: SourceRowShape, value: boolean) => Promise<void> | void)(v6Row as SourceRowShape, false)
  await delay(50)

  const v6Puts = calls.filter((call) => call.method === 'put' && call.url === '/security/ip2region/v6-enabled')
  assert.ok(confirmCalls.length >= 1, '切换 IPv6 解析开关（改变 IPv6 地域拦截口径）前必须弹确认框（当前 0 次确认直接写库）')
  const confirmText = confirmCalls.length > 0 ? JSON.stringify(confirmCalls[0]) : ''
  assert.ok(/IPv6/.test(confirmText) && /地域|归属|解析|拦截/.test(confirmText), '确认文案须说明 IPv6 地域解析/拦截匹配口径影响')
  const lastBody: unknown = v6Puts.length > 0 ? v6Puts[v6Puts.length - 1]?.body : undefined
  const lastEnabled = typeof lastBody === 'object' && lastBody !== null && 'enabled' in lastBody ? lastBody.enabled : undefined
  assert.ok(v6Puts.length >= 1 && lastEnabled === false, '用户确认后应向 /security/ip2region/v6-enabled 发送 {enabled:false}')

  confirmCalls.length = 0
  calls.length = 0
  await (bindings.toggleIP2RegionSourceAutoUpdate as (row: SourceRowShape, value: boolean) => Promise<void> | void)(v4Row as SourceRowShape, false)
  await delay(50)
  assert.equal(calls.filter((call) => call.method === 'put' && call.url === '/security/ip2region/v6-enabled').length, 0, '对照：v4 自动更新开关不得误写 v6-enabled 端点')
})

after(() => {
  dom.window.close()
})
