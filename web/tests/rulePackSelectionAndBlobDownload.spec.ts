// 商业规则包级联选择与 Blob 下载错误信封处理的行为测试。
//
// 1) 规则包级联：真实 ElCascaderPanel（props={multiple:true}，emitPath 默认开启）
//    用户局部勾选后模型为 string[][] 路径数组，保存载荷必须只含选中子集；已存子集
//    重新打开级联面板必须真实勾选对应规则。经 SecurityPolicies.vue 编译后的真实
//    setup() 绑定驱动（不改生产导出）。
// 2) Blob 下载错误：真实 api.ts axios 拦截器 + 本地 HTTP 服务返回真实 application/json
//    错误体（axios 在 responseType:'blob' 下封装为 Blob）——428 须进入 step-up 弹码
//    编排，英文 locale 下带 message_key 的错误提示英文词条而非中文母本。
//
// 说明：本文件刻意在模块装载边界做动态 import——必须先装 jsdom 宿主与模块解析钩子
//（@/ 别名、省略扩展名的相对导入、CSS 空模块），再加载 element-plus / api.ts / SFC，
// 否则静态 import 会在 DOM 就绪前求值 element-plus 样式与运行时 DOM。

import { test, after } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { setTimeout as delay } from 'node:timers/promises'
import { JSDOM } from 'jsdom'
import type { App } from 'vue'
import type { Pinia } from 'pinia'
import type { RulePackInfo, RulePackSelection } from '../src/types/license.ts'
import { rulePackSelectionFromPaths } from '../src/utils/rulePackSelection.ts'

const requireFromWeb = createRequire(import.meta.url)
const { parse, compileScript } = requireFromWeb('@vue/compiler-sfc') as {
  parse: (src: string, opts: { filename: string }) => { descriptor: Parameters<typeof compileScript>[0]; errors: unknown[] }
  compileScript: (descriptor: unknown, opts: { id: string }) => { content: string }
}

const webDir = fileURLToPath(new URL('../', import.meta.url))
const srcDir = path.join(webDir, 'src')
const webPkgUrl = pathToFileURL(path.join(webDir, 'package.json')).href
const vueModuleUrl = pathToFileURL(path.join(webDir, 'node_modules/vue/dist/vue.runtime.esm-bundler.js')).href

// —— 本地 HTTP 服务：按路径返回真实后端错误线格式（Blob 下载接口返回 JSON 错误体）——
const envelope428 = JSON.stringify({ code: 428, message: '此操作需要 MFA 验证', message_key: 'auth.mfaStepUpRequired' })
const envelope404Missing = JSON.stringify({ code: 404, message: '备份文件已不存在', message_key: 'backup.autoBackupFileMissing' })
const downloadFileBytes = 'PK-backup-payload-bytes'

const server = http.createServer((req, res) => {
  const url = req.url ?? ''
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  if (url.startsWith('/api/v1/license')) {
    res.statusCode = 200
    res.end(JSON.stringify({ code: 0, data: { rule_packs: [] } }))
    return
  }
  if (url.startsWith('/api/v1/probe-json-428')) {
    res.statusCode = 428
    res.end(envelope428)
    return
  }
  if (url.startsWith('/api/v1/config/export') || url.startsWith('/api/v1/settings/cloud-backup/download')) {
    res.statusCode = 428
    res.end(envelope428)
    return
  }
  if (url.startsWith('/api/v1/auto-backup/')) {
    res.statusCode = 404
    res.end(envelope404Missing)
    return
  }
  if (url.startsWith('/api/v1/files/good-backup')) {
    res.setHeader('Content-Type', 'application/octet-stream')
    res.statusCode = 200
    res.end(downloadFileBytes)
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

// —— jsdom 宿主（在动态装载 element-plus / api.ts 之前完成）——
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
const winMatchMedia = dom.window as unknown as { matchMedia: (q: string) => unknown }
winMatchMedia.matchMedia = () => ({
  matches: false, addListener(): void {}, removeListener(): void {}, addEventListener(): void {}, removeEventListener(): void {},
})
dom.window.localStorage.setItem('token', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDgwMDB9.fake')

const dataModule = (source: string): string => `data:text/javascript,${encodeURIComponent(source)}`
const stubComponentUrl = dataModule('export default { name: "StubChild", render: () => null }')
const emptyModuleUrl = dataModule('export default {}')
const stubChildTag = 'spec-stub-child-component'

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
      for (const candidate of [base, `${base}.ts`, path.join(base, 'index.ts')]) {
        if (hasFile(candidate)) return { url: pathToFileURL(candidate).href, shortCircuit: true }
      }
    }
    if (!specifier.startsWith('.') && !specifier.startsWith('/') && !specifier.includes(':')) {
      return nextResolve(specifier, { ...context, parentURL: webPkgUrl })
    }
    return nextResolve(specifier, context)
  },
})

// 模块装载边界：上述 DOM 与解析钩子就绪后动态装载被测模块图
const vueSpec = 'vue'
const piniaSpec = 'pinia'
const elementPlusSpec = 'element-plus'
const { createApp, h, nextTick } = await import(vueSpec) as typeof import('vue')
const { createPinia, setActivePinia } = await import(piniaSpec) as typeof import('pinia')
const { ElCascaderPanel } = await import(elementPlusSpec) as typeof import('element-plus')
const { i18n } = await import(pathToFileURL(path.join(srcDir, 'i18n/index.ts')).href) as typeof import('../src/i18n/index.ts')
const { request } = await import(pathToFileURL(path.join(srcDir, 'utils/api.ts')).href) as typeof import('../src/utils/api.ts')

const sharedPinia = createPinia()
const piniaHostApp = createApp({ render: () => null })
piniaHostApp.use(sharedPinia)
piniaHostApp.mount(document.createElement('div'))
setActivePinia(sharedPinia)

// 加载真实 SecurityPolicies.vue 编译后的 setup 绑定（子 .vue 换成空渲染桩，不碰业务逻辑）
const loadPolicyEditorBindings = async (): Promise<{ bindings: Record<string, never> & Record<string, unknown>; app: App<Element> }> => {
  const sfcFile = path.join(srcDir, 'views/security/SecurityPolicies.vue')
  const parsed = parse(fs.readFileSync(sfcFile, 'utf8'), { filename: sfcFile })
  if (parsed.errors.length > 0) throw new Error('SecurityPolicies SFC parse failed')
  let compiledJs = stripTypeScriptTypes(compileScript(parsed.descriptor, { id: 'rulepack-red-test' }).content, { mode: 'strip' })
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
  await delay(250)
  if (!captured) throw new Error('SecurityPolicies setup did not run')
  return { bindings: captured, app: app as unknown as App<Element> }
}

const metaOf = (group: string, ruleId: string): RulePackInfo['rules'][number] => ({
  rule_id: ruleId,
  group_code: group,
  group_name_en: `Group ${group}`,
  group_name_zh: `${group} 组`,
  name_en: `Rule ${ruleId}`,
  name_zh: `规则 ${ruleId}`,
  summary_en: '',
  summary_zh: '',
  cve_ids: [],
  severity: 'high',
  phase: '2',
  default_action: 'deny',
  updated_at: '2026-12-14',
})

const samplePack: RulePackInfo = {
  pack_id: 'pack-a',
  slug: 'pack-a',
  name_en: 'Pack A',
  name_zh: '甲包',
  description_en: '',
  description_zh: '',
  tier: 'pro',
  version: '2026.12.14',
  updated_at: '2026-12-14',
  rule_count: 5,
  rules: [metaOf('A', '1001'), metaOf('A', '1002'), metaOf('B', '2001'), metaOf('B', '2002'), metaOf('B', '2003')],
}

const cascaderPropsModel = { multiple: true }

interface CascaderNodeInstance {
  pathValues?: string[]
  value?: string
}

const mountRealCascaderPanel = async (
  getModel: () => unknown,
  setModel: (value: unknown) => void,
  options: unknown,
): Promise<{ app: App<Element>; host: HTMLDivElement; checkedLeafValues: () => string[] }> => {
  const host = document.createElement('div')
  document.body.appendChild(host)
  const app = createApp({
    render: () => h(ElCascaderPanel, {
      modelValue: getModel() as never,
      'onUpdate:modelValue': (value: unknown) => { setModel(value) },
      options: options as never,
      props: cascaderPropsModel,
      showCheckedStrategy: 'parent',
    }),
  })
  app.mount(host)
  await nextTick()
  await delay(50)
  const checkedLeafValues = (): string[] => {
    const panelEl = host.querySelector('.el-cascader-panel')
    const parent = panelEl ? (panelEl as Element & { __vueParentComponent?: { exposed?: Record<string, unknown> } }).__vueParentComponent : undefined
    const exposed = parent?.exposed ?? {}
    const getChecked = exposed.getCheckedNodes as ((leafOnly?: boolean) => CascaderNodeInstance[]) | undefined
    if (typeof getChecked !== 'function') return []
    const nodes = getChecked(true) ?? getChecked() ?? []
    return nodes.map((node) => {
      const pathValues = node.pathValues ?? []
      return String(pathValues.length > 0 ? pathValues[pathValues.length - 1] : node.value)
    }).sort()
  }
  return { app, host, checkedLeafValues }
}

const clickCascaderLabel = async (textPrefix: string): Promise<void> => {
  const candidates = Array.from(document.querySelectorAll('.el-cascader-node'))
  const target = candidates.find((node) => node.querySelector('.el-cascader-node__label')?.textContent?.trim().startsWith(textPrefix))
  if (!target) throw new Error(`级联节点未渲染: ${textPrefix}`)
  const label = target.querySelector('.el-cascader-node__label')
  label?.dispatchEvent(new MouseEvent('click', { bubbles: true }))
  await nextTick()
  await delay(50)
}

// —— 规则包局部勾选与回显（绑定真实页面 setup 与真实 Element Plus 级联面板）——

test('商业规则包级联只局部勾选规则 1001 与 2001 时保存载荷为子集而非整包全部生效', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const { bindings, app } = await loadPolicyEditorBindings()
  t.after(() => { app.unmount() })

  const rulePacksRef = bindings.rulePacks as { value: RulePackInfo[] }
  const enabledMap = bindings.rulePackEnabled as Record<string, boolean>
  const pathsMap = bindings.rulePackPaths as Record<string, unknown>
  rulePacksRef.value = [samplePack]
  enabledMap[samplePack.pack_id] = true
  pathsMap[samplePack.pack_id] = []

  const panel = await mountRealCascaderPanel(
    () => pathsMap[samplePack.pack_id],
    (value) => { pathsMap[samplePack.pack_id] = value },
    bindings.rulePackOptions ? (bindings.rulePackOptions as (p: RulePackInfo) => unknown)(samplePack) : [],
  )
  t.after(() => { panel.app.unmount(); panel.host.remove() })

  await clickCascaderLabel('A 组')
  await clickCascaderLabel('1001')
  await clickCascaderLabel('B 组')
  await clickCascaderLabel('2001')

  const emittedModel = pathsMap[samplePack.pack_id]
  assert.ok(Array.isArray(emittedModel) && (emittedModel as unknown[]).length === 2, '前提：真实级联面板产生了两条局部勾选路径')
  const editorFn = bindings.editorRulePackSelections as () => RulePackSelection[]
  const saved = editorFn().find((entry) => entry.pack_id === samplePack.pack_id)
  assert.ok(saved, '启用的规则包必须出现在保存选择列表里')
  if (!saved) return
  const savedGroups = saved.selected_groups ?? []
  const savedRules = saved.selected_rules ?? []
  assert.ok(!(savedGroups.length === 0 && savedRules.length === 0), '局部勾选不得落成空+空（引擎语义=整包全部规则生效）')
  assert.deepEqual(savedGroups, [], '未整组选中的包不应写入整组 selected_groups')
  assert.deepEqual([...savedRules].sort(), ['1001', '2001'], '保存 selected_rules 必须精确等于用户勾选的子集')
})

test('已存规则包子集 selected_rules=[2001] 回显时真实级联面板勾选该单条而非空选', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const { bindings, app } = await loadPolicyEditorBindings()
  t.after(() => { app.unmount() })

  const rulePacksRef = bindings.rulePacks as { value: RulePackInfo[] }
  rulePacksRef.value = [samplePack]
  const initEditor = bindings.initRulePackEditor as (selections: RulePackSelection[]) => void
  initEditor([{
    pack_id: samplePack.pack_id,
    selected_groups: [],
    selected_rules: ['2001'],
    excluded_rules: [],
    detection_only: false,
  }])
  await nextTick()

  const pathsMap = bindings.rulePackPaths as Record<string, unknown>
  const panel = await mountRealCascaderPanel(
    () => pathsMap[samplePack.pack_id],
    (value) => { pathsMap[samplePack.pack_id] = value },
    (bindings.rulePackOptions as (p: RulePackInfo) => unknown)(samplePack),
  )
  t.after(() => { panel.app.unmount(); panel.host.remove() })

  assert.deepEqual(panel.checkedLeafValues(), ['2001'], '重开级联框须真实勾选已存的规则 2001（其它规则不勾）')
  await clickCascaderLabel('B 组')
  const ruleNode2001 = Array.from(document.querySelectorAll('.el-cascader-node'))
    .find((node) => node.textContent?.includes('2001'))
  assert.ok(ruleNode2001, '展开 B 组后应看到规则 2001 节点')
  assert.ok(ruleNode2001?.querySelector('.el-checkbox')?.classList.contains('is-checked'), 'DOM 中规则 2001 的复选框必须呈勾选态')
})

test('对照：整组选择与空选=整包既有契约在级联往返后保持不变', async (t: TestContext) => {
  i18n.global.locale.value = 'zh-CN'
  const { bindings, app } = await loadPolicyEditorBindings()
  t.after(() => { app.unmount() })

  const rulePacksRef = bindings.rulePacks as { value: RulePackInfo[] }
  rulePacksRef.value = [samplePack]
  const initEditor = bindings.initRulePackEditor as (selections: RulePackSelection[]) => void
  initEditor([{
    pack_id: samplePack.pack_id,
    selected_groups: ['A'],
    selected_rules: [],
    excluded_rules: [],
    detection_only: false,
  }])
  await nextTick()

  const saved = (bindings.editorRulePackSelections as () => RulePackSelection[])()
    .find((entry) => entry.pack_id === samplePack.pack_id)
  assert.ok(saved)
  if (saved) {
    assert.deepEqual(saved.selected_groups ?? [], ['A'], '整组选择仍写 selected_groups')
    assert.deepEqual(saved.selected_rules ?? [], [])
  }
  const wholePack = rulePackSelectionFromPaths(samplePack, [], true, false, [])
  assert.deepEqual([wholePack.selected_groups, wholePack.selected_rules], [[], []], '空选择路径仍按既有契约表示包内全部规则')
})

// —— Blob 下载错误拦截（真实 api.ts 拦截器 + 真实 XHR/Blob + 英文 locale）——

interface InterceptRunResult {
  dialogShown: boolean
  settled: boolean
  errMessage: string | null
  errMessageKey: string | undefined
  toasts: string[]
}

const runRequestObservingStepUp = async (run: () => Promise<unknown>, waitDialogMs = 1500): Promise<InterceptRunResult> => {
  const boxesBefore = document.querySelectorAll('.mfa-stepup-message-box').length
  let err: unknown = null
  let settled = false
  const tracked = run().then(
    () => { settled = true; return null },
    (error: unknown) => { err = error; settled = true; return null },
  )
  const deadline = Date.now() + waitDialogMs
  while (Date.now() < deadline) {
    if (document.querySelectorAll('.mfa-stepup-message-box').length > boxesBefore) break
    if (settled) {
      await delay(80)
      break
    }
    await delay(30)
  }
  await delay(80)
  const dialogShown = document.querySelectorAll('.mfa-stepup-message-box').length > boxesBefore
  if (dialogShown) {
    for (const box of document.querySelectorAll('.el-message-box')) {
      const cancelBtn = Array.from(box.querySelectorAll('button')).find((btn) => !btn.classList.contains('el-button--primary'))
      cancelBtn?.click()
    }
  }
  await Promise.race([tracked, delay(1800)])
  await delay(150)
  const toasts = Array.from(document.querySelectorAll('.el-message')).map((el) => (el.textContent ?? '').trim())
  const errRecord = err as { message?: unknown; messageKey?: unknown } | null
  const result: InterceptRunResult = {
    dialogShown,
    settled,
    errMessage: errRecord && typeof errRecord.message === 'string' ? errRecord.message : null,
    errMessageKey: errRecord && typeof errRecord.messageKey === 'string' ? errRecord.messageKey : undefined,
    toasts,
  }
  for (const el of document.querySelectorAll('.el-message, .el-overlay, .el-message-box__wrapper')) el.remove()
  return result
}

test('对照：普通 JSON 请求收到 428 时弹出 MFA 验证码框，英文界面取消后提示英文文案', async () => {
  i18n.global.locale.value = 'en'
  const outcome = await runRequestObservingStepUp(() => request.get('/probe-json-428', { timeout: 5000 }))
  assert.equal(outcome.dialogShown, true, 'JSON 428 阳性对照必须弹出 .mfa-stepup-message-box')
  assert.ok(outcome.errMessage !== null && !/[\u4e00-\u9fa5]/.test(outcome.errMessage), '英文界面取消弹码后错误文案不得为中文')
  assert.ok(!outcome.toasts.some((text) => text.includes('此操作需要 MFA 验证')), '英文界面不得把中文 428 母本 toast 出来')
})

test('MFA 写保护下 Blob 导出/云备份下载收到 428 Blob 信封时同样弹出 step-up 验证码框且不弹中文错误', async () => {
  i18n.global.locale.value = 'en'
  const exportOutcome = await runRequestObservingStepUp(() =>
    request.get('/config/export', { responseType: 'blob', timeout: 5000 }))
  assert.equal(exportOutcome.dialogShown, true, 'GET /config/export（responseType=blob）收到 428 Blob 必须先解 JSON 信封并进入 step-up 弹码')
  assert.ok(exportOutcome.errMessage !== null && !/[\u4e00-\u9fa5]/.test(exportOutcome.errMessage), '英文界面下 blob 428 取消/报错文案不得是中文「此操作需要 MFA 验证」')
  assert.ok(!exportOutcome.toasts.some((text) => text.includes('此操作需要 MFA 验证')), 'blob 428 不得直接 toast 中文母本「此操作需要 MFA 验证」')

  const cloudOutcome = await runRequestObservingStepUp(() =>
    request.post('/settings/cloud-backup/download', { backup_id: 'b1' }, { responseType: 'blob', timeout: 5000 }))
  assert.equal(cloudOutcome.dialogShown, true, 'POST /settings/cloud-backup/download（responseType=blob）收到 428 Blob 也须弹 step-up')
  assert.ok(!cloudOutcome.toasts.some((text) => text.includes('此操作需要 MFA 验证')))
  assert.ok(cloudOutcome.errMessage !== null && !/[\u4e00-\u9fa5]/.test(cloudOutcome.errMessage))
})

test('Blob 404 业务错误信封在英文 locale 下按 message_key 渲染英文译文并透传 messageKey', async () => {
  i18n.global.locale.value = 'en'
  const outcome = await runRequestObservingStepUp(() =>
    request.get('/auto-backup/42/download', { responseType: 'blob', timeout: 5000 }), 600)
  assert.equal(outcome.dialogShown, false, '404 业务错误不应误弹 MFA 验证码框')
  assert.equal(outcome.errMessageKey, 'backup.autoBackupFileMissing', 'Blob 解出信封后 ApiRequestError.messageKey 必须保留')
  assert.equal(outcome.errMessage, 'The backup file no longer exists', '英文界面 err.message 应取英文词条而非中文母本「备份文件已不存在」')
  assert.ok(outcome.errMessage !== null && !/[\u4e00-\u9fa5]/.test(outcome.errMessage), '英文界面展示文案不得含中文字符')
  assert.ok(!outcome.toasts.some((text) => text.includes('备份文件已不存在')), '英文界面 toast 不得出现中文母本「备份文件已不存在」')
})

test('对照：正常 200 文件 Blob 下载原样返回 Blob 内容且不弹错误提示或验证码框', async () => {
  i18n.global.locale.value = 'en'
  const outcome = await runRequestObservingStepUp(async () => {
    const blob = await request.get<Blob>('/files/good-backup', { responseType: 'blob', timeout: 5000 })
    const text = await (blob as Blob).text()
    assert.equal(text, downloadFileBytes, '成功下载的 Blob 内容逐字可读')
    return blob
  }, 250)
  assert.equal(outcome.dialogShown, false)
  assert.equal(outcome.errMessage, null)
  assert.ok(!outcome.toasts.some((text) => text.includes('此操作需要 MFA 验证') || text.includes('备份文件已不存在')))
})

after(() => {
  piniaHostApp.unmount()
  server.close()
  dom.window.close()
})
