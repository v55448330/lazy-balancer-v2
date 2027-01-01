import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { createRequire, registerHooks } from 'node:module'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { effectScope } from 'vue'
import type { parse as parseSfc, compileScript as compileSfcScript } from '@vue/compiler-sfc'
import type * as TypeScript from 'typescript'

import { i18n } from '../src/i18n/index.ts'
import { eventActionFull, eventActionShort } from '../src/utils/eventAction.ts'

const require = createRequire(new URL('../package.json', import.meta.url))
const { parse, compileScript } = require('@vue/compiler-sfc') as { parse: typeof parseSfc; compileScript: typeof compileSfcScript }
const ts = require('typescript') as typeof TypeScript

const webRoot = fileURLToPath(new URL('../', import.meta.url))
const sfcPath = path.join(webRoot, 'src/views/security/SecurityTestDialog.vue')

const bridge = globalThis as typeof globalThis & {
  __p3w3ActionT?: (key: string, params?: Record<string, unknown>) => string
}
bridge.__p3w3ActionT = (key, params) => (params ? i18n.global.t(key, params) : i18n.global.t(key))

const stubModules: Record<string, string> = {
  '@/utils/api': 'export const request = { get: async () => ({ data: { rules: [], policies: [] } }), post: async () => ({ data: {} }) }',
  '@/utils/feedback': 'export const toast = { success: () => {}, warning: () => {}, error: () => {} }',
  '@/utils/crsRuleMsg': 'export const crsRuleMsgDisplay = (s) => s',
  '@/utils/customRuleSetConditions': 'export const HTTP_METHOD_OPTIONS = []',
  '@/utils/copy': 'export const copyText = async () => true',
  '@/utils/statusTone': 'export const securityTestCondTone = () => "info", securityTestOutcomeTone = () => "info", securityTestStatusTone = () => "info"',
  '@/utils/securityTest.ts': 'export const HTTP_HEADER_OPTIONS = [], emptySecurityTestForm = () => ({ mode: "simulate", policyIds: [], ruleId: "" }), groupPolicyOptions = () => [], groupSelectedPolicies = () => [], clampPolicyIds = (x) => x, validateSecurityTest = () => "", payloadFor = (x) => x',
  '@element-plus/icons-vue': 'export const Aim = {}',
}
const stubUrls = new Map<string, string>()
for (const [spec, src] of Object.entries(stubModules)) {
  stubUrls.set(spec, 'data:text/javascript,' + encodeURIComponent(src))
}
const componentStubUrl = 'data:text/javascript,' + encodeURIComponent('export default { render: () => null }')
const i18nStubForSfc = 'data:text/javascript,' + encodeURIComponent(
  'export const useI18n = () => ({ t: (k, p) => globalThis.__p3w3ActionT(k, p) })',
)

const { descriptor } = parse(fs.readFileSync(sfcPath, 'utf8'), { filename: sfcPath })
const compiled = compileScript(descriptor, { id: 'p3w316action' })
const scriptCode = ts.transpileModule(compiled.content, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText
const virtualSfcUrl = pathToFileURL(path.join(webRoot, '__p3w3_16_test_dialog__.mjs')).href
const virtualSources = new Map<string, string>([[virtualSfcUrl, scriptCode]])
const stubByUrl = new Map<string, string>()
for (const [spec, url] of stubUrls) stubByUrl.set(url, stubModules[spec])
stubByUrl.set(componentStubUrl, 'export default { render: () => null }')
stubByUrl.set(i18nStubForSfc, 'export const useI18n = () => ({ t: (k, p) => globalThis.__p3w3ActionT(k, p) })')

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (virtualSources.has(specifier)) return { url: specifier, shortCircuit: true }
    if (stubUrls.has(specifier)) return { url: stubUrls.get(specifier)!, shortCircuit: true }
    if (context.parentURL === virtualSfcUrl) {
      if (specifier === 'vue-i18n') return { url: i18nStubForSfc, shortCircuit: true }
      if (specifier.endsWith('.vue')) return { url: componentStubUrl, shortCircuit: true }
    }
    if (specifier.startsWith('@/')) {
      const base = path.join(webRoot, 'src', specifier.slice(2))
      for (const candidate of [base, `${base}.ts`, path.join(base, 'index.ts')]) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return { url: pathToFileURL(candidate).href, shortCircuit: true }
        }
      }
    }
    return nextResolve(specifier, context)
  },
  load(url, context, nextLoad) {
    if (virtualSources.has(url)) return { format: 'module', source: virtualSources.get(url)!, shortCircuit: true }
    if (stubByUrl.has(url)) return { format: 'module', source: stubByUrl.get(url)!, shortCircuit: true }
    return nextLoad(url, context)
  },
})

interface TestRow { message: string; name: string }
interface TestPolicyBlock { policy_id: number; rows: TestRow[] }

interface EditorSetupBindings {
  result: { value: unknown }
  policyRows: { value: TestPolicyBlock[] }
}
interface VirtualSfcModule {
  default: { setup: (props: unknown, ctx: unknown) => EditorSetupBindings }
}

const loadRows = async (events: Array<Record<string, unknown>>): Promise<TestPolicyBlock[]> => {
  // 虚拟 SFC 模块须先注册解析钩子再按运行期虚拟 URL 加载，静态 import 无法表达。
  const mod: VirtualSfcModule = await import(virtualSfcUrl)
  const props = { modelValue: true, readOnly: false }
  const scope = effectScope()
  const bindings = scope.run(() =>
    mod.default.setup(props, { expose: () => {}, emit: () => {}, attrs: {}, slots: {} })
  )
  if (!bindings) throw new Error('组件 setup 未返回绑定')
  bindings.result.value = {
    outcome: 'blocked',
    http: { status_code: 403, duration_ms: 5 },
    curl: '',
    source_ip: '127.0.0.1',
    policies: [{ policy_id: 1, policy_name: '策略一', status: 'hit', events }],
    events,
  }
  const blocks = bindings.policyRows.value
  scope.stop()
  return blocks
}

const makeEvent = (action: string, extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  policy_id: 1,
  policy_name: '策略一',
  rule_id: '1001',
  rule_name: '测试规则',
  rule_msg: '',
  action,
  event_type: 'waf',
  client_ip: '127.0.0.1',
  ...extra,
})

test('正常对照：未知新动作原样回显且阶段归到 WAF', async () => {
  const prevLocale = i18n.global.locale.value
  try {
    i18n.global.locale.value = 'zh-CN'
    const realBlocks = await loadRows([makeEvent('future_unknown_action')])
    assert.equal(realBlocks[0].policy_id, 1)
    assert.equal(realBlocks[0].rows.length, 1)
    assert.equal(realBlocks[0].rows[0].message, 'future_unknown_action', '未知动作必须原样回显')
  } finally {
    i18n.global.locale.value = prevLocale
  }
})

test('策略测试真实请求事件动作按当前语言显示标准文案而非英文代码', async () => {
  const prevLocale = i18n.global.locale.value
  const actions = ['blocked', 'logged', 'trust', 'challenged']
  try {
    for (const locale of ['zh-CN', 'en'] as const) {
      i18n.global.locale.value = locale
      const events = actions.map((a) => makeEvent(a))
      const blocks = await loadRows(events)
      const rows = blocks[0].rows
      assert.equal(rows.length, actions.length)
      for (let i = 0; i < actions.length; i++) {
        const action = actions[i]
        const full = eventActionFull(action)
        const short = eventActionShort(action)
        const shown = rows[i].message
        assert.ok(
          shown === full || shown === short,
          `locale=${locale} action=${action} 的动作展示文案应为本地化标准文案（${short} / ${full}），实得 ${JSON.stringify(shown)}`,
        )
        assert.notEqual(shown, action, `locale=${locale} 中文/英文界面均不得裸显英文动作码 ${action}`)
      }
    }
  } finally {
    i18n.global.locale.value = prevLocale
  }
})
