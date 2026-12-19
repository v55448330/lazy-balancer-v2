import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  buildStageModel,
  hasOtherResponseHeadersBinding,
  otherResponseHeadersBinding,
  inferPolicyType,
  normalizePolicyChainOrder,
  pickDefaultPolicyTab,
  type SecurityPolicyTypeInput,
  type SecurityStagePolicy,
} from '../src/utils/securityStages.ts'
import {
  RESPONSE_HEADERS_HSTS_DEFAULT_MAX_AGE,
  applyResponseHeadersBaseline,
  defaultResponseHeadersPolicy,
  emptyResponseHeadersPolicy,
  normalizeResponseHeadersPolicy,
  responseHeaderPreviewRows,
  responseHeadersBaselineMode,
  responseHeadersBindingSupportsRule,
  responseHeadersHaveNonDefault,
  validateResponseHeadersPolicy,
  withResponseHeadersHSTSEnabled,
} from '../src/utils/responseHeadersPolicy.ts'
import type { ResponseHeadersPolicyData, ResponseHeadersPolicyValues } from '../src/types/index.ts'
import { code, section } from './_helpers.ts'

const typeOf = (patch: Partial<SecurityPolicyTypeInput>): string =>
  inferPolicyType({ has_ip_control: false, has_custom_rules: false, ...patch })

test('response header policies are independent and never fall back to stage 3 or mixed by themselves', () => {
  assert.equal(typeOf({ policy_type: 'response_headers' }), 'response_headers')
  assert.equal(typeOf({ response_headers_x_content_type_options: 'nosniff' }), 'response_headers')
  assert.equal(typeOf({
    response_headers_csp_mode: 'report-only',
    response_headers_csp_value: "default-src 'self'",
  }), 'response_headers')
  assert.equal(typeOf({ mode: 'blocking', response_headers_x_frame_options: 'DENY' }), 'mixed')
})

test('response header type is ordered after request stages and before legacy mixed', () => {
  assert.equal(pickDefaultPolicyTab({ response_headers: 1, mixed: 2 }), 'response_headers')
  assert.deepEqual(normalizePolicyChainOrder([4, 3, 2, 1], (id) =>
    id === 1 ? 'stage0' : id === 2 ? 'stage3' : id === 3 ? 'response_headers' : 'mixed'), [1, 2, 3, 4])
})

test('response policy wizard has five dedicated steps and no request-phase fallback', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.match(page, /STANDARD_HEADERS/)
  assert.match(page, /CONTENT_SECURITY/)
  assert.match(page, /ResponseSecurityCSP/)
  assert.match(page, /response_headers_x_content_type_options/)
  assert.match(page, /responseHeaderPreviewRows/)
  assert.match(page, /policyTypeOf\(row as PolicySummary\) === 'response_headers'[\s\S]*?—/)
})

test('standard headers use one enable switch, hide every dependent setting when off, and keep the note with the switch', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  // 新建策略默认关闭：表单初值取空配置，而不是推荐基线或隐藏预设。
  assert.match(page, /\.\.\.emptyResponseHeadersPolicy\(\)/)
  assert.doesNotMatch(page, /\.\.\.defaultResponseHeadersPolicy\(\)/)
  const standard = section(page, "<DialogSectionHeader :title=\"t('app.security.policies.responseHeaders.stepStandard')\" />", "<DialogSectionHeader :title=\"t('app.security.policies.responseHeaders.stepContent')\" />")
  // 「基线模式」三选一不得残留：标准安全头只有一个启用开关（关闭 = 五项全不管理）。
  assert.doesNotMatch(standard, /baselineLabel|baselineOff|baselineRecommended|baselineCustom|<el-radio-group[^>]*responseBaselineMode/)
  const enableItem = section(standard, ':label="t(\'app.security.policies.common.enableLabel\')">', '</el-form-item>')
  assert.match(enableItem, /<el-switch\s+:model-value="responseHeadersEnabled"/)
  assert.match(enableItem, /@change="\([^"]*\) => onResponseHeadersEnabledChange\(value === true\)"/)
  // 说明落在开关下方，不挤在开关右侧同一行（开关是自闭合或成对标签，两种写法都认）。
  const switchEnd = /<\/el-switch>|\/>/
  assert.match(enableItem, new RegExp(`${switchEnd.source}\\s*<FormNote block scope="field">`))
  assert.doesNotMatch(enableItem, new RegExp(`${switchEnd.source}\\s*<FormNote :text=`))
  // 关闭时三项标准头与 HSTS 一并隐藏：HSTS 分区必须位于 off 条件块内。
  const offBlock = section(standard, '<template v-if="responseBaselineMode !== \'off\'">', '</template>\n          </el-form>')
  assert.match(offBlock, /response_headers_x_content_type_options/)
  assert.match(offBlock, /responseHeaders\.hstsLabel'\)" \/>/)
  assert.match(offBlock, /@change="\([^"]*\) => onResponseHSTSEnabledChange\(value === true\)"/)
  // 内容安全步骤在关闭时只留说明，不渲染 CSP 编辑器。
  const content = section(page, "<DialogSectionHeader :title=\"t('app.security.policies.responseHeaders.stepContent')\" />", '\n          </el-form>')
  assert.match(content, /<FormNote v-if="responseBaselineMode === 'off'" block/)
  assert.match(content, /<ResponseSecurityCSP\s+v-if="responseBaselineMode !== 'off'"/)
})

test('MIME sniffing and frame protection options carry localized names with a short description, not bare directive values', () => {
  // 裸技术值（nosniff / DENY / SAMEORIGIN）在两种语言下都不构成可读选项：
  // 每个选项的显示名与一句说明必须是 zh/en 成对词条，技术值只作副行保留。
  for (const [nameKey, descKey] of [
    ['xctoNosniffName', 'xctoNosniffDesc'],
    ['frameDenyName', 'frameDenyDesc'],
    ['frameSameOriginName', 'frameSameOriginDesc'],
  ] as const) {
    for (const locale of ['zh', 'en'] as const) {
      const words = code(`src/locales/${locale}/security.ts`)
      const entry = section(words, '"responseHeaders": {', '"hstsLabel": "HSTS"')
      const quoted = (key: string): string => `"${key}":\\s*"[^"]+"`
      assert.match(entry, new RegExp(quoted(nameKey)), `${locale} 缺 ${nameKey}`)
      assert.match(entry, new RegExp(quoted(descKey)), `${locale} 缺 ${descKey}`)
      // 说明要短：一句话，不堆叠多句。
      const desc = entry.match(new RegExp(`"${descKey}":\\s*"([^"]+)"`))![1]
      assert.ok(desc.length <= (locale === 'zh' ? 40 : 90), `${locale} ${descKey} 过长：${desc.length}`)
    }
  }
  const page = code('src/views/security/SecurityPolicies.vue')
  const standard = section(page, "<DialogSectionHeader :title=\"t('app.security.policies.responseHeaders.stepStandard')\" />", "<DialogSectionHeader :title=\"t('app.security.policies.responseHeaders.stepContent')\" />")
  // 模板里选项不得再是裸技术值词条。
  assert.doesNotMatch(standard, /<el-radio value="nosniff">\{\{ t\('app\.security\.policies\.responseHeaders\.xctoNosniff'\) \}\}/)
  assert.doesNotMatch(standard, /<el-radio value="DENY">\{\{ t\('app\.security\.policies\.responseHeaders\.frameDeny'\) \}\}/)
  assert.doesNotMatch(standard, /<el-radio value="SAMEORIGIN">\{\{ t\('app\.security\.policies\.responseHeaders\.frameSameOrigin'\) \}\}/)
  for (const key of ['xctoNosniffName', 'frameDenyName', 'frameSameOriginName']) assert.ok(standard.includes(`${key}`), `标准安全头步骤未使用 ${key}`)
  // 行内 FormNote 只渲染 :text、不渲染插槽内容：选中项的说明必须经 :text 传入，否则界面上整条不显示。
  assert.match(standard, /<FormNote v-if="form\.response_headers_x_content_type_options === 'nosniff'" :text="t\('app\.security\.policies\.responseHeaders\.xctoNosniffDesc'\)" \/>/)
  assert.match(standard, /<FormNote v-if="referrerOptionDesc" :text="t\(referrerOptionDesc\)" \/>/)
  assert.match(standard, /<FormNote v-if="frameOptionDesc" :text="t\(frameOptionDesc\)" \/>/)
  assert.doesNotMatch(standard, /<FormNote v-if="[^"]*" scope="field"><p>/, '行内 FormNote 不得用插槽传说明')
  for (const locale of ['zh', 'en'] as const) {
    const entry = section(code(`src/locales/${locale}/security.ts`), '"responseHeaders": {', '"hstsLabel": "HSTS"')
    for (const key of ['referrerRecommendedDesc', 'referrerNoneDesc']) assert.match(entry, new RegExp(`"${key}":\\s*"[^"]+"`), `${locale} 缺 ${key}`)
  }
  // 判别自检：旧模板（裸值单选）必须被同一断言判红。
  const legacy = `<el-radio value="SAMEORIGIN">{{ t('app.security.policies.responseHeaders.frameSameOrigin') }}</el-radio>`
  assert.match(legacy, /<el-radio value="SAMEORIGIN">\{\{ t\('app\.security\.policies\.responseHeaders\.frameSameOrigin'\) \}\}/)
})

test('response binding is a single independent section with conflict and TLS gates', () => {
  const editor = code('src/components/SecurityBindingEditor.vue')
  assert.match(editor, /bindResponseHeaders/)
  assert.match(editor, /bindingTitle/)
  assert.match(editor, /otherResponseHeadersBinding/)
  assert.match(editor, /bindingHstsTls/)
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.match(page, /otherResponseHeadersBinding/)
  assert.match(page, /bindingHstsTls/)
})

test('rule flow: the timeline is the request chain ending at upstream; response headers sit in the upstream panel', () => {
  const flow = code('src/components/RuleFlowDialog.vue')
  // 2026-12-20 用户裁定（DS-RH-6）：主时间线只画请求路径 接入 → 阶段 0-3 → 上游。
  const nodes = section(flow, 'const flowNodes = computed<FlowNode[]>', 'const stage1Footnote = computed')
  assert.match(nodes, /key: 'upstream', title: t\('common\.app\.rules\.common\.upstream'\), subtitle: target\.upstreamSummary/, '末节点 = 上游')
  assert.doesNotMatch(nodes, /key: 'client'|key: 'response-headers'|key: 'response-source'/, '时间线不再有响应来源 / 响应安全头 / 客户端节点')
  assert.match(nodes, /nodes\.push\(upstream\)\s+return nodes/)
  // 响应安全头是上游面板末尾的「响应阶段」小节（TCP 不支持响应安全头，不显示）。
  const upstreamPanel = section(flow, `v-if="activeNode === 'upstream'"`, '</el-collapse-transition>')
  assert.match(upstreamPanel, /<div v-if="!isTcp" class="flow-response-group">\s*<DialogSectionHeader :title="t\('app\.security\.policies\.responseHeaders\.flowResponseStage'\)" \/>/)
  assert.match(upstreamPanel, /responseHeaderPreviewRows\(policy\)/)
  assert.match(flow, /responsePolicyIds/)
  assert.doesNotMatch(flow, /stage4/)
  // 判别自检：把「客户端」加回时间线必须判红。
  assert.match("{ key: 'client', title: t('x') }", /key: 'client'/)
})

test('security test renders will-set, unmanaged and observed response headers instead of hit/miss', () => {
  const dialog = code('src/views/security/SecurityTestDialog.vue')
  assert.match(dialog, /response_headers/)
  assert.match(dialog, /will_set/)
  assert.match(dialog, /unmanaged/)
  assert.match(dialog, /observed/)
  assert.match(dialog, /displayOutcome/)
  const options = code('src/utils/securityTest.ts')
  assert.match(options, /response_headers/)
})

test('baseline off clears all five header settings so every managed header returns to upstream-preserved', () => {
  const initial: ResponseHeadersPolicyValues = {
    ...defaultResponseHeadersPolicy(),
    response_headers_hsts_enabled: true,
    response_headers_hsts_max_age: 300,
    response_headers_hsts_include_subdomains: true,
    response_headers_csp_mode: 'report-only' as const,
    response_headers_csp_value: "default-src 'self'",
    response_headers_csp_template: 'general',
    response_headers_csp_config: '{"defaultSrc":["self"]}',
  }
  const off = applyResponseHeadersBaseline(initial, 'off')
  assert.deepEqual(off, emptyResponseHeadersPolicy())
  const rows = responseHeaderPreviewRows(off)
  assert.equal(rows.length, 6)
  assert.ok(rows.every((row) => row.status === 'unmanaged' && row.value === ''))
})

test('response binding uniqueness counts disabled bindings and HSTS requires TLS HTTP rules', () => {
  const typeOf = (id: number): 'response_headers' | 'stage3' => id === 7 ? 'response_headers' : 'stage3'
  assert.equal(hasOtherResponseHeadersBinding([{ policy_id: 7 }, { policy_id: 8 }], 9, typeOf), true)
  assert.equal(hasOtherResponseHeadersBinding([{ policy_id: 7 }], 7, typeOf), false)
  const hsts = { ...defaultResponseHeadersPolicy(), response_headers_hsts_enabled: true }
  assert.equal(responseHeadersBindingSupportsRule(hsts, { protocol: 'http', enable_tls: true }), true)
  assert.equal(responseHeadersBindingSupportsRule(hsts, { protocol: 'http', enable_tls: false }), false)
  assert.equal(responseHeadersBindingSupportsRule(hsts, { protocol: 'tcp', enable_tls: true }), false)
})

test('response preview validation rejects empty CSP and invalid HSTS bounds', () => {
  assert.equal(validateResponseHeadersPolicy({
    ...defaultResponseHeadersPolicy(),
    response_headers_csp_mode: 'enforce',
    response_headers_csp_value: '',
  }), 'cspRequired')
  assert.equal(validateResponseHeadersPolicy({
    ...defaultResponseHeadersPolicy(),
    response_headers_hsts_max_age: 63_072_001,
  }), 'hstsMaxAge')
})

test('request-stage projection carries response ids without creating request groups', () => {
  const policy: SecurityStagePolicy = {
    id: 99,
    name: 'Response baseline',
    mode: 'off',
    enabled: true,
    has_ip_control: false,
    has_geoip: false,
    has_custom_rules: false,
    geoip_countries: '[]',
    custom_rules_count: 0,
    ip_acl_mode: 'allow',
    ip_acl_list: '[]',
    ip_whitelist: '[]',
    policy_type: 'response_headers',
    response_headers_x_content_type_options: 'nosniff',
  }
  const model = buildStageModel([{ policy_id: 99, name: policy.name, mode: 'off', enabled: true }], [policy], [], [])
  assert.deepEqual(model.responsePolicyIds, [99])
  assert.ok(model.stages.every((stage) => stage.groups.length === 0))
})

test('normalization uses unmanaged zero values for missing API fields and preserves explicit false/zero values', () => {
  const empty = normalizeResponseHeadersPolicy(null)
  assert.equal(empty.response_headers_x_content_type_options, 'off')
  assert.equal(empty.response_headers_referrer_policy, 'off')
  assert.equal(empty.response_headers_x_frame_options, 'off')
  assert.equal(empty.response_headers_hsts_max_age, 0)
  assert.equal(empty.response_headers_csp_template, 'custom')
  const explicit = normalizeResponseHeadersPolicy({
    response_headers_x_content_type_options: 'nosniff',
    response_headers_hsts_enabled: false,
    response_headers_hsts_max_age: 0,
    response_headers_hsts_include_subdomains: false,
    response_headers_csp_mode: 'off',
    response_headers_csp_template: 'general',
  })
  assert.equal(explicit.response_headers_x_content_type_options, 'nosniff')
  assert.equal(explicit.response_headers_hsts_enabled, false)
  assert.equal(explicit.response_headers_hsts_max_age, 0)
  assert.equal(explicit.response_headers_hsts_include_subdomains, false)
  assert.equal(explicit.response_headers_csp_template, 'general')
})

test('response feature inference covers every persisted response field and treats empty guided state as zero', () => {
  assert.equal(responseHeadersHaveNonDefault({}), false)
  assert.equal(responseHeadersHaveNonDefault({ response_headers_csp_config: ' {} ' }), false)
  assert.equal(responseHeadersHaveNonDefault({ response_headers_csp_template: 'custom' }), false)
  const enabledCases: ResponseHeadersPolicyData[] = [
    { response_headers_x_content_type_options: 'nosniff' },
    { response_headers_referrer_policy: 'no-referrer' },
    { response_headers_x_frame_options: 'DENY' },
    { response_headers_hsts_enabled: true },
    { response_headers_hsts_max_age: 1 },
    { response_headers_hsts_include_subdomains: true },
    { response_headers_csp_mode: 'report-only' },
    { response_headers_csp_value: "default-src 'self'" },
    { response_headers_csp_template: 'general' },
    { response_headers_csp_config: '{"defaultSrc":["self"]}' },
  ]
  for (const values of enabledCases) assert.equal(responseHeadersHaveNonDefault(values), true)
})

test('baseline shortcut governs all five settings and is derived from the stored values', () => {
  // 判别自检：关闭与推荐都不保留隐藏预设值。
  assert.deepEqual(emptyResponseHeadersPolicy(), applyResponseHeadersBaseline(emptyResponseHeadersPolicy(), 'off'))
  assert.equal(responseHeadersBaselineMode({}), 'off')
  assert.equal(responseHeadersBaselineMode(emptyResponseHeadersPolicy()), 'off')
  assert.equal(responseHeadersBaselineMode(defaultResponseHeadersPolicy()), 'recommended')
  assert.equal(responseHeadersBaselineMode({ ...defaultResponseHeadersPolicy(), response_headers_hsts_enabled: true }), 'custom')
  assert.equal(responseHeadersBaselineMode({ ...defaultResponseHeadersPolicy(), response_headers_csp_mode: 'report-only' }), 'custom')
  assert.equal(responseHeadersBaselineMode({ response_headers_x_content_type_options: 'nosniff' }), 'custom')
  const custom: ResponseHeadersPolicyValues = {
    ...defaultResponseHeadersPolicy(),
    response_headers_referrer_policy: 'no-referrer',
    response_headers_hsts_enabled: true,
    response_headers_hsts_max_age: 300,
    response_headers_csp_mode: 'enforce',
    response_headers_csp_value: "default-src 'self'",
    response_headers_csp_template: 'general',
    response_headers_csp_config: '{"defaultSrc":["self"]}',
  }
  assert.deepEqual(applyResponseHeadersBaseline(custom, 'custom'), custom)
  const recommended = applyResponseHeadersBaseline(custom, 'recommended')
  assert.deepEqual(recommended, defaultResponseHeadersPolicy())
  // 推荐基线不夹带隐藏预设：HSTS 关闭时派生值为零，CSP 关闭时正文与向导配置为空。
  assert.equal(recommended.response_headers_hsts_max_age, 0)
  assert.equal(recommended.response_headers_hsts_include_subdomains, false)
  assert.equal(recommended.response_headers_csp_value, '')
  assert.equal(recommended.response_headers_csp_template, 'custom')
  assert.equal(recommended.response_headers_csp_config, '{}')
})

test('enabling HSTS from a zero max-age fills the one-year default instead of requesting cache removal', () => {
  // HSTS 开启而 max-age=0 的语义是「要求浏览器清除 HSTS 缓存」，不能成为用户打开开关时的默认值。
  const enabled = withResponseHeadersHSTSEnabled(emptyResponseHeadersPolicy(), true)
  assert.equal(enabled.response_headers_hsts_enabled, true)
  assert.equal(enabled.response_headers_hsts_max_age, RESPONSE_HEADERS_HSTS_DEFAULT_MAX_AGE)
  assert.equal(enabled.response_headers_hsts_max_age, 31_536_000)
  const kept = withResponseHeadersHSTSEnabled({ ...enabled, response_headers_hsts_max_age: 300 }, true)
  assert.equal(kept.response_headers_hsts_max_age, 300, '已有 max-age 不被覆盖')
  const disabled = withResponseHeadersHSTSEnabled(enabled, false)
  assert.equal(disabled.response_headers_hsts_enabled, false)
  assert.equal(disabled.response_headers_hsts_max_age, 31_536_000, '关闭开关不改写派生值，保存时由后端归零')
})

test('preview emits exact enforce and HSTS values and leaves every zero-value header unmanaged', () => {
  const rows = responseHeaderPreviewRows({
    response_headers_x_content_type_options: 'nosniff',
    response_headers_referrer_policy: 'no-referrer',
    response_headers_x_frame_options: 'DENY',
    response_headers_hsts_enabled: true,
    response_headers_hsts_max_age: 300,
    response_headers_hsts_include_subdomains: false,
    response_headers_csp_mode: 'enforce',
    response_headers_csp_value: "default-src 'self'",
  })
  assert.deepEqual(rows.map((row) => row.value), [
    'nosniff', 'no-referrer', 'DENY', 'max-age=300', "default-src 'self'", '',
  ])
  assert.deepEqual(rows.map((row) => row.status), [
    'will_set', 'will_set', 'will_set', 'will_set', 'will_set', 'unmanaged',
  ])
  assert.ok(responseHeaderPreviewRows({}).every((row) => row.status === 'unmanaged' && row.value === ''))
})

test('validation covers numeric bounds, UTF-8/control limits, guided JSON shape and valid boundary values', () => {
  const valid = defaultResponseHeadersPolicy()
  for (const response_headers_hsts_max_age of [-1, 1.5, 63_072_001]) {
    assert.equal(validateResponseHeadersPolicy({ ...valid, response_headers_hsts_max_age }), 'hstsMaxAge')
  }
  for (const response_headers_csp_mode of ['report-only', 'enforce'] as const) {
    assert.equal(validateResponseHeadersPolicy({ ...valid, response_headers_csp_mode, response_headers_csp_value: ' ' }), 'cspRequired')
  }
  assert.equal(validateResponseHeadersPolicy({ ...valid, response_headers_csp_value: 'a'.repeat(4_097) }), 'cspValue')
  assert.equal(validateResponseHeadersPolicy({ ...valid, response_headers_csp_value: "default-src 'self';\n" }), 'cspValue')
  for (const response_headers_csp_config of ['{bad', '[]', 'null', '1', `{"a":"${'x'.repeat(16_384)}"}`]) {
    assert.equal(validateResponseHeadersPolicy({ ...valid, response_headers_csp_config }), 'cspConfig')
  }
  assert.equal(validateResponseHeadersPolicy({
    ...valid,
    response_headers_csp_mode: 'report-only',
    response_headers_csp_value: 'a'.repeat(4_096),
    response_headers_csp_config: '{"defaultSrc":["self"]}',
  }), null)
  assert.equal(validateResponseHeadersPolicy({ ...valid, response_headers_csp_config: '' }), null)
})

test('occupant lookup preserves the disabled policy object for named conflict disclosure', () => {
  const disabled = { policy_id: 7, name: 'Disabled response baseline', enabled: false }
  const typeOf = (id: number): 'response_headers' | 'stage3' => id === 7 ? 'response_headers' : 'stage3'
  assert.equal(otherResponseHeadersBinding([disabled], 9, typeOf), disabled)
  assert.equal(otherResponseHeadersBinding([disabled], 7, typeOf), undefined)
})

test('managed zero max-age emits an actual HSTS removal header', () => {
  const row = responseHeaderPreviewRows({
    response_headers_hsts_enabled: true,
    response_headers_hsts_max_age: 0,
    response_headers_hsts_include_subdomains: false,
  }).find((header) => header.name === 'Strict-Transport-Security')
  assert.deepEqual(row, { name: 'Strict-Transport-Security', value: 'max-age=0', status: 'will_set' })
})

test('non-HSTS response policies still allow plaintext HTTP while every response policy rejects TCP', () => {
  assert.equal(responseHeadersBindingSupportsRule(defaultResponseHeadersPolicy(), { protocol: 'http', enable_tls: false }), true)
  assert.equal(responseHeadersBindingSupportsRule({}, { protocol: 'http' }), true)
  assert.equal(responseHeadersBindingSupportsRule({}, { protocol: 'tcp', enable_tls: true }), false)
})

test('all-disabled response bindings are distinguished from zero bindings in rule flow', () => {
  const flow = code('src/components/RuleFlowDialog.vue')
  // 2026-12-20 用户裁定（DS-RH-6）：不再有响应安全头节点副标题——零绑定与全部禁用在「响应阶段」小节里区分。
  const stage = section(flow, '<div v-if="!isTcp" class="flow-response-group">', '</el-collapse-transition>')
  assert.match(stage, /v-if="responsePolicies\.length === 0" class="flow-stage-empty">\{\{ t\('app\.security\.policies\.responseHeaders\.flowNoPolicy'\) \}\}/, '零绑定 = 未绑定提示')
  assert.match(stage, /:class="\{ 'is-disabled': !policy\.enabled \}"[\s\S]*?common\.app\.rules\.list\.disabled/, '全部禁用 = 逐条显示禁用标签')
  assert.doesNotMatch(flow, /responseHeadersSubtitle/)
})

test('mixed migration and read-only projection include response policy values', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.match(page, /\['stage0', 'stage1', 'stage2', 'stage3', 'response_headers'\] as const/)
  const sections = section(page, 'const viewPolicySections = computed', 'const viewPolicyBoundRuleRows')
  assert.match(sections, /responseHeaderPreviewRows\(d\)/)
  assert.match(sections, /POLICY_TYPE_LABELS\.response_headers/)
})

test('HSTS max-age zero explains cache removal rather than unmanaged off', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  assert.match(page, /hstsMaxAgeNote/)
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  assert.match(zh, /hstsMaxAgeNote[^\n]*max-age=0[^\n]*清除[^\n]*不管理/)
  assert.match(en, /hstsMaxAgeNote[^\n]*max-age=0[^\n]*remove[^\n]*unmanaged/)
})

test('binding preview discloses SAMEORIGIN embedding and nosniff MIME risks only when the policy manages them', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  // 两条风险提示各自受对应受管值的 v-if 约束（与 HSTS 提示同口径）；
  // 关联规则与配置预览两处同一写法，各出现两次。
  const frameGuard = /<p v-if="form\.response_headers_x_frame_options === 'SAMEORIGIN'"><FormNote tone="warning" :text="t\('app\.security\.policies\.responseHeaders\.frameSameOriginRisk'\)" \/><\/p>/g
  const nosniffGuard = /<p v-if="form\.response_headers_x_content_type_options === 'nosniff'"><FormNote tone="warning" :text="t\('app\.security\.policies\.responseHeaders\.nosniffRisk'\)" \/><\/p>/g
  assert.equal((page.match(frameGuard) || []).length, 2, 'SAMEORIGIN 风险提示须受框架保护值约束且两处都在')
  assert.equal((page.match(nosniffGuard) || []).length, 2, 'nosniff 风险提示须受类型嗅探值约束且两处都在')
  assert.doesNotMatch(page, /baselineRisk/, '合并的无条件风险提示不得残留')
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  assert.match(zh, /frameSameOriginRisk[^\n]*SAMEORIGIN[^\n]*跨源嵌入/)
  assert.match(zh, /nosniffRisk[^\n]*nosniff[^\n]*MIME/)
  assert.match(en, /frameSameOriginRisk[^\n]*SAMEORIGIN[^\n]*cross-origin embedding/)
  assert.match(en, /nosniffRisk[^\n]*nosniff[^\n]*MIME/)
})

test('response binding conflicts name the occupant and keep the existing chain visible', () => {
  const page = code('src/views/security/SecurityPolicies.vue')
  const editor = code('src/components/SecurityBindingEditor.vue')
  assert.match(page, /bindingConflictNamed/)
  assert.match(editor, /bindingConflictNamed/)
  assert.match(code('src/locales/zh/security.ts'), /bindingConflictNamed[^\n]*\{name\}/)
  const pageDetail = section(page, '<div class="rule-binding-preview"', '<EmptyState')
  const editorDetail = section(editor, '<div class="picker-rule-detail"', '<EmptyState')
  assert.doesNotMatch(pageDetail, /<template v-else>/, '策略向导冲突时不得隐藏原有绑定链')
  assert.doesNotMatch(editorDetail, /<template v-else>/, '绑定编辑器冲突时不得隐藏原有绑定链')
})

test('default catalog includes the basic response policy and keeps existing preset names on the inventory master', () => {
  const zh = code('src/locales/zh/security.ts')
  const en = code('src/locales/en/security.ts')
  assert.match(zh, /responseHeaders[\s\S]*?基础响应安全头/)
  assert.match(en, /responseHeaders[\s\S]*?Basic response security headers/)
  // 既有默认策略的显示名以库存母本为准（预置名=库存名守卫）；区分靠新类型名与描述，不靠改名。
  assert.match(zh, /"wafResponse": \{ "name": "WAF 响应防护"/)
  assert.match(en, /"wafResponse": \{ "name": "WAF response protection"/)
})
