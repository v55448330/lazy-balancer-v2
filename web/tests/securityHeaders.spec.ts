import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  CSP_MAX_BYTES,
  HSTS_DEFAULT_MAX_AGE,
  HSTS_MAX_AGE_LIMIT,
  SECURITY_HEADER_BASELINE,
  SECURITY_HEADER_DEFAULTS,
  applySecurityHeaderBaseline,
  clearSecurityHeaders,
  deriveSecurityHeaderMode,
  hstsMaxAgeAfterToggle,
  hstsSwitchDisabled,
  securityHeadersSummary,
  securityHeaderValues,
  validateSecurityHeaders,
  type SecurityHeadersConfig,
} from '../src/utils/securityHeaders.ts'
import { wizardDraftFingerprint } from '../src/utils/ruleWizard.ts'
import { code, member, openTags, section } from './_helpers.ts'

const configured = (overrides: Partial<SecurityHeadersConfig> = {}): SecurityHeadersConfig => ({
  ...SECURITY_HEADER_DEFAULTS,
  ...overrides,
})

const page = code('src/views/Rules.vue')
const design = code('DESIGN_SPEC.md')

const SECURITY_HEADER_FIELDS = Object.keys(SECURITY_HEADER_DEFAULTS) as Array<keyof SecurityHeadersConfig>

test('DS-RH-1 默认值为八个关闭/零值字段，提取载荷不共享可变对象', () => {
  assert.deepEqual(SECURITY_HEADER_DEFAULTS, {
    security_headers_x_content_type_options: 'off',
    security_headers_referrer_policy: 'off',
    security_headers_x_frame_options: 'off',
    security_headers_hsts_enabled: 0,
    security_headers_hsts_max_age: 0,
    security_headers_hsts_include_subdomains: 0,
    security_headers_csp_mode: 'off',
    security_headers_csp_value: '',
  })
  const source = configured({
    security_headers_x_content_type_options: 'nosniff',
    security_headers_hsts_enabled: 1,
    security_headers_hsts_max_age: 123,
  })
  const payload = securityHeaderValues(source)
  assert.deepEqual(payload, source)
  assert.notEqual(payload, source)
  payload.security_headers_hsts_max_age = 456
  assert.equal(source.security_headers_hsts_max_age, 123)
})

test('DS-RH-1 规范载荷剔除关闭控件的隐藏草稿，显式启用值原样保留', () => {
  const disabled = configured({
    security_headers_hsts_max_age: HSTS_MAX_AGE_LIMIT + 1,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_value: `default-src 'self'\n${'a'.repeat(CSP_MAX_BYTES)}`,
  })
  const disabledPayload = securityHeaderValues(disabled)
  assert.equal(disabledPayload.security_headers_hsts_enabled, 0)
  assert.equal(disabledPayload.security_headers_hsts_max_age, 0, 'HSTS 关闭时不得提交隐藏 max-age')
  assert.equal(disabledPayload.security_headers_hsts_include_subdomains, 0, 'HSTS 关闭时不得提交隐藏 includeSubdomains')
  assert.equal(disabledPayload.security_headers_csp_mode, 'off')
  assert.equal(disabledPayload.security_headers_csp_value, '', 'CSP 关闭时非法/多行/超长隐藏草稿不得提交')
  assert.deepEqual(disabled, configured({
    security_headers_hsts_max_age: HSTS_MAX_AGE_LIMIT + 1,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_value: `default-src 'self'\n${'a'.repeat(CSP_MAX_BYTES)}`,
  }), '规范载荷不得清空用户表单草稿')

  const enabled = configured({
    security_headers_hsts_enabled: 1,
    security_headers_hsts_max_age: 0,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_mode: 'enforce',
    security_headers_csp_value: "default-src 'self'",
  })
  assert.deepEqual(securityHeaderValues(enabled), enabled, '显式启用的 0/包含子域/CSP 值必须原样提交')
})

test('DS-RH-2 基线立即写入全部五组字段并清除既有 HSTS/CSP 草稿', () => {
  const form = configured({
    security_headers_x_content_type_options: 'off',
    security_headers_referrer_policy: 'off',
    security_headers_x_frame_options: 'DENY',
    security_headers_hsts_enabled: 1,
    security_headers_hsts_max_age: 60,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_mode: 'enforce',
    security_headers_csp_value: "default-src 'self'",
  })
  assert.equal(applySecurityHeaderBaseline(form), form)
  assert.deepEqual(form, {
    security_headers_x_content_type_options: 'nosniff',
    security_headers_referrer_policy: 'strict-origin-when-cross-origin',
    security_headers_x_frame_options: 'SAMEORIGIN',
    security_headers_hsts_enabled: 0,
    security_headers_hsts_max_age: 0,
    security_headers_hsts_include_subdomains: 0,
    security_headers_csp_mode: 'off',
    security_headers_csp_value: '',
  })
  assert.deepEqual(form, SECURITY_HEADER_BASELINE)
})

test('DS-RH-2 存量三态只由字段推导：全关 off、精确基线 baseline、其余 custom', () => {
  assert.equal(deriveSecurityHeaderMode(configured()), 'off')
  assert.equal(deriveSecurityHeaderMode(configured({
    security_headers_hsts_max_age: 123,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_value: 'hidden draft',
  })), 'off', '五个主字段全关时忽略提交层会剔除的隐藏草稿')
  assert.equal(deriveSecurityHeaderMode(configured(SECURITY_HEADER_BASELINE)), 'baseline')

  const mutations: Array<Partial<SecurityHeadersConfig>> = [
    { security_headers_x_content_type_options: 'off' },
    { security_headers_referrer_policy: 'off' },
    { security_headers_x_frame_options: 'DENY' },
    { security_headers_hsts_enabled: 1 },
    { security_headers_hsts_max_age: 1 },
    { security_headers_hsts_include_subdomains: 1 },
    { security_headers_csp_mode: 'report-only' },
    { security_headers_csp_value: "default-src 'self'" },
  ]
  for (const mutation of mutations) {
    assert.equal(deriveSecurityHeaderMode(configured({ ...SECURITY_HEADER_BASELINE, ...mutation })), 'custom')
  }
})

test('DS-RH-2 off 提交载荷规范化为八个默认字段', () => {
  const off = configured({
    security_headers_hsts_max_age: 123,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_value: 'hidden draft',
  })
  assert.equal(deriveSecurityHeaderMode(off), 'off')
  assert.deepEqual(securityHeaderValues(off), SECURITY_HEADER_DEFAULTS)
})

test('DS-RH-3 仅用户开启 HSTS 时补一年；水合、关闭及既有值均不自动改写', () => {
  assert.equal(hstsMaxAgeAfterToggle(1, 0, false), HSTS_DEFAULT_MAX_AGE)
  assert.equal(hstsMaxAgeAfterToggle(1, 0, true), 0, '水合 0 是显式移除语义，不得补值')
  assert.equal(hstsMaxAgeAfterToggle(1, 123, false), 123)
  assert.equal(hstsMaxAgeAfterToggle(0, 0, false), 0)
  assert.equal(hstsMaxAgeAfterToggle(0, 123, false), 123)
})

test('DS-RH-3 TLS 关闭后已启用 HSTS 仍可手动关，未启用者不能开启', () => {
  assert.equal(hstsSwitchDisabled(false, 0), true)
  assert.equal(hstsSwitchDisabled(false, 1), false, '已启用项必须保留用户清除入口')
  assert.equal(hstsSwitchDisabled(true, 0), false)
  assert.equal(hstsSwitchDisabled(true, 1), false)
})

test('DS-RH-3 HSTS 边界含 0 与两年，越界才拒绝', () => {
  assert.equal(validateSecurityHeaders(configured({ security_headers_hsts_enabled: 1, security_headers_hsts_max_age: 0 })), null)
  assert.equal(validateSecurityHeaders(configured({ security_headers_hsts_enabled: 1, security_headers_hsts_max_age: HSTS_MAX_AGE_LIMIT })), null)
  assert.equal(validateSecurityHeaders(configured({ security_headers_hsts_enabled: 1, security_headers_hsts_max_age: -1 })), 'hstsRange')
  assert.equal(validateSecurityHeaders(configured({ security_headers_hsts_enabled: 1, security_headers_hsts_max_age: HSTS_MAX_AGE_LIMIT + 1 })), 'hstsRange')
})

test('DS-RH-4 CSP 必须显式填写，按 UTF-8 字节限长并拒绝控制字节', () => {
  for (const mode of ['report-only', 'enforce'] as const) {
    assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: mode, security_headers_csp_value: '' })), 'cspRequired')
    assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: mode, security_headers_csp_value: '   ' })), 'cspRequired')
    assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: mode, security_headers_csp_value: "default-src 'self'" })), null)
  }
  assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: 'off' })), null, '关闭 CSP 时残留草稿不阻塞保存')
  assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: 'enforce', security_headers_csp_value: 'a'.repeat(CSP_MAX_BYTES) })), null)
  assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: 'enforce', security_headers_csp_value: 'a'.repeat(CSP_MAX_BYTES + 1) })), 'cspTooLong')
  assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: 'enforce', security_headers_csp_value: `${'a'.repeat(CSP_MAX_BYTES - 3)}好` })), null, '4096 个 UTF-8 字节应通过')
  assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: 'enforce', security_headers_csp_value: `${'a'.repeat(CSP_MAX_BYTES - 2)}好` })), 'cspTooLong', '字符数未超但字节数超限仍拒绝')
  for (const value of ["default-src 'self'\r", "default-src 'self'\n", "default-src\t'self'", "default-src\u0000'self'", "default-src\u007f'self'", "default-src\u0080'self'"]) {
    assert.equal(validateSecurityHeaders(configured({ security_headers_csp_mode: 'report-only', security_headers_csp_value: value })), 'cspControl')
  }
})

test('DS-RH-5 摘要单源覆盖所有头及 CSP 两种模式', () => {
  const baseline = applySecurityHeaderBaseline(configured())
  const baselineSummary = securityHeadersSummary(baseline)
  assert.match(baselineSummary, /X-Content-Type-Options=nosniff/)
  assert.match(baselineSummary, /Referrer-Policy=strict-origin-when-cross-origin/)
  assert.match(baselineSummary, /X-Frame-Options=SAMEORIGIN/)
  assert.match(baselineSummary, /Strict-Transport-Security=/)
  assert.match(baselineSummary, /Content-Security-Policy=/)

  const hsts = securityHeadersSummary(configured({
    security_headers_hsts_enabled: 1,
    security_headers_hsts_max_age: 31536000,
    security_headers_hsts_include_subdomains: 1,
  }))
  assert.match(hsts, /Strict-Transport-Security=max-age=31536000; includeSubDomains/)
  const report = securityHeadersSummary(configured({ security_headers_csp_mode: 'report-only', security_headers_csp_value: "default-src 'none'" }))
  assert.match(report, /Content-Security-Policy-Report-Only=default-src 'none'/)
  const enforce = securityHeadersSummary(configured({ security_headers_csp_mode: 'enforce', security_headers_csp_value: "default-src 'self'" }))
  assert.match(enforce, /Content-Security-Policy=default-src 'self'/)
  assert.doesNotMatch(enforce, /Report-Only/)
})

test('DS-RH-6 TCP/重置清理八字段；既有表单指纹自然覆盖安全头草稿', () => {
  const form = configured({
    security_headers_x_content_type_options: 'nosniff',
    security_headers_referrer_policy: 'strict-origin-when-cross-origin',
    security_headers_x_frame_options: 'DENY',
    security_headers_hsts_enabled: 1,
    security_headers_hsts_max_age: 100,
    security_headers_hsts_include_subdomains: 1,
    security_headers_csp_mode: 'enforce',
    security_headers_csp_value: "default-src 'self'",
  })
  assert.notEqual(wizardDraftFingerprint(form), wizardDraftFingerprint(SECURITY_HEADER_DEFAULTS))
  clearSecurityHeaders(form)
  assert.deepEqual(form, SECURITY_HEADER_DEFAULTS)
  assert.equal(wizardDraftFingerprint(form), wizardDraftFingerprint(SECURITY_HEADER_DEFAULTS))
})

test('DS-RH-1/2/3/4 高级步在代理超时后复用同一表单，控件与说明齐全', () => {
  const advanced = section(page, '<el-form label-position="left" label-width="auto" :model="wizardForm" class="advanced-grid"', '</el-form>')
  const timeoutAt = advanced.indexOf('<ProxyTimeoutFields')
  const headersAt = advanced.indexOf("t('common.app.rules.wizard.securityHeadersTitle')")
  assert.ok(timeoutAt >= 0 && headersAt > timeoutAt, '响应安全头分区必须紧随代理超时')
  assert.equal((advanced.match(/securityHeadersTitle/g) ?? []).length, 1)
  assert.doesNotMatch(advanced.slice(timeoutAt, headersAt), /connectRetry/, '安全头不得落到连接重试之后')
  assert.doesNotMatch(advanced, /securityBaselineFrame|securityHeaderBaselineApply|@click="applySecurityHeaderBaseline"/, '三态分段控件取代基线下拉与应用按钮')
  const modeGroup = openTags(advanced, 'el-radio-group').find((tag) => tag.includes(':model-value="securityHeaderMode"'))
  assert.ok(modeGroup, '安全头必须使用三态 el-radio-group')
  assert.match(modeGroup ?? '', /@update:model-value="onSecurityHeaderModeChange"/)
  const modeItem = section(advanced, ':model-value="securityHeaderMode"', '</el-form-item>')
  assert.deepEqual(openTags(modeItem, 'el-radio-button').map((tag) => tag.match(/value="([^"]+)"/)?.[1]), ['off', 'baseline', 'custom'])

  const configurableAt = advanced.indexOf('<template v-if="securityHeaderMode !== \'off\'">')
  const nextSectionAt = advanced.indexOf("t('common.app.rules.wizard.connectRetry')", configurableAt)
  assert.ok(configurableAt >= 0 && nextSectionAt > configurableAt, 'off 必须隐藏全部五组配置行')
  const configurable = advanced.slice(configurableAt, nextSectionAt)
  for (const model of [
    'security_headers_x_content_type_options',
    'security_headers_referrer_policy',
    'security_headers_x_frame_options',
    'security_headers_hsts_enabled',
    'security_headers_csp_mode',
  ]) {
    assert.ok(configurable.includes(`wizardForm.${model}`), `off 隐藏区缺 ${model}`)
  }
  for (const option of openTags(configurable, 'el-option')) {
    assert.match(option, /:label="t\('common\.app\.rules\./, '所有下拉选项标签必须走 t()')
  }
  assert.match(configurable, /:label="t\('common\.app\.rules\.wizard\.securityHeaderFrameSameOrigin'\)" value="SAMEORIGIN"/)
  assert.match(configurable, /:label="t\('common\.app\.rules\.wizard\.securityHeaderFrameDeny'\)" value="DENY"/)
  for (const model of ['security_headers_x_content_type_options', 'security_headers_referrer_policy']) {
    const tag = openTags(advanced, 'el-switch').find((item) => item.includes(`wizardForm.${model}`))
    assert.ok(tag && !/\s:disabled=/.test(tag), `${model} 必须可独立编辑`)
  }
  const hstsSwitch = openTags(advanced, 'el-switch').find((tag) => tag.includes('wizardForm.security_headers_hsts_enabled'))
  assert.match(hstsSwitch ?? '', /@change="onHstsToggle"/)
  assert.match(hstsSwitch ?? '', /:disabled="hstsSwitchDisabled\(wizardForm.enable_tls, wizardForm.security_headers_hsts_enabled\)"/)
  const cspInput = openTags(configurable, 'el-input').find((tag) => tag.includes('wizardForm.security_headers_csp_value'))
  assert.match(cspInput ?? '', /type="textarea"/)
  assert.match(cspInput ?? '', /:rows="3"/)
  const cspItem = section(advanced, 'v-model="wizardForm.security_headers_csp_value"', '</el-form-item>')
  assert.match(cspItem, /<FormNote block scope="field">/)
})

test('DS-RH-3/6 水合不补 max-age，TCP 清理与提交默认值均走共享函数', () => {
  const hstsToggle = member(page, 'const onHstsToggle = ')
  assert.match(hstsToggle, /hstsMaxAgeAfterToggle\(Number\(enabled\), wizardForm\.security_headers_hsts_max_age, hydratingWizard\)/)
  const protocolWatch = section(page, 'watch(() => wizardForm.protocol,', 'watch(() => wizardForm.enable_dns_server,')
  assert.match(section(protocolWatch, "if (newVal === 'tcp') {", "} else if (newVal === 'http'"), /clearSecurityHeaders\(wizardForm\)/)
  const submit = section(page, 'const data: UpdateRuleRequest = {', 'let submitWarnings')
  assert.match(submit, /\.\.\.\(wizardForm\.protocol === 'http' \? securityHeaderValues\(wizardForm\) : SECURITY_HEADER_DEFAULTS\)/)
  const hydration = section(page, 'const wizardFormFromRule = ', 'const buildRuleConfigView = ')
  const configView = section(page, 'const buildRuleConfigView = ', 'const compressType = computed')
  for (const field of SECURITY_HEADER_FIELDS) {
    assert.match(hydration, new RegExp(`${field}: fullRule\\.${field}`), `水合缺 ${field}`)
    assert.match(configView, new RegExp(`${field}: rule\\.${field}`), `配置查看数据缺 ${field}`)
  }
  const reset = section(page, 'const resetWizard = ', 'const beforeWizardClose')
  assert.match(reset, /Object\.assign\(wizardForm, SECURITY_HEADER_DEFAULTS\)/)
})

test('DS-RH-5 预览与配置查看器调用同一摘要函数', () => {
  const preview = section(page, ":title=\"t('common.app.rules.cfg.previewTitle')\"", '</el-descriptions>')
  assert.match(preview, /\{\{ securityHeadersSummary\(wizardForm\) \}\}/)
  const viewer = section(page, 'v-else-if="ruleConfig" class="config-view"', '</el-descriptions>')
  assert.match(viewer, /\{\{ securityHeadersSummary\(ruleConfig\) \}\}/)
  assert.equal((page.match(/securityHeadersSummary\(/g) ?? []).length, 2, '摘要渲染只能有预览与查看器两个消费点')
})

test('DS-RH-1…7 设计条款与守卫成对登记', () => {
  for (const clause of ['DS-RH-1', 'DS-RH-2', 'DS-RH-3', 'DS-RH-4', 'DS-RH-5', 'DS-RH-6', 'DS-RH-7']) {
    assert.ok(design.includes(clause), `DESIGN_SPEC 缺 ${clause}`)
  }
  assert.match(design, /securityHeaders\.spec\.ts/)
})
