// CSP guided editor: template output, verbatim custom text, unknown directives,
// report/enforce selection and XFO guidance. The utility/component/locales do not
// exist on the old tree, so these are discriminating specifications.
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import zh from '../src/locales/zh/responseSecurityCSP.ts'
import en from '../src/locales/en/responseSecurityCSP.ts'
import {
  buildResponseSecurityCSPValue,
  defaultResponseSecurityCSPConfig,
  isResponseSecurityCSPSourceList,
  isSupportedResponseSecurityCSPSource,
  parseResponseSecurityCSPConfig,
  responseSecurityCSPXFrameGuidance,
  serializeResponseSecurityCSPConfig,
  setResponseSecurityCSPSource,
  type ResponseSecurityCSPSourceKey,
} from '../src/utils/responseSecurityCSP.ts'

const component = (): string => code('src/components/security/ResponseSecurityCSP.vue')

test('general, static and API templates have deliberately different document semantics', () => {
  assert.equal(
    buildResponseSecurityCSPValue('general', defaultResponseSecurityCSPConfig('general')),
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
  )
  assert.equal(
    buildResponseSecurityCSPValue('static', defaultResponseSecurityCSPConfig('static')),
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
  )
  const api = buildResponseSecurityCSPValue('api', defaultResponseSecurityCSPConfig('api'))
  assert.equal(api, "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
  assert.doesNotMatch(api, /script-src|style-src|img-src|font-src|connect-src/)
})

test('guided controls update HTTPS sources, WSS, Data, Blob and inline allowances', () => {
  let config = defaultResponseSecurityCSPConfig('general')
  config = { ...config, scriptSrc: ['self', 'https://cdn.example.com'] }
  config = setResponseSecurityCSPSource(config, 'scriptSrc', 'unsafe-inline', false)
  config = setResponseSecurityCSPSource(config, 'connectSrc', 'wss', true)
  config = setResponseSecurityCSPSource(config, 'imgSrc', 'data', true)
  config = setResponseSecurityCSPSource(config, 'imgSrc', 'blob', true)
  const value = buildResponseSecurityCSPValue('general', config)
  assert.match(value, /script-src 'self' https:\/\/cdn\.example\.com(?:;|$)/)
  assert.doesNotMatch(value, /script-src[^;]*unsafe-inline/)
  assert.match(value, /connect-src 'self' wss:/)
  assert.match(value, /img-src 'self' data: blob:/)

  const restored = parseResponseSecurityCSPConfig(serializeResponseSecurityCSPConfig(config), 'general')
  assert.deepEqual(restored, config)
})

test('guided custom sources accept exactly one HTTPS expression and reject directive injection', () => {
  for (const source of [
    'https://cdn.example.com',
    'https://cdn.example.com:443/assets/app.js',
    'https://*.example.com/static/',
  ]) assert.ok(isSupportedResponseSecurityCSPSource(source), source)

  for (const source of [
    '',
    "'self'",
    'http://cdn.example.com',
    'https://',
    ' https://cdn.example.com',
    'https://cdn.example.com ',
    "https://cdn.example.com script-src 'self'",
    "https://cdn.example.com;script-src 'self'",
    "https://cdn.example.com/'self'",
    'https://cdn.example.com\\@evil.example',
    'https://cdn.example.com\nframe-ancestors *',
    'https://cdn.example.com\u0000',
    'https://cdn.example.com\u0085',
  ]) assert.ok(!isSupportedResponseSecurityCSPSource(source), source)

  assert.ok(isResponseSecurityCSPSourceList([]))
  assert.ok(isResponseSecurityCSPSourceList(['https://cdn.example.com', 'https://static.example.com/assets/']))
  assert.ok(!isResponseSecurityCSPSourceList(['https://cdn.example.com;frame-ancestors *']))
  assert.ok(!isResponseSecurityCSPSourceList(['https://cdn.example.com', 42]))
  assert.ok(!isResponseSecurityCSPSourceList('https://cdn.example.com'))
})

test('invalid guided trusted and frame sources stop before config update; advanced text stays opaque', () => {
  const src = component()
  for (const [start, end] of [
    ['const onTrustedSources', 'const onFrameModeChange'],
    ['const onFrameSourcesChange', 'const onAdvancedValue'],
  ]) {
    const handler = section(src, start, end)
    assert.match(handler, /if \(!isResponseSecurityCSPSourceList\(value\)\)/)
    assert.match(handler, /toast\.error\(t\('app\.security\.policies\.responseSecurityCSP\.invalidSource'\)\)/)
    assert.ok(handler.indexOf('isResponseSecurityCSPSourceList(value)') < handler.indexOf('patchConfig('))
  }
  const advanced = section(src, 'const onAdvancedValue', '</script>')
  assert.doesNotMatch(advanced, /isResponseSecurityCSPSourceList|isSupportedResponseSecurityCSPSource/)
  assert.match(advanced, /emit\('update:response_headers_csp_value', value\)/)
})

test('turning self back on replaces none instead of producing an invalid mixed source list', () => {
  const api = defaultResponseSecurityCSPConfig('api')
  const enabled = setResponseSecurityCSPSource(api, 'defaultSrc', 'self', true)
  assert.deepEqual(enabled.defaultSrc, ['self'])
  const disabled = setResponseSecurityCSPSource(enabled, 'defaultSrc', 'self', false)
  assert.equal(buildResponseSecurityCSPValue('general', disabled).split(';')[0], "default-src 'none'")
})

test('unknown directives survive guided regeneration with their complete text and order', () => {
  const original = "default-src 'none'; report-uri  /csp-report; require-trusted-types-for 'script'; x-custom-policy alpha  beta"
  const value = buildResponseSecurityCSPValue(
    'general',
    defaultResponseSecurityCSPConfig('general'),
    original,
  )
  assert.ok(value.includes("default-src 'self'; report-uri  /csp-report; require-trusted-types-for 'script'; x-custom-policy alpha  beta"))
  assert.ok(value.indexOf('report-uri') < value.indexOf('require-trusted-types-for'))
  assert.ok(value.indexOf('require-trusted-types-for') < value.indexOf('x-custom-policy'))
})

test('custom text is byte-for-byte opaque and is never inferred back into a template', () => {
  const custom = "default-src  'self';  report-uri /csp; script-src 'sha256-abc'  "
  const config = defaultResponseSecurityCSPConfig('general')
  assert.equal(buildResponseSecurityCSPValue('custom', config, custom), custom)
  const src = component()
  assert.match(src, /advanced = computed\(\(\) => props\.response_headers_csp_template === 'custom'\)/)
  assert.match(src, /if \(advanced\.value\) emit\('update:response_headers_csp_value', value\)/)
  assert.doesNotMatch(src, /response_headers_csp_value\.includes|value\.includes\(['"]default-src/)
})

test('template choice never changes management mode; first enable is report-only and enforce is explicit', () => {
  const src = component()
  const selectTemplate = section(src, 'const selectTemplate', 'const onManagedChange')
  assert.doesNotMatch(selectTemplate, /update:response_headers_csp_mode/)
  assert.match(selectTemplate, /emit\('frame-ancestors-guidance', responseSecurityCSPXFrameGuidance\(config\)\)/)
  const managed = section(src, 'const onManagedChange', 'const onModeChange')
  assert.match(managed, /value === true \? 'report-only' : 'off'/)
  const mode = section(src, 'const onModeChange', 'const onEditorModeChange')
  assert.match(mode, /value === 'report-only' \|\| value === 'enforce'/)
  assert.doesNotMatch(mode, /update:response_headers_csp_value|update:response_headers_csp_template/)

  const generated = buildResponseSecurityCSPValue('general', defaultResponseSecurityCSPConfig('general'))
  assert.equal(generated, buildResponseSecurityCSPValue('general', defaultResponseSecurityCSPConfig('general'), generated))
  const zhCSP = zh.app.security.policies.responseSecurityCSP
  assert.match(zhCSP.reportNote, /Content-Security-Policy-Report-Only/)
  assert.match(zhCSP.reportNote, /不会移除上游强制 CSP/)
  assert.match(zhCSP.enforceNote, /发送 Content-Security-Policy 并执行限制/)
  assert.match(zhCSP.enforceNote, /不会移除上游 Report-Only/)
  assert.doesNotMatch(managed, /update:response_headers_csp_value/)
})

test('same-origin, custom third-party and denied embedding share XFO guidance', () => {
  const sameOrigin = defaultResponseSecurityCSPConfig('general')
  assert.equal(responseSecurityCSPXFrameGuidance(sameOrigin), 'SAMEORIGIN')
  assert.match(buildResponseSecurityCSPValue('general', sameOrigin), /frame-ancestors 'self'/)

  const custom = {
    ...sameOrigin,
    frameAncestors: 'custom' as const,
    frameAncestorSources: ['https://embed.example.com'],
  }
  assert.equal(responseSecurityCSPXFrameGuidance(custom), 'off')
  assert.match(buildResponseSecurityCSPValue('general', custom), /frame-ancestors https:\/\/embed\.example\.com/)

  const denied = { ...sameOrigin, frameAncestors: 'none' as const }
  assert.equal(responseSecurityCSPXFrameGuidance(denied), 'DENY')
  assert.match(buildResponseSecurityCSPValue('general', denied), /frame-ancestors 'none'/)
  assert.match(component(), /emit\('frame-ancestors-guidance', responseSecurityCSPXFrameGuidance\(config\)\)/)
})

test('component saves the exact generated preview and offers no fake nonce control', () => {
  const src = component()
  assert.match(src, /:model-value="response_headers_csp_value"/)
  assert.match(src, /buildResponseSecurityCSPValue\([\s\S]*props\.response_headers_csp_value/)
  assert.match(src, /:readonly="disabled \|\| !advanced"/)
  assert.doesNotMatch(src, /nonce/i)
  assert.match(zh.app.security.policies.responseSecurityCSP.inlineNote, /nonce.*本版本不提供/)
  assert.match(en.app.security.policies.responseSecurityCSP.inlineNote, /Nonces.*not supported/)
})

test('CSP zh/en locale leaves are paired and Chinese field labels stay within six characters', () => {
  const zhCSP = zh.app.security.policies.responseSecurityCSP
  const enCSP = en.app.security.policies.responseSecurityCSP
  assert.deepEqual(Object.keys(zhCSP).sort(), Object.keys(enCSP).sort())
  for (const key of Object.keys(zhCSP) as Array<keyof typeof zhCSP>) {
    assert.ok(zhCSP[key].trim(), `zh ${key} is empty`)
    assert.ok(enCSP[key].trim(), `en ${key} is empty`)
    assert.doesNotMatch(enCSP[key], /\p{Script=Han}/u, `en ${key} contains Chinese`)
    if (key.endsWith('Label')) {
      const length = zhCSP[key].match(/\p{Script=Han}/gu)?.length ?? 0
      assert.ok(length <= 6, `${key} has ${length} Chinese characters`)
    }
  }
})

test('source-key contract remains aligned with guided config directives', () => {
  const keys: ResponseSecurityCSPSourceKey[] = ['defaultSrc', 'scriptSrc', 'styleSrc', 'imgSrc', 'fontSrc', 'connectSrc']
  const config = defaultResponseSecurityCSPConfig('general')
  for (const key of keys) assert.ok(Array.isArray(config[key]), key)
})
