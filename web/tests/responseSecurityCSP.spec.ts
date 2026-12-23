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
  normalizeLegacyDisabledWebSocketCSPValue,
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
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self' wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
  )
  assert.equal(
    buildResponseSecurityCSPValue('static', defaultResponseSecurityCSPConfig('static')),
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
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

// 「禁用 WebSocket」的真实语义：CSP3 的 'self' 按升级语义匹配同宿主 wss/ws，
// 只去掉 wss: 留 'self' 拦不住同源 WebSocket（引擎实测：Chrome 同宿主 wss 仍
// 连接成功）。禁用后 connect-src 以显式主机源覆盖同源 fetch（https/http 双
// 方案，主机取网关运行期占位符 {http.request.hostport}=Host 原值含非默认端口
// ——多域名规则、非 443 端口与明文 HTTP 站点按实际访问主机覆盖），http/https
// 主机源不匹配 ws/wss 方案 → 同源与跨源 WebSocket 一律拦截（W3 实测真正拦截
// 且同源 fetch 不受影响）。默认（允许）与「self 关 + wss 关」两态不受影响。
test('disabling WebSocket replaces self with per-request live-host sources in connect-src', () => {
  for (const template of ['general', 'static'] as const) {
    const config = defaultResponseSecurityCSPConfig(template)
    const blocked = buildResponseSecurityCSPValue(template, setResponseSecurityCSPSource(config, 'connectSrc', 'wss', false))
    assert.doesNotMatch(blocked, /wss:/)
    assert.match(blocked, /connect-src https:\/\/\{http\.request\.hostport\} http:\/\/\{http\.request\.hostport\}(?:;|$)/)
    assert.doesNotMatch(blocked, /connect-src[^;]*'self'/)
    // 同一显式主机源对 http/https 两种页面形态都要放行同源连接请求。
    assert.match(blocked, /connect-src https:\/\/\{http\.request\.hostport\} http:\/\/\{http\.request\.hostport\}/)
    // 保存值再生成必须幂等（引导文本回归同字节，errSameConfig 同字节短路不失效）。
    assert.equal(blocked, buildResponseSecurityCSPValue(template, setResponseSecurityCSPSource(config, 'connectSrc', 'wss', false), blocked))
  }
  // 可信来源与占位符并存：占位符在前（顶替 self 的位置），可信源保持原序。
  const withTrusted = { ...defaultResponseSecurityCSPConfig('general'), connectSrc: ['self', 'https://api.example.com'] }
  const blocked = buildResponseSecurityCSPValue('general', setResponseSecurityCSPSource(withTrusted, 'connectSrc', 'wss', false))
  assert.match(blocked, /connect-src https:\/\/\{http\.request\.hostport\} http:\/\/\{http\.request\.hostport\} https:\/\/api\.example\.com(?:;|$)/)
  // wss 允许（默认）时 'self' 原样保留——既有模板钉值不变。
  const allowed = buildResponseSecurityCSPValue('general', defaultResponseSecurityCSPConfig('general'))
  assert.match(allowed, /connect-src 'self' wss:/)
  // self 与 wss 都关闭 → connect-src 'none'（全拦，既有语义不变）。
  const none = buildResponseSecurityCSPValue('general', setResponseSecurityCSPSource(
    setResponseSecurityCSPSource(defaultResponseSecurityCSPConfig('general'), 'connectSrc', 'self', false), 'connectSrc', 'wss', false))
  assert.match(none, /connect-src 'none'/)
  // 词汇说明如实披露新语义（zh/en 成对；同源拦截 + 占位符说明在场）。
  const zhCSP = zh.app.security.policies.responseSecurityCSP
  const enCSP = en.app.security.policies.responseSecurityCSP
  // 占位符字面量必须走 {'{'}…{'}'} 转义（裸 {http…} 会被 vue-i18n 当占位符编译失败，
  // i18nMessageSyntax 守卫同判据）；判别自检：未转义的裸占位符与缺失转义记号都判红。
  assert.match(zhCSP.websocketDisableNote, /\{'\{'\}http\.request\.hostport\{'\}'\}/)
  assert.match(zhCSP.websocketDisableNote, /含同源/)
  assert.doesNotMatch(zhCSP.websocketDisableNote, /(?<!\{')\{http\.request\.hostport\}/)
  assert.match(enCSP.websocketDisableNote, /\{'\{'\}http\.request\.hostport\{'\}'\}/)
  assert.match(enCSP.websocketDisableNote, /including same-origin/)
  assert.doesNotMatch(enCSP.websocketDisableNote, /(?<!\{')\{http\.request\.hostport\}/)
})

// 存量旧「禁用 WebSocket」CSP 的加载映射（与后端发射点归一同判据同形态）：
// 整条指令恰为旧形态的段被替换；允许形态、手写其它含 'self' 的 CSP、高级
// 文本口径不被误改。组件在编辑器打开时把映射值写回父表单（保存落新值）。
test('legacy disabled-WebSocket CSP is mapped to live-host sources on load', () => {
  const live = 'https://{http.request.hostport} http://{http.request.hostport}'
  assert.equal(
    normalizeLegacyDisabledWebSocketCSPValue("default-src 'self'; connect-src 'self'; object-src 'none'"),
    `default-src 'self'; connect-src ${live}; object-src 'none'`,
  )
  assert.equal(normalizeLegacyDisabledWebSocketCSPValue("connect-src 'self'"), `connect-src ${live}`)
  // 允许形态不动。
  assert.equal(
    normalizeLegacyDisabledWebSocketCSPValue("default-src 'self'; connect-src 'self' wss:"),
    "default-src 'self'; connect-src 'self' wss:",
  )
  // 用户手写其它含 'self' 的 CSP 不被误改。
  const handwritten = "default-src 'self'; script-src 'self'; connect-src 'self' https://api.example.com; frame-ancestors 'self'"
  assert.equal(normalizeLegacyDisabledWebSocketCSPValue(handwritten), handwritten)
  // 已归一形态幂等。
  const normalized = `connect-src ${live}`
  assert.equal(normalizeLegacyDisabledWebSocketCSPValue(normalized), normalized)
  // 加载映射归父组件表单装配处（对话框快照之前——挂载期程序化改写会让
  // 「未保存更改」误判脏，只读/禁用态同样不得被改写）；组件自身零程序化改写。
  const src = component()
  assert.doesNotMatch(src, /onMounted|watch\(/, '组件不得在挂载/侦听期程序化改写表单值')
  const parent = code('src/views/security/SecurityPolicies.vue')
  assert.match(parent, /normalizeLegacyDisabledWebSocketCSPValue\(form\.value\.response_headers_csp_value\)/, '父组件装配处必须归一存量旧形态')
  const normalizeAt = parent.indexOf('normalizeLegacyDisabledWebSocketCSPValue(form.value.response_headers_csp_value)')
  const snapshotAt = parent.indexOf('wizardSnapshot = wizardStateSnapshot()')
  assert.ok(normalizeAt > 0 && snapshotAt > normalizeAt, '归一必须发生在对话框快照之前（否则未保存误判脏）')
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

test('unmanaged CSP shows only the mode row, the mode note is a block under the controls, and WebSocket is allowed by default with a disable control', () => {
  const src = component()
  // 1) 未管理 = 只渲染管理模式一行：配置方式、模板、来源与最终策略全部位于 managed 条件块内。
  assert.match(src, /const managed = computed\(\(\) => props\.response_headers_csp_mode !== 'off'\)/)
  // 执行方式单选组位于 managed 条件块内（随管理模式开关整体出现/消失）。
  const managedBlock = section(src, '<template v-if="managed">', '\n    </template>\n  </div>\n</template>')
  assert.match(managedBlock, /<el-radio-group\s+:model-value="response_headers_csp_mode"/)
  const modeItem = section(src, '<el-form-item :label="t(\'app.security.policies.responseSecurityCSP.modeLabel\')">', '</el-form-item>')
  assert.doesNotMatch(modeItem, /el-select|CodeEditor/, '未管理时管理模式行内不得带配置控件')
  const configBlock = managedBlock
  for (const marker of ['responseSecurityCSP.editorLabel', 'responseSecurityCSP.templateLabel', 'responseSecurityCSP.previewLabel', '<CodeEditor']) {
    assert.ok(configBlock.includes(marker), `配置块缺 ${marker}`)
  }
  // 管理模式行之后、managed 条件块之前不得有任何配置行（否则关闭后它们仍然可见）。
  const between = src.slice(src.indexOf('</el-form-item>') + '</el-form-item>'.length, src.indexOf('<template v-if="managed">'))
  assert.doesNotMatch(between, /<el-form-item|<CodeEditor/, 'managed 条件块之外不得有配置行')
  // 判别自检：旧实现只给单选组挂 v-if、配置行不受模式控制，必须被同一断言判红。
  const legacy = `<el-radio-group\n        v-if="response_headers_csp_mode !== 'off'"\n      >\n      <FormNote :text="modeNote" />\n    </el-form-item>\n\n    <el-form-item :label="t('app.security.policies.responseSecurityCSP.editorLabel')">`
  assert.match(legacy, /v-if="response_headers_csp_mode !== 'off'"/)
  assert.doesNotMatch(src, /v-if="response_headers_csp_mode !== 'off'"/)
  // 2) 模式说明是控件下方的说明块，不再依赖行内实测（单选组插入后可用宽度骤减，行内说明不会重测）。
  // 2026-12-20 用户裁定（DS-RH-11）：说明块先给本步骤的作用范围、再给当前模式说明；未管理时只有后一句。
  const note = section(modeItem, '<FormNote block scope="field">', '</FormNote>')
  assert.match(note, /<template v-if="managed">\s*<p>\{\{ t\('app\.security\.policies\.responseHeaders\.contentScopeNote'\) \}\}<\/p>\s*<p>\{\{ modeNote \}\}<\/p>\s*<\/template>/)
  assert.match(note, /<p v-else>\{\{ modeNote \}\}<\/p>/)
  assert.doesNotMatch(modeItem, /<FormNote :text="modeNote" \/>/)
  // 2b) 开关不得与「仅报告 / 强制执行」同排：同排时单选组紧贴开关右缘（实测 switch.r == radioGroup.l），
  //     且单选组随开关 v-if 插入/移除。执行方式独立成行，只受 managed 控制。
  assert.doesNotMatch(modeItem, /<el-radio-group/, '管理模式行内不得再放单选组（与开关同排会贴边）')
  assert.doesNotMatch(modeItem, /<el-segmented/, '管理模式行内不得再放分段选择器（与开关同排会贴边）')
  const enforceItem = section(src, '<el-form-item :label="t(\'app.security.policies.responseSecurityCSP.enforceLabel\')">', '</el-form-item>')
  assert.match(enforceItem, /<el-radio-group\s+:model-value="response_headers_csp_mode"[\s\S]*?@change="onModeChange"/)
  assert.ok(/report-only/.test(enforceItem) && /enforce/.test(enforceItem), '执行方式行须含「仅报告」「强制执行」两个选项')
  // 判别自检：把单选组放回开关同排的旧写法必须被同一断言判红。
  const crowded = `<el-switch @change="onManagedChange" />\n<el-radio-group v-if="managed" @change="onModeChange">`
  assert.match(crowded, /<el-radio-group/)
  // 3) WebSocket 默认允许，界面提供「禁用」勾选。
  for (const template of ['general', 'static'] as const) {
    const config = defaultResponseSecurityCSPConfig(template)
    assert.ok(config.connectSrc.includes('wss'), `${template} 模板默认须允许 WebSocket`)
    assert.match(buildResponseSecurityCSPValue(template, config), /connect-src 'self' wss:/)
  }
  assert.match(src, /:model-value="!guidedConfig\.connectSrc\.includes\('wss'\)"/)
  assert.match(src, /onSourceToggle\('connectSrc', 'wss', value !== true\)/)
  assert.match(src, /\{\{ t\('app\.security\.policies\.responseSecurityCSP\.websocketDisable'\) \}\}/)
  assert.doesNotMatch(src, /<el-checkbox[^>]*onSourceToggle\('connectSrc', 'wss', \$event\)[^>]*>\{\{ t\('app\.security\.policies\.responseSecurityCSP\.allow'\)/)
  const zhCSP = zh.app.security.policies.responseSecurityCSP
  const enCSP = en.app.security.policies.responseSecurityCSP
  assert.equal(zhCSP.websocketDisable, '禁用')
  assert.equal(enCSP.websocketDisable, 'Disable')
  assert.ok(zhCSP.websocketDisableNote.trim() && enCSP.websocketDisableNote.trim())
})

test('source-key contract remains aligned with guided config directives', () => {
  const keys: ResponseSecurityCSPSourceKey[] = ['defaultSrc', 'scriptSrc', 'styleSrc', 'imgSrc', 'fontSrc', 'connectSrc']
  const config = defaultResponseSecurityCSPConfig('general')
  for (const key of keys) assert.ok(Array.isArray(config[key]), key)
})

test('guided configuration stays mounted under advanced text so the auto label column does not change (DS-RH-11)', () => {
  const src = component()
  // label-width="auto" 的标签列取已挂载标签的最大宽度：整块卸载会让标签列在两种配置方式之间变宽变窄。
  assert.match(src, /<div class="csp-keep-mounted" :class="\{ 'is-stealth': advanced \}"/, '引导配置块在高级文本下保持挂载')
  assert.doesNotMatch(src, /<template v-if="!advanced">/, '不得整块卸载')
  assert.match(src, /<div class="csp-keep-mounted" :class="\{ 'is-stealth': apiTemplate \}"/, '来源类字段在 API 模板下保持挂载')
  assert.match(src, /\.csp-keep-mounted\.is-stealth \{\s+position: absolute;\s+width: 100%;\s+visibility: hidden;\s+pointer-events: none;/, '隐藏块脱离文档流、不可见、不响应点击')
  assert.match(src, /\.response-security-csp \{ position: relative; \}/, '根元素作定位包含块，隐藏块不跑出步骤')
  // 分区标题后不挂说明块：作用范围说明在管理模式开关的说明块里。
  assert.doesNotMatch(code('src/views/security/SecurityPolicies.vue'), /stepContent'\)" \/>\s*(?:<!--[\s\S]*?-->\s*)?<FormNote v-else block><p>\{\{ t\('app\.security\.policies\.responseHeaders\.contentScopeNote'\)/)
  // 判别自检：改回整块卸载必须判红。
  assert.doesNotMatch('<template v-if="!advanced"><el-form-item /></template>', /csp-keep-mounted/)
})
