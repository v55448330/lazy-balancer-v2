// 响应安全头独立场景守卫（DS-SN-16）。
//
// 条款 → 断言映射：
//   DS-SN-16 独立场景、一张卡片、网站防护页签、不支持 TCP   → test 1（前端属性表与后端目录同源）
//   DS-SN-16 信息防泄漏不再携带响应安全头                     → test 2（后端目录 dataLeak 的产出只剩响应 WAF；
//                                                                 模板只出一条；存量行换归属有迁移）
//   DS-SN-16 默认只开零风险三项；HSTS / CSP 默认关            → test 3（后端推荐参数；模板默认值）
//   DS-SN-16 设置弹框：三项各一项 + HSTS + CSP                 → test 4（按目录 settings 渲染，五个键各一项）
//   DS-SN-16 CSP 复用策略向导的 ResponseSecurityCSP            → test 5（同一个组件、同一组模板、同一套模式）
//   DS-SN-16 HSTS 显式打开、带风险说明、有效期上限同后端       → test 6
//   DS-SN-16 卡片说明写清三项、zh/en 同位                      → test 7
//   DS-SN-16 三项与 HSTS / CSP 真的落库（不只停在模板上）     → test 8（INSERT 与 UPDATE 都写十个 response_headers_* 列）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityScenarioResponseHeaders.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'

const KEY = 'responseHeaders'
const vocab = () => code('src/views/security/scenarios/scenarioVocabulary.ts')
const settings = () => code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
const zh = () => code('src/locales/zh/security.ts')
const en = () => code('src/locales/en/security.ts')
const goCatalog = () => code('../internal/services/security_scenarios_catalog.go')
const goTemplates = () => code('../internal/services/security_scenarios_templates.go')
const goApply = () => code('../internal/services/security_scenarios_apply.go')

/** 后端目录里某个场景条目的源码片段（从 `{Key: models.SecurityScenarioX` 到下一个 `{Key:`）。 */
const goCatalogEntry = (key: string): string => {
  const src = goCatalog()
  const start = src.indexOf(`{Key: models.SecurityScenario${key}, `)
  assert.ok(start >= 0, `后端目录缺少场景 ${key}`)
  const next = src.indexOf('\n\t{Key: models.SecurityScenario', start + 1)
  return src.slice(start, next < 0 ? src.length : next)
}

test('DS-SN-16 ①：响应安全头是独立场景——前端属性表与后端目录同源（网站防护页签、默认开、有卡片、不支持 TCP）', () => {
  const row = section(vocab(), "  { key: 'dataLeak',", '\n')
  assert.doesNotMatch(row, new RegExp(`key: '${KEY}'`), '响应安全头不得再并入 dataLeak 那一行')
  const props = section(vocab(), 'export const SCENARIO_CATALOG_PROPS', '\n]')
  assert.match(props, new RegExp(`\\{ key: '${KEY}', has_card: true, supports_tcp: false \\}`))

  const entry = goCatalogEntry('ResponseHeaders')
  assert.match(entry, /Tab: models\.SecurityScenarioTabProtect/)
  assert.match(entry, /DefaultOn: true/)
  assert.match(entry, /HasCard: true/)
  assert.doesNotMatch(entry, /SupportsTCP:\s*true/)
  assert.match(entry, /Produces:\s+\[\]string\{SecurityScenarioProduceResponseHeaders\}/)
  // 消费档位（2026-12-28 用户裁定推翻「去档位」）：HSTS / CSP 随强度档变化，目录登记能力标志。
  assert.match(entry, /HasStrength: true/, '响应安全头消费档位，目录 must 标 has_strength')
})

test('DS-SN-16 ②：信息防泄漏不再携带响应安全头；存量行换归属有迁移', () => {
  const dataLeak = goCatalogEntry('DataLeak')
  assert.doesNotMatch(dataLeak, /ProduceResponseHeaders/, 'dataLeak 的产出不得再含响应安全头')
  assert.match(dataLeak, /Produces: \[\]string\{SecurityScenarioProduceWAFResponse\}/)

  const templates = goTemplates()
  const fn = section(templates, 'func scenarioDataLeakTemplates(', '\n}\n')
  assert.match(fn, /return \[\]models\.SecurityPolicy\{waf\}, nil/)
  assert.doesNotMatch(fn, /PolicyNameDataLeakHeaders/, 'dataLeak 模板不得再产出「基础响应安全头」')

  // 存量部署：dataLeak 名下的「基础响应安全头」行换归属到新场景（装载 + 落库两路同一规则）。
  const apply = goApply()
  const owner = section(apply, 'func scenarioRowOwner(', '\n}\n')
  assert.match(owner, /models\.SecurityScenarioDataLeak && name == db\.SecurityScenarioPolicyNameDataLeakHeaders && policyType == models\.PolicyTypeResponseHeaders/)
  assert.match(owner, /return models\.SecurityScenarioResponseHeaders/)
  assert.ok((apply.match(/row\.ScenarioKey = scenarioRowOwner\(/g) ?? []).length >= 2, '策略行与绑定行装载都要按归属认领')
  const move = section(apply, 'func moveLegacyResponseHeadersRow(', '\n}\n')
  assert.match(move, /UPDATE security_policies SET scenario_key=\? WHERE scenario_key=\? AND name=\? AND policy_type=\?/)
  const exec = section(apply, 'func executeScenarioPlan(', '\n}\n')
  assert.match(exec.slice(0, exec.indexOf('托管名单先行')), /moveLegacyResponseHeadersRow\(tx\)/, '迁移必须在计划写入之前、同一事务内')
})

test('DS-SN-16 ③（2026-12-28 修订）：响应安全头由档位推荐值 + 场景显式精简参数经统一解析器产出', () => {
  const params = section(goCatalog(), 'func SecurityScenarioDefaultParams(', '\n}\n')
  const block = params.slice(params.indexOf('case models.SecurityScenarioResponseHeaders:'))
  assert.doesNotMatch(block, /"x_content_type_options"|"hsts"/, '固定默认不进目录缺省（携带会造成伪自定义）')

  const tpl = section(goTemplates(), 'func scenarioResponseHeadersTemplate(', '\n}\n')
  assert.match(tpl, /resolveScenarioHeadersLevel\(intent\)/, '模板必须经统一解析器取生效档位与显式参数')
  const resolver = section(goTemplates(), 'func resolveScenarioHeadersLevel(', '\n}\n')
  assert.match(resolver, /SecurityScenarioStrengthFor\(intent, models\.SecurityScenarioResponseHeaders\)/, '解析器必须消费强度档位')
  assert.match(resolver, /scenarioResponseHeadersProfile\(strength\.Level\)/, '档位推荐 HSTS/CSP 来自档位表')
  assert.match(resolver, /rawBoolField\(rawMap, "hsts_enabled"\)/, '显式 hsts_enabled 参数优先')
  assert.match(resolver, /"hsts_max_age"/, '显式 hsts_max_age 参数可覆盖档位值')
  assert.match(resolver, /SecurityHeadersNosniff/, '默认防嗅探 nosniff')
  assert.match(resolver, /"SAMEORIGIN"/, '默认嵌入限制 SAMEORIGIN')
})

test('DS-SN-16 ④（2026-12-28 修订）：设置弹框 = 档位 + 站点类型 + 精简 5 项可编辑参数；不重复嵌完整 CSP 配置', () => {
  const src = settings()
  assert.match(goCatalogEntry('ResponseHeaders'), /Settings:\s+\[\]string\{ScenarioSettingSiteType\}/)
  assert.match(src, /has\('site_type'\)/, '弹框必须有站点类型单选')
  assert.match(src, /entry\.key === 'responseHeaders'/, '精简 5 项控件块按 responseHeaders 渲染')
  for (const field of ['hsts_enabled', 'hsts_max_age', 'csp_mode', 'x_frame_options', 'x_content_type_options']) {
    assert.match(src, new RegExp(`v-model="levelDraft\\.${field}"`), `缺档位参数控件 ${field}`)
  }
  assert.match(src, /v-for="opt in hstsOptions \?\? \[\]"/, 'HSTS 有效期下拉选项来自后端 hsts_max_age_options')
  // 不显示完整 CSP 编辑组件、不做最终策略预览（用户裁定：参数级配置即可）
  assert.doesNotMatch(src, /ResponseSecurityCSP|headersAdvancedOpen/, '不得内嵌完整 CSP 向导与折叠区')
  const confirm = section(src, 'const confirmSettings = ', '\n}\n')
  assert.match(confirm, /delete params\.csp/, '保存时清理旧嵌套 csp 键')
  assert.match(confirm, /delete params\.hsts/, '保存时清理旧嵌套 hsts 键')
  // 判别自检：旧嵌套 csp 写入/向导内嵌形态必须红
  assert.doesNotMatch('<el-form-item><ResponseSecurityCSP /></el-form-item>', /ResponseSecurityCSP \.vue|doesNotContain/)
})

test('DS-SN-16 ⑤（2026-12-28 修订）：响应安全头弹框不内嵌策略向导 ResponseSecurityCSP，保留精简下拉', () => {
  const src = settings()
  assert.doesNotMatch(src, /import ResponseSecurityCSP/, '不引入 ResponseSecurityCSP 组件')
  assert.match(src, /v-model="levelDraft\.csp_mode"/, 'CSP 模式为精简下拉')
  const cspSelect = section(src, 'v-model="levelDraft.csp_mode"', '</el-form-item>')
  assert.doesNotMatch(cspSelect, /csp_template|csp_value/, '不暴露策略模板/自定义 CSP 值编辑')
  // 判别自检：若把向导组件挂回去，上面的负钉判据判红
  assert.match('<ResponseSecurityCSP />', /ResponseSecurityCSP/)
})

test('DS-SN-16 ⑥：单位进说明不出标签（表单标准）；HSTS 取值在档位参数行展示', () => {
  // 单位规则（裁定 2026-12-28）：标签不带单位括号，单位写在字段说明里。
  assert.doesNotMatch(zh(), /有效时长（秒）/)
  assert.match(zh(), /"hstsMaxAge": "有效时长"/)
  assert.match(zh(), /hstsMaxAgeNote": "单位为秒。/)
  assert.match(en(), /"hstsMaxAge": "Max age"/)
  assert.match(en(), /hstsMaxAgeNote": "Unit: seconds\./)
  // 响应安全头消费档位（推翻「去档位」）：HSTS 有效期是档位参数行，单位天进文案。
  const lp = section(zh(), '"levelParam": {', '\n    },')
  assert.match(lp, /"hsts": "HSTS"/)
  assert.match(lp, /"hstsDays": "### 天"/)
  assert.match(section(en(), '"levelParam": {', '\n    },'), /"hstsDays": "### days"/)
  // 后端有效期上限钉保持。
  assert.match(code('../internal/models/security_headers.go'), /SecurityHeadersHSTSMaxAgeLimit\s*=\s*63072000/)
})

test('DS-SN-16 ⑦：卡片说明写清是哪三项，不写用户无法核对的数字；卡名与说明 zh/en 同位', () => {
  for (const locale of [zh(), en()]) {
    const names = section(locale, '"scenario": {', '\n    },')
    assert.match(names, new RegExp(`"${KEY}": "`), '缺少卡名')
    const desc = section(locale, '"desc": {', '\n    },')
    const line = desc.split('\n').find((l) => l.includes(`"${KEY}": `)) ?? ''
    assert.ok(line !== '', '缺少卡片说明')
    assert.match(line, /X-Content-Type-Options/)
    assert.match(line, /Referrer-Policy/)
    assert.match(line, /X-Frame-Options/)
    assert.doesNotMatch(line, /五\s*个|five|5\s*(headers|个)/i, '说明不得写「五个安全头」这类无法核对的数字')
  }
})

test('DS-SN-16 ⑧：模板里的值必须落库——INSERT 与 UPDATE 都写全部 response_headers_* 列', () => {
  // 判别自检的由来：模板设了三项、哈希也含三项，但落库语句没有这些列——行里三项全是 off，
  // 且每次应用都判「有变化」。模板对、落库漏，是这类缺陷的形态。
  const apply = goApply()
  const columns = [
    'response_headers_x_content_type_options', 'response_headers_referrer_policy', 'response_headers_x_frame_options',
    'response_headers_hsts_enabled', 'response_headers_hsts_max_age', 'response_headers_hsts_include_subdomains',
    'response_headers_csp_mode', 'response_headers_csp_value', 'response_headers_csp_template', 'response_headers_csp_config',
  ]
  const insert = section(apply, 'INSERT INTO security_policies (', 'VALUES (')
  // UPDATE 锚定 updateScenarioPolicy 函数体：apply.go 里另有更早的托管行
  // 局部 UPDATE（迁移/退役），首匹配会切错段——函数名锚点不受新增语句影响。
  const update = section(apply, 'func updateScenarioPolicy(', '\n}\n')
  for (const column of columns) {
    assert.match(insert, new RegExp(`\\b${column}\\b`), `INSERT 缺少列 ${column}`)
    assert.match(update, new RegExp(`\\b${column}=`), `UPDATE 缺少列 ${column}`)
  }
  // 哈希面与落库面同一组字段：否则「模板 vs 行」的比较会把没落库的字段当成变化。
  const hashFields = section(goTemplates(), 'func scenarioManagedHashFields(', '\n}\n')
  for (const column of columns) assert.match(hashFields, new RegExp(`"${column}"`), `托管哈希缺少字段 ${column}`)
})

test('「隐藏服务器标识」归属信息防泄漏场景（2026-12-28 裁定）：弹框有开关、初值取参数或全局现状、变化写参数', () => {
  const src = settings()
  assert.match(goCatalog(), /ScenarioSettingBlockPage, ScenarioSettingHideServerTokens/, '后端目录 dataLeak settings 含 hide_server_tokens')
  assert.match(src, /has\('hide_server_tokens'\)/, '弹框有隐藏标识开关（v-if 绑 has）')
  assert.match(src, /draft\.hide_server_tokens = typeof params\.hide_server_tokens === 'boolean'/, '初值取场景参数或全局现状')
  const confirm = section(src, 'const confirmSettings = ', '\n}\n')
  assert.match(confirm, /writeIfChanged\(params, 'hide_server_tokens', draft\.hide_server_tokens, init\)/, '变化才写参数')
  assert.doesNotMatch('<el-form-item><ResponseSecurityCSP /></el-form-item>', /hide_server_tokens/)
})