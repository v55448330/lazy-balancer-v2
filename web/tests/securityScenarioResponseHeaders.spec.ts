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
  assert.match(entry, /Produces: \[\]string\{SecurityScenarioProduceResponseHeaders\}/)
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

test('DS-SN-16 ③：目录缺省只带 CSP；三项基础头固定、不随档位，HSTS 与 CSP 都不默认开', () => {
  const params = section(goCatalog(), 'func SecurityScenarioDefaultParams(', '\n}\n')
  const block = params.slice(params.indexOf('case models.SecurityScenarioResponseHeaders:'))
  assert.match(block, /"csp":\s+map\[string\]any\{"mode": models\.SecurityHeadersOff/)
  // 判别自检：固定开启的三项不进目录缺省（携带会造成伪自定义）。
  assert.doesNotMatch(block, /"x_content_type_options"/)
  assert.doesNotMatch(block, /"hsts"/)

  const tpl = section(goTemplates(), 'func scenarioResponseHeadersTemplate(', '\n}\n')
  // 默认 = 零风险三项 + CSP off；HSTS / CSP 不默认开。
  assert.match(tpl, /ResponseHeadersXContentTypeOptions = models\.SecurityHeadersNosniff/)
  assert.match(tpl, /ResponseHeadersReferrerPolicy = "strict-origin-when-cross-origin"/)
  assert.match(tpl, /ResponseHeadersXFrameOptions = "SAMEORIGIN"/)
  assert.doesNotMatch(tpl, /ResponseHeadersHSTSEnabled = true/, 'HSTS 不得默认开')
  assert.match(tpl, /ResponseHeadersCSPMode = models\.SecurityHeadersOff/, 'CSP 默认 off')
  // 去档位（裁定 2026-12-28）：加哪个头是开关集合、不是防护强度，模板不消费强度档位。
  // 判别自检：同一判据对旧的档位 switch 必须判红。
  const noLevel = /switch headerLevel\.Level|SecurityScenarioStrengthFor\(intent, models\.SecurityScenarioResponseHeaders\)/
  assert.doesNotMatch(tpl, noLevel, '响应安全头模板不得再消费强度档位')
  assert.match('switch headerLevel.Level {\ncase models.SecurityScenarioStrengthStrict:', noLevel)
})

test('DS-SN-16 ④：设置弹框只保留 CSP；三项基础头固定开启、不随档位（场景无档位）', () => {
  const src = settings()
  assert.match(goCatalogEntry('ResponseHeaders'), /Settings: \[\]string\{ScenarioSettingCSP\}/)
  assert.match(src, /has\('csp'\)/)
  assert.match(src, /note\.headersScope/, '必须说明三项基础头固定开启、此处只配 CSP')
  assert.doesNotMatch(src, /note\.headersFollowLevel/, '不得再声称基础头随档位（场景已去档位）')
  // 保存只回填 CSP；随档位的键不再由弹框回填（改档即变，回填会冻结旧档值）。
  const confirm = section(src, 'const confirmSettings = ', '\n}\n')
  assert.match(confirm, /params\.csp\b/)
  assert.doesNotMatch(confirm, /params\.x_content_type_options|params\.hsts\b/)
})

test('DS-SN-16 ⑤：CSP 区块复用策略向导的 ResponseSecurityCSP——同一组件、同一组模板、同一套模式', () => {
  const src = settings()
  assert.match(src, /import ResponseSecurityCSP from '@\/components\/security\/ResponseSecurityCSP\.vue'/)
  const mount = section(src, '<ResponseSecurityCSP', '/>')
  assert.match(mount, /:response_headers_csp_mode="/)
  for (const name of ['value', 'template', 'config']) {
    assert.match(mount, new RegExp(`v-model:response_headers_csp_${name}=`), `CSP 组件缺 v-model:response_headers_csp_${name}`)
  }
  // 模板展开与配置序列化走既有工具，不另造。
  assert.match(src, /from '@\/utils\/responseSecurityCSP'/)
  assert.match(src, /buildResponseSecurityCSPValue/)
  // 场景弹框里不得出现自造的 CSP 模板文案（模板名来自组件内部词条）。
  assert.doesNotMatch(src, /cspTemplate\w*\s*[:=]\s*\[/)
})

test('DS-SN-16 ⑥：单位进说明不出标签（表单标准）；HSTS 取值在档位参数行展示', () => {
  // 单位规则（裁定 2026-12-28）：标签不带单位括号，单位写在字段说明里。
  assert.doesNotMatch(zh(), /有效时长（秒）/)
  assert.match(zh(), /"hstsMaxAge": "有效时长"/)
  assert.match(zh(), /hstsMaxAgeNote": "单位为秒。/)
  assert.match(en(), /"hstsMaxAge": "Max age"/)
  assert.match(en(), /hstsMaxAgeNote": "Unit: seconds\./)
  // 响应安全头已去档位：HSTS 不再是档位参数（不随档位自动开启）。
  assert.doesNotMatch(section(zh(), '"levelParam": {', '\n    },'), /"hsts": "HSTS"/)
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
