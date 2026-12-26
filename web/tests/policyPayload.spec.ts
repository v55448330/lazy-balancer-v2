// 安全策略保存载荷行为验收
// 载荷原先内联在 SecurityPolicies.handleSave，字段语义（阶段外裁剪、引用释放、
// stage0 信任恒启用、geoip 三态归一、mixed 不显式提交）无求值测试。
//
// 后端契约：internal/models/security.go UpdateSecurityPolicyRequest。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { buildPolicyPayload, ccDetectWithoutHumanWarning, challengePageMissingWidget, crawlerExemptionNeedsEngines, type PolicyPayloadInput } from '../src/utils/policyPayload.ts'
import { repoCode, section } from './_helpers.ts'
import { defaultResponseHeadersPolicy } from '../src/utils/responseHeadersPolicy.ts'

// 后端请求结构的 json 标签是字段名的唯一权威（UpdateSecurityPolicyRequest）。
// 载荷键集必须与其中逐项对齐：前端新增/改名而 Go 未收 → 静默丢弃；Go 改名而
// 前端未跟 → 字段永不生效。唯一有意缺口 = 遗留 ip_blacklist（编辑面只读，
// 由导入/历史数据维护，不在保存载荷内）。
const goRequest = section(
  repoCode('internal/models/security.go'),
  'type UpdateSecurityPolicyRequest struct',
  '\n}\n',
)
const GO_FIELD_TAGS = [...goRequest.matchAll(/json:"([a-z0-9_]+)(?:,[^"]*)?"/g)].map((match) => match[1])
assert.equal(GO_FIELD_TAGS.length, (goRequest.match(/json:"/g) ?? []).length, '每个 json 标签都必须被解析')

const base = (over: Partial<PolicyPayloadInput> = {}): PolicyPayloadInput => ({
  name: '策略 A',
  description: '',
  enabled: true,
  mode: 'blocking',
  anomalyThreshold: 5,
  ipAclEnabled: false,
  ipAclMode: 'deny',
  ipAclList: [],
  ipAclListRefs: [],
  ipWhitelist: [],
  ipWhitelistRefs: [],
  ipWhitelistEnabled: false,
  crsRuleGroups: [],
  crsExcludedRules: [],
  customRuleIds: [],
  blockPageId: 0,
  blockResponseMode: 'auto',
  blockStatusCode: 403,
  geoipCountries: [],
  geoipEnabled: false,
  geoipMode: 'deny',
  geoipCrawlerExempt: false,
  geoipCrawlerEngines: ['googlebot'],
  wafCheckResponse: false,
  logRequestBody: false,
  trustDetection: false,
  policyType: 'stage3',
  humanVerifyMode: 'auto',
  humanVerifyType: 'slider',
  humanVerifyTtl: 30,
  humanExemptPaths: ['/static/'],
  ccDetectEnabled: true,
  ccRpsLimit: 40,
  ccRpsWindow: 10,
  cc4xxRatio: 70,
  ccSessionAnomaly: false,
  ccSessionUaThreshold: 5,
  ...over,
})

test('Create 与 Update 请求结构字段集一致（同一载荷双路径消费）', () => {
  // 前端 buildPolicyPayload 同时服务创建与编辑；后端两份结构字段集漂移
  // （如只在 Update 增字段）时，创建路径会静默丢弃该字段。
  const go = repoCode('internal/models/security.go')
  const createRequest = section(go, 'type CreateSecurityPolicyRequest struct', '\n}\n')
  const createTags = [...createRequest.matchAll(/json:"([a-z0-9_]+)(?:,[^"]*)?"/g)].map((match) => match[1])
  assert.ok(createTags.length >= 28, `Create 字段解析不足: ${createTags.length}`)
  assert.deepEqual([...createTags].sort(), [...GO_FIELD_TAGS].sort(), 'Create 与 Update 字段集漂移')
})

test('载荷字段集与后端 UpdateSecurityPolicyRequest 逐项对表', () => {
  assert.ok(GO_FIELD_TAGS.length >= 28, `后端字段解析不足: ${GO_FIELD_TAGS.length}`)
  // stage2 承载人机/CC 全字段族——用全承载阶段对表（stage0/1/3/4 有意裁剪
  // 人机/CC 十字段，与后端 outOfStageZeroFamilies 矩阵同口径）。
  const payloadKeys = Object.keys(buildPolicyPayload(base({ policyType: 'stage2' })))
  const unknownToGo = payloadKeys.filter((key) => !GO_FIELD_TAGS.includes(key))
  assert.deepEqual(unknownToGo, [], '前端提交的字段后端必须接收（否则静默丢弃）')
  const notSubmitted = GO_FIELD_TAGS.filter((tag) => !payloadKeys.includes(tag))
  const responseValues = defaultResponseHeadersPolicy()
  const responseFields = Object.keys(responseValues).sort() as Array<keyof typeof responseValues>
  // 场景防护三列由场景防护页维护，编辑弹框没有对应控件、有意不携带：后端对省略
  // 的键保持原值（更新路径按指针判空，见 UpdateSecurityPolicyRequest 与 update 语句）。
  assert.deepEqual(notSubmitted.sort(), ['ip_blacklist', 'cc_path_rules', 'queue_config', 'crs_direction', ...responseFields].sort(), '请求阶段有意不携带响应策略字段、遗留 ip_blacklist 与场景防护三列')
  const responsePayload = buildPolicyPayload(base({ policyType: 'response_headers', responseHeaders: responseValues }))
  assert.deepEqual(Object.keys(responsePayload).filter((key) => !GO_FIELD_TAGS.includes(key)), [], '响应策略不得提交后端未知字段')
  for (const field of responseFields) assert.equal(responsePayload[field], responseValues[field], `${field} 必须进入响应策略载荷`)
  assert.equal(responsePayload.human_verify_mode, undefined, '响应策略不携带请求阶段 CC 字段')
})

test('数组字段按 JSON 文本下发（名单/引用/组/排除/自定义/区域/引擎）', () => {
  const payload = buildPolicyPayload(base({
    ipAclEnabled: true,
    ipAclList: ['1.2.3.4'],
    ipAclListRefs: [3, 7],
    crsRuleGroups: ['942'],
    crsExcludedRules: [{ target: '942100', scope: 'all', ips: [], listRefs: [] }],
    customRuleIds: [12],
    geoipEnabled: true,
    geoipCountries: ['CN'],
  }))
  assert.equal(payload.ip_acl_list, '["1.2.3.4"]')
  assert.equal(payload.ip_acl_list_refs, '[3,7]')
  assert.equal(payload.crs_rule_groups, '["942"]')
  assert.equal(payload.crs_excluded_rules, '[{"target":"942100","scope":"all","ips":[],"listRefs":[]}]')
  assert.equal(payload.custom_rules, '[12]')
  assert.equal(payload.geoip_countries, '["CN"]')
  assert.equal(payload.geoip_crawler_engines, '["googlebot"]')
})

test('ACL 关闭保留引用与内联名单（关闭再打开不丢数据）', () => {
  const payload = buildPolicyPayload(base({ ipAclEnabled: false, ipAclList: ['1.2.3.4'], ipAclListRefs: [3] }))
  assert.equal(payload.ip_acl_list, '["1.2.3.4"]')
  assert.equal(payload.ip_acl_list_refs, '[3]', '关闭开关不得静默释放引用')
})

test('ACL 引用仅在用户显式清空后释放', () => {
  const cleared = buildPolicyPayload(base({ ipAclEnabled: false, ipAclListRefs: [] }))
  assert.equal(cleared.ip_acl_list_refs, '[]')
})

test('信任开关三态：关闭不生效但保留引用；开启保留引用', () => {
  const off = buildPolicyPayload(base({ ipWhitelistEnabled: false, ipWhitelist: ['9.9.9.9'], ipWhitelistRefs: [2] }))
  assert.equal(off.ip_whitelist_enabled, false)
  assert.equal(off.ip_whitelist, '["9.9.9.9"]')
  assert.equal(off.ip_whitelist_refs, '[2]', '关闭开关不得静默释放引用')
  const on = buildPolicyPayload(base({ ipWhitelistEnabled: true, ipWhitelistRefs: [2] }))
  assert.equal(on.ip_whitelist_enabled, true)
  assert.equal(on.ip_whitelist_refs, '[2]')
})

test('阶段 0 信任名单策略恒启用（开关位不参与）', () => {
  const payload = buildPolicyPayload(base({ policyType: 'stage0', ipWhitelistEnabled: false, ipWhitelistRefs: [5] }))
  assert.equal(payload.ip_whitelist_enabled, true)
  assert.equal(payload.ip_whitelist_refs, '[5]')
  assert.equal(payload.policy_type, 'stage0')
})

test('geoip 三态归一：关闭 → off；开启但模式 off → deny；爬虫豁免随地域开关', () => {
  assert.equal(buildPolicyPayload(base({ geoipEnabled: false, geoipMode: 'allow', geoipCrawlerExempt: true })).geoip_mode, 'off')
  assert.equal(buildPolicyPayload(base({ geoipEnabled: false, geoipCrawlerExempt: true })).geoip_crawler_exempt, false)
  assert.equal(buildPolicyPayload(base({ geoipEnabled: true, geoipMode: 'off' })).geoip_mode, 'deny')
  assert.equal(buildPolicyPayload(base({ geoipEnabled: true, geoipMode: 'allow' })).geoip_mode, 'allow')
  assert.equal(buildPolicyPayload(base({ geoipEnabled: true, geoipCrawlerExempt: true })).geoip_crawler_exempt, true)
})

test('阶段 2 承载人机/CC 全字段；其余类型裁剪该族（与后端阶段能力矩阵同口径）', () => {
  // stage2 = 人机验证 + CC 防护阶段，承载全字段族。
  const s2 = buildPolicyPayload(base({ policyType: 'stage2' }))
  assert.equal(s2.human_verify_mode, 'auto')
  assert.equal(s2.human_verify_type, 'slider')
  assert.equal(s2.human_verify_ttl, 30)
  assert.equal(s2.human_exempt_paths, '["/static/"]')
  assert.equal(s2.cc_detect_enabled, true)
  assert.equal(s2.cc_rps_limit, 40)
  assert.equal(s2.cc_rps_window, 10)
  assert.equal(s2.cc_4xx_ratio, 70)
  assert.equal(s2.cc_session_anomaly, false)
  assert.equal(s2.cc_session_ua_threshold, 5)
  // IP 级放行与挑战页已退役（2026-11-12 约定）：载荷不得再出现该两键
  assert.equal('human_exempt_ips' in s2, false, '豁免 IP 已退役（阶段 0 信任名单为唯一入口）')
  assert.equal('human_challenge_page_id' in s2, false, '自定义挑战页已退役（拦截页覆盖）')
  // stage3（WAF）不承载人机/CC 族：十字段全部缺席（后端 outOfStageZeroFamilies 同口径）。
  const humanCcKeys = ['human_verify_mode', 'human_verify_type', 'human_verify_ttl', 'human_exempt_paths',
    'cc_detect_enabled', 'cc_rps_limit', 'cc_rps_window', 'cc_4xx_ratio', 'cc_session_anomaly', 'cc_session_ua_threshold']
  const s3 = buildPolicyPayload(base({ policyType: 'stage3' }))
  for (const key of humanCcKeys) {
    assert.equal(key in s3, false, `stage3 不得提交人机/CC 字段 ${key}`)
  }
  // 非阶段 2（stage4）：人机/CC 族同样缺席。
  const waf = buildPolicyPayload(base({ policyType: 'stage4', humanVerifyMode: 'force', humanExemptPaths: ['/x/'], ccDetectEnabled: true }))
  for (const key of humanCcKeys) {
    assert.equal(key in waf, false, `stage4 不得提交人机/CC 字段 ${key}`)
  }
  // mixed 不提交 policy_type，人机/CC 族保留（后端按内容推断，裁剪会丢配置）。
  const mixed = buildPolicyPayload(base({ policyType: 'mixed' }))
  assert.equal(mixed.policy_type, undefined)
  assert.equal(mixed.human_verify_mode, 'auto')
})

test('mixed 不显式提交类型（省略=后端按内容推断）', () => {
  const payload = buildPolicyPayload(base({ policyType: 'mixed' }))
  assert.equal('policy_type' in payload, true)
  assert.equal(payload.policy_type, undefined)
  assert.equal(buildPolicyPayload(base({ policyType: 'stage1' })).policy_type, 'stage1')
})

test('配额限流字段已下线：载荷不得再提交 rate_limit_*', () => {
  const payload = buildPolicyPayload(base({ anomalyThreshold: 9, blockStatusCode: 503, blockPageId: 4 }))
  assert.equal('rate_limit_enabled' in payload, false)
  assert.equal('rate_limit_rps' in payload, false)
  assert.equal('rate_limit_burst' in payload, false)
  assert.equal(payload.anomaly_threshold, 9)
  assert.equal(payload.block_status_code, 503)
  assert.equal(payload.block_page_id, 4)
})

test('豁免开启 + 空引擎 = 不可保存（后端空集=全部引擎）', () => {
  assert.equal(crawlerExemptionNeedsEngines({ geoipEnabled: true, crawlerExempt: true, engines: [] }), true)
  // 勾选任一引擎即合法
  assert.equal(crawlerExemptionNeedsEngines({ geoipEnabled: true, crawlerExempt: true, engines: ['googlebot'] }), false)
  // 地域关闭或豁免关闭 = 引擎选择不参与（不阻断保存）
  assert.equal(crawlerExemptionNeedsEngines({ geoipEnabled: false, crawlerExempt: true, engines: [] }), false)
  assert.equal(crawlerExemptionNeedsEngines({ geoipEnabled: true, crawlerExempt: false, engines: [] }), false)
})

// ── CC 防护保存门：纯函数行为验收（向导 handleSave 消费同一谓词） ──

test('CC 检测开启但人机验证关闭：保存警告谓词全形态（警告不阻断）', () => {
  // 目标形态：CC 开 + 人机 off → 警告（CC 仅在挑战页生效，此时永不发起挑战）
  assert.equal(ccDetectWithoutHumanWarning({ policyType: 'stage2', ccDetectEnabled: true, humanVerifyMode: 'off' }), true)
  // 人机开启（auto/force）→ CC 生效，无警告
  assert.equal(ccDetectWithoutHumanWarning({ policyType: 'stage2', ccDetectEnabled: true, humanVerifyMode: 'auto' }), false)
  assert.equal(ccDetectWithoutHumanWarning({ policyType: 'stage2', ccDetectEnabled: true, humanVerifyMode: 'force' }), false)
  // CC 关闭 → 无警告（人机 off 是合法关闭态）
  assert.equal(ccDetectWithoutHumanWarning({ policyType: 'stage2', ccDetectEnabled: false, humanVerifyMode: 'off' }), false)
  // 载荷侧 cc_detect_enabled 已被类型裁剪（stage0/1/mixed 恒 false）→ 不警告
  assert.equal(ccDetectWithoutHumanWarning({ policyType: 'stage1', ccDetectEnabled: true, humanVerifyMode: 'off' }), false)
  assert.equal(ccDetectWithoutHumanWarning({ policyType: 'mixed', ccDetectEnabled: true, humanVerifyMode: 'off' }), false)
})

test('阶段 2 未配挑战页（0）= 内置挑战页一等路径：不判缺占位符（放行保存）', () => {
  const pages = [{ id: 9, name: '挑战页', content: '<div>{{human_verify_widget}}</div>' }]
  // 0 = 内置挑战页（后端一等路径）：不报缺组件，保存放行
  assert.equal(challengePageMissingWidget({ policyType: 'stage2', blockPageId: 0, blockPages: pages, humanVerifyType: 'slider' }), false)
  // 真实页（>0）含当前验证方式占位符 → 通过
  assert.equal(challengePageMissingWidget({ policyType: 'stage2', blockPageId: 9, blockPages: pages, humanVerifyType: 'slider' }), false)
  // 真实页缺占位符 → 阻断（保存门与提示线共用）
  assert.equal(challengePageMissingWidget({ policyType: 'stage2', blockPageId: 9, blockPages: [{ id: 9, content: '<p>x</p>' }], humanVerifyType: 'slider' }), true)
  // 真实页已删除（列表无此 id）→ 阻断
  assert.equal(challengePageMissingWidget({ policyType: 'stage2', blockPageId: 9, blockPages: [], humanVerifyType: 'slider' }), true)
  // JS 验证方式用 {{human_js_widget}}：滑块占位符不满足
  assert.equal(challengePageMissingWidget({ policyType: 'stage2', blockPageId: 9, blockPages: pages, humanVerifyType: 'js' }), true)
  assert.equal(challengePageMissingWidget({ policyType: 'stage2', blockPageId: 9, blockPages: [{ id: 9, content: '{{human_js_widget}}' }], humanVerifyType: 'js' }), false)
  // 非阶段 2 策略：拦截页无挑战组件概念，恒不判
  assert.equal(challengePageMissingWidget({ policyType: 'stage3', blockPageId: 9, blockPages: [], humanVerifyType: 'slider' }), false)
})
