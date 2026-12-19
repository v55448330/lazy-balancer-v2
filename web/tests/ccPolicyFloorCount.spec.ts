// CC 样本下限（cc_min_requests）与 4xx 次数阈值（cc_4xx_count）前端契约：
// 表单绑定与取值域、词条参数化（「≥20」禁止再写死）、保存载荷映射、
// 事件弹框原因/阈值、阶段摘要与总览图例消费新维度。
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { buildPolicyPayload, type PolicyPayloadInput } from '../src/utils/policyPayload.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'
import zhViews from '../src/locales/zh/views.ts'
import enViews from '../src/locales/en/views.ts'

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
  policyType: 'stage2',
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

test('表单绑定两个新字段（下限 5–500；次数 0–500，0=关）', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.match(src, /v-model="form\.cc_min_requests"[^>]*:min="5"[^>]*:max="500"/, '下限输入必须绑定 form.cc_min_requests 且取值域 5–500')
  assert.match(src, /v-model="form\.cc_4xx_count"[^>]*:min="0"[^>]*:max="500"/, '次数输入必须绑定 form.cc_4xx_count 且取值域 0–500')
  // 判别自检：绑定名漂移时本断言必须红
  assert.doesNotMatch(src.replace(/form\.cc_min_requests/g, 'form.cc_min_requests_x'), /v-model="form\.cc_min_requests"/)
})

test('词条：下限与次数说明参数化，禁止写死 ≥20', () => {
  for (const [lang, pack] of [['zh', zhSecurity], ['en', enSecurity]] as const) {
    const human = (pack.app.security.policies as Record<string, any>).human as Record<string, string>
    assert.ok(human.ccMinReqLabel && human.ccMinReqTip, `${lang} 缺少 ccMinReqLabel/ccMinReqTip`)
    assert.ok(human.cc4xxCountLabel && human.cc4xxCountTip, `${lang} 缺少 cc4xxCountLabel/cc4xxCountTip`)
    assert.match(human.cc4xxTip, /\{min\}/, `${lang} cc4xxTip 必须用 {min} 参数`)
    assert.match(human.ccSessionTip, /\{min\}/, `${lang} ccSessionTip 必须用 {min} 参数`)
    assert.doesNotMatch(human.cc4xxTip + human.ccSessionTip, /20/, `${lang} 下限说明不得写死 20`)
  }
  for (const [lang, pack] of [['zh', zhViews], ['en', enViews]] as const) {
    const stages = (pack.app.views.stages as unknown) as Record<string, string>
    const trig = (pack.app.views.trigDetail as unknown) as Record<string, string>
    assert.match(stages.cc4xxSummary, /\{min\}/, `${lang} cc4xxSummary 必须用 {min} 参数`)
    assert.match(stages.ccSessionSummary, /\{min\}/, `${lang} ccSessionSummary 必须用 {min} 参数`)
    assert.ok(stages.cc4xxCountRowLabel && stages.cc4xxCountSummary, `${lang} 缺少 4xx 次数阶段摘要词条`)
    assert.match(stages.cc4xxCountSummary, /\{n\}/, `${lang} cc4xxCountSummary 必须用 {n} 参数`)
    assert.ok(trig.ccReason4xxCount, `${lang} 缺少 ccReason4xxCount`)
    assert.ok(trig.evidence4xxCountThreshold && trig.evidenceMinRequests, `${lang} 缺少 4xx 次数/下限证据词条`)
  }
})

test('说明文案在调用点传入样本下限参数（占位符不得渲染为空）', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.match(src, /cc4xxTip', \{ min: form\.cc_min_requests \}/, '4xx 比例说明必须传 min 参数')
  assert.match(src, /ccSessionTip', \{ min: form\.cc_min_requests \}/, '多 UA 说明必须传 min 参数')
  // 判别自检：调用点漏传参数时本断言必须红
  assert.doesNotMatch(src.replace(/form\.cc_min_requests/g, 'form.cc_min_requests_x'), /cc4xxTip', \{ min: form\.cc_min_requests \}/)
})

test('保存载荷：stage2 携带两字段；非 stage2 不下发', () => {
  const carried = buildPolicyPayload(base({ policyType: 'stage2', ccMinRequests: 7, cc4xxCount: 9 }))
  assert.equal(carried.cc_min_requests, 7)
  assert.equal(carried.cc_4xx_count, 9)
  const trimmed = buildPolicyPayload(base({ policyType: 'stage3', ccMinRequests: 7, cc4xxCount: 9 }))
  assert.equal(trimmed.cc_min_requests, undefined, '阶段外不得下发 cc_min_requests（省略=后端落零值）')
  assert.equal(trimmed.cc_4xx_count, undefined, '阶段外不得下发 cc_4xx_count')
})

test('事件弹框、阶段摘要与总览图例消费新维度', () => {
  assert.match(code('src/components/events/TriggerDetailDialog.vue'), /'4xx_count'/, '事件弹框必须映射 4xx_count 原因')
  assert.match(code('src/utils/securityStages.ts'), /cc_4xx_count/, '阶段摘要必须消费 cc_4xx_count')
  assert.match(code('src/views/security/SecurityOverview.vue'), /4xx_count/, '总览 CC 触发图例必须含 4xx_count')
})
