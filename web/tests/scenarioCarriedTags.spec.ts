// DS-SN-41 安全策略列表只保留「场景」chip、承载类型与扩展参数写入内容摘要守卫。
// 条款来源：私有审计仓 standards/DESIGN_SPEC.md DS-SN-41（取代 DS-SN-40 中名称旁渲染来源小标签的做法）。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { scenarioLabel, policyScenarioKeys, policyScenarioTooltip } from '../src/utils/scenarioBinding.ts'

test('DS-SN-41 policyScenarioKeys 过滤合并归属键并正确映射场景词条', () => {
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'cc', scenario_keys: ['cc', 'pathRateLimit', 'waitingRoom'] }), ['cc', 'pathRateLimit', 'waitingRoom'])
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'siteRule', scenario_keys: ['hotlink', 'csrf'] }), ['hotlink', 'csrf'])
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'siteRule', scenario_keys: ['siteRule'] }), [])
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'geo' }), ['geo'])
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'cc', scenario_keys: ['cc', '', 'cc'] }), ['cc'])
  assert.deepEqual(policyScenarioKeys({}), [])

  assert.equal(policyScenarioTooltip({ scenario_key: 'siteRule', scenario_keys: ['hotlink', 'csrf'] }).includes('siteRule'), false, 'tooltip 不得裸露合并键 siteRule')
  assert.equal(policyScenarioTooltip({ scenario_key: 'geo' }), scenarioLabel('geo'))
  const tip = policyScenarioTooltip({ scenario_key: 'cc', scenario_keys: ['cc', 'waitingRoom'] })
  assert.ok(tip.includes(scenarioLabel('cc')) && tip.includes(scenarioLabel('waitingRoom')) && tip.includes(' / '))
})

const summaryTagViolations = (src: string): string[] => {
  const bad: string[] = []
  if (!src.includes(':content="policyScenarioTooltip(row)"')) bad.push('「场景」chip 未接 policyScenarioTooltip')
  if (!src.includes("t('app.security.policies.managed.tag')")) bad.push('缺少「场景」chip 词条')
  if (src.includes('policy-carried-tag') || src.includes('policyExtraScenarioKeys') || src.includes('policy-name-col')) bad.push('不得再在名称旁渲染来源小标签或专用列宽覆写')
  if (!src.includes('min-width="200"')) bad.push('名称列 min-width 应恢复 200')
  if (!src.includes('const policyCarriedExtraSummary =')) bad.push('缺少承载扩展参数摘要函数 policyCarriedExtraSummary')
  if (!src.includes('carried.map(scenarioLabel).join(\' / \')')) bad.push('内容摘要未拼接承载类型词条')
  if (!src.includes('policyCarriedExtraSummary(row)')) bad.push('列表摘要未拼接 queue_config/cc_path_rules/policy_aux_config 摘要')
  return bad
}

test('DS-SN-41 SecurityPolicies.vue 只显示场景 chip 且类型入摘要', () => {
  assert.deepEqual(summaryTagViolations(code('src/views/security/SecurityPolicies.vue')), [])
})

test('DS-SN-41 守卫判别自检：恢复小标签或删掉摘要拼接必须被识别', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  const mutatedTag = src.replace('policy-managed-tag', 'policy-managed-tag policy-carried-tag')
  assert.ok(summaryTagViolations(mutatedTag).some((v) => v.includes('来源小标签')), '恢复来源小标签必须报违规')
  const mutatedSummary = src.replace('parts.push(...policyCarriedExtraSummary(row))', '')
  assert.ok(summaryTagViolations(mutatedSummary).some((v) => v.includes('摘要')), '删掉扩展参数摘要必须报违规')
})
