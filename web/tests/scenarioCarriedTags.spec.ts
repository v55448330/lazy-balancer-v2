// DS-SN-40 多场景合并承载标识守卫：安全策略页标明一行策略承载的来源场景，避免用户误判场景未建策略。
// 条款来源：私有审计仓 standards/DESIGN_SPEC.md DS-SN-40。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { scenarioLabel, policyScenarioKeys, policyExtraScenarioKeys, policyScenarioTooltip } from '../src/utils/scenarioBinding.ts'

test('DS-SN-40 policyScenarioKeys 与 policyExtraScenarioKeys 边界行为', () => {
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'cc', scenario_keys: ['cc', 'pathRateLimit', 'loginProtect'] }), ['cc', 'pathRateLimit', 'loginProtect'])
  assert.deepEqual(policyExtraScenarioKeys({ scenario_key: 'cc', scenario_keys: ['cc', 'pathRateLimit', 'loginProtect'] }), ['pathRateLimit', 'loginProtect'])
  assert.deepEqual(policyExtraScenarioKeys({ scenario_key: 'siteRule', scenario_keys: ['hotlink', 'csrf'] }), ['hotlink', 'csrf'])
  assert.deepEqual(policyExtraScenarioKeys({ scenario_key: 'geo', scenario_keys: ['geo'] }), [])
  assert.deepEqual(policyExtraScenarioKeys({ scenario_key: 'geo' }), [])
  assert.deepEqual(policyScenarioKeys({ scenario_key: 'cc', scenario_keys: ['cc', '', 'cc'] }), ['cc'])
  assert.deepEqual(policyScenarioKeys({}), [])
  assert.deepEqual(policyExtraScenarioKeys({}), [])

  assert.equal(scenarioLabel('cc') === 'cc' ? '' : scenarioLabel('cc').length > 0, true, 'cc 场景词条必须存在（不能直接回落英文键名）')
  assert.equal(policyScenarioTooltip({ scenario_key: 'geo', scenario_keys: ['geo'] }), scenarioLabel('geo'))
  const tip = policyScenarioTooltip({ scenario_key: 'cc', scenario_keys: ['cc', 'waitingRoom'] })
  assert.ok(tip.includes(scenarioLabel('cc')) && tip.includes(scenarioLabel('waitingRoom')) && tip.includes(' / '))
})

/** 提取列表/详情的多场景标签契约违规项（真实文件与判别自检共用）。 */
const carriedTagViolations = (src: string): string[] => {
  const bad: string[] = []
  if (!/scenario_key\?: string; scenario_keys\?: string\[\]; id: number;/.test(src)) bad.push('PolicySummary 缺少 scenario_keys 字段')
  if (!/scenario_key\?: string; scenario_keys\?: string\[\]; description: string;/.test(src)) bad.push('PolicyDetail 缺少 scenario_keys 字段')
  if (!/:content="policyScenarioTooltip\(row\)"/.test(src)) bad.push('「场景」chip 未接 policyScenarioTooltip')
  if (!/v-for="sk in policyExtraScenarioKeys\(row\)\.slice\(0, 1\)"/.test(src)) bad.push('缺少首个额外承载场景小标签 v-for')
  if (!src.includes('v-if="policyExtraScenarioKeys(row).length > 1"') || !src.includes('+{{ policyExtraScenarioKeys(row).length - 1 }}')) bad.push('缺少 +N 剩余承载场景计数标签')
  if (!/\.policy-name-cell \{[^}]*overflow: hidden/.test(src)) bad.push('名称容器缺少 overflow: hidden 防溢出保护')
  if (!/class="policy-carried-tag">\{\{ scenarioLabel\(sk\) \}\}/.test(src)) bad.push('policy-carried-tag 未使用 scenarioLabel(sk) 文案')
  const tagMatch = /<StatusTag\s+([^>]*class="policy-carried-tag"[^>]*)>/.exec(src)
  if (!tagMatch) {
    bad.push('缺少 StatusTag 形态的 policy-carried-tag')
  } else {
    const attrs = tagMatch[1]!
    if (!/\btone="info"/.test(attrs)) bad.push('policy-carried-tag 必须是静态 tone="info"')
    if (/\b(size|type|effect)=/.test(attrs)) bad.push('policy-carried-tag 不得传 size/type/effect')
  }
  if (!/policyScenarioKeys\(d\)\.map\(scenarioLabel\)\.join\(' \/ '\)/.test(src)) bad.push('详情抽屉未拼接全部承载场景名')
  return bad
}

test('DS-SN-40 SecurityPolicies.vue 多场景标签模板与类型契约', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  assert.deepEqual(carriedTagViolations(src), [])
  assert.match(code('src/utils/scenarioBinding.ts'), /export const policyExtraScenarioKeys/)
})

test('DS-SN-40 守卫判别自检：删除标签循环或硬编码文案必须被识别', () => {
  const src = code('src/views/security/SecurityPolicies.vue')
  const withoutLoop = src.replace('v-for="sk in policyExtraScenarioKeys(row).slice(0, 1)"', '')
  assert.ok(withoutLoop !== src, '自检替换必须真实命中目标片段')
  assert.ok(carriedTagViolations(withoutLoop).some((v) => v.includes('v-for')), '删掉标签循环必须报违规')
  const hardcoded = src.replace('{{ scenarioLabel(sk) }}', '{{ sk }}')
  assert.ok(carriedTagViolations(hardcoded).some((v) => v.includes('scenarioLabel')), '未经词条映射必须报违规')
})
