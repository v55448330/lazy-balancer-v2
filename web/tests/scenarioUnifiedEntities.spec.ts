// 场景托管自定义规则规则集只读、向导按钮位置、锁/流程场景托管标签与档位切换守卫（DS-SN-42～DS-SN-45）。
// 条款来源：私有审计仓 standards/DESIGN_SPEC.md DS-SN-42 / DS-SN-43 / DS-SN-44 / DS-SN-45。
import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const rulePageViolations = (src: string): string[] => {
  const bad: string[] = []
  if (!src.includes("scenario_key?: string")) bad.push('CustomRule 缺少 scenario_key 字段')
  if (!src.includes('customRuleDisplayName(row as CustomRule)')) bad.push('规则名称未走 customRuleDisplayName 词条映射')
  if (!src.includes("t('common.app.views.secRules.ipTab.scenarioTag')")) bad.push('名称旁缺少「场景」StatusTag')
  if (!src.includes('v-if="!row.scenario_key"')) bad.push('场景托管规则必须隐藏删除按钮')
  if (!src.includes(':disabled="isReadOnly || savingRule || editingRuleScenarioManaged"')) bad.push('查看弹框表单未对场景托管规则禁用编辑')
  if (!src.includes('v-if="!editingRuleScenarioManaged"')) bad.push('场景托管规则查看弹框必须隐藏保存按钮')
  if (!src.includes('if (writeBlocked() || editingRuleScenarioManaged.value || savingRule.value) return')) bad.push('saveCustomRule 缺少只读拦截')
  if (!src.includes('if (writeBlocked() || row.scenario_key) return')) bad.push('deleteCustomRule 缺少场景规则拦截')
  // 只读查看弹框纯化：行内删除条件按钮不渲染；UA/正则预设改写区不渲染；removeCondition 入口拦截。
  if (!/<el-button[^>]*v-if="[^"]*!editingRuleScenarioManaged[^"]*"[^>]*removeCondition/.test(src)) bad.push('只读查看弹框仍渲染删除条件按钮')
  if (!/<template v-if="!\(isReadOnly \|\| editingRuleScenarioManaged\)">\s*<div v-if="cond\.target === 'user_agent'" class="preset-section">/.test(src)) bad.push('只读查看弹框仍渲染 UA 快捷标签预设区')
  if (!/<template v-if="!\(isReadOnly \|\| editingRuleScenarioManaged\)">\s*<div v-if="cond\.operator === 'regex'" class="preset-section">/.test(src)) bad.push('只读查看弹框仍渲染正则模板预设区')
  if (!src.includes('if (isReadOnly.value || editingRuleScenarioManaged.value) return')) bad.push('removeCondition 缺少只读/场景托管拦截')
  return bad
}

const footerViolations = (src: string): string[] => {
  const start = src.indexOf('<div class="wizard-footer">')
  if (start < 0) return ['缺少 wizard-footer 容器']
  const end = src.indexOf('</div>', start)
  const block = src.slice(start, end)
  const tipPos = block.indexOf('<el-text v-if="editingPolicyLocked"')
  const firstBtnPos = block.indexOf('<el-button')
  const bad: string[] = []
  if (tipPos < 0) bad.push('只读提示缺少原生 el-text')
  if (tipPos < 0 || firstBtnPos < 0 || tipPos > firstBtnPos) bad.push('只读提示必须位于所有按钮左侧（首个 el-button 之前）')
  if (block.includes('style="margin-right')) bad.push('提示不得用内联 margin 挤占按钮间距')
  if (!src.includes('.wizard-footer > .el-text')) bad.push('只读提示省略样式须挂在 .wizard-footer > .el-text 下，不新增 ad-hoc 类')
  return bad
}

const tagViolations = (rulesSrc: string, flowSrc: string): string[] => {
  const bad: string[] = []
  for (const [name, s] of [['Rules.vue', rulesSrc], ['RuleFlowDialog.vue', flowSrc]] as const) {
    if (!s.includes("t('app.security.policies.managed.scenarioManagedTag')")) bad.push(`${name} 缺少场景托管标签词条`)
    if (!s.includes('policyScenarioTooltip(')) bad.push(`${name} 场景托管标签缺少场景名 tooltip`)
  }
  if ((flowSrc.match(/scenarioManagedTag/g) ?? []).length < 3) bad.push('RuleFlowDialog 阶段 0 / 阶段 1-3 / 响应阶段三处都需场景托管标签')
  return bad
}

const levelSwitchViolations = (src: string): string[] => {
  const start = src.indexOf('const onLevelChange =')
  const end = src.indexOf('const scaleModeDraft', start)
  if (start < 0 || end < 0) return ['缺少 onLevelChange 函数']
  const block = src.slice(start, end)
  const bad: string[] = []
  if (!block.includes('(isCcFamily.value ? props.ccLevelDefaults?.[next] : undefined)')) bad.push('onLevelChange 的 defs 只在 CC 家族才取 ccLevelDefaults')
  if (block.includes('JSON.parse(JSON.stringify(defs[k]))')) bad.push('禁止对 defs[k] 直接 JSON.parse（undefined 抛错中断切档）')
  return bad
}

test('DS-SN-42 规则集页场景托管自定义规则带场景标签且只读', () => {
  assert.deepEqual(rulePageViolations(code('src/views/security/SecurityRules.vue')), [])
})

test('DS-SN-43 只读提示在按钮左侧且不改变按钮位置结构', () => {
  assert.deepEqual(footerViolations(code('src/views/security/SecurityPolicies.vue')), [])
})

test('DS-SN-44 锁 hover 与处理流程弹框各阶段标记场景托管标签', () => {
  assert.deepEqual(tagViolations(code('src/views/Rules.vue'), code('src/components/RuleFlowDialog.vue')), [])
})

test('DS-SN-45 档位切换重置只取本场景档位默认值', () => {
  assert.deepEqual(levelSwitchViolations(code('src/views/security/scenarios/ScenarioSettingsDialog.vue')), [])
})

test('守卫判别自检：破坏各契约必须全部识别为违规', () => {
  const r = code('src/views/security/SecurityRules.vue')
  assert.ok(rulePageViolations(r.replace('v-if="!row.scenario_key"', '')).length > 0, '显示删除按钮必须报红')
  assert.ok(rulePageViolations(r.replace('v-if="!(isReadOnly || editingRuleScenarioManaged)"', 'v-if="true"')).length > 0, '去掉预设区只读外层隐藏必须报红')
  assert.ok(rulePageViolations(r.replace('if (isReadOnly.value || editingRuleScenarioManaged.value) return\n', '')).length > 0, '去掉 removeCondition 拦截必须报红')
  const p = code('src/views/security/SecurityPolicies.vue')
  const moved = p.replace('<el-text v-if="editingPolicyLocked" type="info" size="small">{{ t(\'app.security.policies.managed.readonlyEditTip\') }}</el-text>\n', '')
  assert.ok(footerViolations(moved).some((v) => v.includes('缺少')), '删掉只读提示必须报红')
  const fl = code('src/components/RuleFlowDialog.vue')
  assert.ok(tagViolations(code('src/views/Rules.vue'), fl.split("t('app.security.policies.managed.scenarioManagedTag')").slice(0, 1).join('')).length > 0, '删流程弹框标签必须报红')
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assert.ok(levelSwitchViolations(dlg.replace('(isCcFamily.value ? props.ccLevelDefaults?.[next] : undefined)', 'props.ccLevelDefaults?.[next]')).length > 0, '恢复 ccLevelDefaults 抢位必须报红')
})
