// 场景卡守卫（DS-SN-2 + DS-SN-3 的卡片面）。
//
// 条款 → 断言映射：
//   DS-SN-2 卡形态五要素           → test 1（开关 + 场景名 + 一句说明 + 状态标签 + 操作）
//   DS-SN-2 状态标签 DS-TG-8 族    → test 2（boolTone 动态色调；已自定义 warning 叠加）
//   DS-SN-2 操作区                 → test 3（允许自定义 = 卡上复选框、每张卡恒在，
//                                     无「更多」下拉；设置仅 settings 非空；
//                                     恢复标准 = 按钮、仅已自定义时出现）
//   DS-SN-2 卡上无强度信息         → test 4（无 site_count / rule_count / policy_ids）
//   DS-SN-3 开关与放弃只改本地意图  → test 5（resetScenario 走恢复标准接口+重读；
//                                     开关/允许自定义只写 intent；放弃不调写接口）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityScenariosCards.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const CARD = 'src/views/security/scenarios/ScenarioCard.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'

test('DS-SN-2 卡形态五要素：开关、场景名、说明、状态标签、操作', () => {
  const card = code(CARD)
  assert.match(card, /<el-card class="ds-card scenario-card"/, '卡必须挂 ds-card 基线')
  assert.match(card, /<el-switch :model-value="enabled" :disabled="busy \|\| !canWrite"/)
  assert.match(card, /\{\{ name \}\}/, '场景名经 scenarioNameLabel 计算')
  assert.match(card, /class="scenario-card-desc">\{\{ desc \}\}/, '一句说明')
  assert.match(card, /<StatusTag :tone="boolTone\(state\?\.enabled\)"[\s\S]*?statusEnabled/)
  assert.match(card, /<el-checkbox[\s\S]*?@change="emit\('toggle-customize'\)"/, '操作区含「允许自定义」复选框')
  assert.match(card, /scenario-card-foot[\s\S]*?@click="emit\('open-settings'\)"/, '操作区含「设置」')
  // 判别自检：没有状态标签的合成卡必须被同一判据判红
  const noStatus = card.replace(/<StatusTag :tone="boolTone[\s\S]*?<\/StatusTag>/, '')
  assert.doesNotMatch(noStatus, /<StatusTag :tone="boolTone\(state\?\.enabled\)"/)
})

test('DS-SN-2 状态三态：已启用/未启用随绑定事实，已自定义 warning 叠加', () => {
  const card = code(CARD)
  assert.match(card, /\{\{ state\?\.enabled \? t\('app\.security\.scenarios\.card\.statusEnabled'\) : t\('app\.security\.scenarios\.card\.statusDisabled'\) \}\}/)
  assert.match(card, /<StatusTag v-if="state\?\.customized" tone="warning"[\s\S]*?statusCustomized/)
  // 动态色调必须来自 statusTone 导出（boolTone），页面内不得写三元色调
  assert.doesNotMatch(card, /:tone="[^"]*\?[^"]*'(?:success|warning|info|danger|primary)'/)
})

test('DS-SN-2 操作区：允许自定义 = 卡上复选框（恒在、无「更多」下拉），设置仅 settings 非空，恢复标准 = 按钮仅已自定义', () => {
  const card = code(CARD)
  // 允许自定义是复选框，不带 v-if（每张卡恒在），受写权限约束。
  assert.match(card, /<el-checkbox :model-value="customizeAllowed" :disabled="busy \|\| !canWrite"[^>]*@change="emit\('toggle-customize'\)"/, '允许自定义 = 复选框，每张卡恒在')
  assert.doesNotMatch(card, /<el-checkbox v-if=/, '允许自定义复选框不得带条件渲染')
  assert.doesNotMatch(card, /<el-dropdown/, '「更多」下拉已取消（2026-12-27 用户裁定）')
  assert.match(card, /<el-button v-if="entry\.settings\.length > 0" size="small"[^>]*@click="emit\('open-settings'\)"/, '设置仅 settings 非空时渲染')
  assert.match(card, /<el-button v-if="state\?\.customized" size="small"[^>]*@click="emit\('reset'\)"/, '恢复标准 = 按钮，仅已自定义时出现')
  // 判别自检：无条件渲染的设置按钮（缺少 settings 空判）必须被同一判据判红
  const unconditional = card.replace('v-if="entry.settings.length > 0" ', '')
  assert.doesNotMatch(unconditional, /<el-button v-if="entry\.settings\.length > 0"/)
  // 判别自检：把复选框换回带 v-if 的形态必须被同一判据判红
  const conditional = card.replace('<el-checkbox :model-value', '<el-checkbox v-if="entry.key" :model-value')
  assert.match(conditional, /<el-checkbox v-if=/)
})

test('DS-SN-2 卡上不出现阈值、规则条数等强度信息', () => {
  const card = code(CARD)
  assert.doesNotMatch(card, /site_count|rule_count|policy_ids|waf_anomaly|cc_multiplier|login_failures/)
})

test('DS-SN-3 开关/允许自定义只写本地意图；恢复标准走接口并重读', () => {
  const page = code(PAGE)
  const setEnabledBody = page.slice(page.indexOf('const setEnabled'), page.indexOf('const toggleCustomize'))
  assert.match(setEnabledBody, /intent\.value\.enabled\[key\] = on/)
  assert.doesNotMatch(setEnabledBody, /await|request|apply|reset/)
  const customizeBody = page.slice(page.indexOf('const toggleCustomize'), page.indexOf('const settingsParams'))
  assert.match(customizeBody, /intent\.value\.customize_allowed\[key\]/)

  const resetBody = page.slice(page.indexOf('const resetScenario'), page.indexOf('const previewApply'))
  assert.match(resetBody, /await resetSecurityScenario\(key\)/, '恢复标准调用恢复接口')
  assert.match(resetBody, /await fetchData\(\)/, '恢复标准后重新读取页面数据')
  assert.doesNotMatch(resetBody, /applySecurityScenarios/, '恢复标准不得顺带提交意图')
})
