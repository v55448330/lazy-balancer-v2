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
import { scenarioConfigSummary } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const CARD = 'src/views/security/scenarios/ScenarioCard.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'

test('DS-SN-2 卡形态五要素：开关、场景名、说明、状态标签、操作', () => {
  const card = code(CARD)
  assert.match(card, /<el-card class="ds-card scenario-card"/, '卡必须挂 ds-card 基线')
  assert.match(card, /<el-switch :model-value="enabled" :disabled="busy \|\| !canWrite"/)
  assert.match(card, /\{\{ name \}\}/, '场景名经 scenarioNameLabel 计算')
  assert.match(card, /class="scenario-card-desc">\{\{ desc \}\}/, '一句说明')
  assert.match(card, /<StatusTag :tone="boolTone\(state\?\.enabled\)"[\s\S]*?statusEnabled/)
  assert.match(card, /<span v-if="showLevel" class="scenario-card-level">\{\{ strengthLevelLabel\(level\) \}\}<\/span>/, '卡上显示生效强度档（选择在设置弹框，契约 2026-12-28）')
  assert.doesNotMatch(card, /<el-checkbox/, '「允许自定义」复选框已退役：卡上不得再有复选框')
  assert.match(card, /scenario-card-foot[\s\S]*?@click="emit\('open-settings'\)"/, '操作区含「设置」')
  // 判别自检：没有状态标签的合成卡必须被同一判据判红
  const noStatus = card.replace(/<StatusTag :tone="boolTone[\s\S]*?<\/StatusTag>/, '')
  assert.doesNotMatch(noStatus, /<StatusTag :tone="boolTone\(state\?\.enabled\)"/)
})

test('DS-SN-2 状态三态：已启用/未启用随绑定事实，已自定义 warning 叠加（customized 或 params_customized）', () => {
  const card = code(CARD)
  assert.match(card, /\{\{ state\?\.enabled \? t\('app\.security\.scenarios\.card\.statusEnabled'\) : t\('app\.security\.scenarios\.card\.statusDisabled'\) \}\}/)
  assert.match(card, /<StatusTag v-if="state\?\.customized \|\| paramsCustomized" tone="warning"[\s\S]*?statusCustomized/)
  // params_customized 是后端下发的状态字段（契约 2026-12-28），页面按字段直传
  const page = code(PAGE)
  assert.match(page, /:params-customized="cardCustomizedOf\(entry\.key\)"/)
  // 派生口径：params_customized 或档位覆盖异于全局档 → 已自定义
  assert.match(page, /intent\.value\.level_overrides\?\.\[key\] !== undefined && intent\.value\.level_overrides\[key\] !== intent\.value\.strength/)
  // 判别自检：只看策略自定义、忽略 params_customized 的合成模板必须被同一判据判红
  const policyOnly = card.replace('state?.customized || paramsCustomized', 'state?.customized')
  assert.doesNotMatch(policyOnly, /paramsCustomized" tone="warning"/)
  // 动态色调必须来自 statusTone 导出（boolTone），页面内不得写三元色调
  assert.doesNotMatch(card, /:tone="[^"]*\?[^"]*'(?:success|warning|info|danger|primary)'/)
})

test('DS-SN-2 卡片模式两段选择：生效档位 = 覆盖 ?? 全局，small 两段，改动 emit 给页面写覆盖', () => {
  const card = code(CARD)
  assert.match(card, /<el-radio-group\s*\n?\s*:model-value="mode"\s*\n?\s*size="small"/, '模式两段选择挂在卡片动作区（small）')
  assert.match(card, /<el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">\{\{ scenarioModeLabel\(modeOption\) \}\}<\/el-radio-button>/)
  assert.match(card, /@update:model-value="emit\('set-mode', String\(\$event\)\)"/)
  // 判别自检：模式控件换成写死拦截的合成代码必须被同一判据判红
  const inert = card.replace(":model-value=\"mode\"", ':model-value="\'blocking\'"')
  assert.doesNotMatch(inert, /:model-value="mode"/)
})

test('DS-SN-2 配置摘要行与「站点」按钮：摘要空串不渲染，站点按钮开绑定弹框', () => {
  const card = code(CARD)
  assert.match(card, /<p v-if="configSummary !== ''" class="scenario-card-config-summary">\{\{ configSummary \}\}<\/p>/)
  assert.match(card, /<el-button size="small" :disabled="busy \|\| !canWrite" @click="emit\('open-sites'\)">\s*\n?\s*\{\{ t\('app\.security\.scenarios\.card\.sites'\) \}\}/)
  // 摘要函数是词汇层纯函数：params + 当前强度档 → 一行
  const summary = scenarioConfigSummary('cc', { trigger_action: 'reject', entries: [{}, {}] }, undefined)
  assert.equal(summary, `触发动作 拒绝 · 限速 2 条`)
  // 地域段：模式 + 地区数（DS-SN-14 摘要短文案）
  const geoSummary = scenarioConfigSummary('geo', { geo_mode: 'allow', regions: ['a', 'b'] }, undefined)
  assert.equal(geoSummary, '仅允许所选 · 地区 2 个')
  // 强度段：autoban 档名；阈值只进摘要行
  assert.equal(scenarioConfigSummary('autoban', {}, { autoban_enabled: true, autoban_profile: 'standard' }), '标准')
  assert.equal(scenarioConfigSummary('loginProtect', {}, { login_failures: 5 }), '阈值 5 次')
  // 没有可显示项 = 空串（卡片不渲染该行）
  assert.equal(scenarioConfigSummary('webAttack', {}, undefined), '')
  // 判别自检：摘要函数对未知动作码回落显示码本身（DS-SN-9 fail-visible）
  assert.match(scenarioConfigSummary('cc', { trigger_action: 'futureOp' }, undefined), /futureOp/)
})

test('DS-SN-2 操作区：站点/设置/恢复标准靠右，设置仅 settings 非空，恢复标准 = 按钮仅已自定义', () => {
  const card = code(CARD)
  assert.doesNotMatch(card, /<el-checkbox/, '「允许自定义」复选框已退役（裁定 2026-12-28）')
  assert.doesNotMatch(card, /<el-dropdown/, '「更多」下拉已取消（DS-SN-2）')
  assert.match(card, /<el-button v-if="entry\.settings\.length > 0" size="small"[^>]*@click="emit\('open-settings'\)"/, '设置仅 settings 非空时渲染')
  assert.match(card, /<el-button v-if="state\?\.customized" size="small"[^>]*@click="emit\('reset'\)"/, '恢复标准 = 按钮，仅已自定义时出现')
  // 判别自检：无条件渲染的设置按钮（缺少 settings 空判）必须被同一判据判红
  const unconditional = card.replace('v-if="entry.settings.length > 0" ', '')
  assert.doesNotMatch(unconditional, /<el-button v-if="entry\.settings\.length > 0"/)
})

test('DS-SN-2 卡上不出现阈值、规则条数等强度信息', () => {
  const card = code(CARD)
  assert.doesNotMatch(card, /site_count|rule_count|policy_ids|waf_anomaly|cc_multiplier|login_failures/)
})

test('DS-SN-3 开关/档位覆盖只写本地意图；设置确定写参数与档位；恢复标准走接口并重读', () => {
  const page = code(PAGE)
  const setEnabledBody = page.slice(page.indexOf('const setEnabled'), page.indexOf('const effectiveModeOf'))
  assert.match(setEnabledBody, /intent\.value\.enabled\[key\] = on/)
  assert.doesNotMatch(setEnabledBody, /await|request|apply|reset/)
  // 档位与设置：生效档读覆盖 ?? 全局；设置确定把参数与档位覆盖一起写回意图。
  const levelBody = page.slice(page.indexOf('const effectiveLevelOf'), page.indexOf('const setSiteScale'))
  assert.match(levelBody, /scenarioEffectiveLevel\(intent\.value\.strength, intent\.value\.level_overrides, key\)/)
  // 同值即删键：选回全局档不得产生伪待应用变更。
  assert.match(levelBody, /if \(level === intent\.value\.strength\) delete overrides\[settingsEntry\.value\.key\]/)

  const resetBody = page.slice(page.indexOf('const resetScenario'), page.indexOf('const previewApply'))
  assert.match(resetBody, /await resetSecurityScenario\(key\)/, '恢复标准调用恢复接口')
  assert.match(resetBody, /await fetchData\(\)/, '恢复标准后重新读取页面数据')
  assert.doesNotMatch(resetBody, /applySecurityScenarios/, '恢复标准不得顺带提交意图')
})
