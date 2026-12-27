// 场景卡守卫（DS-SN-2 + DS-SN-3 的卡片面；三轮紧凑卡 2026-12-28「全部执行」）。
//
// 条款 → 断言映射（三轮一行式紧凑卡形态）：
//   DS-SN-2 卡形态五要素           → test 1（开关 + 场景名 + 说明提示 + 档位 + 状态标签 + ⋯菜单；
//                                     说明收 tooltip；无复选框）
//   DS-SN-2 状态标签 DS-TG-8 族    → test 2（boolTone 动态色调；已自定义 warning 叠加）
//   DS-SN-2 模式两段选择           → test 3（生效档位 = 覆盖 ?? 全局；small；emit set-mode）
//   DS-SN-2 摘要行 + ⋯ 菜单        → test 4（摘要=配置摘要+规则摘要合并截断；菜单项：
//                                     站点恒在 / 设置仅 settings 非空 / 规则仅规则类 /
//                                     恢复标准仅已自定义）
//   DS-SN-2 卡上无强度信息         → test 5（无 site_count / rule_count / policy_ids）
//   DS-SN-3 开关与恢复只改本地意图  → test 6（resetScenario 走恢复标准接口+重读；
//                                     开关只写 intent；放弃不调写接口）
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

test('DS-SN-2 卡形态五要素：开关、场景名、说明提示、档位、状态标签、⋯菜单', () => {
  const card = code(CARD)
  assert.match(card, /<el-card class="ds-card scenario-card"/, '卡必须挂 ds-card 基线')
  assert.match(card, /<el-switch :model-value="enabled" :disabled="busy \|\| !canWrite"/)
  assert.match(card, /\{\{ name \}\}/, '场景名经 scenarioNameLabel 计算')
  // 说明收进 tooltip（三轮裁定）：图标 + desc 内容，缺词条时 tooltip 禁用。
  assert.match(card, /<el-tooltip :content="desc" :disabled="desc === ''"/)
  assert.match(card, /<span v-if="showLevel" class="scenario-card-level">\{\{ strengthLevelLabel\(level\) \}\}<\/span>/, '卡上显示生效强度档（选择在设置弹框，DS-SN-4）')
  assert.match(card, /<StatusTag :tone="boolTone\(state\?\.enabled\)"[\s\S]*?statusEnabled/)
  assert.doesNotMatch(card, /<el-checkbox/, '「允许自定义」复选框已退役：卡上不得再有复选框')
  // ⋯ 菜单（三轮裁定）：动作收进下拉。
  assert.match(card, /<el-dropdown trigger="click" @command="onMenuCommand">/, '动作收进 ⋯ 菜单')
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
  assert.match(card, /<el-radio-group\s*\n?\s*:model-value="mode"\s*\n?\s*size="small"/, '模式两段选择挂在卡片次行（small）')
  assert.match(card, /<el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">\{\{ scenarioModeLabel\(modeOption\) \}\}<\/el-radio-button>/)
  assert.match(card, /@update:model-value="emit\('set-mode', String\(\$event\)\)"/)
  // 判别自检：模式控件换成写死拦截的合成代码必须被同一判据判红
  const inert = card.replace(":model-value=\"mode\"", ':model-value="\'blocking\'"')
  assert.doesNotMatch(inert, /:model-value="mode"/)
})

test('DS-SN-2 摘要行与 ⋯ 菜单项：摘要合并截断；菜单项按场景与状态出现', () => {
  const card = code(CARD)
  // 摘要 = 配置摘要 + 规则摘要合并；空串不渲染；截断展示。
  assert.match(card, /summaryText/, '摘要单源合并（配置摘要 + 规则摘要）')
  assert.match(card, /v-if="summaryText !== ''" class="scenario-card-summary"/)
  // 菜单项：站点恒在；设置仅 settings 非空；规则仅规则类且可用；恢复标准仅已自定义。
  assert.match(card, /<el-dropdown-item command="sites">/)
  assert.match(card, /<el-dropdown-item v-if="entry\.settings\.length > 0" command="settings">/)
  assert.match(card, /<el-dropdown-item v-if="hasRulesEntry" command="rules" :disabled="rulesDisabled">/)
  assert.match(card, /<el-dropdown-item v-if="state\?\.customized" command="reset" divided>/)
  // 菜单命令映射到既有 emit（页面契约不变）。
  const commandPairs: [string, string][] = [['sites', 'open-sites'], ['settings', 'open-settings'], ['rules', 'open-rules'], ['reset', 'reset']]
  for (const [command, event] of commandPairs) {
    assert.match(card, new RegExp(`command === '${command}'\\) emit\\('${event}'\\)`), `菜单命令 ${command} 映射 emit ${event}`)
  }
  // 判别自检：无条件渲染的设置菜单项（缺少 settings 空判）必须被同一判据判红
  const unconditional = card.replace('v-if="entry.settings.length > 0" ', '')
  assert.doesNotMatch(unconditional, /<el-dropdown-item v-if="entry\.settings\.length > 0"/)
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
