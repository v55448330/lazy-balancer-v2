// 场景关联规则守卫（DS-SN-10）。
//
// 条款 → 断言映射：
//   DS-SN-10 卡片摘要行 +「规则」入口        → test 1（使用内置规则库的场景卡才有；数字经纯函数计算）
//   DS-SN-10 场景规则弹框三交互件            → test 2（规则组复选 / 规则清单单条排除 / 按规则 ID 排除）
//   DS-SN-10 默认全选（存储只记关掉与排除）  → test 3（零值意图 = 全部选中；新增组与规则自动视为选中）
//   DS-SN-10 纯函数行为                      → test 4（摘要计算：整组关掉与单条排除都不计）
//                                                test 5（排除清单增删：去重、保持顺序、不可排除规则拒收）
//   DS-SN-10 只改本地意图                    → test 6（弹框保存写 intent.params，不调写接口）
//   DS-SN-10 适用范围                        → test 7（自定义规则类场景不走本弹框）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityScenarioRules.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import {
  SCENARIO_RULE_LIBRARY_SCENARIOS,
  addScenarioExcludedRuleIds,
  removeScenarioExcludedRuleId,
  scenarioRuleSelection,
  scenarioRulesSummary,
  type ScenarioRuleIndexEntry,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'

const CARD = 'src/views/security/scenarios/ScenarioCard.vue'
const PAGE = 'src/views/security/SecurityScenarios.vue'
const DIALOG = 'src/views/security/scenarios/ScenarioRulesDialog.vue'

// 规则索引的最小真实形态：两位组号前缀 + 三位序号；901 为初始化规则（不可排除）。
// 选择计算只用到 id 与 category。
const INDEX: readonly ScenarioRuleIndexEntry[] = [
  { id: '920100', category: 'ruleset.protocolAnomalies' },
  { id: '920273', category: 'ruleset.protocolAnomalies' },
  { id: '942100', category: 'ruleset.sqli' },
  { id: '942431', category: 'ruleset.sqli' },
  { id: '9011600', category: 'ruleset.init' },
]

test('DS-SN-10 卡片摘要行（三轮紧凑卡）：规则摘要并入摘要行，「规则」入口在 ⋯ 菜单', () => {
  const card = code(CARD)
  const page = code(PAGE)
  // 规则摘要短语在卡内生成并与配置摘要合并（summaryText 单源）。
  assert.match(card, /t\('app\.security\.scenarios\.rules\.summary', \{ groups: props\.ruleSummary\.groups, rules: props\.ruleSummary\.rules \}\)/, '摘要行显示组数与条数')
  // 摘要行三段：配置摘要 + 规则摘要 + 拦截页段（2026-12-28 用户裁定：卡片显示用了哪个拦截页与拦截方式）。
  assert.match(card, /\[props\.configSummary, rulesText\.value, scenarioBlockPagePart\(props\.state\?\.block_page\)\]/, '摘要行 = 配置摘要 + 规则摘要 + 拦截页段')
  // 数字由页面的纯函数按当前意图实时算出并传入卡片（规则索引是页面级单例），卡片不自己拼数字。
  assert.match(page, /scenarioRulesSummary\(/, '摘要数字经 scenarioRulesSummary 计算')
  assert.match(page, /:rule-summary="ruleSummaryOf\(entry\.key\)"/, '摘要经 prop 传给卡片')
  // 入口只对规则类场景渲染（操作行常驻按钮 v-if=hasRulesEntry；按场景键判定，不按「有没有设置项」）
  assert.match(card, /const isRuleLibrary = computed\(\(\) => SCENARIO_RULE_LIBRARY_SCENARIOS\.includes\(props\.entry\.key\)\)/, '规则类按场景键判定')
  assert.match(card, /<el-button v-if="hasRulesEntry" size="small" link type="primary" :disabled="busy \|\| rulesDisabled \|\| proLocked" @click="emit\('open-rules'\)">/, '规则入口 = 操作行常驻按钮，仅规则类场景（四轮裁定：主操作不进菜单）')
  // 判别自检：去掉 v-if 的合成模板必须被同一判据判红
  assert.doesNotMatch(card.replace(' v-if="hasRulesEntry" size="small" link type="primary" :disabled="busy || rulesDisabled || proLocked" @click="emit(\'open-rules\')"', ' size="small" link type="primary" :disabled="busy || rulesDisabled || proLocked" @click="emit(\'open-rules\')"'), /v-if="hasRulesEntry" size="small"/)
})

test('DS-SN-10 场景规则弹框：规则组复选、规则清单单条排除、按规则 ID 排除', () => {
  const dialog = code(DIALOG)
  // 规则组：复选框清单（默认全选）
  assert.match(dialog, /<el-checkbox[\s\S]*?scenario-rules-group/, '规则组复选')
  // 规则清单：每条一个复选框，显示规则 ID 与说明（说明取规则索引自带的截断版，全文供悬停）
  assert.match(dialog, /v-for="rule in [\s\S]*?scenario-rules-rule-id">\{\{ rule\.id \}\}/, '规则清单显示规则 ID')
  assert.match(dialog, /scenario-rules-rule-msg" :title="rule\.fullLabel">\{\{ rule\.label \}\}/, '规则清单显示规则说明')
  // 单条排除：取消勾选 = 加入排除清单
  assert.match(dialog, /:model-value="!work\.excluded_rule_ids\.includes\(rule\.id\)"[\s\S]*?@change="setRuleExcluded\(rule\.id, \$event !== true\)"/, '取消勾选即排除该条')
  // 按规则 ID 排除：与场景设置同款的多选下拉（回车添加，标签关闭即移除）；写入经纯函数过滤
  assert.match(dialog, /<el-select[\s\S]*?v-model="excludedModel"[\s\S]*?multiple[\s\S]*?allow-create/, '按规则 ID 排除的多选下拉')
  assert.match(dialog, /addScenarioExcludedRuleIds\(\[\], ids\)/, '下拉写入经 addScenarioExcludedRuleIds 过滤（拒收初始化规则、去重）')
  assert.doesNotMatch(dialog, /<el-tag\b/, '不直用标签（DS-TG：标签唯一实现）')
  // 初始化规则不可排除：输入 901 开头的 ID 不进清单（后端硬拒）
  assert.match(dialog, /isInitRuleId/, '初始化规则过滤')
  // 判别自检：去掉规则组复选的 class，同一判据必须判红（只动这一处，不波及后面的规则清单）
  const noGroups = dialog.replace('class="scenario-rules-group"', 'class="scenario-rules-group-x"')
  assert.notEqual(noGroups, dialog, '合成须真的改动了模板')
  assert.doesNotMatch(noGroups, /<el-checkbox[\s\S]*?scenario-rules-group"/)
})

test('DS-SN-10 默认全选：零值意图 = 全部选中；规则库新增的组与规则自动视为选中', () => {
  const selection = scenarioRuleSelection({}, INDEX)
  assert.equal(selection.groups.enabled.length, selection.groups.total, '零值意图下全部规则组启用')
  assert.equal(selection.rules.enabledCount, selection.rules.total, '零值意图下全部规则启用')
  assert.equal(selection.groups.disabled.length, 0)
  assert.equal(selection.rules.excluded.length, 0)
  // 存储只记「关掉的」与「排除的」：从未见过的组与规则不在任何关闭清单里 → 自动视为选中
  const stored = { attack_types: ['ruleset.sqli'], excluded_rule_ids: ['942100'] }
  const sel = scenarioRuleSelection(stored, INDEX)
  assert.deepEqual(sel.groups.disabled.sort(), ['ruleset.protocolAnomalies'].sort(), '只记关掉的组')
  assert.deepEqual(sel.rules.excluded, ['942100'], '只记排除的规则 ID')
  assert.equal(sel.rules.enabledCount, 1, 'protocolAnomalies 整组关掉不计；sqli 组 2 条 − 排除 1 条 = 1')
  assert.equal(sel.groups.enabled.length, 1, '只剩 sqli 一个启用组')
})

test('DS-SN-10 摘要计算：整组关掉与单条排除都不计', () => {
  const all = scenarioRulesSummary({}, INDEX)
  assert.equal(all.groups, 2, '零值意图：全部组计入（初始化规则 901 不属于请求方向评估组，不计）')
  assert.equal(all.rules, 4, '零值意图：全部可评估规则计入（4 条，901 那条不计）')
  const oneOff = scenarioRulesSummary({ attack_types: ['ruleset.sqli'] }, INDEX)
  assert.equal(oneOff.groups, 1, '关掉一组后组数减一')
  assert.equal(oneOff.rules, 2, '只剩 sqli 组的 2 条（protocolAnomalies 整组关掉不计）')
  const oneExcluded = scenarioRulesSummary({ excluded_rule_ids: ['942100'] }, INDEX)
  assert.equal(oneExcluded.groups, 2, '单条排除不减组数')
  assert.equal(oneExcluded.rules, 3, '单条排除减一条（4 − 1）')
  // 判别自检：摘要不随规则库升级「少计」——索引里多出一条新规则，摘要 +1
  const grown = scenarioRulesSummary({ excluded_rule_ids: ['942100'] }, [...INDEX, { ...INDEX[2], id: '942999' }])
  assert.equal(grown.rules, 4, '新规则不在排除清单里 → 自动计入（3 + 1）')
})

test('DS-SN-10 排除清单增删：去重、保持顺序、不可排除规则拒收', () => {
  assert.deepEqual(addScenarioExcludedRuleIds([], ['942100', '920273']), ['942100', '920273'], '保持输入顺序')
  assert.deepEqual(addScenarioExcludedRuleIds(['942100'], ['942100', '920273']), ['942100', '920273'], '去重且不改变既有顺序')
  assert.deepEqual(addScenarioExcludedRuleIds([], ['9011600']), [], '初始化规则（901xxx）拒收')
  assert.deepEqual(addScenarioExcludedRuleIds([], ['  942100 ', '']), ['942100'], '去空白、丢弃空项')
  assert.deepEqual(removeScenarioExcludedRuleId(['942100', '920273'], '942100'), ['920273'])
  assert.deepEqual(removeScenarioExcludedRuleId(['920273'], '942100'), ['920273'], '移除不存在的 ID 无副作用')
})

test('DS-SN-10 只改本地意图：弹框保存写 intent.params，不调写接口', () => {
  const page = code(PAGE)
  // 页面把弹框的保存事件接到 applyRules；该函数只写本地意图 params。
  assert.match(page, /<ScenarioRulesDialog[\s\S]*?@save-rules="applyRules"/, '页面接线：保存事件 → applyRules')
  const applyStart = page.indexOf('const applyRules')
  const apply = page.slice(applyStart, page.indexOf('\n}\n', applyStart) + 3)
  assert.match(apply, /intent\.value\.params\[rulesKey\.value\] = \{ \.\.\.\(intent\.value\.params\[rulesKey\.value\] \?\? \{\}\), \.\.\.params \}/, '合并写回本地意图 params，保留同场景其它设置项')
  assert.doesNotMatch(apply, /applySecurityScenarios|resetSecurityScenario|await request/, '不得调用写接口')
  // 判别自检：换成直接调应用接口的合成实现必须被同一判据判红
  const calling = apply.replace('intent.value.params[rulesKey.value] = ', 'await applySecurityScenarios(intent.value, false); void ')
  assert.match(calling, /applySecurityScenarios/)
  const dialog = code(DIALOG)
  assert.match(dialog, /emit\('save-rules', \{ attack_types: \[\.\.\.work\.value\.attack_types\], excluded_rule_ids: \[\.\.\.work\.value\.excluded_rule_ids\], excluded_categories: \[\.\.\.work\.value\.excluded_categories\] \}\)/, '弹框只 emit 三键（攻击类型/排除规则/新分类排除）的副本')
  assert.doesNotMatch(dialog, /applySecurityScenarios|resetSecurityScenario/, '弹框不调写接口')
})

test('DS-SN-10 适用范围：只有模板消费规则选择的场景才有入口', () => {
  assert.deepEqual([...SCENARIO_RULE_LIBRARY_SCENARIOS], ['webAttack'], '只有模板消费规则选择的场景才有入口')
  // 信息防泄漏：响应方向 WAF 整组生效，模板不消费按组/按条选择——不给入口（假入口比没有更糟）。
  assert.ok(!SCENARIO_RULE_LIBRARY_SCENARIOS.includes('dataLeak'), 'dataLeak 模板不消费规则选择，不应有规则入口')
  // 自定义规则类场景：每条内嵌规则有自己的启用开关，不走本弹框。
  for (const key of ['sensitiveFiles', 'adminProtect', 'hotlink', 'csrf', 'cc', 'geo']) {
    assert.ok(!SCENARIO_RULE_LIBRARY_SCENARIOS.includes(key), `${key} 不使用内置规则库，不应有规则入口`)
  }
})

test('规则弹框描述列撑满余量、无横向滚动；弹框按内容收窄（判别自检：只给 label 设 flex 的旧形态必须红）', () => {
  const src = code('src/views/security/scenarios/ScenarioRulesDialog.vue')
  // 实测根因（2026-12-28）：.scenario-rules-rule-msg 是 flex:0 1 auto，描述列被压到 56px、右栏 712px 留白；
  // .el-checkbox 默认 nowrap 让列表内容撑出 30px 横向溢出。
  const css = src.slice(src.indexOf('<style'))
  assert.match(css, /\.scenario-rules-rule-msg\s*\{[^}]*flex:\s*1 1 auto/, '描述列必须 flex:1 撑满余量')
  // 横向滚动条真凶（实测）：.el-checkbox 默认 margin-right:30px（并排多选的间距），纵向列表每行多出它。
  assert.match(css, /\.scenario-rules-rule\s*\{[^}]*margin-right:\s*0/, '规则行必须去掉 el-checkbox 默认 margin-right（横向滚动条来源）')
  // 判别自检：旧形态（只有 label 带 flex:1）对同一判据必须红。
  const legacy = '.scenario-rules-rule { width: 100%; }\n.scenario-rules-rule :deep(.el-checkbox__label) { display: flex; flex: 1; white-space: normal; }\n.scenario-rules-rule-msg { overflow: hidden; white-space: nowrap; }'
  assert.doesNotMatch(legacy, /\.scenario-rules-rule-msg\s*\{[^}]*flex:\s*1 1 auto/)
  // 弹框宽度：描述最长 ~400px + ID 64 + 左栏 240 + 间距 → 760 够用；1040 是右栏留白的来源。
  assert.match(src, /width="min\(760px, 94vw\)"/, '规则弹框宽度收窄到 760')
})
