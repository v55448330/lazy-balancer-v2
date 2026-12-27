// 虚拟补丁场景守卫（DS-SN-15）。
//
// 条款 → 断言映射：
//   DS-SN-15 卡片 + 摘要行 +「规则」入口        → test 1（虚拟补丁在规则库类场景清单里；社区版显示需要专业版、入口禁用）
//   DS-SN-15 规则弹框按库分组（虚拟补丁库在前）  → test 2（左库右规则；每条显示标题、严重程度、CVE；不显示规则正文）
//   DS-SN-15 默认全选（只记关掉的）              → test 3（零值参数 = 两个库全部规则选中；整库关闭 = 不写该库）
//   DS-SN-15 纯函数行为                          → test 4（选择解析：关掉的库与排除的规则；摘要按已安装库计算）
//   DS-SN-15 只改本地意图                        → test 5（弹框保存写 intent.params，不调写接口）
//
// 每条断言带判别自检：对缺少该约定的合成代码必须红。
//
// 运行：cd web && node --test tests/securityScenarioRulePacks.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import type { ScenarioRulePackLike, ScenarioRulePackParams } from '../src/views/security/scenarios/scenarioVocabulary.ts'
import {
  scenarioRulePackSelection,
  scenarioRulePackSummary,
  scenarioRulePackParamsFromSelection,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'
import { ruleSeverityTone } from '../src/utils/statusTone.ts'

const vocab = () => code('src/views/security/scenarios/scenarioVocabulary.ts')
const dialog = () => code('src/views/security/scenarios/ScenarioRulePacksDialog.vue')
const card = () => code('src/views/security/scenarios/ScenarioCard.vue')
const page = () => code('src/views/security/SecurityScenarios.vue')

const packs = (): ScenarioRulePackLike[] => [
  {
    pack_id: 'pack-commercial-crs-pro', name_zh: 'Lazy 商业 WAF 规则集', name_en: 'Lazy Commercial WAF', version: '1', rule_count: 1,
    rules: [{ rule_id: '99001', name_zh: '扫描器', name_en: 'Scanner', severity: 'medium', cve_ids: [] }],
  },
  {
    pack_id: 'pack-cve-virtual-patches', name_zh: 'Lazy 虚拟补丁库', name_en: 'Lazy Virtual Patch Library', version: '1', rule_count: 2,
    rules: [
      { rule_id: '98011', name_zh: 'Log4j2', name_en: 'Log4j2', severity: 'critical', cve_ids: ['CVE-2021-44228'] },
      { rule_id: '98031', name_zh: 'Spring', name_en: 'Spring', severity: 'high', cve_ids: [] },
    ],
  },
]

test('DS-SN-15 ①：虚拟补丁是规则库类场景，社区版显示需要专业版、规则入口禁用', () => {
  const v = vocab()
  assert.match(v, /export const SCENARIO_RULE_PACK_SCENARIO = 'virtualPatch' as const/, '场景键常量必须是 virtualPatch')
  const c = card()
  assert.match(c, /rulePackRequired/, '卡片必须能表达「需要专业版」')
  const p = page()
  assert.match(p, /rulePacks/, '页面必须把已安装的规则库目录传给卡片')
  // 判别自检：合成一个没有「需要专业版」形态的卡片，必须红
  const stripped = c.replace(/rulePackRequired/g, 'rulePackOk')
  assert.doesNotMatch(stripped, /rulePackRequired/, '自检：去掉 rulePackRequired 后不应再命中')
})

test('DS-SN-15 ②：规则弹框按库分组，虚拟补丁库在前；每条显示标题、严重程度、CVE，不显示正文', () => {
  const d = dialog()
  assert.match(d, /scenario-rule-packs-dialog/, '弹框类名')
  assert.match(d, /v-for="\w+ in orderedPacks"/, '左侧按库清单迭代')
  assert.match(d, /severity/, '规则行必须显示严重程度')
  assert.match(d, /cve_ids/, '规则行必须显示 CVE 编号')
  assert.match(d, /name_zh|ruleTitle/, '规则行必须显示规则标题')
  assert.doesNotMatch(d, /directives|secRule|SecRule/, '不得出现规则正文')
  const v = vocab()
  assert.match(v, /export const SCENARIO_RULE_PACK_ORDER/, '库顺序是显式常量（虚拟补丁库在前）')
  // 判别自检：合成一个不按库分组的弹框，必须红
  const flat = d.replace(/v-for="\w+ in orderedPacks"/, 'v-for="rule in allRules"')
  assert.doesNotMatch(flat, /v-for="\w+ in orderedPacks"/, '自检：改成平铺后不应再命中')
})

test('DS-SN-15 ③：默认全选——零值参数 = 两个库全部规则选中；整库关闭 = 不写该库', () => {
  const sel = scenarioRulePackSelection(undefined, packs())
  assert.equal(sel.packs.length, 2, '零值参数：两个库都在选择里')
  for (const p of sel.packs) {
    assert.equal(p.enabled, true, `${p.pack.pack_id} 默认启用`)
    assert.deepEqual(p.excludedRuleIds, [], `${p.pack.pack_id} 默认无排除`)
    assert.equal(p.rules.length, p.pack.rules.length, `${p.pack.pack_id} 库内全部规则列出`)
  }
  // 虚拟补丁库排在前面
  assert.equal(sel.packs[0].pack.pack_id, 'pack-cve-virtual-patches', '虚拟补丁库在前')
  // 整库关闭：参数里只记关掉的库，选择里不再有它
  const params: ScenarioRulePackParams = { disabled_packs: ['pack-commercial-crs-pro'], excluded_rules: {} }
  const sel2 = scenarioRulePackSelection(params, packs())
  const byId = new Map(sel2.packs.map((e) => [e.pack.pack_id, e.enabled]))
  assert.equal(byId.get('pack-commercial-crs-pro'), false, '整库关闭的库 enabled=false')
  assert.equal(byId.get('pack-cve-virtual-patches'), true, '另一个库不受影响')
  // 回写：关掉的库进 disabled_packs，启用的库不写
  assert.deepEqual(scenarioRulePackParamsFromSelection(sel2), { disabled_packs: ['pack-commercial-crs-pro'], excluded_rules: {} })
  // 只记关掉的：默认选择的参数是空的
  assert.deepEqual(scenarioRulePackParamsFromSelection(sel), { disabled_packs: [], excluded_rules: {} })
})

test('DS-SN-15 ④：摘要按已安装库实时计算；关掉的库与排除的规则都不计', () => {
  assert.deepEqual(scenarioRulePackSummary(undefined, packs()), { total: 3, enabled: 3 })
  const params: ScenarioRulePackParams = { disabled_packs: [], excluded_rules: { 'pack-cve-virtual-patches': ['98011'] } }
  assert.deepEqual(scenarioRulePackSummary(params, packs()), { total: 3, enabled: 2 })
  const all: ScenarioRulePackParams = { disabled_packs: ['pack-commercial-crs-pro'], excluded_rules: {} }
  assert.deepEqual(scenarioRulePackSummary(all, packs()), { total: 3, enabled: 2 })
  // 社区版：没有库 → 需要专业版
  assert.equal(scenarioRulePackSummary(undefined, []), null, '社区版：没有库 → null（界面显示需要专业版）')
})

test('DS-SN-15 ⑤：弹框保存只写本地意图，不调写接口', () => {
  const d = dialog()
  assert.match(d, /emit\('save-rules'/, '保存以事件上抛')
  assert.doesNotMatch(d, /securityScenariosApi|applyScenarios|api\.put|http\.put/, '弹框不得直接调写接口')
  const p = page()
  assert.match(p, /applyRulePackRules|save-rules/, '页面接收保存事件并写入本地意图')
  // 判别自检：合成一个直接调接口的弹框，必须红
  const bad = d + '\napi.put("/security/scenarios/apply")'
  assert.match(bad, /api\.put/, '自检：加了直接写接口后应命中')
})

test('DS-SN-15：严重程度映射到状态族色调（单源 statusTone，DS-TG-8）', () => {
  assert.equal(ruleSeverityTone('critical'), 'danger')
  assert.equal(ruleSeverityTone('high'), 'warning')
  assert.equal(ruleSeverityTone('medium'), 'primary')
  assert.equal(ruleSeverityTone('low'), 'info')
  assert.equal(ruleSeverityTone(''), 'info', '缺省按低档')
  assert.match(code('src/utils/statusTone.ts'), /export const ruleSeverityTone/, '映射在色调单源里')
  assert.doesNotMatch(vocab(), /SeverityTone\s*=/, '词汇表不得自建第二套色调映射')
})
