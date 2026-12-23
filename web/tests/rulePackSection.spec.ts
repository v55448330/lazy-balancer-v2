// 策略向导的商业规则包分区（SecurityPolicies.vue WAF 步）与其换算纯函数：
//
// 1. 换算不变量（utils/rulePackSelection）：契约里「全选」与「全不选」同义（都归一成
//    空数组）；整组全选进 selected_groups、零散叶子进 selected_rules；排除项空值不出现；
//    归一后的 JSON 形态稳定（脏判逐字比对的前提）。
// 2. 接线：分区位于 CRS 之后、响应检查之前；沿用 CRS 规则组的级联交互（同一份级联
//    props、parent 折叠、可搜索、折叠标签）；未获专业版授权时只给提示；目录与授权来自
//    GET /license；策略保存成功后经独立端点整体替换，失败时对话框保持打开。
// 3. 跨栈：端点、列与渲染钩子都在后端存在。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, repoCode } from './_helpers.ts'
import type { RulePackInfo, RulePackSelection } from '../src/types/license.ts'
import {
  canonicalRulePackSelections,
  managedExclusionIssue,
  rulePackCascaderOptions,
  rulePackPathsFromSelection,
  rulePackSelectionFromPaths,
} from '../src/utils/rulePackSelection.ts'

const meta = (group: string, ruleId: string) => ({
  rule_id: ruleId, group_code: group, group_name_en: `Group ${group}`, group_name_zh: `${group} 组`,
  name_en: `Rule ${ruleId}`, name_zh: `规则 ${ruleId}`, summary_en: '', summary_zh: '', cve_ids: [],
  severity: 'high', phase: '2', default_action: 'deny', updated_at: '2026-12-14',
})

const pack: RulePackInfo = {
  pack_id: 'pack-a', slug: 'pack-a', name_en: 'Pack A', name_zh: '甲包', description_en: '', description_zh: '',
  tier: 'pro', version: '2026.12.14', updated_at: '2026-12-14', rule_count: 5,
  rules: [meta('A', '1001'), meta('A', '1002'), meta('B', '2001'), meta('B', '2002'), meta('B', '2003')],
}
const selection = (overrides: Partial<RulePackSelection>): RulePackSelection => ({ pack_id: 'pack-a', ...overrides })

test('全选与全不选在契约里同义：都归一成空数组', () => {
  const all = rulePackPathsFromSelection(pack, selection({}), true)
  assert.deepEqual(all, ['A/1001', 'A/1002', 'B/2001', 'B/2002', 'B/2003'], '空数组 = 包内全部 → 全部叶子')
  for (const paths of [all, []]) {
    const got = rulePackSelectionFromPaths(pack, paths, true, false, [])
    assert.deepEqual([got.selected_groups, got.selected_rules], [[], []], `路径数 ${paths.length} 应归一为包内全部`)
  }
})

test('整组全选进 selected_groups，零散叶子进 selected_rules（往返一致）', () => {
  const byGroup = rulePackPathsFromSelection(pack, selection({ selected_groups: ['A'] }), true)
  assert.deepEqual(byGroup, ['A/1001', 'A/1002'])
  const back = rulePackSelectionFromPaths(pack, byGroup, true, false, [])
  assert.deepEqual([back.selected_groups, back.selected_rules], [['A'], []])

  const scattered = rulePackPathsFromSelection(pack, selection({ selected_rules: ['2001', '2003'] }), true)
  assert.deepEqual(scattered, ['B/2001', 'B/2003'])
  const backScattered = rulePackSelectionFromPaths(pack, scattered, true, false, [])
  assert.deepEqual([backScattered.selected_groups, backScattered.selected_rules], [[], ['2001', '2003']])

  // 分组 ∪ 单条的并集：A 组整组 + B 组一条 → 回写后 A 整组、B 零散。
  const mixed = rulePackPathsFromSelection(pack, selection({ selected_groups: ['A'], selected_rules: ['2002'] }), true)
  const backMixed = rulePackSelectionFromPaths(pack, mixed, true, false, [])
  assert.deepEqual([backMixed.selected_groups, backMixed.selected_rules], [['A'], ['2002']])
})

test('排除项与仅检测随选择携带：空规则号的行丢弃，空路径/来源不出现', () => {
  const got = rulePackSelectionFromPaths(pack, ['A/1001'], true, true, [
    { rule_id: '', path_prefix: '/x' },
    { rule_id: '1002', path_prefix: '', client_ip: '' },
    { rule_id: '2001', path_prefix: '/api', client_ip: '10.0.0.0/8' },
  ])
  assert.equal(got.detection_only, true)
  assert.deepEqual(got.excluded_rules, [
    { rule_id: '1002' },
    { rule_id: '2001', path_prefix: '/api', client_ip: '10.0.0.0/8' },
  ])
})

test('托管排除保存前拒绝空作用域与第二个非法 IP，合法双地址通过', () => {
  const row = (overrides: Partial<Parameters<typeof managedExclusionIssue>[0]>): Parameters<typeof managedExclusionIssue>[0] => ({
    target: '1001', scope: 'all', ips: [], listRefs: [], path: '', ...overrides,
  })
  assert.equal(managedExclusionIssue(row({ scope: 'all' })), null)
  assert.equal(managedExclusionIssue(row({ scope: 'ip', ips: ['203.0.113.4', '2001:db8::/32'] })), null)
  assert.deepEqual(managedExclusionIssue(row({ scope: 'ip', ips: ['203.0.113.4', 'bad-ip'] })), { kind: 'invalidIp', entry: 'bad-ip' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'ip' })), { kind: 'ip' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'list' })), { kind: 'list' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'path' })), { kind: 'path' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'path_ip', path: '/api' })), { kind: 'ip' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'path_list', path: '/api' })), { kind: 'list' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'path_ip', ips: ['203.0.113.4'] })), { kind: 'path' })
  assert.deepEqual(managedExclusionIssue(row({ scope: 'path_list', listRefs: [7] })), { kind: 'path' })
})

test('归一后的 JSON 形态稳定：详情回带的缺省键补齐后逐字可比（脏判前提）', () => {
  const fromDetail = canonicalRulePackSelections([{ pack_id: 'pack-a' }])
  const roundTrip = canonicalRulePackSelections(JSON.parse(JSON.stringify(fromDetail)))
  assert.equal(JSON.stringify(fromDetail), JSON.stringify(roundTrip))
  assert.equal((fromDetail[0].selected_groups ?? []).length + (fromDetail[0].selected_rules ?? []).length + (fromDetail[0].excluded_rules ?? []).length, 0)
  assert.equal(fromDetail[0].detection_only, false)
  assert.deepEqual(canonicalRulePackSelections(undefined), [])
})

test('级联选项：一级分组按目录顺序、二级「规则号 — 名称」，按界面语言取名', () => {
  const zh = rulePackCascaderOptions(pack, true)
  assert.deepEqual(zh.map((node) => [node.value, node.label]), [['A', 'A 组'], ['B', 'B 组']])
  assert.deepEqual(zh[1]?.children?.map((node) => [node.value, node.label]), [['2001', '2001 — 规则 2001'], ['2002', '2002 — 规则 2002'], ['2003', '2003 — 规则 2003']])
  assert.equal(rulePackCascaderOptions(pack, false)[0].label, 'Group A')
})

const view = (): string => code('src/views/security/SecurityPolicies.vue')

test('接线：分区位于 CRS 之后、响应检查之前，沿用 CRS 规则组的级联交互', () => {
  const src = view()
  const crs = src.indexOf("t('app.security.policies.waf.crsGroupsLabel')")
  const section = src.indexOf("t('app.security.policies.waf.rulePacksLabel')")
  // 注释会被 code() 剥掉：用响应检查分区的首个字段标签作右界。
  const response = src.indexOf("t('app.security.policies.waf.checkResponseBody')")
  assert.ok(crs > 0 && section > crs && response > section, '规则包分区必须夹在 CRS 分区之后、响应检查分区之前')
  const block = src.slice(section, response)
  assert.ok(block.includes(':props="crsGroupCascaderProps"'), '与 CRS 规则组共用同一份级联 props（多选）')
  assert.ok(block.includes('show-checked-strategy="parent"'), '勾选分组折叠为单组标签（同 CRS）')
  assert.ok(block.includes('filterable'), '可搜索（同 CRS）')
  assert.ok(block.includes('collapse-tags'), '折叠标签（同 CRS）')
  assert.ok(block.includes(':disabled="crsFieldsOff || isReadOnly"'), '禁用条件与 CRS 字段同口径')
  assert.ok(block.includes('<el-form-item v-if="!rulePackLicensed"'), '未获授权时只给提示')
})

test('接线：目录与授权来自 GET /license（commercial_waf 特性位），非管理员静默', () => {
  const src = view()
  assert.ok(src.includes("request.get<APIResponse<LicenseOverview>>('/license', { silent: true })"))
  assert.ok(src.includes("rulePackLicensed.value = licenseFeatureEnabled(res.data, 'commercial_waf')"))
  assert.ok(!src.includes('rulePackCloudFeedLicensed'), 'Lazy 云端名单授权不再残留在商业 WAF 规则包授权接线中')
  assert.ok(src.includes("t('app.security.policies.waf.managedRulePackTip')"), '编辑面必须说明组/单规则、仅检测、逐规则排除与元数据边界')
})

test('接线：策略保存成功后经独立端点整体替换；失败时对话框保持打开（先于绑定同步与关闭）', () => {
  const src = view()
  assert.equal(src.match(/validateManagedExclusions\(\)/g)?.length, 2, '跨步与最终保存共用同一托管排除校验')
  const policySaved = src.indexOf('editingPolicyType.value = createPolicyType.value')
  const rulePackPut = src.indexOf('request.put(`/security/policies/${editingId.value}/rule-packs`, { rule_pack_refs: editorRulePackSelections() })')
  const bindings = src.indexOf('/bindings/bulk`', rulePackPut)
  const close = src.indexOf('dialogVisible.value = false\n', rulePackPut)
  assert.ok(policySaved > 0 && rulePackPut > policySaved && bindings > rulePackPut, '顺序必须是：策略落库 → 规则包替换 → 绑定同步')
  const guarded = src.slice(src.lastIndexOf('if (rulePackLicensed.value', rulePackPut), rulePackPut)
  assert.ok(guarded.includes('!== savedRulePackSelections'), '选择未变化不提交')
  const failureBranch = src.slice(rulePackPut, bindings)
  assert.ok(failureBranch.includes("toast.warning(t('app.security.policies.msg.rulePackSaveFailed'))") && failureBranch.includes('return'), '失败分支提示并返回（不走到关闭）')
  assert.ok(close > rulePackPut, '关闭对话框在规则包替换之后')
})

// 响应契约接线（后端单源：渲染拒绝=400 security.caddyValidationFailedNotSaved 选择未
// 落库；传输失败=退化提交 200 security.savedButCaddyApplyFailed DB 已落 Caddy 未应用）：
//   ① 400 分支只对该键静默（拦截器已按界面语言 toast 键文案）并 return——基线
//      （savedRulePackSelections）不得更新，表单保持未保存态；
//   ② 退化 200 更新基线（重开不再重发）并把退化信封透传到最终 showSaveResult——
//      最终提示取 security.savedButCaddyApplyFailed 词条，不被策略本体成功提示掩盖；
//   ③ 全流程不再读取 config_reloaded（成功响应已不再携带该键）。
// 判别自检：旧实现 catch 无条件 toast 固定措辞、退化 200 无差别更新基线且最终
// 提示取策略本体结果——以下断言对旧代码逐条判红。
test('接线：规则包保存响应契约——渲染拒绝保持未保存态，退化提交更新基线并透传退化提示', () => {
  const src = view()
  const rulePackPut = src.indexOf('request.put(`/security/policies/${editingId.value}/rule-packs`, { rule_pack_refs: editorRulePackSelections() })')
  const bindings = src.indexOf('/bindings/bulk`', rulePackPut)
  const branch = src.slice(src.lastIndexOf('let rulePackDegraded', rulePackPut), bindings)
  assert.match(branch, /rulePackRes\.messageKey === 'security.savedButCaddyApplyFailed'/, '退化 200 必须按 messageKey 识别')
  assert.ok(branch.indexOf('savedRulePackSelections = JSON.stringify(editorRulePackSelections())') > branch.indexOf('rulePackRes'), '退化/成功两态都更新基线（重开不重发）')
  assert.match(branch, /error\.messageKey === 'security.caddyValidationFailedNotSaved'/, '渲染拒绝键必须被显式判别')
  assert.ok(branch.indexOf("error.messageKey === 'security.caddyValidationFailedNotSaved'") < branch.indexOf("toast.warning(t('app.security.policies.msg.rulePackSaveFailed'))"), '渲染拒绝不得叠固定措辞（拦截器已按键 toast）')
  assert.ok(branch.includes('return') && branch.indexOf('return') > branch.indexOf('security.caddyValidationFailedNotSaved'), '渲染拒绝即中止（不更新基线、不走到绑定）')
  const tail = src.slice(src.indexOf('showSaveResult(', bindings))
  assert.match(tail, /rulePackDegraded \?\? \{ message: saveRes\?\.message/, '最终提示在退化时取规则包退化信封')
  assert.match(tail, /rulePackDegraded \? '' : t\('app\.security\.policies\.common\.saveSuccess'\)/, '退化时不得回落成功文案')
  assert.doesNotMatch(src, /config_reloaded/, '成功响应已不携带 config_reloaded，前端不得读取')
  // 词条成对在场（apiMessages 映射两侧由生成器与 en json 维护）。
  const zhApi = code('src/i18n/apiMessages.ts')
  const enApi = code('src/locales/apiMessages.en.json')
  for (const key of ['security.caddyValidationFailedNotSaved', 'security.savedButCaddyApplyFailed']) {
    assert.ok(zhApi.includes(`"${key}"`), `zh apiMessages 缺 ${key}`)
    assert.ok(enApi.includes(`"${key}"`), `en apiMessages 缺 ${key}`)
  }
})

test('接线：打开编辑从详情的 rule_pack_refs 初始化，复位表单时清空', () => {
  const src = view()
  assert.ok(src.includes('initRulePackEditor(d.rule_pack_refs ?? [])'), '编辑态由详情回带初始化')
  assert.match(src, /const resetForm = \(\) => \{\s*form\.value = defaultForm\(\)\s*initRulePackEditor\(\[\]\)/, '新建/复位清空选择')
  assert.match(src, /interface PolicyDetail extends ResponseHeadersPolicyData \{[^\n]*rule_pack_refs\?: RulePackSelection\[\]/, '详情契约在响应字段扩展之外继续携带 rule_pack_refs')
})

test('跨栈：端点、策略列与渲染钩子都在后端存在', () => {
  assert.ok(repoCode('internal/middleware/middleware.go').includes('admin.PUT("/security/policies/:id/rule-packs", h.UpdateSecurityPolicyRulePacks)'))
  assert.ok(repoCode('internal/db/db.go').includes('"security_policies.rule_pack_refs"'))
  const render = repoCode('internal/services/security.go')
  assert.ok(render.includes('policyRulePackIncludeLines(p.ID, p.Name, store)'), 'WAF 渲染经规则包渲染钩子')
  assert.ok(render.includes('for _, line := range rulePackLines'), '授权能力给出的指令行原样发射')
})
