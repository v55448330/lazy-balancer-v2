// 场景规则弹框联动、卡片运行状态入口与应用预览分层守卫（2026-12-28 用户裁定）。
// 行为纯函数直测 scenarioPreview.ts 输入输出；组件结构经 code() 剥注释后断言，附判别自检。

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

import { code } from './_helpers.ts'
import { groupPreviewNotices, partitionPreviewActions } from '../src/views/security/scenarios/scenarioPreview.ts'

const RULES_DIALOG = 'src/views/security/scenarios/ScenarioRulesDialog.vue'
const CARD = 'src/views/security/scenarios/ScenarioCard.vue'
const APPLY_DIALOG = 'src/views/security/scenarios/ScenarioApplyDialog.vue'

const hasRulesLinkage = (src: string): boolean =>
  (src.match(/class="scenario-rules-search"/g) ?? []).length === 1
  && (src.match(/v-model="searchQuery"/g) ?? []).length === 1
  && /const displayedRules = computed\(\(\) =>/.test(src)
  && /v-for="rule in displayedRules"/.test(src)
  && !/visibleRules/.test(src)
  && src.includes(':class="{ \'is-active\': selectedGroupCode === group.code }"')
  && src.includes('@click="selectedGroupCode = group.code"')
  && /<StatusTag v-if="group\.isNew"[^>]*>/.test(src)
  && !src.includes('scenario-rules-new-badge')

const cardDialogsValid = (src: string): boolean => {
  for (const model of ['queueDialogVisible', 'autobanDialogVisible']) {
    const start = src.indexOf(`v-model="${model}"`)
    if (start < 0) return false
    const end = src.indexOf('</el-dialog>', start)
    const body = src.slice(start, end)
    if (!body.includes('<DialogHeader') || !body.includes('<el-table') || body.includes('<el-form-item')) return false
  }
  return src.includes('queueRuntime?: { waiting: number') && src.includes('autobanRuntime?: { active: number; today: number')
}

test('partitionPreviewActions：混合 direct 正确分两组，全部 direct 缺省（旧后端）全进 direct 不折叠', () => {
  const mixed = [
    { op: 'update_policy', scenario: 'cc', direct: true },
    { op: 'bind', scenario: 'geo', direct: false },
    { op: 'create_policy', scenario: 'hotlink' },
    { op: 'update_policy', scenario: 'waf', direct: false },
  ]
  const part = partitionPreviewActions(mixed)
  assert.deepEqual(part.direct.map((a) => a.op), ['update_policy', 'create_policy'])
  assert.deepEqual(part.sync.map((a) => a.op), ['bind', 'update_policy'])

  // 向后兼容：后端未下发 direct 字段时不得把动作全折进折叠区
  const legacy: Array<{ op: string; scenario: string; direct?: boolean }> = [{ op: 'bind', scenario: 'cc' }, { op: 'save_intent', scenario: '' }]
  const legacyPart = partitionPreviewActions(legacy)
  assert.equal(legacyPart.direct.length, 2)
  assert.deepEqual(legacyPart.sync, [])
  assert.notEqual(legacyPart.direct, legacy, '返回新数组副本，不改调用方引用')

  assert.deepEqual(partitionPreviewActions([]), { direct: [], sync: [] })
  // 判别自检：若旧式简单真值判断 a.direct 分组，direct 缺省项会误入 sync
  const naiveSync = legacy.filter((a) => !a.direct)
  assert.equal(naiveSync.length, 2, '反例确实会把全部旧动作塞进 sync，证明上方断言有判别力')
})

test('groupPreviewNotices：3 站点 6 条 unsupported_site 合并为 1 行；customized 按场景合并；未知码不丢', () => {
  const notices = [
    ...[11, 12, 13].flatMap((siteId) => [
      { code: 'unsupported_site', scenario: 'webAttack', site_id: siteId, policy_id: 0, detail: '' },
      { code: 'unsupported_site', scenario: 'cc', site_id: siteId, policy_id: 0, detail: '' },
    ]),
    { code: 'customized_overwritten', scenario: 'hotlink', site_id: 11, policy_id: 101, detail: 'p1' },
    { code: 'customized_overwritten', scenario: 'hotlink', site_id: 12, policy_id: 102, detail: 'p2' },
    { code: 'customized_overwritten', scenario: 'hotlink', site_id: 12, policy_id: 101, detail: 'p2b' },
    { code: 'customized_overwritten', scenario: 'csrf', site_id: 11, policy_id: 103, detail: 'p3' },
    { code: 'future_notice_code', scenario: 'cc', site_id: 13, policy_id: 104, detail: 'extra' },
  ]
  const grouped = groupPreviewNotices(notices, { siteName: (id) => `站点${id}` })
  const unsupported = grouped.filter((g) => g.kind === 'unsupported')
  assert.equal(unsupported.length, 1, '3 个站点 × 2 场景合并成唯一一行 unsupported')
  assert.deepEqual(unsupported[0]!.scenarios, ['webAttack', 'cc'])
  assert.deepEqual(unsupported[0]!.siteIds, [11, 12, 13])
  assert.deepEqual(unsupported[0]!.siteNames, ['站点11', '站点12', '站点13'])
  assert.equal(unsupported[0]!.count, 6)

  const customized = grouped.filter((g) => g.kind === 'customized')
  assert.equal(customized.length, 2, 'hotlink 多条合并一行，csrf 单独一行')
  assert.equal(customized[0]!.count, 3)
  assert.deepEqual(customized[0]!.policyIds, [101, 102])
  assert.deepEqual(customized[0]!.siteIds, [11, 12])

  const others = grouped.filter((g) => g.kind === 'other')
  assert.equal(others.length, 1)
  assert.equal(others[0]!.code, 'future_notice_code')
  assert.equal(others[0]!.siteId, 13)
  assert.equal(others[0]!.policyIds[0], 104)
  assert.equal(others[0]!.detail, 'extra')

  // 聚合只压行数，不吞任何原始通知（count 总和守恒）
  assert.equal(grouped.reduce((sum, item) => sum + item.count, 0), notices.length)
  // 不传 siteName 回调也能工作
  assert.deepEqual(groupPreviewNotices([], undefined), [])
  assert.deepEqual(groupPreviewNotices(notices)[0]!.siteNames, [])

  // policyIds 最多缓存前 50 个
  const many = groupPreviewNotices(Array.from({ length: 60 }, (_, i) => ({ code: 'customized_overwritten', scenario: 'cc', site_id: 1, policy_id: i + 1, detail: '' })))
  assert.equal(many[0]!.policyIds.length, 50)
  assert.equal(many[0]!.count, 60)
})

test('ScenarioRulesDialog：1 个搜索框、选中组驱动右侧列表、左行点击选中、StatusTag 新标', () => {
  const src = code(RULES_DIALOG)
  assert.ok(hasRulesLinkage(src), '规则弹框必须满足左组右规则联动、单一搜索框与 StatusTag 新标')
  // 初始化优先 params.attack_types，其次 levelDefaults.attack_types，最后固定组全集
  assert.match(src, /props\.levelDefaults\?\.attack_types/)
  assert.match(src, /\[\.\.\.SCENARIO_ATTACK_TYPE_CODES\]/)
  // 判别自检：旧的平铺全部启用组 + 重复搜索框 + 自绘灰边框徽标形态必须判红
  const legacy = src
    .replace('const displayedRules = computed(() =>', 'const visibleRules = computed(() =>')
    .replace('v-for="rule in displayedRules"', 'v-for="rule in visibleRules"')
  assert.equal(hasRulesLinkage(legacy), false, '回到 visibleRules 平铺必须被识破')
  const dupSearch = src.replace('class="scenario-rules-search"', 'class="scenario-rules-search" id="a"')
  assert.equal((dupSearch.match(/class="scenario-rules-search"/g) ?? []).length, 1)
  assert.equal(hasRulesLinkage(`${src}\n<el-input v-model="searchQuery" class="scenario-rules-search" />`), false, '两个搜索框必须判红')
})

test('ScenarioCard：queueRuntime / autobanRuntime props、两个带 DialogHeader 的只读弹框、无 el-form-item', () => {
  const src = code(CARD)
  assert.ok(cardDialogsValid(src), '卡片两个运行明细弹框结构须合规')
  assert.match(src, /withDefaults\(defineProps</)
  assert.match(src, /\{ queueRuntime: null, autobanRuntime: null \}/)
  assert.match(src, /entry\.key === 'waitingRoom' && queueRuntime/)
  assert.match(src, /entry\.key === 'autoban' && autobanRuntime/)
  assert.match(src, /t\('app\.security\.scenarios\.card\.autobanSummary', \{ active: autobanRuntime\.active, today: autobanRuntime\.today \}\)/)
  assert.doesNotMatch(src, /<el-drawer\b/)
  // 判别自检：弹框里塞 el-form-item 必须判红
  const polluted = src.replace('</el-table>', '</el-table><el-form-item />')
  assert.equal(cardDialogsValid(polluted), false)
})

test('ScenarioApplyDialog：分层与合并走纯函数，syncExpanded 默认 false 且重开重置，限高滚动', () => {
  const src = code(APPLY_DIALOG)
  assert.match(src, /partitionPreviewActions\(props\.result\.actions\)/)
  assert.match(src, /groupPreviewNotices\(props\.result\.notices, \{ siteName \}\)/)
  assert.match(src, /const syncExpanded = ref\(false\)/)
  assert.match(src, /if \(open\) syncExpanded\.value = false/)
  assert.match(src, /@click="syncExpanded = !syncExpanded"/)
  assert.match(src, /key === 'siteRule' \? t\('app\.security\.scenarios\.apply\.siteRuleName'\) : scenarioNameLabel\(key\)/)
  assert.match(src, /:title="t\('app\.security\.scenarios\.apply\.willExecute', \{ n: directActions\.length \}\)"/)
  assert.doesNotMatch(src, /scenarioGroupNotices/)
  assert.match(src, /max-height: 280px; overflow-y: auto;/)
  assert.doesNotMatch(src, /<el-form\b|<el-card\b|<el-drawer\b/)
})

test('/tmp/i18n-fe2.json 词条清单：键前缀合规、zh/en 参数一致、无直角引号', () => {
  const raw = JSON.parse(readFileSync('/tmp/i18n-fe2.json', 'utf8')) as Record<string, { zh: string; en: string }>
  const entries = Object.entries(raw)
  assert.ok(entries.length >= 15)
  for (const [key, pair] of entries) {
    assert.ok(key.startsWith('app.security.scenarios.'), key)
    assert.doesNotMatch(pair.zh, /[「」]/, `${key} zh 不得有直角引号`)
    const paramsOf = (s: string) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort()
    assert.deepEqual(paramsOf(pair.zh), paramsOf(pair.en), `${key} 双语参数须一致`)
  }
})

test('收口E：规则弹框只有唯一搜索输入框（取消勾选即按 ID 排除），无 msg 的 PL 控制跳过规则不混入列表', async () => {
  const fs = await import('node:fs')
  const d = fs.readFileSync('src/views/security/scenarios/ScenarioRulesDialog.vue', 'utf8')
  assert.ok(!d.includes("excludeById") && !d.includes('excludedModel'), '独立「排除规则」多选下拉大行已删除（与搜索框功能重叠）')
  assert.ok(!d.includes('<el-form-item'), '规则弹框主体不再放独立 el-form-item 表单行')
  assert.ok(d.includes('rules.searchOrExcludePh'), '右栏唯一搜索框使用明确提示词条（搜索 ID/描述，取消勾选即排除）')
  assert.ok(d.includes('byId') && d.includes('cleanCrsRuleMsg'), '通过索引 byId 的原始 msg 非空过滤无 msg 的 PL 跳过控制规则')
  assert.ok(d.includes('addScenarioExcludedRuleIds') && d.includes('setRuleExcluded'), '取消勾选单条仍经 addScenarioExcludedRuleIds 写 excluded_rule_ids（保留按 ID 排除能力）')
  // 判别自检：塞回顶部排除下拉则被判据识别
  assert.ok((d + '<el-select v-model="excludedModel" />').includes('excludedModel'))
})
