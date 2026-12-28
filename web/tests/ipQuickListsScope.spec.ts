// IP 快捷弹框候选名单范围与标签契约（2026-12-28 用户裁定）：
//   1) 只向已存在的地址列表加入 IP，不再产生「新建名单」伪目标；
//   2) 去掉白名单（allow）分区，只保留黑名单 / 信任名单 + 独立自动封禁区；
//   3) 黑名单含威胁情报/名单联动场景名单，信任名单含信任地址场景名单，
//      即使策略 refs 未引用它们也在候选中；只读系统情报名单与自动封禁名单不进候选；
//   4) 候选与已加入来源均带「场景」标签（scenario_key 非空）与分类标签。

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { buildIpQuickModel, type IpQuickList, type IpQuickPolicy } from '../src/utils/ipQuickLists.ts'
import { code } from './_helpers.ts'

const policy = (patch: Partial<IpQuickPolicy>): IpQuickPolicy => ({
  id: 1,
  name: '策略',
  policy_type: 'stage1',
  ip_acl_mode: 'deny',
  ip_acl_list: '[]',
  ip_acl_list_refs: '[]',
  ip_whitelist: '[]',
  ip_whitelist_refs: '[]',
  ...patch,
})

const list = (patch: Partial<IpQuickList> & Pick<IpQuickList, 'id' | 'name'>): IpQuickList => ({
  entry_count: 0,
  ...patch,
})

test('空策略 refs 下：黑名单候选仍含手动黑名单与威胁情报场景名单，不含只读系统名单/自动封禁名单/新建伪目标', () => {
  const lists = [
    list({ id: 1, name: '手动黑名单地址列表', category: '黑名单', scenario_key: 'listLinkage' }),
    list({ id: 2, name: '威胁情报额外地址列表', category: '黑名单', scenario_key: 'threatIntel' }),
    list({ id: 3, name: '自定义拒绝名单', category: '黑名单' }),
    list({ id: 4, name: 'USTC 威胁情报', category: '黑名单', system: true }),
    list({ id: 5, name: '自动封禁名单', category: '自动封禁', system: true, preset_autoban: true }),
  ]
  // 策略存在但未引用任何名单：旧实现会生成 kind='policy' 的「· 新建名单」伪目标。
  const model = buildIpQuickModel('203.0.113.7', [policy({ id: 9, name: '未关联策略' })], lists, {})
  assert.deepEqual(
    model.deny.targets.map((target) => target.name).sort(),
    ['威胁情报额外地址列表', '手动黑名单地址列表', '自定义拒绝名单'].sort(),
  )
  assert.ok(model.deny.targets.every((target) => target.kind === 'list' && typeof target.listId === 'number'))
  const extra = model.deny.targets.find((target) => target.listId === 2)!
  assert.equal(extra.scenarioKey, 'threatIntel')
  assert.equal(extra.category, '黑名单')
  assert.equal(extra.key, 'list:2')
})

test('黑名单候选排除仅被 allow 引用的非黑名单名单与内网类名单；信任名单候选含 trustSources 与信任类分类', () => {
  const policies = [
    policy({ id: 1, name: '白名单模式策略', ip_acl_mode: 'allow', ip_acl_list_refs: '[7]' }),
    policy({ id: 2, name: '拒绝策略', ip_acl_mode: 'deny', ip_acl_list_refs: '[8]' }),
  ]
  const lists = [
    list({ id: 7, name: '仅白名单引用的名单', category: '其他' }),
    list({ id: 8, name: '内网名单被拒绝策略引用', category: '内网' }),
    list({ id: 20, name: '信任名单地址列表', category: '内网', scenario_key: 'trustSources' }),
    list({ id: 21, name: '办公网段', category: '内网' }),
    list({ id: 22, name: '可信伙伴', category: '可信地址' }),
    list({ id: 23, name: '手动黑名单地址列表', category: '黑名单' }),
    list({ id: 25, name: '信任策略自定义引用', category: '其他' }),
    list({ id: 26, name: '纯只读系统引用名单', category: '其他', system: true }),
  ]
  // 25 由 trust 侧策略引用，26 只读即使被信任策略引用也不作为可写候选
  policies.push(policy({ id: 3, name: '信任策略', policy_type: 'stage0', ip_whitelist_refs: '[25,26]' }))
  const model = buildIpQuickModel('198.51.100.9', policies, lists, {})
  const denyIds = model.deny.targets.map((target) => target.listId)
  assert.ok(!denyIds.includes(7), '仅被 allow 引用且非黑名单分类的名单不得进黑名单候选')
  assert.ok(!denyIds.includes(8), '内网分类名单不得进黑名单候选')
  assert.ok(!denyIds.includes(20), '信任场景名单不得进黑名单候选')
  assert.ok(denyIds.includes(23), '手动黑名单必须进黑名单候选')

  const trustIds = model.trust.targets.map((target) => target.listId)
  assert.deepEqual(trustIds.sort((a, b) => a - b), [8, 20, 21, 22, 25, 26].filter((id) => id !== 26))
  // policies 为空时 trustSources 与信任分类名单仍在候选
  const emptyModel = buildIpQuickModel('198.51.100.9', [], lists, {})
  const emptyTrustIds = emptyModel.trust.targets.map((target) => target.listId)
  assert.ok(emptyTrustIds.includes(20) && emptyTrustIds.includes(21) && emptyTrustIds.includes(22))
  assert.ok(!emptyTrustIds.includes(23) && !emptyTrustIds.includes(7))
})

test('特殊用途场景名单（trustedProxy 受信代理网段 / adminProtect 后台允许地址）在空策略与被引用时均不进两侧 targets', () => {
  const lists = [
    list({ id: 90, name: '受信代理地址列表', category: '内网', scenario_key: 'trustedProxy' }),
    list({ id: 91, name: '管理后台允许地址', category: '', scenario_key: 'adminProtect' }),
    list({ id: 92, name: '信任名单地址列表', category: '内网', scenario_key: 'trustSources' }),
  ]
  const referencedPolicies = [
    policy({ id: 1, name: '拒绝策略', ip_acl_mode: 'deny', ip_acl_list_refs: '[90,91,92]' }),
    policy({ id: 2, name: '信任策略', policy_type: 'stage0', ip_whitelist_refs: '[90,91,92]' }),
  ]
  for (const policies of [[], referencedPolicies]) {
    const model = buildIpQuickModel('203.0.113.7', policies, lists, { 90: [], 91: [], 92: [] })
    const denyIds = model.deny.targets.map((target) => target.listId)
    const trustIds = model.trust.targets.map((target) => target.listId)
    assert.ok(!denyIds.includes(90) && !trustIds.includes(90), 'trustedProxy 名单不得进任一侧 targets')
    assert.ok(!denyIds.includes(91) && !trustIds.includes(91), 'adminProtect 名单不得进任一侧 targets')
    assert.ok(trustIds.includes(92), 'trustSources 信任名单仍须在 trust.targets 中')
    assert.ok(!denyIds.includes(92), '内网分类的信任名单不进 deny.targets')
  }
})

test('已命中候选名单归入对应侧 sources 并带 category/scenarioKey，不重复放进 targets', () => {
  const lists = [
    list({ id: 1, name: '手动黑名单地址列表', category: '黑名单', scenario_key: 'listLinkage', entry_count: 2 }),
    list({ id: 20, name: '信任名单地址列表', category: '内网', scenario_key: 'trustSources' }),
  ]
  const ip = '203.0.113.7'
  const hitDeny = buildIpQuickModel(ip, [], lists, { 1: ['203.0.113.0/24', ip] })
  assert.deepEqual(hitDeny.deny.targets, [], '未命中其它名单时 targets 应为空')
  const denySource = hitDeny.deny.sources.find((source) => source.listId === 1)!
  assert.equal(denySource.kind, 'list')
  assert.equal(denySource.category, '黑名单')
  assert.equal(denySource.scenarioKey, 'listLinkage')
  assert.equal(denySource.exact, true, '首条 CIDR 先命中时 exact 仍需正确识别精确条目')

  const hitCidrOnly = buildIpQuickModel(ip, [], lists, { 1: ['203.0.113.0/24'] })
  assert.equal(hitCidrOnly.deny.sources[0].exact, false)
  assert.equal(hitCidrOnly.deny.sources[0].matchedEntry, '203.0.113.0/24')

  const hitTrust = buildIpQuickModel(ip, [], lists, { 20: [ip] })
  assert.ok(hitTrust.trust.targets.every((target) => target.listId !== 20))
  assert.equal(hitTrust.trust.sources[0].scenarioKey, 'trustSources')
  assert.equal(hitTrust.trust.sources[0].category, '内网')
  assert.equal(hitDeny.trust.sources.length, 0)
})

test('策略内联条目仍作为 inline 来源展示，来源与目标互斥', () => {
  const model = buildIpQuickModel('::1', [policy({ ip_acl_list: '["::1"]' })], [], {})
  assert.equal(model.deny.sources.length, 1)
  assert.equal(model.deny.sources[0].kind, 'inline')
  assert.deepEqual(model.deny.targets, [])
  assert.deepEqual(Object.keys(model).sort(), ['deny', 'trust'])
})

// 结构契约判据（自检 + 源码共用）：无 allow 分区、无新建名单/策略伪目标分支、保留自动封禁段。
const contractViolations = (src: string): string[] => {
  const out: string[] = []
  if (/side:\s*'allow'/.test(src)) out.push('sections 仍含 allow 白名单分区')
  if (/target\.kind\s*===\s*'policy'|ensureListAndJoin|newListTarget|targetPolicy/.test(src)) out.push('仍含新建名单/策略伪目标分支')
  if (/is-allow/.test(src)) out.push('残留 is-allow 样式或类名')
  if (!/joinSpecificList\(/.test(src)) out.push('未走 joinSpecificList 加入既有名单')
  if (!/class="ipm-section is-autoban"/.test(src) || !/unbanAutoban/.test(src)) out.push('独立自动封禁段被破坏')
  if (!/common\.app\.views\.secRules\.ipTab\.scenarioTag/.test(src)) out.push('未渲染「场景」标签')
  if (!/ipListCategoryLabel\(target\.category\)/.test(src) || !/ipListCategoryLabel\(source\.category\)/.test(src)) {
    out.push('候选或来源行缺分类标签')
  }
  for (const m of src.matchAll(/<StatusTag([^>]*)>/g)) {
    if (/\bsize=/.test(m[1])) out.push('StatusTag 不得传 size')
  }
  return out
}

test('组件源码契约：去白名单分区、去新建名单分支、候选与来源带双标签、自动封禁段保留（含变异自检）', () => {
  const vue = code('src/views/security/IPLocationAction.vue')
  assert.deepEqual(contractViolations(vue), [])
  const legacySnippet = [
    '<section v-if="x" :class="\'is-allow\'"><div class="ipm-section is-autoban" /></section>',
    'const sections = [{ side: \'allow\' }]',
    'if (target.kind === \'policy\') ensureListAndJoin()',
    "t('targetPolicy'); t('newListTarget'); joinSpecificList()",
    'unbanAutoban()',
    '<StatusTag size="small" />',
  ].join('\n')
  assert.ok(contractViolations(legacySnippet).length >= 4, '判别自检：旧形态必须被多条判据同时判红')
})
