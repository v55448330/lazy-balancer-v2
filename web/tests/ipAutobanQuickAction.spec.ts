import { test } from 'node:test'
import assert from 'node:assert/strict'

import { autobanEntryExpired, autobanEntryRemaining } from '../src/utils/autobanEntry.ts'
import { buildIpQuickModel, type IpQuickList, type IpQuickPolicy } from '../src/utils/ipQuickLists.ts'

const wallClock = (msFromNow: number): string =>
  new Date(Date.now() + msFromNow).toISOString().slice(0, 19).replace('T', ' ')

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
const list = (patch: Partial<IpQuickList>): IpQuickList => ({
  id: 10,
  name: '名单',
  entry_count: 1,
  ref_policies: [],
  ...patch,
})

test('自动封禁到期与剩余时间使用真实到期语义', () => {
  assert.equal(autobanEntryExpired(wallClock(3 * 3600_000)), false)
  assert.equal(autobanEntryExpired(wallClock(-60_000)), true)
  assert.equal(autobanEntryExpired(''), false)
  assert.equal(autobanEntryExpired('not-a-timestamp'), false)
  assert.match(autobanEntryRemaining(wallClock(3 * 3600_000 + 60_000)), /^\d+ 小时 \d+ 分$/)
  assert.equal(autobanEntryRemaining(wallClock(-5 * 60_000)), '0 分钟')
})

test('同一 IP 的黑名单、信任名单成员关系相互独立，allow 白名单侧不再建模', () => {
  const policies = [
    policy({ id: 1, name: '黑名单策略', ip_acl_mode: 'deny', ip_acl_list_refs: '[10]' }),
    policy({ id: 2, name: '白名单策略', ip_acl_mode: 'allow', ip_acl_list_refs: '[11]' }),
    policy({ id: 3, name: '信任策略', policy_type: 'stage0', ip_whitelist_refs: '[12]' }),
  ]
  const lists = [
    list({ id: 10, name: '黑名单 A', category: '黑名单' }),
    list({ id: 11, name: '白名单 A', category: '其他' }),
    list({ id: 12, name: '信任 A', category: '内网' }),
  ]
  const model = buildIpQuickModel('203.0.113.7', policies, lists, {
    10: ['203.0.113.7'], 11: ['203.0.113.7'], 12: ['203.0.113.7'],
  })
  assert.equal(model.deny.sources[0].name, '黑名单 A')
  assert.equal(model.trust.sources[0].name, '信任 A')
  assert.equal(model.deny.targets.length, 0)
  assert.equal(model.trust.targets.length, 0)
  assert.ok(!('allow' in model), '白名单分区已取消，模型不再返回 allow 键')
})

test('名单成员事实不依赖策略开关或规则上下文', () => {
  const model = buildIpQuickModel('::1', [policy({ ip_acl_list: '["::1"]' })], [], {})
  assert.equal(model.deny.sources.length, 1)
  assert.equal(model.deny.sources[0].kind, 'inline')
  assert.equal(model.deny.sources[0].exact, true)
})

test('CIDR 命中只产生编辑源，不产生精确移除或重复添加目标', () => {
  const policies = [policy({ ip_acl_list_refs: '[10]' })]
  const model = buildIpQuickModel('10.1.2.3', policies, [list({ id: 10 })], { 10: ['10.0.0.0/8'] })
  assert.equal(model.deny.sources[0].exact, false)
  assert.equal(model.deny.sources[0].matchedEntry, '10.0.0.0/8')
  assert.equal(model.deny.targets.length, 0)
})

test('同一共享名单被多个策略引用时来源与目标均按名单去重', () => {
  const policies = [
    policy({ id: 1, name: '策略 A', ip_acl_list_refs: '[10]' }),
    policy({ id: 2, name: '策略 B', ip_acl_list_refs: '[10]' }),
  ]
  const lists = [list({ id: 10, ref_policies: [{ id: 1, name: '策略 A' }, { id: 2, name: '策略 B' }] })]
  const missing = buildIpQuickModel('203.0.113.7', policies, lists, { 10: [] })
  assert.equal(missing.deny.targets.length, 1)
  assert.equal(missing.deny.targets[0].policies.length, 2)
  const hit = buildIpQuickModel('203.0.113.7', policies, lists, { 10: ['203.0.113.7'] })
  assert.equal(hit.deny.sources.length, 1)
  assert.equal(hit.deny.sources[0].policies.length, 2)
})

test('系统只读名单不成为快捷写入目标；无引用名单时也不再新建名单伪目标', () => {
  const policies = [
    policy({ id: 1, ip_acl_list_refs: '[10]' }),
    policy({ id: 2, name: '空策略', ip_acl_list_refs: '[]' }),
  ]
  const model = buildIpQuickModel('203.0.113.7', policies, [list({ id: 10, system: true })], {})
  assert.deepEqual(model.deny.targets, [])
  assert.deepEqual(model.deny.sources, [])
})

test('多个候选目标全部保留，由组件要求用户显式选择', () => {
  const policies = [policy({ ip_acl_list_refs: '[10,11]' })]
  const model = buildIpQuickModel('203.0.113.7', policies, [list({ id: 10, name: 'A' }), list({ id: 11, name: 'B' })], { 10: [], 11: [] })
  assert.deepEqual(model.deny.targets.map((target) => target.name), ['A', 'B'])
})

// 混合策略（兼容旧版的存量组）与「摘要缺 policy_type」是既有库里的真实形态：
// 两侧判定一旦丢掉 mixed/缺省分支，这些策略在弹框里既不显示已存在来源、也不给
// 任何可点目标——用户会以为该 IP 不在任何 ACL 里。
test('混合策略：ACL 两侧与信任侧都参与来源与目标', () => {
  const policies = [policy({
    name: '混合策略',
    policy_type: 'mixed',
    ip_acl_mode: 'deny',
    ip_acl_list: '["203.0.113.7"]',
    ip_acl_list_refs: '[10]',
    ip_whitelist: '[]',
    ip_whitelist_refs: '[12]',
  })]
  const lists = [
    list({ id: 10, name: '黑名单 A', category: '黑名单' }),
    list({ id: 12, name: '信任 A', category: '内网', entry_count: 3 }),
  ]
  const model = buildIpQuickModel('203.0.113.7', policies, lists, { 10: [], 12: [] })
  assert.deepEqual(model.deny.sources.map((source) => source.kind), ['inline'], '混合策略的 ACL 内联精确条目必须显示为来源')
  assert.deepEqual(model.deny.targets.map((target) => target.name), ['黑名单 A'], '未命中的引用名单必须是可加入目标')
  assert.deepEqual(model.trust.targets.map((target) => target.name), ['信任 A'], '混合策略的信任侧同理由信任名单承接')
})

test('策略类型缺省（精简载荷）：按混合口径同时支持 ACL 与信任侧', () => {
  const policies = [
    policy({ id: 7, name: '缺省类型（ACL）', policy_type: undefined, ip_acl_mode: 'deny', ip_acl_list_refs: '[10]' }),
    policy({ id: 8, name: '缺省类型（信任）', policy_type: undefined, ip_whitelist_refs: '[12]' }),
  ]
  const model = buildIpQuickModel('203.0.113.7', policies, [list({ id: 10, name: '黑名单 A' }), list({ id: 12, name: '信任 A' })], { 10: [], 12: [] })
  // 两侧都要出现「加入既有名单」入口（只剩「新建名单」出口说明该侧被判为不支持）
  assert.ok(
    model.deny.targets.some((target) => target.kind === 'list' && target.name === '黑名单 A'),
    '缺省类型不得把 ACL 侧判为「不支持」',
  )
  assert.ok(
    model.trust.targets.some((target) => target.kind === 'list' && target.name === '信任 A'),
    '缺省类型不得把信任侧判为「不支持」',
  )
})

test('目标排序：全部为已存在名单目标（kind 恒 list），按名称排序', () => {
  const policies = [policy({ id: 2, name: '乙', ip_acl_list_refs: '[]' })]
  const model = buildIpQuickModel('203.0.113.7', policies, [
    list({ id: 11, name: 'B 名单', category: '黑名单' }),
    list({ id: 10, name: 'A 名单', category: '黑名单' }),
  ], { 10: [], 11: [] })
  assert.deepEqual(model.deny.targets.map((target) => target.kind), ['list', 'list'])
  assert.deepEqual(model.deny.targets.map((target) => target.name), ['A 名单', 'B 名单'])
})

// 剩余时长三档文案的值钉：固定 now 注入（Date.now 覆写），墙钟串由同一
// 固定 now 派生——形状断言（/^\d+ 小时/）拦不住档位错选/进位错误。
// 词条值经 i18n 主实例解析（zh 默认回落），期望串与 zh 母本逐字对表。
test('剩余时长值钉：固定 now 下三档文案与分钟/24小时边界', () => {
  const fixedNow = Date.UTC(2026, 10, 16, 12, 0, 0)
  const realNow = Date.now
  Date.now = () => fixedNow
  try {
    const at = (msFromNow: number): string =>
      new Date(fixedNow + msFromNow).toISOString().slice(0, 19).replace('T', ' ')
    const MIN = 60_000
    const HOUR = 3_600_000
    const DAY = 86_400_000
    // 三档主值
    assert.equal(autobanEntryRemaining(at(3 * HOUR + 1 * MIN)), '3 小时 1 分')
    assert.equal(autobanEntryRemaining(at(2 * DAY + 5 * HOUR)), '2 天 5 时')
    assert.equal(autobanEntryRemaining(at(45 * MIN)), '45 分钟')
    // 分钟档边界：59 分仍分钟档；60 分进位小时档（分钟归零）
    assert.equal(autobanEntryRemaining(at(59 * MIN)), '59 分钟')
    assert.equal(autobanEntryRemaining(at(60 * MIN)), '1 小时 0 分')
    // 天档边界：23h59m 仍小时档；24h 进位天档（小时归零）
    assert.equal(autobanEntryRemaining(at(23 * HOUR + 59 * MIN)), '23 小时 59 分')
    assert.equal(autobanEntryRemaining(at(24 * HOUR)), '1 天 0 时')
    // 空/脏串不可解析 → 破折号；已到期 → 0 分钟（负值钳零）
    assert.equal(autobanEntryRemaining(''), '—')
    assert.equal(autobanEntryRemaining('not-a-timestamp'), '—')
    assert.equal(autobanEntryRemaining(at(-5 * MIN)), '0 分钟')
  } finally {
    Date.now = realNow
  }
})
