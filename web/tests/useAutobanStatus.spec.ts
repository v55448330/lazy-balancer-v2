// 自动封禁状态单源（useAutobanStatus）行为验收：
// - 会话序守卫（以事件页 autobanStatusSeq 实现为基准）：两个重叠请求，先发的
//   旧响应后到必须被丢弃；绑定数补读期间被更新请求超越时同样丢弃；迟到的瞬时
//   失败不得把已成功的最新状态锁成错误态。
// - invalidate()（关闭/重置场景）：作废在途响应，迟到状态/失败不写入；loading
//   就地落位（被作废请求的 finally 不再复位）；作废后新请求照常写入。
// - 回归形状：单次取数写状态+绑定数（先绑定数后状态，不先闪「尚未关联」）；
//   失败置 error 且保留旧状态；连续两次请求只保留最后一次；200 无 data 不清旧
//   状态；非 binding 环节不补读策略绑定数。
// - 黄条文案三分流与「前往绑定规则」定位判据（词条键面由消费页注入）。
//
// api.ts 用 data: 模块替身记录/控制请求（logStorageStats 同法）；被测组合子
// 动态 import（钩子须先注册）。
//
// 运行：cd web && node --test tests/useAutobanStatus.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { watch } from 'vue'

import { deferred, flushMicrotasks, registerModuleHooks, waitForMicrotasks } from './_helpers.ts'
import type { AutobanIneffectiveKeys, AutobanStatus, AutobanStatusApi, AutobanTranslate } from '../src/composables/useAutobanStatus.ts'

interface GetRecord { url: string; config?: unknown }
type Harness = { __gets: GetRecord[]; __get: (url: string, config?: unknown) => Promise<unknown> }
const g = globalThis as unknown as Harness
g.__gets = []
g.__get = async () => ({ data: {} })

registerModuleHooks() // 仅装 @/ 别名解析（组合子 import '@/utils/autobanStatus'）
const { useAutobanStatus } = await import('../src/composables/useAutobanStatus.ts')

/** /status 响应行：真实字段全集缺省（enabled 且已生效），按用例覆盖。 */
const statusOf = (over: Partial<AutobanStatus> = {}): AutobanStatus => ({
  enabled: true, dry_run: false, threshold: 150, window_minutes: 10, duration: '1h',
  scope: 'blocked,logged', banned_today: 3, list_entries: 5, ban_effective: true,
  feed_degraded: false, feed_degraded_reason: '', tracked_ips: 2, is_master: true,
  suggestions: [],
  ...over,
})

/** 消费页注入的词条键面（键名即断言值，文案分流断言直接看键）。 */
const KEYS: AutobanIneffectiveKeys = {
  ineffective: 'K.ineffective',
  ineffectiveBinding: 'K.ineffectiveBinding',
  ineffectiveBound: 'K.ineffectiveBound',
}
const tFake: AutobanTranslate = (key, params) => (params ? `${key}?${JSON.stringify(params)}` : key)

const installGets = (): { requests: GetRecord[] } => {
  const requests: GetRecord[] = []
  g.__gets = requests
  return { requests }
}

/** 取数注入面替身：记录每次请求（与 STUB_API 同形的记录面），委托宿主
 * __get 控制响应/失败。 */
const apiOf = (): AutobanStatusApi => ({
  get: (url: string, config?: { silent?: boolean }) => {
    g.__gets?.push({ url, config })
    return g.__get(url, config) as Promise<never>
  },
})

/** 总览页形态（null 起步，模板到处 `?.` 且以下钻入口判空）。 */
const make = () =>
  useAutobanStatus<AutobanStatus | null>({ api: apiOf(), t: tFake, keys: KEYS, initialStatus: null })

test('单次取数：先补读绑定数再落状态，loading 收敛；非 binding 环节不补读', async () => {
  // Given：总览形态（null 起步）；/status 返回 binding 环节且给出 policy_id=7
  const { requests } = installGets()
  g.__get = async (url) => (url === '/security/autoban/status'
    ? { data: statusOf({ ban_missing: 'binding', policy_id: 7 }) }
    : { data: { bindings: ['a', 'b'] } })
  const c = make()
  // When：单次取数收敛
  const initial = c.status.value
  assert.ok(initial === null, '初值 null：首个成功响应前不把默认值当真实状态')
  assert.ok(c.loading.value, '初始 loading（事件页卡片 v-loading 语义）')
  await c.fetchAutobanStatus()
  // Then：仅 binding 环节且可定位时才补读策略绑定数；先绑定数后状态
  assert.deepEqual(requests.map((r) => r.url), ['/security/autoban/status', '/security/policies/7'])
  assert.deepEqual(requests[1].config, { silent: true })
  assert.equal(c.bindingCount.value, 2, '绑定数取策略详情 bindings 长度')
  const settled = c.status.value
  assert.equal(settled?.policy_id, 7, '状态已落位')
  assert.equal(c.loading.value, false)
  assert.equal(c.error.value, false)
})

test('先绑定数后状态的落位次序（不先闪「尚未关联」再换说法）', async () => {
  // Given：binding 环节 + 3 条绑定；观察两个 ref 的写入顺序
  installGets()
  g.__get = async (url) => (url === '/security/autoban/status'
    ? { data: statusOf({ ban_missing: 'binding', policy_id: 7 }) }
    : { data: { bindings: ['a', 'b', 'c'] } })
  const c = make()
  const order: string[] = []
  watch(c.bindingCount, () => order.push('count'))
  watch(c.status, () => order.push('status'))
  // When：取数收敛
  await c.fetchAutobanStatus()
  // Then：状态与文案同时就位——绑定数先落
  assert.deepEqual(order, ['count', 'status'], '必须先落绑定数再落状态')
})

test('非 binding 环节：不补读绑定数，bindingCount 保持 null', async () => {
  // Given：policy 环节（无 deny 策略引用名单）
  const { requests } = installGets()
  g.__get = async () => ({ data: statusOf({ ban_missing: 'policy' }) })
  const c = make()
  // When：取数收敛
  await c.fetchAutobanStatus()
  // Then：无策略详情请求；绑定数为 null（按原文案）
  assert.deepEqual(requests.map((r) => r.url), ['/security/autoban/status'])
  assert.equal(c.bindingCount.value, null)
})

test('乱序：先发的旧响应后到不得覆盖新状态（终态=后发的 B）', async () => {
  // Given：A、B 两个重叠请求，B 先返回
  installGets()
  const a = deferred(), b = deferred()
  let call = 0
  g.__get = async () => { call += 1; return call === 1 ? a.promise : b.promise }
  const c = make()
  // When：B 先落，A 后到
  const p1 = c.fetchAutobanStatus()
  const p2 = c.fetchAutobanStatus()
  b.resolve({ data: statusOf({ banned_today: 22 }) })
  a.resolve({ data: statusOf({ banned_today: 11 }) })
  await Promise.all([p1, p2])
  await flushMicrotasks()
  // Then：A 被丢弃，终态=B
  assert.equal(c.status.value?.banned_today, 22, '旧响应不得覆盖新状态')
  assert.equal(c.bindingCount.value, null, 'B 无 policy_id，绑定数保持 null')
  assert.equal(c.error.value, false)
  assert.equal(c.loading.value, false, 'loading 由最新请求收敛')
})

test('绑定数补读期间被更新请求超越：旧绑定数与旧状态都不得写入', async () => {
  // Given：A 的 /status 已回（binding 环节），绑定数补读在途；此时 B 发起
  installGets()
  const statusA = deferred(), bindA = deferred(), statusB = deferred()
  let call = 0
  g.__get = async () => {
    call += 1
    if (call === 1) return statusA.promise
    if (call === 2) return bindA.promise
    return statusB.promise
  }
  const c = make()
  const p1 = c.fetchAutobanStatus()
  statusA.resolve({ data: statusOf({ banned_today: 1, ban_missing: 'binding', policy_id: 5 }) })
  await waitForMicrotasks(() => (g.__gets ?? []).length >= 2, 'A 的绑定数补读发出')
  const p2 = c.fetchAutobanStatus()
  // When：A 的绑定数（3 条）迟到，B 的 /status 随后落位
  bindA.resolve({ data: { bindings: ['x', 'y', 'z'] } })
  statusB.resolve({ data: statusOf({ banned_today: 2 }) })
  await Promise.all([p1, p2])
  await flushMicrotasks()
  // Then：补读守卫生效——A 的绑定数与状态都不写回
  assert.equal(c.status.value?.banned_today, 2, '终态=B')
  assert.equal(c.bindingCount.value, null, 'A 的迟到绑定数不得写回')
})

test('迟到的瞬时失败不得把已成功的最新状态锁成错误态', async () => {
  // Given：A 在途，B 发起并成功落位
  installGets()
  const a = deferred(), b = deferred()
  let call = 0
  g.__get = async () => { call += 1; return call === 1 ? a.promise : b.promise }
  const c = make()
  const p1 = c.fetchAutobanStatus()
  const p2 = c.fetchAutobanStatus()
  // When：B 成功，A 随后失败
  b.resolve({ data: statusOf({ banned_today: 5 }) })
  a.reject(new Error('late boom'))
  await Promise.all([p1, p2])
  await flushMicrotasks()
  // Then：A 的失败被丢弃——错误位不得覆盖已成功的最新状态
  assert.equal(c.status.value?.banned_today, 5)
  assert.equal(c.error.value, false)
})

test('invalidate 作废在途响应：迟到状态不写入、loading 就地落位；新请求照常写入', async () => {
  // Given：取数在途（有值起步=事件页形态）
  installGets()
  const pending = deferred()
  g.__get = async () => pending.promise
  const c = useAutobanStatus<AutobanStatus>({ api: apiOf(), t: tFake, keys: KEYS, initialStatus: statusOf({ banned_today: 9 }) })
  const p = c.fetchAutobanStatus()
  assert.equal(c.loading.value, true)
  // When：作废在途响应（关闭/重置场景），随后旧响应到达
  c.invalidate()
  assert.equal(c.loading.value, false, 'invalidate 就地落 loading（被作废请求的 finally 不再复位）')
  pending.resolve({ data: statusOf({ banned_today: 99 }) })
  await p
  await flushMicrotasks()
  // Then：迟到状态被丢弃
  assert.equal(c.status.value?.banned_today, 9, '作废后迟到的响应不得写入')
  assert.equal(c.error.value, false)
  // And：作废后新请求重新对齐 seq，照常写入
  g.__get = async () => ({ data: statusOf({ banned_today: 42 }) })
  await c.fetchAutobanStatus()
  assert.equal(c.status.value?.banned_today, 42, 'invalidate 后新请求照常写入')
})

test('invalidate 后迟到的失败不得置 error', async () => {
  // Given：取数在途并被作废
  installGets()
  const pending = deferred()
  g.__get = async () => pending.promise
  const c = make()
  const p = c.fetchAutobanStatus()
  c.invalidate()
  // When：旧请求随后失败
  pending.reject(new Error('late boom'))
  await p
  await flushMicrotasks()
  // Then：失败被丢弃（null 起步不被误标为加载失败）
  assert.equal(c.error.value, false)
  assert.equal(c.status.value, null)
})

test('取数失败：error 置位、旧状态保留、loading 复位；下一次成功复位 error', async () => {
  // Given：先成功一轮落位旧状态
  installGets()
  g.__get = async (url) => (url === '/security/autoban/status'
    ? { data: statusOf({ banned_today: 7 }) }
    : { data: { bindings: ['a'] } })
  const c = make()
  await c.fetchAutobanStatus()
  assert.equal(c.status.value?.banned_today, 7)
  // When：随后一轮失败
  g.__get = async () => { throw new Error('boom') }
  await c.fetchAutobanStatus()
  // Then：显性错误态；旧状态不清；loading 复位
  assert.equal(c.error.value, true, '显性错误态：不得退化为「未启用」默认值')
  assert.equal(c.status.value?.banned_today, 7, '失败不清旧状态')
  assert.equal(c.loading.value, false)
  // And：恢复轮复位 error
  g.__get = async () => ({ data: statusOf({ banned_today: 8 }) })
  await c.fetchAutobanStatus()
  assert.equal(c.error.value, false, '成功后 error 复位')
  assert.equal(c.status.value?.banned_today, 8)
})

test('连续两次请求：终态只保留最后一次结果', async () => {
  // Given：同一端点先后两次成功
  installGets()
  let call = 0
  g.__get = async () => { call += 1; return { data: statusOf({ banned_today: call === 1 ? 1 : 2 }) } }
  const c = make()
  // When：串行两轮
  await c.fetchAutobanStatus()
  await c.fetchAutobanStatus()
  // Then：终态=最后一次
  assert.equal(c.status.value?.banned_today, 2)
})

test('200 无 data：不清旧状态、error 复位（空成功不冒充失败也不清空）', async () => {
  // Given：先成功落位
  installGets()
  g.__get = async () => ({ data: statusOf({ banned_today: 3 }) })
  const c = make()
  await c.fetchAutobanStatus()
  // When：200 但无 data
  g.__get = async () => ({})
  await c.fetchAutobanStatus()
  // Then：旧状态保留；error 复位
  assert.equal(c.status.value?.banned_today, 3, '空数据成功响应保留旧状态')
  assert.equal(c.error.value, false)
})

test('事件页形态（有值对象起步）：status 恒为对象，模板直读不判空', async () => {
  // Given：事件页形态初值
  installGets()
  g.__get = async () => ({ data: statusOf({ banned_today: 4 }) })
  const c = useAutobanStatus<AutobanStatus>({ api: apiOf(), t: tFake, keys: KEYS, initialStatus: statusOf({ enabled: false, dry_run: true, suggestions: [] }) })
  // Then：初值是对象（enabled/dry_run 直读）
  assert.equal(c.status.value.enabled, false, '默认初值：未启用')
  assert.equal(c.status.value.dry_run, true)
  // When：取数收敛
  await c.fetchAutobanStatus()
  // Then：状态被覆盖为响应值
  assert.equal(c.status.value.banned_today, 4)
})

test('黄条文案三分流：零绑定=尚未关联 / 已关联不转发=携 {n} 独立词条 / 其它环节=原文案', () => {
  // Given：binding 环节且未生效（黄条可见前提）
  installGets()
  const c = make()
  c.status.value = statusOf({ enabled: true, ban_effective: false, ban_missing: 'binding', policy_id: 7 })
  // When/Then：绑定数三种事实对应三种说法
  c.bindingCount.value = 0
  assert.equal(c.ineffectiveText.value, 'K.ineffectiveBinding', '零绑定 → 尚未关联转发规则')
  c.bindingCount.value = 3
  assert.equal(c.ineffectiveText.value, `K.ineffectiveBound?${JSON.stringify({ n: 3 })}`, '已关联但不转发 → 独立词条且携 {n}')
  c.bindingCount.value = null
  assert.equal(c.ineffectiveText.value, 'K.ineffectiveBinding', '绑定数读取失败 → 维持原文案')
  // And：非 binding 环节 → 原文案
  const other = make()
  other.status.value = statusOf({ enabled: true, ban_effective: false, ban_missing: 'policy' })
  other.bindingCount.value = 2
  assert.equal(other.ineffectiveText.value, 'K.ineffective', '其它环节不适用绑定数说法')
})

test('黄条显隐与「前往绑定规则」定位判据：enabled ∧ ban_effective===false；仅 binding+正整数 id 给入口', () => {
  // Given：enabled 且 ban_effective===false
  installGets()
  const c = make()
  c.status.value = statusOf({ enabled: true, ban_effective: false })
  assert.equal(c.ineffective.value, true)
  assert.equal(c.bindingPolicyId.value, null, '未给出 policy_id 不给入口')
  // And：binding 环节 + 正整数 id → 可定位
  const bound = make()
  bound.status.value = statusOf({ enabled: true, ban_effective: false, ban_missing: 'binding', policy_id: 7 })
  assert.equal(bound.bindingPolicyId.value, 7)
  // And：已生效/未启用不出黄条
  const effective = make()
  effective.status.value = statusOf({ enabled: true, ban_effective: true })
  assert.equal(effective.ineffective.value, false)
  const disabled = make()
  disabled.status.value = statusOf({ enabled: false, ban_effective: false })
  assert.equal(disabled.ineffective.value, false)
  // And：null 起步（总览首帧）不炸、不出黄条
  const fresh = make()
  assert.equal(fresh.ineffective.value, false)
  assert.equal(fresh.bindingPolicyId.value, null)
  assert.equal(fresh.ineffectiveText.value, 'K.ineffective', 'null 状态按原文案取值（黄条不可见）')
})
