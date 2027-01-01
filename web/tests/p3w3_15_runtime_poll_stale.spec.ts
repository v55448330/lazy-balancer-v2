// 场景卡片实时统计轮询：接口瞬时失败不得把上次成功的非零计数伪装成 0。
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'

const sfc = readFileSync(new URL('../src/views/security/SecurityScenarios.vue', import.meta.url), 'utf8')
const a = sfc.indexOf('const loadRuntimeCards = async')
const b = sfc.indexOf('// 应用生效后刷新卡片运行状态', a)
assert.ok(a >= 0 && b > a, 'must locate loadRuntimeCards block in SecurityScenarios.vue')
const runtimeBody = stripTypeScriptTypes(sfc.slice(a, b), { mode: 'strip' })

interface RuntimeRefs {
  queue: { value: { waiting: number; admitted: number; rejected: number } | null }
  autoban: { value: { active: number; today: number; items: unknown[] } | null }
  load: () => Promise<void>
  setFailing: (urls: Set<string>) => void
  setServerZero: (zero: boolean) => void
}

const makeHarness = (initialQueue: unknown = null, initialAuto: unknown = null): RuntimeRefs => {
  const queue = { value: initialQueue as RuntimeRefs['queue']['value'] }
  const autoban = { value: initialAuto as RuntimeRefs['autoban']['value'] }
  let failing = new Set<string>()
  let serverZero = false
  const requestMock = {
    get: async (url: string) => {
      if (failing.has(url)) throw new Error('simulated transient failure for ' + url)
      if (url === '/security/human/live') return { data: { queue: { waiting: serverZero ? 0 : 7, items: serverZero ? [] : [{ position: 1, client_ip: '10.0.0.1', rule_id: 'r1' }] } } }
      if (url === '/security/human/stats') return { data: { queue_admitted_total: 12, queue_rejected_total: 3 } }
      if (url === '/security/autoban/status') return { data: { list_entries: serverZero ? 0 : 42, banned_today: serverZero ? 0 : 5, escalated_count: 2, list_id: 99 } }
      if (url === '/security/ip-lists/99') return { data: { entries: [{ value: '1.2.3.4', remark: 'x' }] } }
      throw new Error('unexpected url ' + url)
    },
  }
  const build = new Function('stateOf', 'view', 'queueRuntime', 'autobanRuntime', 'request', 'runtimeLoading',
    runtimeBody + '\nreturn { loadRuntimeCards };')
  const rt = build((k: string) => ({ key: k, enabled: true }), { value: { sites: [{ caddy_id: 'r1', domain: 'a.example' }] } }, queue, autoban, requestMock, false)
  return {
    queue,
    autoban,
    load: rt.loadRuntimeCards,
    setFailing: (urls: Set<string>) => { failing = urls },
    setServerZero: (zero: boolean) => { serverZero = zero },
  }
}

test('正常对照：服务端真实返回 0 时轮询更新为 0，健康非零值正常展示', async () => {
  const h = makeHarness()
  await h.load()
  assert.equal(h.queue.value?.waiting, 7)
  assert.equal(h.autoban.value?.active, 42)
  assert.equal(h.autoban.value?.today, 5)
  h.setServerZero(true)
  await h.load()
  assert.equal(h.queue.value?.waiting, 0, '服务端真实返回 0 等待时必须如实更新为 0')
  assert.equal(h.autoban.value?.active, 0, '服务端真实返回 0 封禁时必须如实更新为 0')
  assert.equal(h.autoban.value?.today, 0)
})

test('目标：主接口瞬时 reject 时保留上次成功的排队与封禁计数，首次加载失败保持 null', async (t) => {
  await t.test('healthy snapshot survives subsequent main-endpoint failure', async () => {
    const h = makeHarness()
    await h.load()
    assert.equal(h.queue.value?.waiting, 7)
    assert.equal(h.autoban.value?.active, 42)
    h.setFailing(new Set(['/security/human/live', '/security/autoban/status']))
    await h.load()
    assert.equal(h.queue.value?.waiting, 7, '瞬时失败后不得把上次成功的等待人数 7 覆写成 0')
    assert.equal(h.autoban.value?.active, 42, '瞬时失败后不得把上次成功的生效封禁数 42 覆写成 0')
    assert.equal(h.autoban.value?.today, 5, '瞬时失败后不得把上次成功的今日封禁 5 覆写成 0')
  })
  await t.test('first-ever load failure keeps runtime null instead of fake zero object', async () => {
    const h = makeHarness()
    h.setFailing(new Set(['/security/human/live', '/security/autoban/status']))
    await h.load()
    assert.equal(h.queue.value, null, '首次加载即失败时 queueRuntime 应保持 null 走非实时兜底，而非全 0 对象')
    assert.equal(h.autoban.value, null, '首次加载即失败时 autobanRuntime 应保持 null')
  })
})
