// 「检查更新」的数据源优先级（签名版本清单）：
//
// 1. 后端 release-check 任务用配置的签名公钥验过的版本清单经 GET /system/info 的
//    update 字段下发——它是**可采信的结论**：已检查且验签通过时以它为准（有更新 →
//    按通道落定条目；无更新 → 条目全空），不再拉官网目录（官网目录未签名，不能与
//    验签结论并存的两种口径各说各话）。
// 2. 后端没有可采信结论（尚未检查、未配置签名公钥、检查失败、验签未通过）时回退
//    既有官网版本目录——社区部署未配置公钥时更新提示行为不变。
// 3. 发布说明按界面语言取：zh → release_notes_zh，en → release_notes_en；所用语言
//    为空时回退另一语言；按换行拆条。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { registerModuleHooks } from './_helpers.ts'
import { STUB_API } from './_stubs.ts'

registerModuleHooks({ '@/utils/api': STUB_API })

/** /system/info 的可变替身：用例决定返回体或抛错，并记录调用次数。 */
let systemInfoResponse: unknown = undefined
let systemInfoCalls = 0
;(globalThis as Record<string, unknown>).__gets = []
;(globalThis as Record<string, unknown>).__get = (url: string) => {
  if (url === '/system/info') {
    systemInfoCalls++
    if (systemInfoResponse instanceof Error) return Promise.reject(systemInfoResponse)
    return Promise.resolve({ data: systemInfoResponse })
  }
  return Promise.resolve({ data: {} })
}

const { verdictFromVerifiedRelease } = await import('../src/utils/versionCheck.ts')
type Entry = { version: string; channel: string; notes?: string[] }
type Verdict = { kind: 'authoritative'; update: Entry | null } | { kind: 'fallback' }
const verdict = (info: unknown, locale: string): Verdict => verdictFromVerifiedRelease(info as never, locale)
/** 取可采信结论的条目（非 authoritative 直接判红）。 */
const entryOf = (got: Verdict): Entry | null => {
  assert.equal(got.kind, 'authoritative', '应为可采信结论')
  return got.kind === 'authoritative' ? got.update : null
}
const { useUpdateCheck } = await import('../src/composables/useUpdateCheck.ts')
const { appVersion } = await import('../src/utils/branding.ts')

const verified = (overrides: Record<string, unknown>) => ({
  channel: 'stable',
  current_version: 'v2.4.5',
  latest_version: 'v2.4.6',
  latest_tag: 'v2.4.6',
  release_notes_en: 'Fix A\nFix B',
  release_notes_zh: '修复甲\n修复乙\n',
  image_ref: 'lazysoft/lazy-balancer-v2',
  image_digest: 'sha256:abc',
  published_at: '2026-12-15T00:00:00Z',
  update_available: true,
  signature_verified: true,
  checked_at: '2026-12-15T00:00:05Z',
  ...overrides,
})

test('可采信结论：已检查且验签通过 → 以它为准，有更新则给出条目（通道取自清单）', () => {
  const got = verdict(verified({}), 'zh-CN')
  assert.equal(got.kind, 'authoritative')
  assert.deepEqual(entryOf(got), { version: 'v2.4.6', channel: 'stable', notes: ['修复甲', '修复乙'] }, 'zh 取 release_notes_zh 并按换行拆条')
  const beta = verdict(verified({ channel: 'beta', latest_version: 'v2.5.0-beta' }), 'en')
  assert.equal(entryOf(beta)?.channel, 'beta')
  assert.deepEqual(entryOf(beta)?.notes, ['Fix A', 'Fix B'], 'en 取 release_notes_en')
})

test('可采信结论：所用语言说明为空时回退另一语言；两份都空则无说明条目', () => {
  const got = verdict(verified({ release_notes_en: '' }), 'en')
  assert.deepEqual(entryOf(got)?.notes, ['修复甲', '修复乙'])
  const none = verdict(verified({ release_notes_en: '', release_notes_zh: '' }), 'en')
  assert.deepEqual(entryOf(none)?.notes, [])
})

test('可采信结论：验签通过且无更新 → authoritative 且条目为空', () => {
  const got = verdict(verified({ update_available: false, latest_version: '' }), 'zh-CN')
  assert.deepEqual(got, { kind: 'authoritative', update: null })
})

test('不可采信的四种形态一律回退官网目录：未检查 / 检查失败 / 未验签 / 无 update 字段', () => {
  const cases: Array<[string, unknown]> = [
    ['尚未检查（无 checked_at）', verified({ checked_at: '' })],
    ['最近一次检查失败（带失败键，即便残留旧版本字段）', verified({ check_error_key: 'license.releaseCheckUnavailable' })],
    ['验签未通过', verified({ signature_verified: false })],
    ['响应里没有 update', undefined],
  ]
  for (const [name, info] of cases) {
    assert.deepEqual(verdict(info, 'zh-CN'), { kind: 'fallback' }, name)
  }
})

const stubFetch = (): { probes: number; restore: () => void } => {
  const real = globalThis.fetch
  let probes = 0
  globalThis.fetch = (async () => {
    probes++
    return {
      ok: true,
      json: async () => ({ versions: [{ version: 'v9.9.9', channel: 'stable', notes: ['site note'] }] }),
    } as Response
  }) as typeof fetch
  return { get probes() { return probes }, restore: () => { globalThis.fetch = real } }
}

test('组合式：后端给出可采信的「有更新」→ 落定条目，且不再请求官网目录', async () => {
  systemInfoResponse = { version: 'v2.4.5', update: verified({}) }
  const fetchStub = stubFetch()
  const uc = useUpdateCheck()
  try {
    await uc.check()
    assert.equal(uc.stableUpdate.value?.version, 'v2.4.6')
    assert.equal(uc.betaUpdate.value, null, '清单通道是 stable，不落测试版条目')
    assert.equal(uc.hasUpdate.value, true)
    assert.equal(fetchStub.probes, 0, '有可采信结论时不拉官网目录')
  } finally {
    fetchStub.restore()
  }
})

test('组合式：后端给出可采信的「已是最新」→ 条目全空，且不拉官网目录（官网目录不得覆盖验签结论）', async () => {
  systemInfoResponse = { update: verified({ update_available: false, latest_version: '' }) }
  const fetchStub = stubFetch()
  const uc = useUpdateCheck()
  try {
    await uc.check()
    assert.equal(uc.hasUpdate.value, false)
    assert.equal(fetchStub.probes, 0)
  } finally {
    fetchStub.restore()
  }
})

test('组合式：后端不可采信（请求失败）→ 回退官网目录，既有行为不变', async () => {
  systemInfoResponse = new Error('boom')
  appVersion.value = 'v2.4.5'
  const fetchStub = stubFetch()
  const uc = useUpdateCheck()
  try {
    await uc.check()
    assert.equal(fetchStub.probes, 1)
    assert.equal(uc.stableUpdate.value?.version, 'v9.9.9')
  } finally {
    fetchStub.restore()
  }
})
