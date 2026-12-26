// 升级域 API 封装的行为验收（src/api/appUpgrade.ts）。
//
// 这一层决定两件用户看得见的事：三个请求都不让全局拦截器弹错（检查/启动失败的提示由
// 卡片按稳定键自己发），以及失败时拿到哪个稳定键。启动请求只携带令牌——镜像、摘要、
// 命令一律不从浏览器发出。信封缺 data 时抛带回退键的 ApiRequestError，而不是把
// undefined 当结论交给调用方。
//
// api.ts 是字节级依赖（CSS 导入 / DOM），经 data: 模块替身加载，钩子须先注册再加载
// 被测模块图——静态 import 会先求值真实依赖，所以被测模块只能动态 import（本仓 API
// 封装用例的统一形态，见 libUpdateSession.spec.ts）。

import assert from 'node:assert/strict'
import { test } from 'node:test'

import { code, registerModuleHooks } from './_helpers.ts'
import { STUB_API } from './_stubs.ts'
import { APP_UPGRADE_ERROR_FALLBACK } from '../src/utils/appUpgradeErrorKey.ts'

type Call = { url: string; body?: unknown; config?: unknown }
type Envelope = { code?: number; message?: string; message_key?: string; data?: unknown }
type ApiError = Error & { status: number; data?: unknown }
type Harness = {
  __gets: Call[]
  __get: (url: string, config?: unknown) => Promise<Envelope>
  __post: (url: string, body?: unknown, config?: unknown) => Promise<Envelope>
  __makeApiError: (message: string, status: number, data?: unknown) => ApiError
}

const g = globalThis as unknown as Harness
const gets: Call[] = []
const posts: Call[] = []
let respond: Envelope = {}
g.__gets = gets
g.__get = async () => respond // GET 调用由替身自己记进 __gets
g.__post = async (url, body, config) => { posts.push({ url, body, config }); return respond }

registerModuleHooks({ '@/utils/api': STUB_API })

// 静态 import 会先求值真实的 api.ts（见文件头），所以被测模块只能在钩子注册后动态加载。
const { appUpgradeErrorKey, checkAppUpgrade, emptyAppUpgradeStatus, getAppUpgrade, startAppUpgrade } = await import('../src/api/appUpgrade.ts')

const respondWith = (data: unknown): Envelope => ({ code: 0, message: 'ok', data })

test('检查升级：POST /system/app-upgrade/check，不带请求体，且不让全局拦截器弹错', async () => {
  posts.length = 0
  respond = respondWith({ current_version: 'v2.5.1-beta', options: [] })
  const result = await checkAppUpgrade()
  assert.deepEqual(posts, [{ url: '/system/app-upgrade/check', body: undefined, config: { silent: true } }])
  assert.deepEqual(result, { current_version: 'v2.5.1-beta', options: [] })
})

test('启动升级：请求体只有令牌，镜像 / 摘要 / 命令都不从浏览器发出', async () => {
  posts.length = 0
  respond = respondWith({ id: 'plan-1', status: { state: 'queued' }, helper_required: false, helper_key: '', task_id: 'app-upgrade' })
  const result = await startAppUpgrade('token-for-option-a')
  assert.equal(posts.length, 1)
  assert.equal(posts[0].url, '/system/app-upgrade')
  assert.deepEqual(posts[0].body, { preflight_token: 'token-for-option-a' })
  assert.deepEqual(posts[0].config, { silent: true })
  assert.deepEqual(result, respond.data)
})

test('读取升级状态：GET /system/app-upgrade，静默；last_check 原样透传（含 null）', async () => {
  gets.length = 0
  respond = respondWith({ status: emptyAppUpgradeStatus(), task_id: 'app-upgrade', last_check: null })
  const overview = await getAppUpgrade()
  assert.deepEqual(gets, [{ url: '/system/app-upgrade', config: { silent: true } }])
  assert.equal(overview.status.state, 'idle')
  assert.equal(overview.last_check, null, '没有记录时后端回 null，封装层不得改写成对象或丢弃')
  const record = { checked_at: '2026-12-26T08:00:00Z', result: 'available', stable_version: 'v2.5.2', beta_version: '', current_version: 'v2.5.1-beta' }
  respond = respondWith({ status: emptyAppUpgradeStatus(), task_id: 'app-upgrade', last_check: record })
  const withRecord = await getAppUpgrade()
  assert.deepEqual(withRecord.last_check, record)
})

test('last_check 字段形状：与后端 LastCheck 的 JSON 标签一致，result 是封闭联合', () => {
  const api = code('src/api/appUpgrade.ts')
  assert.match(api, /export interface AppUpgradeLastCheck \{\s*checked_at: string\s+result: 'latest' \| 'available'\s+stable_version: string\s+beta_version: string\s+current_version: string\s+\}/)
  assert.match(api, /last_check: AppUpgradeLastCheck \| null/)
  // 判别自检：把 result 放宽成 string（失去封闭联合）时，同一断言必须失败。
  const widened = api.replace("result: 'latest' | 'available'", 'result: string')
  assert.doesNotMatch(widened, /result: 'latest' \| 'available'/, 'discriminant: an open result union must fail the shape contract')
})

test('空状态：从未升级过的节点渲染用，恒为 idle，事件列表非空数组且每次各一份', () => {
  const status = emptyAppUpgradeStatus()
  assert.deepEqual(status, { id: '', state: 'idle', stage: 'idle', helper_required: false, updated_at: '', events: [] })
  assert.notEqual(status.events, emptyAppUpgradeStatus().events)
})

test('信封缺 data：三个请求都拒绝，抛带回退键的 ApiRequestError，不把 undefined 当结论', async () => {
  respond = { code: 0, message: 'ok' }
  for (const call of [getAppUpgrade, checkAppUpgrade, () => startAppUpgrade('t')]) {
    await assert.rejects(call(), (error: unknown) => {
      const apiError = error as ApiError
      assert.ok(error instanceof Error)
      assert.equal(apiError.message, APP_UPGRADE_ERROR_FALLBACK)
      assert.equal(apiError.status, 500)
      assert.equal(appUpgradeErrorKey(apiError), APP_UPGRADE_ERROR_FALLBACK)
      return true
    })
  }
})

test('稳定键：从信封的 data 层读取（不是 message_key，也不是顶层）；形态不符一律回退', () => {
  const envelopeWith = (data: unknown): Envelope => ({ code: 500, message: '失败', message_key: 'system.error', data })
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, envelopeWith({ error_key: 'upgrade.catalogUnavailable' }))), 'upgrade.catalogUnavailable')
  // 键放错层：只在顶层或与 message_key 同层，都读不到——读错层会把每种失败显示成同一个文案。
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, { code: 500, error_key: 'upgrade.catalogUnavailable' })), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, { code: 500, message_key: 'upgrade.catalogUnavailable' })), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, envelopeWith({ error_key: '' }))), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, envelopeWith({ error_key: 42 }))), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, envelopeWith('not-an-object'))), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(g.__makeApiError('失败', 503, undefined)), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(new Error('network down')), APP_UPGRADE_ERROR_FALLBACK)
  assert.equal(appUpgradeErrorKey(null), APP_UPGRADE_ERROR_FALLBACK)
})
