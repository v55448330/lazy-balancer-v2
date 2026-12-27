// 每场景强度档守卫（契约 2026-12-28，取代强度弹框对照表）。
//
// 裁定 → 断言映射：
//   档位覆盖继承语义（覆盖 ?? 全局）            → test 1（scenarioEffectiveLevel）
//   写覆盖不改入参、键覆盖语义                  → test 2（setScenarioLevelOverride）
//   响应安全头去档位：前端不再持有档位模板       → test 3（responseHeadersLevelTemplate 已移除）
//   CC 拦截页按处置动作兼容过滤（参照安全策略页）→ test 4（scenarioCCPageOptions）
//   分路径限流按条目动作并集过滤                → test 5（scenarioPathRatePageOptions）
//   变更计数含档位覆盖键                        → test 6（scenarioChangeCount）
//   五档稳定键形状；场景能力清单不再由前端维护   → test 7
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/securityScenariosStrength.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  SCENARIO_STRENGTH_LEVELS,
  scenarioCCPageOptions,
  scenarioChangeCount,
  scenarioEffectiveLevel,
  scenarioLevelParamRows,
  scenarioPathRatePageOptions,
  setScenarioLevelOverride,
  setScenarioModeOverride,
  type ScenarioStrengthLevelItem,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'
import type { SecurityScenarioIntent } from '../src/api/securityScenarios.ts'
import { code } from './_helpers.ts'

/** 词汇层源码（剥注释视图）：代码存在性断言走它，避免注释掉实现也绿。 */
const VOCAB = code('src/views/security/scenarios/scenarioVocabulary.ts')

/** 档位条目夹具（标准档基线；自动封禁四值=标准档）。 */
const levelItem = (over: Partial<ScenarioStrengthLevelItem>): ScenarioStrengthLevelItem => ({
  level: 'standard', waf_anomaly_threshold: 5, request_groups: 'plus_protocol', autoban_enabled: true,
  autoban_profile: 'standard', cc_multiplier: 1, login_failures: 10, waiting_room_multiplier: 1,
  autoban_threshold: 150, autoban_duration: '1h', autoban_escalation: 'off', autoban_counting: 'classic', ...over,
})

const baseIntent = (): SecurityScenarioIntent => ({
  strength: 'standard',
  strength_overrides: {},
  mode: 'blocking',
  mode_overrides: {},
  level_overrides: {},
  scope: { all: true, excluded: [] },
  enabled: {},
  customize_allowed: {},
  params: {},
  sites: {},
})

const page = (id: number, content: string): { id: number; name: string; content: string } => ({ id, name: `page-${id}`, content })

test('生效档位 = 覆盖 ?? 全局（含判别自检：未知键回落全局）', () => {
  // 判别自检：无覆盖时必须等于全局档，不是 undefined。
  assert.equal(scenarioEffectiveLevel('strict', {}, 'webAttack'), 'strict')
  assert.equal(scenarioEffectiveLevel('standard', { webAttack: 'tightest' }, 'webAttack'), 'tightest')
  // 继承语义：其它场景缺键回落全局。
  assert.equal(scenarioEffectiveLevel('standard', { webAttack: 'tightest' }, 'cc'), 'standard')
})

test('写档位覆盖不改入参、可回写同档（判别自检：新对象）', () => {
  const original = { cc: 'strict' }
  const next = setScenarioLevelOverride(original, 'webAttack', 'lenient')
  assert.deepEqual(next, { cc: 'strict', webAttack: 'lenient' })
  assert.notEqual(next, original)
  assert.deepEqual(original, { cc: 'strict' })
})

test('响应安全头去档位：前端不再持有档位分层模板（任何档位产物由后端单源决定）', () => {
  // 前端曾有自己的一份 responseHeadersLevelTemplate（偏严自动 HSTS、严格自动 DENY），
  // 与后端模板是两份各自维护的事实并已漂移；随「响应安全头去档位」裁定移除。
  assert.doesNotMatch(VOCAB, /responseHeadersLevelTemplate/, '前端不得再维护响应安全头档位模板')
  // 判别自检：同一判据对旧形态必须判红。
  assert.match('export const responseHeadersLevelTemplate = ', /responseHeadersLevelTemplate/)
  // 该场景的档位参数行为零行（没有档位语义）。
  assert.deepEqual(scenarioLevelParamRows('responseHeaders', levelItem({})), [])
})

test('CC 拦截页按处置动作兼容过滤（判别自检：reject 不过滤）', () => {
  const pages = [
    page(1, '默认拦截页'),
    page(9005, '滑块 {{human_verify_widget}}'),
    page(9006, 'JS {{human_js_widget}}'),
    page(9007, '排队 {{queue_widget}}'),
  ]
  // challenge + slider：只要滑块组件页。
  const sliderPages = scenarioCCPageOptions(pages, 'challenge', 'slider')
  assert.deepEqual(sliderPages.map((p) => p.id), [9005])
  // challenge + js：只要 JS 组件页。
  assert.deepEqual(scenarioCCPageOptions(pages, 'challenge', 'js').map((p) => p.id), [9006])
  // queue：只要排队组件页。
  assert.deepEqual(scenarioCCPageOptions(pages, 'queue', 'slider').map((p) => p.id), [9007])
  // reject：任意页。
  assert.deepEqual(scenarioCCPageOptions(pages, 'reject', 'slider').map((p) => p.id), [1, 9005, 9006, 9007])
})

test('分路径限流拦截页按条目动作并集过滤（reject 不约束）', () => {
  const pages = [page(1, '默认页'), page(9005, '{{human_verify_widget}}'), page(9007, '{{queue_widget}}')]
  // 条目混合 challenge + reject：页面需满足 challenge 组件要求。
  const mixed = scenarioPathRatePageOptions(pages, [{ action: 'challenge' }, { action: 'reject' }])
  assert.deepEqual(mixed.map((p) => p.id), [9005])
  // 全 reject 条目：任意页。
  assert.deepEqual(scenarioPathRatePageOptions(pages, [{ action: 'reject' }]).map((p) => p.id), [1, 9005, 9007])
  // 混 challenge + queue：两组件都要 → 无兼容页（空清单，界面回落「继承默认」）。
  assert.deepEqual(scenarioPathRatePageOptions(pages, [{ action: 'challenge' }, { action: 'queue' }]), [])
})

test('变更计数：档位覆盖键逐键计、无变化计 0（判别自检）', () => {
  const baseline = baseIntent()
  assert.equal(scenarioChangeCount(baseIntent(), baseline), 0)
  const changed = baseIntent()
  changed.level_overrides = { cc: 'strict', loginProtect: 'lenient' }
  assert.equal(scenarioChangeCount(changed, baseline), 2)
  // 计数口径 = 按键差（与 mode_overrides 同口径）；「选回全局档不产生变更」
  // 由写入侧保证（applySettings 同值删键，钉在 cards spec 的 DS-SN-3）。
  const same = baseIntent()
  same.level_overrides = { cc: 'standard' }
  assert.equal(scenarioChangeCount(same, baseline), 1)
})

test('五档稳定键形状；场景能力清单不再由前端维护', () => {
  assert.deepEqual([...SCENARIO_STRENGTH_LEVELS], ['relaxed', 'lenient', 'standard', 'strict', 'tightest'])
  // 「哪些场景带档位 / 处置」读后端目录条目的能力标志，前端不再维护名单
  //（旧名单曾含不消费档位的 responseHeaders，是漂移的实证）。
  assert.doesNotMatch(VOCAB, /SCENARIO_LEVEL_SCENARIOS/, '前端不得再维护带档位场景名单')
})

test('档位参数行按场景给出当前档的关键项（未知场景零行）', () => {
  const webRows = scenarioLevelParamRows('webAttack', levelItem({}))
  assert.ok(webRows.some((row) => row.labelKey.endsWith('wafThreshold')))
  assert.ok(webRows.some((row) => row.labelKey.endsWith('requestGroups')))
  // 判别自检：未知场景不给行（避免空面板）。
  assert.deepEqual(scenarioLevelParamRows('virtualPatch', levelItem({})), [])
  // 自动封禁报该档真实改变的四项（阈值 / 时长 / 升级 / 计数）；执法档位与强度档位是
  // 同一概念，不得再单列一行（去重裁定 2026-12-28）。
  const autobanRows = scenarioLevelParamRows('autoban', levelItem({ autoban_threshold: 50, autoban_duration: '24h', autoban_escalation: 'aggressive', autoban_counting: 'evidence' }))
  const suffixes = autobanRows.map((row) => row.labelKey.split('.').pop())
  assert.deepEqual(suffixes, ['autobanThreshold', 'autobanDuration', 'autobanEscalation', 'autobanCounting'])
  assert.equal(autobanRows[0].text, '50', '阈值取后端档位表的真实值')
  // 时长 / 升级 / 计数的取值文案复用事件页既有词条（app.security.events.*）。
  assert.equal(autobanRows[1].text, '24 小时')
  assert.equal(autobanRows[2].text, '激进（二次起永久）')
  assert.equal(autobanRows[3].text, '智能计数')
})

test('模式覆盖往返：改回全局模式即删键（假待应用回归）', () => {
  // 判别自检：与全局不同才留键。
  const step1 = setScenarioModeOverride({}, 'cc', 'detection', 'blocking')
  assert.deepEqual(step1, { cc: 'detection' })
  const step2 = setScenarioModeOverride(step1, 'cc', 'blocking', 'blocking')
  assert.deepEqual(step2, {})
  assert.equal(scenarioChangeCount(
    { ...baseIntent(), mode_overrides: step2 },
    baseIntent(),
  ), 0)
})
