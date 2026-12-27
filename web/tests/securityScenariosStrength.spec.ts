// 每场景强度档守卫（契约 2026-12-28，取代强度弹框对照表）。
//
// 裁定 → 断言映射：
//   档位覆盖继承语义（覆盖 ?? 全局）            → test 1（scenarioEffectiveLevel）
//   写覆盖不改入参、键覆盖语义                  → test 2（setScenarioLevelOverride）
//   响应安全头各档位默认模板（与后端模板同源）  → test 3（responseHeadersLevelTemplate）
//   CC 拦截页按处置动作兼容过滤（参照安全策略页）→ test 4（scenarioCCPageOptions）
//   分路径限流按条目动作并集过滤                → test 5（scenarioPathRatePageOptions）
//   变更计数含档位覆盖键                        → test 6（scenarioChangeCount）
//   带档位选择的场景清单与服务端模板消费面一致   → test 7（SCENARIO_LEVEL_SCENARIOS 形状钉）
//
// 每条带判别自检。
//
// 运行：cd web && node --test tests/securityScenariosStrength.spec.ts

import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  SCENARIO_LEVEL_SCENARIOS,
  SCENARIO_STRENGTH_LEVELS,
  responseHeadersLevelTemplate,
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

test('响应安全头档位模板：标准=零风险三项、偏严加 HSTS(180d)、严格再加长 HSTS 与 DENY', () => {
  // 判别自检：标准档与宽松/偏宽同基（零风险三项，HSTS 关）。
  for (const level of ['relaxed', 'lenient', 'standard']) {
    const tpl = responseHeadersLevelTemplate(level)
    assert.equal(tpl.x_content_type_options, 'nosniff')
    assert.equal(tpl.referrer_policy, 'strict-origin-when-cross-origin')
    assert.equal(tpl.x_frame_options, 'SAMEORIGIN')
    assert.equal(tpl.hsts_enabled, false)
  }
  const strict = responseHeadersLevelTemplate('strict')
  assert.equal(strict.hsts_enabled, true)
  assert.equal(strict.hsts_max_age, 15552000)
  assert.equal(strict.x_frame_options, 'SAMEORIGIN')
  const tightest = responseHeadersLevelTemplate('tightest')
  assert.equal(tightest.hsts_enabled, true)
  assert.equal(tightest.hsts_max_age, 31536000)
  assert.equal(tightest.x_frame_options, 'DENY')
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

test('带档位选择的场景清单 = 七场景；五档与执法档位稳定键形状钉', () => {
  // 判别自检：清单是子集防护——webAttack（档位驱动 WAF 阈值）必须在列。
  assert.ok(SCENARIO_LEVEL_SCENARIOS.includes('webAttack'))
  assert.deepEqual([...SCENARIO_LEVEL_SCENARIOS].sort(), ['autoban', 'cc', 'dataLeak', 'loginProtect', 'responseHeaders', 'waitingRoom', 'webAttack'].sort())
  assert.deepEqual([...SCENARIO_STRENGTH_LEVELS], ['relaxed', 'lenient', 'standard', 'strict', 'tightest'])
})

test('档位参数行按场景给出当前档的关键项（未知场景零行）', () => {
  // 档位参数块（只读展示当前档实际改变项；裁定 2026-12-28）。
  const item = (over: Partial<ScenarioStrengthLevelItem>): ScenarioStrengthLevelItem => ({
    level: 'standard', waf_anomaly_threshold: 5, request_groups: 'plus_protocol', autoban_enabled: true,
    autoban_profile: 'standard', cc_multiplier: 1, login_failures: 10, waiting_room_multiplier: 1, ...over,
  })
  const webRows = scenarioLevelParamRows('webAttack', item({}))
  assert.ok(webRows.some((row) => row.labelKey.endsWith('wafThreshold')))
  assert.ok(webRows.some((row) => row.labelKey.endsWith('requestGroups')))
  // 判别自检：未知场景不给行（避免空面板）。
  assert.deepEqual(scenarioLevelParamRows('virtualPatch', item({})), [])
  // 自动封禁只报开关事实：执法档位与强度档位是同一概念，不得再单列一行（去重裁定 2026-12-28）。
  const autobanRows = scenarioLevelParamRows('autoban', item({ autoban_profile: 'strict' }))
  assert.ok(autobanRows.some((row) => row.labelKey.endsWith('autobanEnabled')))
  assert.equal(autobanRows.some((row) => row.labelKey.endsWith('autobanProfile')), false, '档位参数不得再出现执法档位行')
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
