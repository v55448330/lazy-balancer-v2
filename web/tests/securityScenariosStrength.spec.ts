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
  scenarioBlockPagePart,
  scenarioCCPageOptions,
  scenarioGroupNotices,
  scenarioChangeCount,
  scenarioEffectiveLevel,
  scenarioLevelParamRows,
  scenarioPageCompat,
  scenarioPathRatePageOptions,
  scenarioScaleEffectiveRows,
  setScenarioLevelOverride,
  setScenarioModeOverride,
  type ScenarioStrengthLevelItem,
} from '../src/views/security/scenarios/scenarioVocabulary.ts'
import type { SecurityScenarioIntent } from '../src/api/securityScenarios.ts'
import { code, section } from './_helpers.ts'

const zh = () => code('src/locales/zh/security.ts')
const en = () => code('src/locales/en/security.ts')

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

test('响应安全头消费档位：前端不持有「档位 → HSTS/CSP」映射（任何档位产物由后端单源决定）', () => {
  // 前端曾有自己的一份 responseHeadersLevelTemplate，与后端模板是两份各自维护的事实；
  // 响应安全头改为消费档位后，映射只在后端模板（站点类型 × 档位），前端只传 site_type。
  assert.doesNotMatch(VOCAB, /responseHeadersLevelTemplate/, '前端不得维护响应安全头档位模板')
  // 判别自检：同一判据对旧形态必须判红。
  assert.match('export const responseHeadersLevelTemplate = ', /responseHeadersLevelTemplate/)
  // 前端不得出现 HSTS 有效期 / CSP 模式按档位分叉的字面量（那是后端映射表的内容）。
  assert.doesNotMatch(VOCAB, /15552000|63072000|report-only/, '档位 → HSTS/CSP 的取值只能在后端')
  // 该场景的档位参数行：档位由后端模板消费，前端没有可显示的逐档参数行（站点类型是设置项）。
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

test('规模档生效参数行：四档各一行、值直取后端 scale_effective、前端零算术（判别自检：缺档不给行）', () => {
  const eff = (rps: number) => ({
    window: 10, min_requests: 20, rps_limit: rps, ratio_4xx: 80, count_4xx: 30, ua_threshold: 10, session_anomaly: true,
    max_active: 500, queue_capacity: 2000, queue_ttl_minutes: 30,
  })
  const scales = [
    { key: 'personal', rps_limit: 20 },
    { key: 'business', rps_limit: 40 },
    { key: 'heavy', rps_limit: 120 },
    { key: 'api', rps_limit: 100 },
  ]
  const effective = [eff(40), eff(80), eff(240), eff(200)]
  const rows = scenarioScaleEffectiveRows(scales, effective)
  assert.equal(rows.length, 4, '四档各一行')
  assert.deepEqual(rows.map((row) => row.scaleKey), ['personal', 'business', 'heavy', 'api'], '档位序与视图 scales[] 一致')
  // 值直接来自 scale_effective（宽松档 ×2 后的 80），不是前端拿基准 40 × 倍率算出来的。
  assert.match(rows[1].text, /80/, '业务型速率显示后端给的 80（基准 40 × 宽松 ×2 由后端算）')
  assert.match(rows[1].text, /10/, '窗口 10 秒')
  // 判别自检：effective 比 scales 短（后端缺档）→ 不给行，避免 undefined 渲染。
  assert.deepEqual(scenarioScaleEffectiveRows(scales, [eff(40)]), [])
  // 判别自检：不消费规模档的场景（effective 为空）零行。
  assert.deepEqual(scenarioScaleEffectiveRows(scales, []), [])
})

test('改档中的生效参数预览：速率按新档倍率换算，窗口 / 比例 / 次数不预览（判别自检：无预览原样）', () => {
  const eff = { window: 10, min_requests: 20, rps_limit: 40, ratio_4xx: 80, count_4xx: 30, ua_threshold: 10, session_anomaly: true, max_active: 500, queue_capacity: 2000, queue_ttl_minutes: 30 }
  const scales = [{ key: 'personal' }, { key: 'business' }]
  const effective = [{ ...eff, rps_limit: 20 }, eff]
  const base = scenarioScaleEffectiveRows(scales, effective)
  assert.match(base[1].text, /速率 40/, '无预览时原样显示后端值')
  // 标准档 → 宽松档：倍率 2 / 1 = 2，速率 40 → 80；窗口 / 4xx 比例 / 4xx 次数不变。
  const previewed = scenarioScaleEffectiveRows(scales, effective, { cc: 2, wait: 2 })
  assert.match(previewed[1].text, /速率 80/, '预览：速率按新倍率换算')
  assert.match(previewed[1].text, /窗口 10/, '预览不改窗口')
  assert.match(previewed[1].text, /4xx 比例 80%/, '预览不改比例')
  // 判别自检：4xx 比例 / 次数为 0（治理缺省，不按该项判定）显示「不限」而不是 0。
  const zero = scenarioScaleEffectiveRows([{ key: 'api' }], [{ ...eff, ratio_4xx: 0, count_4xx: 0 }])
  assert.doesNotMatch(zero[0].text, /0%|次数 0/, '零值不得显示为 0')
  assert.match(zero[0].text, /不限 · 4xx 次数 不限/, '零值显示不限')
  // 严格档 → 宽松档的倍率 1（同倍率）= 不预览。
  const same = scenarioScaleEffectiveRows(scales, effective, { cc: 1, wait: 1 })
  assert.match(same[1].text, /速率 40/, '倍率 1 不预览')
  // 判别自检：预览不改变入参。
  assert.equal(effective[1].rps_limit, 40)
})

test('响应安全头弹框：站点类型单选 + 生效参数直取后端 + 高级折叠（判别自检：旧「管理模式」单开关形态必须红）', async () => {
  const DIALOG = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  // 站点类型是设置项（后端目录 settings 含 site_type），弹框按 has('site_type') 渲染单选。
  assert.match(DIALOG, /has\('site_type'\)/, '弹框必须渲染站点类型')
  assert.match(DIALOG, /scenarioSiteTypeOptions/, '站点类型选项来自词汇层（general/static/api 三选一）')
  // 生效参数行直取后端 headers_effective：前端不得出现「档位 → HSTS 有效期秒数」的映射
  //（15552000 = 180 天、63072000 = 2 年）；'report-only' / 'enforce' 作为参数取值校验是合法的。
  assert.doesNotMatch(DIALOG, /15552000|63072000/, 'HSTS 有效期秒数只能在后端映射表')
  assert.match(DIALOG, /scenarioHeadersEffectiveRows\(props\.headersEffective\)/, '生效参数行必须直取后端 headers_effective')
  // 高级折叠：CSP 向导包在 el-collapse 里，默认收起。
  assert.match(DIALOG, /<el-collapse[^>]*headersAdvancedOpen/, 'CSP 向导必须在高级折叠里')
  // 判别自检：旧形态（只有一个「管理模式」开关、无站点类型、无条件写 csp 键）对同一判据必须红。
  const legacy = `<el-form-item :label="t('app.security.scenarios.settings.label.headersMode')"><el-switch v-model="draft.csp_mode" /></el-form-item>
    else if (key === 'csp') { params.csp = { mode: draft.csp_mode } }`
  assert.doesNotMatch(legacy, /has\('site_type'\)/)
  assert.doesNotMatch(legacy, /<el-collapse/)
})

test('拦截页兼容性：不兼容页保留并标注缺的组件，不再静默过滤（判别自检：旧过滤形态对同一输入丢条目）', () => {
  const pages = [
    { id: 1, name: '默认页', content: '<h1>403</h1>' },
    { id: 9005, name: '滑块页', content: '<div>{{human_verify_widget}}</div>' },
    { id: 9006, name: 'JS 页', content: '<div>{{human_js_widget}}</div>' },
    { id: 9007, name: '排队页', content: '<div>{{queue_widget}}</div>' },
  ]
  // challenge + slider：滑块页兼容；默认页 / JS 页 / 排队页不兼容且全部保留，各带缺的组件名。
  const rows = scenarioPageCompat(pages, 'challenge', 'slider')
  assert.equal(rows.length, 4, '不兼容页不得被剔除')
  assert.deepEqual(rows.filter((r) => r.compatible).map((r) => r.page.id), [9005])
  const byId = Object.fromEntries(rows.map((r) => [r.page.id, r]))
  assert.equal(byId[1].missing, 'human_verify_widget')
  assert.equal(byId[9006].missing, 'human_verify_widget')
  assert.equal(byId[9007].missing, 'human_verify_widget')
  assert.equal(byId[9005].missing, '')
  // reject：全部兼容、无标注。
  assert.ok(scenarioPageCompat(pages, 'reject', 'slider').every((r) => r.compatible && r.missing === ''))
  // 判别自检：旧的过滤函数对同一输入只剩 1 条——证明它丢条目。
  assert.equal(scenarioCCPageOptions(pages, 'challenge', 'slider').length, 1)
})

test('卡片摘要的拦截页段：取后端 scenarios[].block_page（页名 + 内容类型 + 拦截方式），无拦截行为零段（判别自检）', () => {
  const auto = scenarioBlockPagePart({ id: 1, name: '默认拦截页面', content_type: 'html', response_mode: 'auto' })
  assert.match(auto, /默认拦截页面/, '显示页名')
  assert.match(auto, /自适应/, 'auto 显示为自适应')
  const json = scenarioBlockPagePart({ id: 7, name: 'API 拦截页', content_type: 'json', response_mode: 'json' })
  assert.match(json, /API 拦截页/, '显示页名')
  assert.match(json, /JSON/, 'json 显示为 JSON')
  assert.doesNotMatch(json, /自适应/)
  // 判别自检：零值（无拦截行为 / 未启用）不出段。
  assert.equal(scenarioBlockPagePart({ id: 0, name: '', content_type: '', response_mode: '' }), '')
  // 判别自检：未知响应方式回落显示稳定键本身，不抛错。
  assert.match(scenarioBlockPagePart({ id: 1, name: 'P', content_type: 'html', response_mode: 'weird' }), /weird/)
})

test('预览「需要注意」：unsupported_site 按站点聚合成一行（TCP 站点 × 10 个 HTTP 场景不再 10 行），其它 notice 原样（判别自检）', () => {
  const notices = [
    { code: 'unsupported_site', scenario: 'webAttack', site_id: 2, policy_id: 0, detail: 'tcp.test' },
    { code: 'unsupported_site', scenario: 'responseHeaders', site_id: 2, policy_id: 0, detail: 'tcp.test' },
    { code: 'unsupported_site', scenario: 'sensitiveFiles', site_id: 2, policy_id: 0, detail: 'tcp.test' },
    { code: 'unsupported_site', scenario: 'webAttack', site_id: 3, policy_id: 0, detail: 'tcp2.test' },
    { code: 'site_without_tls', scenario: 'responseHeaders', site_id: 4, policy_id: 0, detail: 'plain.test' },
  ]
  const rows = scenarioGroupNotices(notices)
  // 两个 TCP 站点各一行 + 一条 site_without_tls 原样 = 3 行（原来 5 行）。
  assert.equal(rows.length, 3)
  const first = rows[0]
  assert.equal(first.code, 'unsupported_site')
  assert.equal(first.site_id, 2)
  assert.deepEqual(first.scenarios, ['webAttack', 'responseHeaders', 'sensitiveFiles'], '同站点的场景收进一行')
  assert.equal(rows[1].site_id, 3)
  assert.equal(rows[2].code, 'site_without_tls', '其它 notice 不聚合、顺序不变')
  // 判别自检：没有 unsupported_site 时输出与输入等长（零改动）。
  assert.equal(scenarioGroupNotices([notices[4]]).length, 1)
})

test('后端 notice 稳定码每个都有 zh/en 词条（否则清单显示裸码；2026-12-28 site_without_tls 实录）', () => {
  const go = code('../internal/services/security_scenarios_apply.go')
  const codes = [...go.matchAll(/ScenarioNotice[A-Za-z]+\s*=\s*"([a-z_]+)"/g)].map((m) => m[1])
  assert.ok(codes.length >= 8, `应扫到 notice 稳定码，got ${codes.length}`)
  for (const locale of [zh(), en()]) {
    const block = section(locale, '"notices": {', '\n    },')
    for (const c of codes) {
      assert.ok(block.includes(`"${c}": `), `词条缺 notice 码 ${c}`)
    }
  }
  // 判别自检：伪码必须不被接受。
  assert.ok(!section(zh(), '"notices": {', '\n    },').includes('"not_a_real_code": '))
})

test('4xx 异常限流的档位参数行：状态码集合与次数取后端 strength 条目（前端不维护按档扩的码表）', () => {
  const item = levelItem({ error_rate_codes: [401, 403, 404, 429], error_rate_count: 60 })
  const rows = scenarioLevelParamRows('errorRateLimit', item)
  const suffixes = rows.map((row) => row.labelKey.split('.').pop())
  assert.deepEqual(suffixes, ['errorRateCodes', 'errorRateCount'], '两行：状态码 / 次数')
  assert.equal(rows[0].text, '401 403 404 429', '状态码直取后端集合')
  assert.equal(rows[1].text, '60', '次数直取后端阈值')
  // 判别自检：前端源码不得写死按档扩展的 4xx 码表。
  // （下拉选项全集 SCENARIO_STATUS_CODE_OPTIONS 是可选值，不在此列；禁的是「档位 → 码表」映射。）
  assert.doesNotMatch(VOCAB, /relaxed[^\n]*\[\s*404\s*\]|errorRateCodesByLevel|ERROR_RATE_CODES_BY_/, '按档位分叉的码表只能在后端')
})

test('动作稳定码每个都有 zh/en 词条（清单不显示裸码）：set_trusted_proxy / set_server_tokens 实录', () => {
  const go = code('../internal/services/security_scenarios_apply.go')
  const codes = [...go.matchAll(/ScenarioAction[A-Za-z]+\s*=\s*"([a-z_]+)"/g)].map((m) => m[1])
  assert.ok(codes.length >= 9, `应扫到动作稳定码，got ${codes.length}`)
  for (const locale of [zh(), en()]) {
    const block = section(locale, '"actions": {', '\n    },')
    for (const c of codes) assert.ok(block.includes(`"${c}": `), `词条缺动作码 ${c}`)
  }
})

test('排队等待室的规模档参数行显示等待室自己的生效值（名额 / 队列 / 排队时限），不显示 CC 的速率 / 4xx / UA', () => {
  const src = code('src/views/security/scenarios/scenarioVocabulary.ts')
  const fn = section(src, 'export const scenarioScaleEffectiveRows', '\n}\n')
  // 等待室分支按场景键取字段：名额 / 队列 / 时限三项，倍率预览走 wait。
  assert.match(fn, /waitingRoom/, '按场景键分支')
  assert.match(fn, /max_active/, '名额')
  assert.match(fn, /queue_capacity/, '队列')
  assert.match(fn, /queue_ttl_minutes/, '排队时限')
  // 判别自检：现状（只渲染 CC 字段）必须红。
  const current = fn.slice(fn.indexOf('const text = ['), fn.indexOf('].join'))
  assert.doesNotMatch(current.replace(/waitingRoom[\s\S]*?\]\s*:\s*/, ''), /max_active/, '现状未渲染名额')
})
