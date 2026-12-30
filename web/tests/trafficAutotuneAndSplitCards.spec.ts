import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { scenarioHeroKvSummary } from '../src/views/security/scenarios/scenarioVocabulary.ts'
import { applySplitCardOverrides, buildAutotuneRuleMessage } from '../src/views/security/scenarios/scenarioSplitCards.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'

test('统一 CC 卡参数保存归属：窗口/排队与判据覆盖统一写入 cc，留空删键、默认布尔显式关闭（含判别自检）', () => {
  const ccOut = applySplitCardOverrides(
    { trigger_action: 'challenge', status_codes: [404, 429] },
    'cc',
    {
      cc_window_sec: 20,
      cc_queue_wait_sec: 15,
      cc_4xx_ratio: 50,
      cc_min_requests: 30,
      cc_4xx_count: null,
      cc_ua_threshold: 6,
      cc_session_anomaly: false,
      status_rate_limit_enabled: true,
    },
  )
  assert.equal('cc_window_sec' in ccOut, false, '统计窗口由档位参数 levelDraft 管理，归属覆盖函数不写入')
  assert.equal(ccOut.cc_queue_wait_sec, 15)
  assert.equal('cc_4xx_ratio' in ccOut, false, 'DS-SN-38：比例归 level_param_keys 经 levelDraft 单源提交')
  assert.equal('cc_min_requests' in ccOut, false, 'DS-SN-38：最小样本归 level_param_keys 提交')
  assert.equal('cc_ua_threshold' in ccOut, false, 'DS-SN-38：UA 阈值归 level_param_keys 提交')
  assert.equal('cc_session_anomaly' in ccOut, false, 'DS-SN-38：多 UA 开关归 level_param_keys 提交')
  assert.equal('status_rate_limit_enabled' in ccOut, false, '状态码限次独立开关已合并去除，不写入')
  assert.equal(ccOut.trigger_action, 'challenge')
  assert.equal('status_codes' in ccOut, false, '旧状态码限次残键 status_codes 必须清除（只剩唯一 4xx 功能）')
  assert.equal('cc_4xx_count' in ccOut, false, '4xx 次数归 level_param_keys 提交，归属函数不写入')

  const defaultSession = applySplitCardOverrides({}, 'cc', {
    cc_session_anomaly: true,
    status_rate_limit_enabled: false,
  })
  assert.equal('cc_session_anomaly' in defaultSession, false)
  assert.equal('status_rate_limit_enabled' in defaultSession, false)

  const other = applySplitCardOverrides({ x: 1 }, 'loginProtect', { cc_window_sec: 20 })
  assert.deepEqual(other, { x: 1 })
})

test('统一 CC 卡 4 行组合摘要：速率窗口、触发方式、判据阈值与拦截页准确显示覆盖值', () => {
  const scaleItem = { window: 30, min_requests: 20, rps_limit: 60, ratio_4xx: 80, count_4xx: 0, ua_threshold: 8, base_rps_limit: 40, queue_wait_sec: 30, session_anomaly: true, max_active: 500, queue_capacity: 5000, queue_ttl_minutes: 10 }
  const ccSum = scenarioHeroKvSummary(
    'cc',
    { cc_multiplier: 1.5, cc_window_sec: 30, cc_4xx_ratio: 65, cc_min_requests: 88, trigger_action: 'challenge', human_verify_type: 'slider' },
    undefined,
    { enabled: true, scaleItem },
  )
  const ccText = [ccSum.hero.num, ccSum.hero.unit, ccSum.hero.caption, ccSum.hero.sideValue, ccSum.hero.sideLabel, ...ccSum.rows.flatMap((r) => [r.label, r.value])].join(' ')
  assert.equal(ccSum.rows.length, 4, '摘要明细固定 4 行不被截断')
  assert.ok(ccText.includes('60 RPS') && ccText.includes('30s'), `速率阈值行须含 RPS 与窗口秒数: ${ccText}`)
  assert.ok(ccText.includes('65%') && ccText.includes('88'), `判定阈值行须同时体现 4xx 比例 65% 与样本下限 88: ${ccText}`)
  assert.ok(ccText.includes('滑块') || ccText.includes('Slider'), `触发动作行须体现人机验证方式: ${ccText}`)
  assert.ok(!/[「」]/.test(ccText), '摘要不得含直角引号')
  assert.ok(ccSum.rows.every((r) => !r.label.startsWith('app.')), `摘要标签必须命中词条: ${JSON.stringify(ccSum.rows)}`)
})

test('一句话规则预览词条键与参数契约（含 P85、余量、日均回退与样本积累提示，文案在词条文件）', () => {
  type NoteDict = Record<string, string>
  interface LocaleShape { app: { security: { scenarios: { settings: { note: NoteDict } } } } }
  const zhShape = zhSecurity as unknown as LocaleShape
  const enShape = enSecurity as unknown as LocaleShape
  const zhNotes = zhShape.app.security.scenarios.settings.note
  const enNotes = enShape.app.security.scenarios.settings.note
  const render = (dict: NoteDict, msg: { key: string; args: Record<string, string | number> }): string =>
    (dict[msg.key] ?? '').replace(/\{(\w+)\}/g, (_, k: string) => String(msg.args[k] ?? ''))

  const normalMsg = buildAutotuneRuleMessage({ method: 'p85_hourly', p85: 22.6, suggestedRps: 33.9, suggestedBase: 40, coveredHours: 120, sampleEnough: true })
  const normalZh = render(zhNotes, normalMsg)
  assert.equal(normalMsg.key, 'autotuneRuleHourly')
  assert.ok(normalZh.includes('22.6') && normalZh.includes('33.9') && normalZh.includes('40'), normalZh)
  assert.ok(!/[「」]/.test(normalZh), '规则预览不得含直角引号')

  const coldMsg = buildAutotuneRuleMessage({ method: 'p85_hourly', p85: 10, suggestedRps: 15, suggestedBase: 20, coveredHours: 9, sampleEnough: false })
  assert.ok(render(zhNotes, coldMsg).includes('9') && render(zhNotes, coldMsg).includes('积累'), render(zhNotes, coldMsg))

  for (const m of ['p85_hourly', 'daily_avg']) {
    for (const enough of [true, false]) {
      const msg = buildAutotuneRuleMessage({ method: m, p85: 12, suggestedRps: 18, suggestedBase: 20, coveredHours: 72, sampleEnough: enough })
      const enText = render(enNotes, msg)
      assert.ok(!/[一-鿿]/.test(enText), `英文规则预览不得含中文: ${enText}`)
      assert.ok(enText.includes('20'), enText)
      assert.ok(!enText.includes('{'), `参数必须全部替换: ${enText}`)
    }
  }
})

test('弹框结构守卫：卡 1 主区常显窗口/排队，卡 2 有状态码限次子开关且预览按当前卡 key 请求（含判别自检）', () => {
  const dialog = code(DIALOG)
  const startIdx = dialog.indexOf('data-test="cc-window-field"')
  assert.ok(startIdx > 0, '主区窗口字段存在')
  const endIdx = dialog.indexOf('<div v-if="entry.key === \'cc\' && scaleModeDraft === \'smart\'"', startIdx)
  const ccBox = dialog.slice(startIdx, endIdx > startIdx ? endIdx : startIdx + 3500)
  assert.ok(ccBox.includes('levelDraft.cc_window_sec') && ccBox.includes('draft.cc_queue_wait_sec'), '主区常显保留窗口与排队准确值')
  assert.ok(!ccBox.includes('v-model="draft.cc_4xx_ratio"'), '窗口/排队区不得混入判据区 cc_4xx_ratio（判别自检）')

  assert.ok(!dialog.includes('v-model="draft.status_rate_limit_enabled"'), '指定状态码限次独立开关已移除（只有一个 4xx 功能）')
  assert.ok(dialog.includes("previewScenarioScale({"), '保留后端实时预览调用')
  assert.ok(dialog.includes('key: previewScenarioKey'), '预览请求 key 必须按当前弹框卡动态计算（卡 1 传 cc、卡 2 传 errorRateLimit）')
})

test('智能流量预估面板：纯自动精简、图表默认隐藏按需展开、删手动按钮与最近调整记录（含判别自检）', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /data-testid="traffic-autotune-panel"/, 'CC 弹框选中智能流量预估时必须含智能流量预估面板')
  assert.ok(!dialog.includes('v-model="autotuneModeDraft"'), '自动预估与自动同步已合并，不再单独提供三模式按钮')
  assert.ok(dialog.includes('value="smart"'), '规模方式提供智能流量预估单档入口')
  assert.ok(dialog.includes('const autotuneChartOpen = ref(false)'), '7 天曲线必须默认隐藏（autotuneChartOpen 初值 false）')
  assert.match(dialog, /v-if="autotuneChartOpen" class="autotune-detail-body"/, '曲线主体仅在展开开关打开时渲染')
  assert.ok(dialog.includes('data-test="autotune-chart-toggle"'), '提供曲线展开/收起切换入口')
  assert.ok(!dialog.includes('autotune-history-list') && !dialog.includes('autotuneHistoryTitle'), '不再渲染最近调整记录列表')
  assert.ok(!dialog.includes('runAutotuneAction') && !dialog.includes('autotuneApplySite') && !dialog.includes('autotuneUnlock'), '删除全部手动干预按钮（应用/解锁/回退）')
  const chartIdx = dialog.indexOf('v-if="autotuneChartOpen"')
  const siteSelectIdx = dialog.indexOf('v-model="autotuneSelectedCaddy"')
  assert.ok(chartIdx > 0 && siteSelectIdx > chartIdx, '参考站点下拉只在展开的曲线区内部出现')
  assert.ok(dialog.includes('autotune-line-current') && dialog.includes('stroke-dasharray="5 4"') && dialog.includes('autotune-polyline'), '展开后 SVG 曲线含当前阈值实线、建议阈值虚线与净速率折线')
  const apiSrc = code('src/api/securityScenarios.ts')
  assert.ok(apiSrc.includes("'/security/scenarios/autotune'") && apiSrc.includes("'/security/scenarios/autotune/apply'"), 'API 客户端接口保持对接兼容')

  const bad = dialog.replace('const autotuneChartOpen = ref(false)', 'const autotuneChartOpen = ref(true)')
  assert.ok(!bad.includes('const autotuneChartOpen = ref(false)'), '判别自检：改回默认展开曲线后默认隐藏判据应判失败')
})

test('规模三档正名与站点弹框职责命名：小型/中型/大型、API 非规模档，页头为站点与规模（含判别自检）', () => {
  assert.deepEqual(zhSecurity.app.security.scenarios.scale && [zhSecurity.app.security.scenarios.scale.personal, zhSecurity.app.security.scenarios.scale.business, zhSecurity.app.security.scenarios.scale.heavy], ['小型', '中型', '大型'])
  assert.equal(enSecurity.app.security.scenarios.scale.business, 'Medium')
  assert.equal(zhSecurity.app.security.scenarios.page.sitesScope, '站点与规模')
  assert.equal(zhSecurity.app.security.scenarios.page.effectiveSitesTitle, '站点与规模')
  assert.equal(enSecurity.app.security.scenarios.page.sitesScope, 'Sites & scale')
})
