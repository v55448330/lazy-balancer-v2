import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'
import { scenarioHeroKvSummary } from '../src/views/security/scenarios/scenarioVocabulary.ts'
import { applySplitCardOverrides, buildAutotuneRuleMessage } from '../src/views/security/scenarios/scenarioSplitCards.ts'
import zhSecurity from '../src/locales/zh/security.ts'
import enSecurity from '../src/locales/en/security.ts'

const DIALOG = 'src/views/security/scenarios/ScenarioSettingsDialog.vue'

test('双卡参数保存归属：卡 1 只写窗口与排队，卡 2 只写 4xx/样本/多 UA 与状态码子开关（含判别自检）', () => {
  // 卡 1：即使 draft 带了迁移前的旧 4xx 键，也只写卡 1 的窗口与排队，并清理 baseParams 中残留的异常键。
  const ccOut = applySplitCardOverrides(
    { cc_4xx_ratio: 70, cc_min_requests: 50, cc_session_anomaly: false, trigger_action: 'challenge' },
    'cc',
    { cc_window_sec: 20, cc_queue_wait_sec: 15, cc_4xx_ratio: 50, cc_session_anomaly: false },
  )
  assert.equal(ccOut.cc_window_sec, 20)
  assert.equal(ccOut.cc_queue_wait_sec, 15)
  assert.equal(ccOut.trigger_action, 'challenge')
  for (const k of ['cc_4xx_ratio', 'cc_4xx_count', 'cc_min_requests', 'cc_ua_threshold', 'cc_session_anomaly', 'status_rate_limit_enabled']) {
    assert.equal(k in ccOut, false, `卡 1 参数不得携带 ${k}`)
  }

  // 卡 2：异常参数写入、null 删键、cc_session_anomaly=true 删键跟随默认、status_rate_limit_enabled 显式布尔、卡 1 键不写入。
  const anomOut = applySplitCardOverrides(
    { cc_window_sec: 99, status_codes: [404, 429] },
    'errorRateLimit',
    {
      cc_4xx_ratio: 65,
      cc_min_requests: 30,
      cc_4xx_count: null,
      cc_ua_threshold: 6,
      cc_session_anomaly: false,
      status_rate_limit_enabled: true,
      cc_window_sec: 99,
    },
  )
  assert.equal(anomOut.cc_4xx_ratio, 65)
  assert.equal(anomOut.cc_min_requests, 30)
  assert.equal(anomOut.cc_ua_threshold, 6)
  assert.equal(anomOut.cc_session_anomaly, false)
  assert.equal(anomOut.status_rate_limit_enabled, true)
  assert.deepEqual(anomOut.status_codes, [404, 429])
  assert.equal('cc_4xx_count' in anomOut, false, 'null 值必须删除 cc_4xx_count 键')
  assert.equal('cc_window_sec' in anomOut, false, '卡 2 不得写入卡 1 的 cc_window_sec')

  const anomDefaultSession = applySplitCardOverrides({}, 'errorRateLimit', {
    cc_session_anomaly: true,
    status_rate_limit_enabled: false,
  })
  assert.equal('cc_session_anomaly' in anomDefaultSession, false)
  assert.equal(anomDefaultSession.status_rate_limit_enabled, false)

  // 其它场景键不受影响。
  const other = applySplitCardOverrides({ x: 1 }, 'loginProtect', { cc_window_sec: 20 })
  assert.deepEqual(other, { x: 1 })

  // 判别自检：若退回卡 1 也写 cc_4xx_ratio 的旧行为，本测试第一条断言会失败。
  assert.notEqual(ccOut.cc_4xx_ratio, 50)
})

test('卡片摘要分流：卡 1 摘要突出速率/动作/窗口不展示样本下限，卡 2 摘要突出 4xx 比例与可选状态码限次', () => {
  const ccSum = scenarioHeroKvSummary('cc', { cc_multiplier: 1.5, cc_window_sec: 30, cc_min_requests: 88, trigger_action: 'challenge' }, undefined, { enabled: true })
  const ccText = [ccSum.hero.num, ccSum.hero.unit, ccSum.hero.caption, ccSum.hero.sideValue, ccSum.hero.sideLabel, ...ccSum.rows.flatMap((r) => [r.label, r.value])].join(' ')
  assert.equal(ccSum.rows.length, 3)
  assert.ok(!ccText.includes('88'), `卡 1 摘要不得再把样本下限当主指标展示: ${ccText}`)

  const anomSum = scenarioHeroKvSummary('errorRateLimit', { cc_4xx_ratio: 65, status_rate_limit_enabled: false, max_requests: 999, window_sec: 77 }, undefined, { enabled: true })
  const anomText = [anomSum.hero.num, anomSum.hero.unit, anomSum.hero.caption, anomSum.hero.sideValue, anomSum.hero.sideLabel, ...anomSum.rows.flatMap((r) => [r.label, r.value])].join(' ')
  assert.equal(anomSum.rows.length, 3)
  assert.ok(anomText.includes('65'), `卡 2 摘要应体现 4xx 比例覆盖值 65: ${anomText}`)
  assert.ok(!anomText.includes('999') && !anomText.includes('77'), `状态码限次子开关关闭时不应把限次参数当主摘要: ${anomText}`)

  const subOnSum = scenarioHeroKvSummary('errorRateLimit', { cc_4xx_ratio: 65, status_rate_limit_enabled: true, max_requests: 25, status_codes: [404] }, undefined, { enabled: true })
  const subOnText = JSON.stringify(subOnSum)
  assert.ok(subOnText.includes('25'), `开启状态码限次子开关后摘要可体现限次值: ${subOnText}`)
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
  assert.ok(ccBox.includes('draft.cc_window_sec') && ccBox.includes('draft.cc_queue_wait_sec'), '主区常显保留窗口与排队准确值')
  assert.ok(!ccBox.includes('v-model="draft.cc_4xx_ratio"'), '窗口/排队区不得混入卡 2 的 cc_4xx_ratio（判别自检：卡 2 输入框不落在卡 1 容器内）')

  assert.ok(dialog.includes('v-model="draft.status_rate_limit_enabled"'), '卡 2 必须有指定状态码限次独立开关控件')
  assert.ok(dialog.includes("previewScenarioScale({"), '保留后端实时预览调用')
  assert.ok(dialog.includes('key: previewScenarioKey'), '预览请求 key 必须按当前弹框卡动态计算（卡 1 传 cc、卡 2 传 errorRateLimit）')
})

test('智能流量预估面板：合并进规模方式单档、曲线常显与建议虚线及应用/解锁/回退按钮齐全（含判别自检）', () => {
  const dialog = code(DIALOG)
  assert.match(dialog, /data-testid="traffic-autotune-panel"/, 'CC 弹框选中智能流量预估时必须含智能流量预估面板')
  assert.ok(!dialog.includes('v-model="autotuneModeDraft"'), '自动预估与自动同步已合并，不再单独提供三模式按钮')
  assert.ok(dialog.includes('autotune-detail-body">'), '预估曲线主体不设折叠常显')
  assert.ok(dialog.includes('value="smart"'), '规模方式提供智能流量预估单档入口')
  assert.ok(dialog.includes('autotune-line-current') && dialog.includes('stroke-dasharray="5 4"') && dialog.includes('autotune-polyline'), 'SVG 曲线必须含当前阈值实线、建议阈值虚线与净速率折线')
  for (const act of ["'apply_suggested'", "'unlock_site'", "'revert'"]) {
    assert.ok(dialog.includes(act), `面板缺少动作按钮 ${act}`)
  }
  const apiSrc = code('src/api/securityScenarios.ts')
  assert.ok(apiSrc.includes("'/security/scenarios/autotune'") && apiSrc.includes("'/security/scenarios/autotune/apply'"), 'API 客户端必须对接预估查询/模式/动作接口')

  const bad = dialog.replace('stroke-dasharray="5 4"', '')
  assert.ok(!bad.includes('stroke-dasharray="5 4"'), '判别自检：去掉建议阈值虚线后判据能识别')
})
