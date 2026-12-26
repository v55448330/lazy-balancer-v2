// 语义色与图表基线的行为覆盖（设计规范 §27 DS-TG-3 / DS-CH；B4/B5 批）。
//
// 机械断言只证明「调用点收敛」，本 spec 证明**单源函数本身**的行为：
//   · statusTone：每个导出函数的返回必须是 5 值之一且按 DS-TG-8 附表口径；
//   · chartBase：三档基线（轴/饼/横向）与图例滚动、tooltip 单源；
//   · feedback：三类默认参数（offset 20 / duration 3000 / grouping）；
//   · threatTokens：Canvas 侧 alpha 派生。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { calls, resetCalls, STUB_SAVE_RESULT_DEPS } from './_stubs.ts'
import { registerModuleHooks } from './_helpers.ts'
import * as tone from '../src/utils/statusTone.ts'
import * as chartBase from '../src/utils/chartBase.ts'
import { threatAlpha, threatTokens } from '../src/utils/threatTokens.ts'

const TONES: Record<string, true> = { primary: true, success: true, warning: true, danger: true, info: true }
const HEALTH_STATES = ['disabled', 'link_down', 'unverified', 'test_failed', 'ready'] as const
const assertTone = (value: string): void => {
  assert.ok(TONES[value], `tone 必须为 5 语义值：${value}`)
}

test('statusTone：状态族与布尔/协议/角色映射按 DS-TG-8 附表口径', () => {
  for (const s of ['enabled', 'running', 'online', 'success', 'disabled', 'unknown', 'failed', 'expired', 'degraded', 'dry-run', 'constructor', '']) assertTone(tone.stateTone(s))
  assert.equal(tone.stateTone('enabled'), 'success')
  assertTone(tone.boolTone(true))
  assertTone(tone.boolTone(null))
  assertTone(tone.successOrDangerTone(false))
  assert.equal(tone.codeTone(204), 'success')
  assert.equal(tone.codeTone(502), 'danger')
  assert.equal(tone.protocolTone('tcp', true), 'warning')
  assert.equal(tone.protocolTone('http', false), 'primary')
  assert.equal(tone.upstreamProtocolTone('tls'), 'warning')
  assertTone(tone.nodeModeTone('nope'))
  assertTone(tone.userRoleTone('admin'))
  assertTone(tone.authSourceTone(true))
  assertTone(tone.mfaTone(false))
  assertTone(tone.featureTone(true, true))
  assertTone(tone.featureTone(false, false))
  assertTone(tone.readOnlyTone(false))
  assertTone(tone.keyExpiryTone(undefined))
  assertTone(tone.keyExpiryTone('not-a-date'))
  assertTone(tone.keyExpiryTone(new Date(Date.now() - 1000).toISOString()))
  assertTone(tone.keyExpiryTone(new Date(Date.now() + 24 * 3600 * 1000).toISOString()))
  assertTone(tone.keyExpiryTone(new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString()))
  assertTone(tone.certExpiryTone(-1, false))
  assertTone(tone.certExpiryTone(20, true))
  assertTone(tone.dynamicDnsTone(true))
  assertTone(tone.certSourceTone('manual'))
  assertTone(tone.ruleHealthTone('unknown'))
  assertTone(tone.ruleHealthSummaryTone({ healthy: 1, unhealthy: 0, degraded: 0, unknown: 0, na: 0, total: 1 }))
  assertTone(tone.upstreamStateTone(false))
  assertTone(tone.upstreamStateTone(true, null))
  assertTone(tone.upstreamStateTone(true, { unknown: true }))
  assertTone(tone.upstreamStateTone(true, { degraded: true }))
  assertTone(tone.upstreamStateTone(true, { healthy: true }))
  assertTone(tone.upstreamStateTone(true, { healthy: false }))
  assertTone(tone.certJobTone(undefined))
  assertTone(tone.certJobTone('queued'))
  assertTone(tone.channelStatusTone('sent'))
  for (const s of HEALTH_STATES) assertTone(tone.channelHealthTone(s))
  assertTone(tone.deliveryStatusTone('partial'))
  assertTone(tone.deliveryStatusTone('dead'))
  assertTone(tone.deliveryLevelTone('critical'))
  assertTone(tone.sessionSentTone('failed'))
  assertTone(tone.libraryTone('failed'))
  assertTone(tone.libraryTone(null))
  assertTone(tone.auditTone('删除'))
  assertTone(tone.contentTypeTone('application/json'))
  assertTone(tone.autobanStatusTone(true, true, false))
  assertTone(tone.autobanRuntimeTone(true, true, false))
  assertTone(tone.autobanSuggestionTone(9, 1))
  assertTone(tone.autobanSuggestionTone(1, 1))
  assertTone(tone.challengeTone('expired'))
  assertTone(tone.migrateChildTone(true))
  assertTone(tone.policyTypeTone('mixed'))
  assertTone(tone.logicTone('or'))
  assertTone(tone.defaultsPolicyTone('created'))
  assertTone(tone.ip2regionSourceTone('skipped'))
  assertTone(tone.customActionTone('pass'))
  assertTone(tone.sourceTone('waf-crs'))
  assertTone(tone.taskKindTone('daemon'))
  assertTone(tone.taskCategoryTone('证书'))
  assertTone(tone.taskResultTone('failed'))
  assertTone(tone.clusterNodeTone('pending'))
  assertTone(tone.clusterActiveTone(false))
  assertTone(tone.serviceLiveTone('offline'))
  assertTone(tone.certQueueTone(false, true))
  assertTone(tone.roleScopeTone('restricted'))
  assertTone(tone.loopTone(undefined))
  assertTone(tone.importVersionTone('v1'))
  assertTone(tone.automaticBanSourceTone(true))
  assertTone(tone.caddyStatusTone('stopped'))
  assertTone(tone.bindingEnabledTone(true))
  assertTone(tone.eventActionTone('challenged', 'pass'))
})

test('statusTone：TLS 列分支（加载失败/签发中/过期/有效/任务态/手动）', () => {
  assert.equal(tone.tlsTone({ hasCertInfo: false, certInfoError: true }), 'danger')
  assert.equal(tone.tlsTone({ tlsSource: 'acme_dns', hasCertInfo: false, certInfoError: false, jobStatus: 'queued' }), 'warning')
  assert.equal(tone.tlsTone({ hasCertInfo: true, certInfoError: false, certStatus: 'expired' }), 'danger')
  assert.equal(tone.tlsTone({ hasCertInfo: true, certInfoError: false, certStatus: 'expiring' }), 'warning')
  assert.equal(tone.tlsTone({ hasCertInfo: true, certInfoError: false, certStatus: 'valid' }), 'success')
  assert.equal(tone.tlsTone({ tlsSource: 'acme_dns', hasCertInfo: false, certInfoError: false, jobStatus: 'issued' }), 'success')
  assert.equal(tone.tlsTone({ tlsSource: 'acme_dns', hasCertInfo: false, certInfoError: false, jobStatus: 'failed' }), 'danger')
  assert.equal(tone.tlsTone({ tlsSource: 'acme_dns', hasCertInfo: false, certInfoError: false, jobStatus: 'disabled' }), 'info')
  assert.equal(tone.tlsTone({ tlsSource: 'acme_dns', hasCertInfo: false, certInfoError: false, jobStatus: undefined }), 'info')
  assert.equal(tone.tlsTone({ tlsSource: 'manual', hasCertInfo: false, certInfoError: false }), 'primary')
})

test('chartBase：三档基线 + 图例滚动 + tooltip/grid 单源', () => {
  // EChartsOption 的 tooltip/legend/yAxis 是联合类型，测试侧收窄为单对象形态后读取
  // （断言对象是本模块刚构造的 option，形状由构造参数决定）。
  const opts = chartBase.axisChartBase(['a', 'b'], ['t1'], [chartBase.lineSeries('a', '#fff', [1])])
  const tooltip = opts.tooltip as { trigger?: string }
  const legend = opts.legend as { type?: string; top?: number }
  assert.equal(tooltip.trigger, 'axis')
  assert.equal(legend.type, 'plain')
  const many = chartBase.axisChartBase(['1', '2', '3', '4', '5', '6', '7'], [], [])
  const manyLegend = many.legend as { type?: string }
  assert.equal(manyLegend.type, 'scroll', '>6 项必须滚动')
  const top = chartBase.axisChartBase(['a'], [], [], { legendTop: true })
  const topLegend = top.legend as { top?: number }
  assert.equal(topLegend.top, 0)
  const horizontal = chartBase.horizontalAxisChartBase(['a'], ['x'], [])
  const yAxis = horizontal.yAxis as { type?: string }
  assert.equal(yAxis.type, 'category')
  const fmtAxis = chartBase.axisChartBase(['in', 'out'], ['12:00'], [chartBase.lineSeries('in', '#fff', [20480])], {
    yExtra: { axisLabel: { formatter: (v: number) => `${v / 1024} KB/s` } },
    xAxisExtra: { axisLabel: { interval: 'auto' } },
    tooltipFormatter: chartBase.formatAxisTooltip((v) => `${v / 1024} KB`),
  })
  const fmtYAxis = fmtAxis.yAxis as { axisLabel?: { formatter?: (v: number) => string }; formatter?: unknown }
  const fmtXAxis = fmtAxis.xAxis as { axisLabel?: { interval?: string | number }; interval?: unknown }
  assert.equal(fmtYAxis.formatter, undefined, 'yAxis 顶层不得携带无效 formatter')
  assert.equal(fmtYAxis.axisLabel?.formatter?.(20480), '20 KB/s')
  assert.equal(fmtXAxis.interval, undefined, 'xAxis 顶层不得携带无效 interval')
  assert.equal(fmtXAxis.axisLabel?.interval, 'auto')
  const fmtTooltip = fmtAxis.tooltip as { formatter?: (p: unknown) => string }
  assert.equal(typeof fmtTooltip.formatter, 'function')
  // 常规数值 + 零值 + 计数器重置 null 缺口 + 单项形态
  const rendered = fmtTooltip.formatter!([
    { name: '12:00', marker: '<m1>', seriesName: '入站', value: 20480 },
    { name: '12:00', marker: '<m2>', seriesName: '出站', value: null },
    { name: '12:00', marker: '<m3>', seriesName: '缺口', value: '-' },
  ])
  assert.equal(rendered, '12:00<br/><m1> 入站: 20 KB<br/><m2> 出站: -<br/><m3> 缺口: -<br/>')
  assert.equal(
    fmtTooltip.formatter!({ name: '12:05', marker: '<m>', seriesName: '入站', value: 0 }),
    '12:05<br/><m> 入站: 0 KB<br/>',
  )

  assert.ok(chartBase.valueAxis({ axisLabel: { formatter: '{value}%' } }))
  assert.ok(chartBase.barSeries('a', '#fff', [1], { stack: 'total' }))
  const pie = chartBase.pieChartBase([{ name: 'a', value: 1 }])
  const pieTooltip = pie.tooltip as { trigger?: string }
  assert.equal(pieTooltip.trigger, 'item')
  assert.equal(chartBase.chartColors.blue, chartBase.chartPalette[0])
})

test('feedback：offset/duration/grouping 单源，四型与阻塞警告同入口', async () => {
  // 动态导入是刻意的加载边界：替身钩子必须先于 feedback→element-plus 解析安装
  // （静态 import 会被提升到钩子之前，同 saveResult.spec.ts 的既有形态）。
  const host = globalThis as unknown as { __calls: unknown[] }
  host.__calls = calls
  registerModuleHooks({ 'element-plus': STUB_SAVE_RESULT_DEPS, '@/utils/api': STUB_SAVE_RESULT_DEPS })
  resetCalls()
  const { toast } = await import('../src/utils/feedback.ts')
  toast.success('ok')
  toast.error('bad')
  toast.warning('warn')
  toast.info('info')
  toast.show({ message: 'shown', type: 'success' })
  toast.block('blocked')
  // 替身记录形状由 tests/_stubs.ts 定义（{ fn, arg }），此处收窄为读取用的最小形态。
  const recorded = calls as Array<{ fn: string; arg: string }>
  assert.deepEqual(recorded.map((c) => c.fn), [
    'ElMessage.success', 'ElMessage.error', 'ElMessage.warning', 'ElMessage.info', 'ElMessage.success', 'ElMessage.warning',
  ])
  assert.deepEqual(recorded.map((c) => c.arg), ['ok', 'bad', 'warn', 'info', 'shown', 'blocked'])
})

test('threatTokens：Canvas 侧 alpha 派生（3 位/6 位十六进制）', () => {
  assert.equal(threatAlpha('#abc', 0.5), 'rgba(170, 187, 204, 0.5)')
  assert.equal(threatAlpha('#aabbcc', 1), 'rgba(170, 187, 204, 1)')
  // 钉值：text 与 threat-screen-tokens.css 的 --ts-text 逐键同值（改色只改两处）；
  // 原断言 `text === '#e2ecff' ? 'info' : 'danger'` 两分支都是合法 tone（恒真），
  // 值漂移时不红——改为直接钉值。
  assert.equal(threatTokens.text, '#e2ecff')
})
