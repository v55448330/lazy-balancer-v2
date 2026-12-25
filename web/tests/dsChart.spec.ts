// 图表守卫（DESIGN_SPEC §27 家族「图表」DS-CH-1/2/3/4/8/9/10/12；B5 批）。
//
// 条款 → 断言映射：
//   DS-CH-1 只经 v-chart + chartBase（禁 echarts.init / 手搓 div）        → test 1
//   DS-CH-2 色值只来自 designTokens c1–c6（由 dsColor 拦字面量）           → test 1（chartBase）
//   DS-CH-3 页面禁写 tooltip/legend/title 对象字面量                      → test 2
//   DS-CH-4 容器高度只 --chart-h-sm/md/lg（页面禁 px/内联高度）            → test 3
//   DS-CH-8 空态 EmptyState（禁纯文字/裸 el-empty）                        → test 4
//   DS-CH-9 加载态 el-skeleton（tm-skeleton 已删）                         → test 4
//   DS-CH-10 autoresize 必开；禁自写 resize 监听                           → test 1
//   DS-CH-12 图表卡结构 SectionCard.chart-card > .chart-body--*；无 ChartCard → test 3/5
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, source, webFiles } from './_helpers.ts'

const VUE = webFiles('src', ['.vue'])
/** 图表页（5 页 15 实例）——新增图表页必须在 ds-baseline 同提交登记。 */
const CHART_PAGES = [
  'src/views/Dashboard.vue',
  'src/views/notifications/NotificationCenter.vue',
  'src/views/security/SecurityOverview.vue',
  'src/views/settings/AccessStatsCards.vue',
  'src/views/settings/TaskMonitor.vue',
]
const TOOLTIP_OR_LEGEND = /\b(tooltip|legend|title):\s*\{/

test('DS-CH-1/2/10：图表只经 chartBase；autoresize 必开；禁 echarts.init 与 resize 手写', () => {
  // 自检（R-1 变异）：字面量判定必须命中手写 option，放行基线调用
  assert.equal(TOOLTIP_OR_LEGEND.test("const option = { tooltip: { trigger: 'axis' }, series: [] }"), true)
  assert.equal(TOOLTIP_OR_LEGEND.test('const option = axisChartBase([], [], [])'), false)

  const users = VUE.filter((f) => /<v-chart\b/.test(code(f)))
  assert.deepEqual(users.sort(), [...CHART_PAGES].sort(), `图表页必须固定为 5 页（新增须同提交登记）：${users.join(', ')}`)
  const total = VUE.reduce((n, f) => n + (code(f).match(/<v-chart\b/g)?.length ?? 0), 0)
  assert.equal(total, 15, '图表实例数 = 15（B5 基线）')

  const bad: string[] = []
  for (const f of CHART_PAGES) {
    const text = code(f)
    assert.match(text, /from '@\/utils\/chartBase'/, `${f} 必须从 chartBase 取图表基线`)
    assert.match(text, /(axisChartBase|pieChartBase|horizontalAxisChartBase)\(/, `${f} 必须实际调用 chartBase 构建 option`)
    if (/echarts\.init\(/.test(text)) bad.push(`${f}: echarts.init（统一走 vue-echarts + echarts 注册单点）`)
    if (/addEventListener\('resize'/.test(text)) bad.push(`${f}: 手写 resize 监听（用 autoresize）`)
    const charts = text.match(/<v-chart\b(?:[^>"']|"[^"]*"|'[^']*')*>/g) ?? []
    const noResize = charts.filter((tag) => !/\bautoresize\b/.test(tag))
    if (noResize.length > 0) bad.push(`${f}: ${noResize.length} 个 v-chart 缺 autoresize`)
  }
  assert.deepEqual(bad, [], bad.join('\n'))
})

test('DS-CH-3：页面 option 禁写 tooltip/legend/title 对象字面量（全部来自 chartBase）', () => {
  const bad = CHART_PAGES.filter((f) => TOOLTIP_OR_LEGEND.test(code(f)))
  assert.deepEqual(bad, [], `图表页禁写 tooltip/legend/title 字面量：${bad.join(', ')}`)
  const base = code('src/utils/chartBase.ts')
  assert.match(base, /export const axisChartBase/)
  assert.match(base, /export const pieChartBase/)
  assert.match(base, /legend\.length > 6 \? 'scroll'/, '图例 >6 项必须自动滚动（DS-CH-6）')
  assert.match(base, /fontSize:\s*11/, '图例字号 11')
  assert.match(base, /fontSize:\s*10/, '轴标签字号 10')
  assert.match(base, /fontSize:\s*12/, 'tooltip 字号 12')
})

test('DS-CH-4/12：容器高度只三档令牌；禁止 px/内联高度与自建容器类', () => {
  // 自检：内联 px 高度与自建容器必须被拦，令牌档必须放行
  assert.equal(/<v-chart[^>]*style="height:/.test('<v-chart :option="o" style="height: 260px" />'), true)
  assert.equal(/<v-chart[^>]*style="height:/.test('<div class="chart-body chart-body--sm"><v-chart :option="o" autoresize /></div>'), false)

  const css = source('src/styles/main.css')
  assert.match(css, /--chart-h-sm:\s*280px/)
  assert.match(css, /--chart-h-md:\s*360px/)
  assert.match(css, /--chart-h-lg:\s*480px/)
  assert.match(css, /\.chart-body--sm\s*\{\s*height:\s*var\(--chart-h-sm\)/, '图表容器只取令牌档')
  assert.match(css, /\.chart-skeleton\s*\{\s*height:\s*var\(--chart-h-sm\)/, '加载骨架与容器同档高')

  const bad: string[] = []
  for (const f of CHART_PAGES) {
    const text = code(f)
    if (/<v-chart\b(?:[^>"']|"[^"]*"|'[^']*')*style="height:/.test(text)) bad.push(`${f}: v-chart 内联 px 高度`)
    if (/\.(chart-container|tm-chart)\s*\{/.test(text)) bad.push(`${f}: 自建图表容器类（改 .chart-body--*）`)
    const charts = text.match(/<v-chart\b/g)?.length ?? 0
    const bodies = text.match(/chart-body--(sm|md|lg)/g)?.length ?? 0
    if (bodies < charts) bad.push(`${f}: ${charts} 个图表实例只有 ${bodies} 个 chart-body 容器`)
  }
  assert.deepEqual(bad, [], bad.join('\n'))
  assert.equal(VUE.some((f) => /\.chart-body--(?!sm|md|lg)/.test(code(f))), false, 'chart-body 修饰符只 sm/md/lg')
})

test('DS-CH-8/9：空态 EmptyState、加载态 el-skeleton（无自绘 shimmer/纯文字）', () => {
  const missing = CHART_PAGES.filter((f) => !/<EmptyState\b/.test(code(f)))
  assert.deepEqual(missing, [], `图表页必须有空态（EmptyState）：${missing.join(', ')}`)
  const shimmer = VUE.filter((f) => /tm-skeleton|tm-shimmer/.test(code(f)))
  assert.deepEqual(shimmer, [], `禁自绘骨架/纯文字空态：${shimmer.join(', ')}`)
  const skeletonPages = CHART_PAGES.filter((f) => /el-skeleton/.test(code(f)))
  assert.ok(skeletonPages.length >= 2, `加载态统一 el-skeleton（Dashboard/TaskMonitor 为首批消费页）：${skeletonPages.join(', ')}`)
})

test('DS-CH-12：不新增 ChartCard 组件；图表卡用 SectionCard.chart-card', () => {
  const exists = webFiles('src', ['.vue']).some((f) => f === 'src/components/common/ChartCard.vue')
  assert.equal(exists, false, '禁新增 ChartCard 组件（图表卡 = SectionCard + chart-body 契约）')
  const chartCards = CHART_PAGES.filter((f) => /class="chart-card"/.test(code(f)))
  assert.ok(chartCards.length >= 4, `图表卡必须挂 chart-card（SectionCard）：${chartCards.join(', ')}`)
})

test('DS-CH-2/4：chartBase 只从 designTokens 取色（c1–c6 / 令牌）', () => {
  const base = code('src/utils/chartBase.ts')
  assert.match(base, /from '\.\.\/designTokens(\.ts)?'/, 'chartBase 从 designTokens 取色')
  assert.doesNotMatch(base, /#[0-9a-fA-F]{3,8}\b/, 'chartBase 禁写色值字面量')
  assert.match(base, /export const chartPalette = chartSeriesColors/)
})

test('DS-CH-14：轴扩展参数禁顶层 formatter/interval，chartBase 强类型约束', () => {
  const TOP_Y_FORMATTER = /\b[xy]Extra\s*:\s*\{\s*(?:[^{}]*,\s*)?formatter\s*:/
  const TOP_X_INTERVAL = /\bxAxisExtra\s*:\s*\{\s*(?:[^{}]*,\s*)?interval\s*:/
  // R-1 判别自检：顶层误写必须命中，嵌套 axisLabel 必须放行
  assert.equal(TOP_Y_FORMATTER.test('{ yExtra: { formatter: formatBytes } }'), true)
  assert.equal(TOP_Y_FORMATTER.test('{ yExtra: { min: 0, formatter: formatBytes } }'), true)
  assert.equal(TOP_Y_FORMATTER.test('{ yExtra: { axisLabel: { formatter: formatBytes } } }'), false)
  assert.equal(TOP_X_INTERVAL.test("{ xAxisExtra: { interval: 'auto' } }"), true)
  assert.equal(TOP_X_INTERVAL.test("{ xAxisExtra: { boundaryGap: false, axisLabel: { interval: 3 } } }"), false)

  const bad: string[] = []
  for (const f of CHART_PAGES) {
    const text = code(f)
    if (TOP_Y_FORMATTER.test(text)) bad.push(`${f}: yExtra/xExtra 顶层出现 formatter（必须放进 axisLabel.formatter）`)
    if (TOP_X_INTERVAL.test(text)) bad.push(`${f}: xAxisExtra 顶层出现 interval（必须放进 axisLabel.interval）`)
  }
  assert.deepEqual(bad, [], bad.join('\n'))

  const base = code('src/utils/chartBase.ts')
  assert.doesNotMatch(base, /export const valueAxis = \(extra\?: Record<string, unknown>/, 'valueAxis 必须使用 ECharts 强类型而非 Record<string, unknown>')
  assert.doesNotMatch(base, /yExtra\?: Record<string, unknown>/, 'axisChartBase.yExtra 必须使用 ECharts 强类型')
  assert.doesNotMatch(base, /xAxisExtra\?: Record<string, unknown>/, 'axisChartBase.xAxisExtra 必须使用 ECharts 强类型')
})

test('DS-CH-15：堆叠折线面积只给底层序列描边（上层全零时不得盖住下层曲线）', () => {
  // 堆叠折线里上层序列的线画在「下层 + 本层」的高度上：本层全零时它与下层曲线逐点重合，
  // 后绘制者覆盖先绘制者，下层曲线整条被改色（零失败的成功曲线带红边，读起来像一直有失败）。
  const NO_STROKE = /lineStyle:\s*\{\s*width:\s*0\s*\}/
  /** 取出文本里每个 lineSeries( … ) 调用的完整文本（括号配平，参数里含 buckets.map(…) 这类嵌套）。 */
  const lineSeriesCalls = (text: string): string[] => {
    const calls: string[] = []
    let from = text.indexOf('lineSeries(')
    while (from >= 0) {
      let depth = 0
      let end = from
      for (; end < text.length; end++) {
        if (text[end] === '(') depth++
        else if (text[end] === ')' && --depth === 0) break
      }
      calls.push(text.slice(from, end + 1))
      from = text.indexOf('lineSeries(', end + 1)
    }
    return calls
  }
  /** 每张图（一个 axisChartBase( 调用）里，带 stack 的折线序列除第一个外都必须 lineStyle.width = 0。 */
  const offenders = (text: string): string[] => {
    const bad: string[] = []
    text.split('axisChartBase(').slice(1).forEach((chart, i) => {
      const stacked = lineSeriesCalls(chart).filter((call) => /\bstack\s*:/.test(call))
      stacked.slice(1).filter((call) => !NO_STROKE.test(call)).forEach((call) => {
        bad.push(`第 ${i + 1} 张图的上层堆叠折线仍描边：${call.slice(0, 60)}`)
      })
    })
    return bad
  }
  // 判别自检：上层堆叠折线描边必须命中，宽度 0 与非堆叠折线必须放行，两张图各自独立计数
  assert.equal(offenders("axisChartBase([], [], [lineSeries('a', c, d, { stack: 's' }), lineSeries('b', c, d, { stack: 's' })])").length, 1)
  assert.equal(offenders("axisChartBase([], [], [lineSeries('a', c, d, { stack: 's' }), lineSeries('b', c, d, { stack: 's', lineStyle: { width: 0 } })])").length, 0)
  assert.equal(offenders("axisChartBase([], [], [lineSeries('a', c, rows.map((r) => r.success), { stack: 's' }), lineSeries('b', c, rows.map((r) => r.failed), { stack: 's', lineStyle: { width: 0 } })])").length, 0)
  assert.equal(offenders("axisChartBase([], [], [lineSeries('a', c, d, { stack: 's' })]); axisChartBase([], [], [lineSeries('b', c, d, { stack: 's' })])").length, 0)
  assert.equal(offenders("axisChartBase([], [], [lineSeries('a', c, d), lineSeries('b', c, d)])").length, 0)

  const bad = CHART_PAGES.flatMap((f) => offenders(code(f)).map((line) => `${f}: ${line}`))
  assert.deepEqual(bad, [], bad.join('\n'))
})
