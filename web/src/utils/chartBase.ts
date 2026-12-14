// 全站图表基线（DESIGN_SPEC §27 DS-CH / 设计系统 v1.1 §2.1）：所有 ECharts 图必须
// 经本模块构建 option——tooltip / legend / grid / 轴 / 序列参数只有这里一套。
//
// 规则（守卫 tests/dsChart.spec.ts 逐条钉住）：
//   · 页面禁写 tooltip/legend 对象字面量，禁 hex/rgb（色只从 designTokens 的 c1–c6 取）；
//   · 容器高度只三档（--chart-h-sm/md/lg 280/360/480），空态 EmptyState、加载态 el-skeleton；
//   · 图例 > 6 项自动滚动（type:'scroll'），字号 11；轴标签 10；tooltip 12。
//
// 视觉基线来源：Dashboard/SecurityOverview/TaskMonitor 三参考页（2026-11-19 提取），
// B5 批把三页自写 option 全部迁入。
import type {
  EChartsOption,
  LineSeriesOption,
  BarSeriesOption,
  PieSeriesOption,
  TooltipComponentFormatterCallbackParams,
  XAXisComponentOption,
  YAXisComponentOption,
} from 'echarts'
import { chart as chartSeriesColors, tokens } from '../designTokens.ts'

/** 类目轴扩展参数（强类型：编译期拦截顶层 interval 等无效键，必须嵌套在 axisLabel 内）。 */
type CategoryAxisExtra = Omit<Extract<XAXisComponentOption, { type?: 'category' }>, 'type' | 'data'>
/** 数值 Y 轴扩展参数（强类型：编译期拦截顶层 formatter，必须嵌套在 axisLabel 内）。 */
type ValueYAxisExtra = Omit<Extract<YAXisComponentOption, { type?: 'value' }>, 'type'>
/** 横向条形图数值 X 轴扩展参数。 */
type ValueXAxisExtra = Omit<Extract<XAXisComponentOption, { type?: 'value' }>, 'type'>

/** 轴触发图表同款 tooltip（白底 95% / 灰边 / 12px 常规字）。 */
const chartTooltip = {
  trigger: 'axis' as const,
  backgroundColor: tokens.surfaceCardFade,
  borderColor: tokens.border,
  textStyle: { color: tokens.textRegular, fontSize: 12 },
}

/** 轴触发图表数值格式化 tooltip：逐序列格式化数值，计数器重置等 null/'-' 缺口显示 '-'。 */
export const formatAxisTooltip = (
  formatValue: (value: number) => string,
): ((params: TooltipComponentFormatterCallbackParams) => string) => (params) => {
  const items = Array.isArray(params) ? params : [params]
  let result = `${items[0]?.name ?? ''}<br/>`
  items.forEach((item) => {
    const raw = item.value
    const num = raw === null || raw === undefined || raw === '' || raw === '-' ? NaN : Number(raw)
    const formatted = Number.isFinite(num) ? formatValue(num) : '-'
    result += `${item.marker ?? ''} ${item.seriesName ?? ''}: ${formatted}<br/>`
  })
  return result
}

/** 类目轴（灰轴线 / 10px 浅灰标签）；extra 可追加 axisLabel.interval 等页面级参数。 */
const categoryAxis = (data: string[], extra?: CategoryAxisExtra): EChartsOption['xAxis'] => {
  const { axisLabel, axisLine, ...rest } = extra ?? {}
  return {
    type: 'category',
    data,
    axisLine: { lineStyle: { color: tokens.border }, ...(axisLine ?? {}) },
    axisLabel: { fontSize: 10, color: tokens.textMuted, ...(axisLabel ?? {}) },
    ...rest,
  }
}

/** 数值轴（无轴线 / 浅灰分隔线 / 10px 标签）。 */
export const valueAxis = (extra?: ValueYAxisExtra): EChartsOption['yAxis'] => {
  const { axisLabel, splitLine, ...rest } = extra ?? {}
  return {
    type: 'value',
    axisLine: { show: false },
    axisLabel: { fontSize: 10, color: tokens.textMuted, ...(axisLabel ?? {}) },
    splitLine: { lineStyle: { color: tokens.borderSubtle }, ...(splitLine ?? {}) },
    ...rest,
  }
}

/** 折线序列基线：smooth / 2px 线 / 10% 面积 / 无符号点（点数 <2 时由调用方开符号）。 */
export const lineSeries = (name: string, color: string, data: (number | null)[], extra?: Partial<LineSeriesOption>): LineSeriesOption => ({
  name,
  type: 'line',
  color,
  data,
  smooth: true,
  showSymbol: false,
  lineStyle: { color, width: 2 },
  areaStyle: { color: `${color}1a` },
  ...extra,
})

/** 柱序列基线（可 stack）。 */
export const barSeries = (name: string, color: string, data: number[], extra?: Partial<BarSeriesOption>): BarSeriesOption => ({
  name,
  type: 'bar',
  data,
  itemStyle: { color },
  ...extra,
})

/** 环形饼序列（45%/68%、白描边 2、4px 圆角、默认不显示标签）。 */
const donutSeries = (
  data: { name: string; value: number; itemStyle?: { color: string } }[],
  extra?: Partial<PieSeriesOption>,
): PieSeriesOption => ({
  type: 'pie',
  radius: ['45%', '68%'],
  center: ['50%', '44%'],
  itemStyle: { borderRadius: 0, borderColor: tokens.surfaceCard, borderWidth: 2 },
  label: { show: false },
  data,
  ...extra,
})

/** 轴触发图表基线：tooltip + legend（>6 项自动滚动）+ grid + 类目/数值轴。 */
export const axisChartBase = (
  legend: string[],
  xData: string[],
  series: EChartsOption['series'],
  opts?: {
    yExtra?: ValueYAxisExtra
    xAxisExtra?: CategoryAxisExtra
    legendTop?: boolean
    grid?: EChartsOption['grid']
    tooltipFormatter?: (params: TooltipComponentFormatterCallbackParams) => string
  },
): EChartsOption => ({
  tooltip: opts?.tooltipFormatter ? { ...chartTooltip, formatter: opts.tooltipFormatter } : chartTooltip,
  legend: {
    data: legend,
    icon: 'rect',
    type: legend.length > 6 ? 'scroll' : 'plain',
    ...(opts?.legendTop
      ? { top: 0, itemGap: 24, textStyle: { fontSize: 11, color: tokens.textSecondary } }
      : { bottom: 0, textStyle: { fontSize: 11, color: tokens.textSecondary } }),
  },
  grid: opts?.grid ?? (opts?.legendTop
    ? { left: 8, right: 16, top: 36, bottom: 8, containLabel: true }
    : { left: 8, right: 16, top: 15, bottom: 32, containLabel: true }),
  xAxis: categoryAxis(xData, opts?.xAxisExtra),
  yAxis: valueAxis(opts?.yExtra),
  series,
})

/** 横向条形基线（类目在 y 轴；长标题左对齐留白）。 */
export const horizontalAxisChartBase = (
  legend: string[],
  categories: string[],
  series: EChartsOption['series'],
  opts?: { xExtra?: ValueXAxisExtra },
): EChartsOption => {
  const { axisLabel, splitLine, ...xRest } = opts?.xExtra ?? {}
  return {
    tooltip: chartTooltip,
    legend: { data: legend, icon: 'rect', type: legend.length > 6 ? 'scroll' : 'plain', bottom: 0, textStyle: { fontSize: 11, color: tokens.textSecondary } },
    grid: { left: 8, right: 24, top: 15, bottom: 32, containLabel: true },
    xAxis: {
      type: 'value',
      axisLine: { show: false },
      axisLabel: { fontSize: 10, color: tokens.textMuted, ...(axisLabel ?? {}) },
      splitLine: { lineStyle: { color: tokens.borderSubtle }, ...(splitLine ?? {}) },
      ...xRest,
    },
    yAxis: { type: 'category', data: categories, axisLine: { lineStyle: { color: tokens.border } }, axisLabel: { fontSize: 10, color: tokens.textSecondary, width: 90, overflow: 'truncate' } },
    series,
  }
}

/** 饼图基线：item tooltip + 底部滚动 legend。 */
export const pieChartBase = (
  data: { name: string; value: number; itemStyle?: { color: string } }[],
  opts?: { seriesExtra?: Partial<PieSeriesOption> },
): EChartsOption => ({
  tooltip: { ...chartTooltip, trigger: 'item' as const },
  legend: { bottom: 0, type: 'scroll', icon: 'rect', textStyle: { fontSize: 11, color: tokens.textSecondary } },
  series: [donutSeries(data, opts?.seriesExtra)],
})

/** 类目色序 c1–c6（饼图/分布图按序取色，>6 类循环）。 */
export const chartPalette = chartSeriesColors

/** 图表语义色（c1–c6 唯一色序；c6 只作第 6 序列）。 */
export const chartColors = {
  blue: chartSeriesColors[0],
  green: chartSeriesColors[1],
  purple: chartSeriesColors[2],
  orange: chartSeriesColors[3],
  red: chartSeriesColors[4],
  cyan: chartSeriesColors[5],
} as const
