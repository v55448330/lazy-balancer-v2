// 表格列「按内容自适应」的唯一算法（DESIGN_SPEC §27.31 DS-TB-23，2026-11-26 用户裁定）。
//
// 为什么要量：`min-width` 列会随表格剩余宽度继续增长（规则表时间列实测 218px，
// 而时间文本只需 121px + 单元格内边距 12 = 133），多余留白把域名列挤窄。
// 时间/日期等定长文本列改为「内容自然宽 + 内边距」的定宽值，剩余宽度全部交给
// 内容列（min-width）。守卫用 CDP 量 textWidth + padding 与列宽差 ≤24。

let ctx: CanvasRenderingContext2D | null = null

const fontStack = (): string => {
  if (typeof document === 'undefined') return 'sans-serif'
  return getComputedStyle(document.body).fontFamily || 'sans-serif'
}

/** 文本在指定字号下的自然宽度（px）。 */
const textNaturalWidth = (text: string, fontSize = 13): number => {
  if (typeof document === 'undefined') return 0
  if (!ctx) ctx = document.createElement('canvas').getContext('2d')
  if (!ctx) return 0
  ctx.font = `${fontSize}px ${fontStack()}`
  return ctx.measureText(text).width
}

/**
 * 内容自适应列宽：max(样本自然宽) + 单元格左右内边距。
 * @param samples 放宽的样本文本（表头 + 最长内容）
 * @param padding 单元格左右内边距合计（el-table 默认 6+6）
 */
export const autoColumnWidth = (samples: readonly string[], opts: { fontSize?: number; padding?: number; min?: number } = {}): number => {
  const { fontSize = 13, padding = 12, min = 0 } = opts
  const widest = samples.reduce((acc, text) => Math.max(acc, textNaturalWidth(text, fontSize)), 0)
  return Math.max(min, Math.ceil(widest + padding))
}
