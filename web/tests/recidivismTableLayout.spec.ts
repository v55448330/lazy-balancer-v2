// 累犯前科表列宽预算（DESIGN_SPEC §27.40 DS-TB-24，2026-12-04 用户裁定：列宽按内容分配，
// 1920×1080 下单元格不折行——弹框内表格与页面表格同标准；确实放不下才换其他方式）。
//
//   DS-TB-24 定宽之和 ≤ 容器（零横滚）+ 短列宽 = 内容预算（不折行、不留大片空白）
//     → 本文件（列声明解析 + 预算表）；时间列四件套另由 dsTable.spec DS-TB-22 钉住；
//       真实渲染的不折行 / 零横滚在 scripts/check-layout-standards.mjs「TB 封禁与累犯弹框」。
//
// 运行：cd web && npm test

import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code } from './_helpers.ts'

const TABLE = 'src/components/security/RecidivismTable.vue'

/** 宿主弹框 width="min(1200px, 94vw)"（SecurityEvents.vue）；DS-VW-1 验收基线 1920 → 取 1200。 */
const DIALOG_W_1920 = 1200
/** 弹框正文留白与边框、页签容器占用（1920×1080 实测：弹框 1200 → 表宽 1128）。 */
const TABLE_W_1920 = DIALOG_W_1920 - 72
/** 时间列：完整时间戳实测宽 133–138 + 单元格内边距 32 → 全站标准 176（DS-TB-22）。 */
const TIME_W = 176
const TIME_COL: Record<string, true> = { recidivismColLastBan: true, recidivismColLastEvent: true }
/** 各短列的内容预算（1920×1080 实测，中英取较长者）：32 + max(表头宽, 单元格最长内容宽)。
 *  状态列取三态里最宽的限时态标签「封禁中 · 23 小时 59 分」（用户裁定保留内联剩余时长）；
 *  下次封禁取英文「30 minutes」；操作列取英文表头「Actions」。 */
const CONTENT_BUDGET: Record<string, number> = {
  recidivismColStatus: 172.3,
  recidivismColHits24h: 83.5,
  recidivismColOffenses: 97.1,
  recidivismColNextBan: 103.1,
  recidivismColActions: 79.7,
}
/** 短列只允许比预算宽这么多（列宽按内容分配：不折行，也不留大片空白）。 */
const SLACK = 8
/** 身份列（IP + 归属地，唯一弹性列）的最小宽。 */
const IDENTITY_MIN = 220

type Col = { key: string; width: number; minWidth: number; isTime: boolean }

const columnsOf = (text: string): Col[] =>
  [...text.matchAll(/<el-table-column(?=[\s/>])(?:[^>"']|"[^"]*"|'[^']*')*>/g)].map((m) => ({
    key: (/\bt\('([^']+)'\)/.exec(m[0])?.[1] ?? '').split('.').pop() ?? '',
    width: Number(/\bwidth="(\d+)"/.exec(m[0])?.[1] ?? 0),
    minWidth: Number(/\bmin-width="(\d+)"/.exec(m[0])?.[1] ?? 0),
    isTime: /\bclass-name="[^"]*\bis-time\b/.test(m[0]),
  }))

const layoutViolations = (cols: Col[]): string[] => {
  const out: string[] = []
  const flex = cols.filter((c) => c.minWidth > 0)
  if (flex.length !== 1 || flex[0].key !== 'recidivismColIdentity') out.push(`弹性列必须只有身份列（现 ${flex.length} 个：${flex.map((c) => c.key).join('/') || '无'}）`)
  for (const c of cols) {
    if (TIME_COL[c.key]) {
      if (!c.isTime || c.width !== TIME_W || c.minWidth > 0) out.push(`「${c.key}」时间列须 is-time + 固定 width ${TIME_W}（现 ${c.width}${c.isTime ? '' : '、缺 is-time'}）`)
      continue
    }
    const budget = CONTENT_BUDGET[c.key]
    if (budget === undefined) continue
    if (c.minWidth > 0) out.push(`「${c.key}」短列须固定 width（不得 min-width）`)
    if (c.width < budget) out.push(`「${c.key}」宽 ${c.width} < 内容预算 ${budget}（折行）`)
    if (c.width > budget + SLACK) out.push(`「${c.key}」宽 ${c.width} 超出内容预算 ${budget} + ${SLACK}（空白过多）`)
  }
  if (flex[0] && flex[0].minWidth < IDENTITY_MIN) out.push(`身份列 min-width ${flex[0].minWidth} < ${IDENTITY_MIN}`)
  const fixed = cols.filter((c) => !c.minWidth).reduce((s, c) => s + c.width, 0)
  const identity = flex[0]?.minWidth ?? 0
  if (fixed + identity > TABLE_W_1920) out.push(`定宽之和 ${fixed} + 身份列 ${identity} > 1920 视口表宽 ${TABLE_W_1920}（横向滚动）`)
  return out
}

const col = (key: string, width: number, minWidth = 0, isTime = false): Col => ({ key, width, minWidth, isTime })

test('DS-TB-24：累犯前科表列宽预算（不折行、无大片空白、1920 零横滚）', () => {
  // R-1 判别自测（同一检测器）：
  // ① 2026-12-04 用户截图的旧列宽（时间列 160 折行、状态列 150 放不下限时态标签）必须判红；
  const old = [
    col('recidivismColIdentity', 0, 240), col('recidivismColStatus', 150), col('recidivismColHits24h', 90), col('recidivismColOffenses', 100),
    col('recidivismColLastBan', 160), col('recidivismColNextBan', 110), col('recidivismColLastEvent', 160), col('recidivismColActions', 100),
  ]
  const oldOut = layoutViolations(old)
  assert.ok(oldOut.some((v) => v.includes('recidivismColLastBan') && v.includes('时间列')), `旧时间列 160 必须判红：${oldOut.join('；')}`)
  assert.ok(oldOut.some((v) => v.includes('recidivismColStatus') && v.includes('折行')), `旧状态列 150 必须判放不下限时态标签：${oldOut.join('；')}`)
  // ② 状态列压到放不下限时态标签 → 判折行；③ 任一短列加宽到溢出表宽 → 判横向滚动。
  const thin = old.map((c) => (c.key === 'recidivismColStatus' ? col(c.key, 100) : c))
  assert.ok(layoutViolations(thin).some((v) => v.includes('recidivismColStatus') && v.includes('折行')))
  const wide = old.map((c) => (c.key === 'recidivismColActions' ? col(c.key, 160) : c))
  assert.ok(layoutViolations(wide).some((v) => v.includes('横向滚动')))

  const cols = columnsOf(code(TABLE))
  assert.equal(cols.length, Object.keys(CONTENT_BUDGET).length + Object.keys(TIME_COL).length + 1, '累犯前科表列数变化时同步更新预算表')
  assert.deepEqual(layoutViolations(cols), [])
})
