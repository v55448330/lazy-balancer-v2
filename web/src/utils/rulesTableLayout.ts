// 规则表列宽预算单源（三档 × 两语言）——DESIGN_SPEC §27.41 DS-TB-26。
//
// 档位按视口宽推导；表容器宽 = 视口 − 326（侧栏 220 + 页边 + 滚动条槽）：
//   宽档   zh ≥1580 / en ≥1660  2026-12-01 方案 B 预算原样；
//   中档   zh ≥1480 / en ≥1600  名称/域名先收到最小宽，换「操作列单行 + 表头单行不裁」；
//   紧凑档 更窄的视口            连中档都放不下时才收定宽列——按钮两行、英文长表头在空格处
//                               折成两行，是登记在案的取舍（DS-TB-26-4）。
// 每档「列宽合计 + 时间列」必须 ≤ 该档最小视口的容器宽：超出即横向滚动，fixed 操作列会盖住 Status 列
// （DS-TB-21-4，1568 / 1280 零横滚）。合计与断点由 tests/rulesTableLayout.spec.ts 从本表算出并钉住；
// 改列宽只改这里。

export type RulesTableTier = 'wide' | 'mid' | 'compact'
export type RulesTableLang = 'zh' | 'en'

export type RulesTableColumnId =
  | 'name'
  | 'domain'
  | 'protocol'
  | 'policy'
  | 'port'
  | 'upstreamType'
  | 'tls'
  | 'health'
  | 'updatedBy'
  | 'status'
  | 'actions'

interface TierWidths {
  readonly wide: number
  readonly mid: number
  readonly compact: number
}

interface RulesTableColumn {
  readonly id: RulesTableColumnId
  /** 列标签：`t()` 的词条键，或无词条的字面量（TLS）。 */
  readonly labelKey: string
  /** content = 弹性列（min-width，吸剩余宽度）；fixed = 短列（width）。 */
  readonly kind: 'content' | 'fixed'
  readonly zh: TierWidths
  readonly en: TierWidths
}

/** 表容器之外的固定宽（侧栏 + 页边 + 滚动条槽）。 */
export const RULES_TABLE_OUTSET = 326

/** 各档最小视口宽（含）；宽档与中档按语言分档。 */
export const RULES_TABLE_TIER_VIEWPORT: Readonly<Record<RulesTableTier, Readonly<Record<RulesTableLang, number>>>> = {
  compact: { zh: 1280, en: 1280 },
  mid: { zh: 1480, en: 1600 },
  wide: { zh: 1580, en: 1660 },
}

/** 更新时间列按内容自适应定宽（autoColumnWidth，实测 144）；预算按此值计入。 */
const TIME_COLUMN_WIDTH = 144

export const RULES_TABLE_COLUMNS: readonly RulesTableColumn[] = [
  // 短列宽度 = max(表头宽, 单元格最长内容宽) + 单元格内边距 12（中/宽档留余量）；
  // 紧凑档按 1280 容器 954 逐列压到内容下限，依据见 DESIGN_SPEC §27.41 预算表。
  // 弹性列的最小宽之比 = 剩余宽度的分配比（Element Plus 按 min-width 等比分配），域名列须分到 ≥60%（TB-23）。
  { id: 'name', labelKey: 'common.app.rules.common.ruleName', kind: 'content',
    zh: { wide: 96, mid: 88, compact: 64 }, en: { wide: 96, mid: 84, compact: 56 } },
  { id: 'domain', labelKey: 'common.app.rules.common.domain', kind: 'content',
    zh: { wide: 220, mid: 144, compact: 128 }, en: { wide: 140, mid: 136, compact: 96 } },
  { id: 'protocol', labelKey: 'common.app.rules.common.protocol', kind: 'fixed',
    zh: { wide: 84, mid: 76, compact: 76 }, en: { wide: 84, mid: 76, compact: 70 } },
  { id: 'policy', labelKey: 'common.app.rules.common.lbPolicy', kind: 'fixed',
    zh: { wide: 84, mid: 84, compact: 68 }, en: { wide: 100, mid: 92, compact: 60 } },
  { id: 'port', labelKey: 'common.app.rules.common.port', kind: 'fixed',
    zh: { wide: 52, mid: 44, compact: 44 }, en: { wide: 52, mid: 44, compact: 44 } },
  { id: 'upstreamType', labelKey: 'common.app.rules.common.upstreamType', kind: 'fixed',
    zh: { wide: 76, mid: 76, compact: 68 }, en: { wide: 116, mid: 108, compact: 76 } },
  { id: 'tls', labelKey: 'TLS', kind: 'fixed',
    zh: { wide: 76, mid: 76, compact: 76 }, en: { wide: 88, mid: 80, compact: 64 } },
  { id: 'health', labelKey: 'common.app.rules.common.health', kind: 'fixed',
    zh: { wide: 76, mid: 76, compact: 54 }, en: { wide: 96, mid: 96, compact: 88 } },
  { id: 'updatedBy', labelKey: 'common.app.rules.list.updatedBy', kind: 'fixed',
    zh: { wide: 68, mid: 68, compact: 58 }, en: { wide: 92, mid: 92, compact: 72 } },
  { id: 'status', labelKey: 'common.app.rules.common.status', kind: 'fixed',
    zh: { wide: 72, mid: 56, compact: 44 }, en: { wide: 72, mid: 56, compact: 54 } },
  { id: 'actions', labelKey: 'common.app.rules.common.actions', kind: 'fixed',
    zh: { wide: 200, mid: 200, compact: 120 }, en: { wide: 252, mid: 252, compact: 120 } },
]

/** 视口宽 → 档位。 */
export const rulesTableTier = (viewportWidth: number, isEn: boolean): RulesTableTier => {
  const lang: RulesTableLang = isEn ? 'en' : 'zh'
  if (viewportWidth >= RULES_TABLE_TIER_VIEWPORT.wide[lang]) return 'wide'
  return viewportWidth >= RULES_TABLE_TIER_VIEWPORT.mid[lang] ? 'mid' : 'compact'
}

/** 一档的列宽（不含按内容自适应的时间列）。 */
export const rulesTableColumnWidths = (tier: RulesTableTier, isEn: boolean): Record<RulesTableColumnId, number> => {
  const lang: RulesTableLang = isEn ? 'en' : 'zh'
  return Object.fromEntries(RULES_TABLE_COLUMNS.map((col) => [col.id, col[lang][tier]])) as Record<RulesTableColumnId, number>
}

/** 一档的列宽合计（含时间列）；`columns` 可传入改动过的副本，供守卫做判别自检。 */
export const rulesTableTierTotal = (
  columns: readonly RulesTableColumn[],
  tier: RulesTableTier,
  isEn: boolean,
): number => columns.reduce((sum, col) => sum + col[isEn ? 'en' : 'zh'][tier], TIME_COLUMN_WIDTH)
