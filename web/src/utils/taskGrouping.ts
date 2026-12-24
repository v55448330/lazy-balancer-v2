/**
 * 任务监控「按场景分组」的分组逻辑（DS-TB-28）。
 *
 * 分类是任务表上方的页签：`全部` + 各分类（带计数）。本文件只做展示归拢，顺序取 categoryOrder 单源；
 * 未登记分类排在最后。表格 data 只含任务行——分类页签只切换筛选，不往表格里插行。
 */

import { hasOwn } from './hasOwn.ts'

/** 分类展示顺序（安全防护 → 证书 → 备份 → 云服务 → 集群 → 系统 → 通知）；未登记分类排最后。 */
export const categoryOrder: Record<string, number> = { '安全防护': 0, '证书': 1, '备份': 2, '云服务': 3, '集群': 4, '系统': 5, '通知': 6 }

interface TaskCategoryTab {
  /** `all` 或后端下发的分类码 */
  key: string
  /** 该分类在 countRows 里的行数（`all` = countRows 总数） */
  count: number
}

const categoryRank = (category: string): number => (hasOwn(categoryOrder, category) ? categoryOrder[category] as number : 9)

/**
 * 分类页签集合：页签来自 allRows 里出现过的分类（筛空的分类页签仍在，计数 0——否则选中的页签
 * 会在筛选时凭空消失），计数取自 countRows（当前类型 / 关键词筛选后的行，不含分类筛选）。
 */
export const listTaskCategories = <T extends { category: string }>(allRows: readonly T[], countRows: readonly T[]): TaskCategoryTab[] => {
  const present = new Set<string>()
  const counts = new Map<string, number>()
  for (const row of allRows) present.add(row.category)
  for (const row of countRows) {
    present.add(row.category)
    counts.set(row.category, (counts.get(row.category) ?? 0) + 1)
  }
  return [
    { key: 'all', count: countRows.length },
    ...[...present]
      .sort((a, b) => categoryRank(a) - categoryRank(b) || a.localeCompare(b))
      .map((key) => ({ key, count: counts.get(key) ?? 0 })),
  ]
}
