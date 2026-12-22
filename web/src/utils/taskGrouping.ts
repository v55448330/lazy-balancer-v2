/**
 * 任务监控「按场景分组」的分组逻辑（DS-TB-28）。
 *
 * 只做展示归拢：按分类把任务行排成「同分类相邻」，顺序取 categoryOrder 单源；
 * 未登记分类排在最后。不改行本身、不丢行、不重复行——分页 / 筛选 / row-key 全部沿用。
 */

import { hasOwn } from './hasOwn.ts'

/** 分类展示顺序（安全防护 → 证书 → 备份 → 集群 → 系统 → 通知）；未登记分类排最后。 */
export const categoryOrder: Record<string, number> = { '安全防护': 0, '证书': 1, '备份': 2, '集群': 3, '系统': 4, '通知': 5 }

interface CategoryGroup<T> {
  category: string
  rows: T[]
}

const categoryRank = (category: string): number => (hasOwn(categoryOrder, category) ? categoryOrder[category] as number : 9)

/** 把任务行按分类归拢成有序分组；组内保持原相对顺序（稳定）。 */
export const groupTasksByCategory = <T extends { category: string }>(rows: readonly T[]): Array<CategoryGroup<T>> => {
  const byCategory = new Map<string, T[]>()
  for (const row of rows) {
    const bucket = byCategory.get(row.category)
    if (bucket) bucket.push(row)
    else byCategory.set(row.category, [row])
  }
  return [...byCategory.entries()]
    .sort(([a], [b]) => categoryRank(a) - categoryRank(b) || a.localeCompare(b))
    .map(([category, grouped]) => ({ category, rows: grouped }))
}
