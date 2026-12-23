import { createIpMatcher, parseIPList, parseRefIds } from './securityStages.ts'
import { tSafe as t } from '../i18n/tSafe.ts'

export type IpQuickSide = 'deny' | 'allow' | 'trust'

export interface IpQuickPolicy {
  id: number
  name: string
  policy_type?: string
  ip_acl_mode: string
  ip_acl_list: string
  ip_acl_list_refs?: string
  ip_whitelist: string
  ip_whitelist_refs?: string
}

export interface IpQuickList {
  id: number
  name: string
  entry_count: number
  system?: boolean
  ref_policies?: Array<{ id: number; name: string }>
}

export interface IpQuickSource {
  key: string
  kind: 'list' | 'inline'
  name: string
  listId?: number
  policyId?: number
  entryCount: number
  exact: boolean
  matchedEntry: string
  policies: Array<{ id: number; name: string }>
}

interface IpQuickTarget {
  key: string
  kind: 'list' | 'policy'
  name: string
  listId?: number
  policyId?: number
  entryCount: number
  policies: Array<{ id: number; name: string }>
}

const familyOf = (policy: IpQuickPolicy): string => policy.policy_type || 'mixed'

const policySupportsSide = (policy: IpQuickPolicy, side: IpQuickSide): boolean => {
  const family = familyOf(policy)
  if (side === 'trust') return family === 'stage0' || family === 'mixed'
  if (family !== 'stage1' && family !== 'mixed') return false
  return policy.ip_acl_mode === side
}

const inlineOf = (policy: IpQuickPolicy, side: IpQuickSide): string[] =>
  parseIPList(side === 'trust' ? policy.ip_whitelist : policy.ip_acl_list)

const refsOf = (policy: IpQuickPolicy, side: IpQuickSide): number[] =>
  parseRefIds(side === 'trust' ? policy.ip_whitelist_refs : policy.ip_acl_list_refs)

const uniquePolicies = (policies: Array<{ id: number; name: string }>): Array<{ id: number; name: string }> => {
  const seen = new Set<number>()
  return policies.filter((policy) => {
    if (seen.has(policy.id)) return false
    seen.add(policy.id)
    return true
  })
}

/**
 * IP 快捷弹框的唯一成员/目标模型：只描述名单成员，不计算规则上的访问结果。
 * 策略是否停用、ACL 是否启用均不影响“IP 是否在名单里”这一事实。
 */
export const buildIpQuickModel = (
  ipRaw: string,
  policies: IpQuickPolicy[],
  lists: IpQuickList[],
  entries: Record<number, string[]>,
): Record<IpQuickSide, { sources: IpQuickSource[]; targets: IpQuickTarget[] }> => {
  const ip = ipRaw.trim()
  // 探针 IP 只解析一次（createIpMatcher 预解析 + CIDR 解析缓存单源）：弹框
  // 输入每次击键都重建整表模型，逐条 entryMatchesIp 会把同一 IP 重复解析
  // N 条名单 × 3 侧（内置威胁名单数万条时是主线程卡顿源）。
  const matchesIp = createIpMatcher(ip)
  const ipLower = ip.toLowerCase()
  const listById = new Map(lists.map((list) => [list.id, list]))
  // 名单级单次遍历 + 记忆化：同一名单被多条策略（或 deny/allow/trust 三侧）引用时，
  // 每次击键只对它做一次全量扫描——旧实现放在「策略 × 侧」双重循环里按引用次数
  // 重复全扫（5 万条名单 × 3 策略时每击键 7ms 级）。exact 判定折进同一趟遍历，
  // 不再命中后二次 some 全扫。首条命中语义与旧 find 一致（按条目顺序取首条）。
  const listScanCache = new Map<number, { matchedEntry: string | null; exact: boolean }>()
  const scanList = (listId: number): { matchedEntry: string | null; exact: boolean } => {
    const cached = listScanCache.get(listId)
    if (cached) return cached
    const listEntries = entries[listId] ?? []
    let matchedEntry: string | null = null
    let exact = false
    for (const entry of listEntries) {
      if (matchedEntry === null && matchesIp(entry)) matchedEntry = entry
      if (!exact && entry.toLowerCase() === ipLower) exact = true
      if (matchedEntry !== null && exact) break
    }
    const scan = { matchedEntry, exact }
    listScanCache.set(listId, scan)
    return scan
  }
  const result: Record<IpQuickSide, { sources: IpQuickSource[]; targets: IpQuickTarget[] }> = {
    deny: { sources: [], targets: [] },
    allow: { sources: [], targets: [] },
    trust: { sources: [], targets: [] },
  }

  for (const side of ['deny', 'allow', 'trust'] as const) {
    const sourceMap = new Map<string, IpQuickSource>()
    const targetMap = new Map<string, IpQuickTarget>()
    for (const policy of policies) {
      if (!policySupportsSide(policy, side)) continue
      const inline = inlineOf(policy, side)
      const refs = refsOf(policy, side)
      const inlineHit = inline.find(matchesIp)
      if (inlineHit) {
        sourceMap.set(`inline:${policy.id}`, {
          key: `inline:${policy.id}`,
          kind: 'inline',
          name: policy.name,
          policyId: policy.id,
          entryCount: inline.length,
          exact: inline.some((e) => e.toLowerCase() === ipLower),
          matchedEntry: inlineHit,
          policies: [{ id: policy.id, name: policy.name }],
        })
      }

      let sideHit = Boolean(inlineHit)
      let writableRefCount = 0
      for (const listId of refs) {
        const list = listById.get(listId)
        if (!list || list.system) continue
        writableRefCount += 1
        const scan = scanList(listId)
        if (scan.matchedEntry !== null) {
          sideHit = true
          const key = `list:${listId}`
          const existing = sourceMap.get(key)
          if (existing) existing.policies = uniquePolicies([...existing.policies, { id: policy.id, name: policy.name }])
          else {
            sourceMap.set(key, {
              key,
              kind: 'list',
              name: list.name,
              listId,
              entryCount: list.entry_count,
              exact: scan.exact,
              matchedEntry: scan.matchedEntry,
              policies: list.ref_policies?.length ? [...list.ref_policies] : [{ id: policy.id, name: policy.name }],
            })
          }
        }
        if (scan.matchedEntry === null) {
          const key = `list:${listId}`
          if (!targetMap.has(key)) {
            targetMap.set(key, {
              key,
              kind: 'list',
              name: list.name,
              listId,
              entryCount: list.entry_count,
              policies: list.ref_policies?.length ? [...list.ref_policies] : [{ id: policy.id, name: policy.name }],
            })
          }
        }
      }

      // 没有可写引用名单时，沿用现有“创建名单并关联策略”的完整实现。
      if (writableRefCount === 0 && !sideHit) {
        targetMap.set(`policy:${policy.id}`, {
          key: `policy:${policy.id}`,
          kind: 'policy',
          name: t('common.app.ipQuickLists.newListTarget', { name: policy.name }),
          policyId: policy.id,
          entryCount: 0,
          policies: [{ id: policy.id, name: policy.name }],
        })
      }
    }
    result[side] = {
      sources: [...sourceMap.values()].sort((a, b) => a.name.localeCompare(b.name, 'zh-CN')),
      targets: [...targetMap.values()].sort((a, b) => a.kind === b.kind ? a.name.localeCompare(b.name, 'zh-CN') : a.kind === 'list' ? -1 : 1),
    }
  }
  return result
}
