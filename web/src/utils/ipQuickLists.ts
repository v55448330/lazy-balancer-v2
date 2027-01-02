import { createIpMatcher, parseIPList, parseRefIds } from './securityStages.ts'
import { ipListCategoryKey } from './ipListCategoryLabel.ts'
import { sameBareIpAddress } from './ipAddress.ts'

/** 内联名单按目标裸 IP 过滤移除：大小写/压缩等价项一并移除，CIDR 网段与其它地址保留；
 *  found 表示重读列表里原先确有该裸地址（false 时调用方走幂等处理，不重复 PUT）。 */
export const planInlineIpRemoval = (entries: readonly string[], ip: string): { found: boolean; remaining: string[] } => ({
  found: entries.some((entry) => sameBareIpAddress(entry, ip)),
  remaining: entries.filter((entry) => !sameBareIpAddress(entry, ip)),
})

export type IpQuickSide = 'deny' | 'trust'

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
  category?: string
  scenario_key?: string
  system?: boolean
  preset_autoban?: boolean
  ref_policies?: Array<{ id: number; name: string }>
}

export interface IpQuickSource {
  key: string
  kind: 'list' | 'inline'
  name: string
  category?: string
  scenarioKey?: string
  listId?: number
  policyId?: number
  entryCount: number
  exact: boolean
  matchedEntry: string
  policies: Array<{ id: number; name: string }>
}

interface IpQuickTarget {
  key: string
  kind: 'list'
  name: string
  listId: number
  category?: string
  scenarioKey?: string
  entryCount: number
  policies: Array<{ id: number; name: string }>
}

// IP 快捷弹框可写目标名单：只读内置威胁名单（system=true 且非 preset_autoban）禁止写条目，
// 自动封禁名单由弹框底部独立的「自动封禁」段管理；
// trustedProxy（受信代理网段，写入会改变 XFF 信任解析）与 adminProtect（后台访问允许名单）
// 属特殊用途场景名单，即使 category='内网' 或被策略引用也不作快捷加入/移除目标。
// 两侧候选与弹框预取共用本谓词；分类判断经 ipListCategoryKey 转稳定英文键，不直接比较中文库值。
export const isIpQuickWritableList = (list: IpQuickList): boolean =>
  !(list.system && !list.preset_autoban)
  && !list.preset_autoban
  && list.scenario_key !== 'trustedProxy'
  && list.scenario_key !== 'adminProtect'

const familyOf = (policy: IpQuickPolicy): string => policy.policy_type || 'mixed'

const policySupportsSide = (policy: IpQuickPolicy, side: IpQuickSide): boolean => {
  const family = familyOf(policy)
  if (side === 'trust') return family === 'stage0' || family === 'mixed'
  if (family !== 'stage1' && family !== 'mixed') return false
  return policy.ip_acl_mode === 'deny'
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
 * 候选目标只来自已存在的可写地址列表（不新建名单）；allow 白名单侧不再建模。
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
  // 多条名单（内置威胁名单数万条时是主线程卡顿源）。
  const matchesIp = createIpMatcher(ip)
  // 名单级单次遍历 + 记忆化：候选侧每名单每击键最多全扫一次，exact 折进同一趟遍历。
  const listScanCache = new Map<number, { matchedEntry: string | null; exact: boolean }>()
  const scanList = (listId: number): { matchedEntry: string | null; exact: boolean } => {
    const cached = listScanCache.get(listId)
    if (cached) return cached
    const listEntries = entries[listId] ?? []
    let matchedEntry: string | null = null
    let exact = false
    for (const entry of listEntries) {
      if (matchedEntry === null && matchesIp(entry)) matchedEntry = entry
      if (!exact && sameBareIpAddress(entry, ip)) exact = true
      if (matchedEntry !== null && exact) break
    }
    const scan = { matchedEntry, exact }
    listScanCache.set(listId, scan)
    return scan
  }

  const sideRefs: Record<IpQuickSide, Set<number>> = { deny: new Set(), trust: new Set() }
  for (const policy of policies) {
    for (const side of ['deny', 'trust'] as const) {
      if (!policySupportsSide(policy, side)) continue
      for (const id of refsOf(policy, side)) sideRefs[side].add(id)
    }
  }

  const result: Record<IpQuickSide, { sources: IpQuickSource[]; targets: IpQuickTarget[] }> = {
    deny: { sources: [], targets: [] },
    trust: { sources: [], targets: [] },
  }

  for (const side of ['deny', 'trust'] as const) {
    const sourceMap = new Map<string, IpQuickSource>()
    const targetMap = new Map<string, IpQuickTarget>()
    for (const policy of policies) {
      if (!policySupportsSide(policy, side)) continue
      const inline = inlineOf(policy, side)
      const inlineHit = inline.find(matchesIp)
      if (inlineHit) {
        sourceMap.set(`inline:${policy.id}`, {
          key: `inline:${policy.id}`,
          kind: 'inline',
          name: policy.name,
          policyId: policy.id,
          entryCount: inline.length,
          exact: inline.some((e) => sameBareIpAddress(e, ip)),
          matchedEntry: inlineHit,
          policies: [{ id: policy.id, name: policy.name }],
        })
      }
    }

    for (const list of lists) {
      if (!isIpQuickWritableList(list)) continue
      // 黑名单候选：黑名单分类 ∪ 威胁情报/名单联动场景名单 ∪ deny 策略引用（排除信任类分类）。
      // 信任名单候选：trustSources 场景名单 ∪ 信任类分类 ∪ trust 策略引用。
      const catKey = ipListCategoryKey(list.category)
      const isTrustCat = catKey === 'intranet' || catKey === 'trust'
      const candidate = side === 'deny'
        ? catKey === 'blacklist'
          || list.scenario_key === 'threatIntel'
          || list.scenario_key === 'listLinkage'
          || (sideRefs.deny.has(list.id) && !isTrustCat)
        : list.scenario_key === 'trustSources'
          || isTrustCat
          || sideRefs.trust.has(list.id)
      if (!candidate) continue

      const listPolicies = list.ref_policies?.length
        ? [...list.ref_policies]
        : uniquePolicies(
            policies
              .filter((policy) => policySupportsSide(policy, side) && refsOf(policy, side).includes(list.id))
              .map((policy) => ({ id: policy.id, name: policy.name })),
          )
      const scan = scanList(list.id)
      const key = `list:${list.id}`
      if (scan.matchedEntry !== null) {
        sourceMap.set(key, {
          key,
          kind: 'list',
          name: list.name,
          listId: list.id,
          category: list.category,
          scenarioKey: list.scenario_key,
          entryCount: list.entry_count,
          exact: scan.exact,
          matchedEntry: scan.matchedEntry,
          policies: listPolicies,
        })
      } else {
        targetMap.set(key, {
          key,
          kind: 'list',
          name: list.name,
          listId: list.id,
          category: list.category,
          scenarioKey: list.scenario_key,
          entryCount: list.entry_count,
          policies: listPolicies,
        })
      }
    }

    result[side] = {
      sources: [...sourceMap.values()].sort((a, b) => a.name.localeCompare(b.name, 'zh-CN')),
      targets: [...targetMap.values()].sort((a, b) => a.name.localeCompare(b.name, 'zh-CN')),
    }
  }
  return result
}
