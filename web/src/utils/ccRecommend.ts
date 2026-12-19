/**
 * CC 防护「推荐配置」：按站点规模给出一组触发条件推荐值，供表单一键填入（仍可手动改）。
 *
 * 集群里每个节点各自按客户端 IP 计数，同一客户端的请求被分摊到各节点，所以「个数 / 速率」类
 * 阈值按节点数均摊（向上取整，并保留下限），「比例」类不变。统计窗口不随规模变化。
 */

export type CCSiteProfile = 'personal' | 'business' | 'heavy' | 'api'

const CC_SITE_PROFILES: readonly CCSiteProfile[] = ['personal', 'business', 'heavy', 'api']

/** 新建策略默认使用的档位。 */
export const CC_DEFAULT_PROFILE: CCSiteProfile = 'business'

export interface CCRecommendValues {
  /** 统计窗口（秒） */
  window: number
  /** 样本下限（个请求） */
  minRequests: number
  /** 请求速率（次/秒） */
  rpsLimit: number
  /** 4xx 比例（%），0 = 关闭 */
  ratio4xx: number
  /** 4xx 次数，0 = 关闭 */
  count4xx: number
  /** 多 UA 阈值（个不同 UA） */
  uaThreshold: number
  /** 是否启用多 UA 条件 */
  sessionAnomaly: boolean
}

/** 单节点基准值（节点数 = 1 时的推荐值）。 */
const SINGLE_NODE: Record<CCSiteProfile, CCRecommendValues> = {
  personal: { window: 10, minRequests: 20, rpsLimit: 20, ratio4xx: 90, count4xx: 30, uaThreshold: 5, sessionAnomaly: true },
  business: { window: 10, minRequests: 20, rpsLimit: 40, ratio4xx: 80, count4xx: 0, uaThreshold: 5, sessionAnomaly: true },
  heavy: { window: 10, minRequests: 50, rpsLimit: 120, ratio4xx: 80, count4xx: 0, uaThreshold: 10, sessionAnomaly: true },
  api: { window: 10, minRequests: 50, rpsLimit: 100, ratio4xx: 0, count4xx: 200, uaThreshold: 3, sessionAnomaly: true },
}

// 均摊后的下限：样本下限与 4xx 次数关闭提示要求「填 5 以上」，多 UA 阈值 1 等于「出现第二个 UA 即触发」。
const SHARE_FLOOR = { minRequests: 5, count4xx: 5, uaThreshold: 2 } as const

const share = (value: number, floor: number, nodes: number): number => (value > 0 ? Math.max(floor, Math.ceil(value / nodes)) : 0)

/** 某档位在给定节点数下的推荐值；节点数不是正整数时按单节点计。 */
export const ccRecommendValues = (profile: CCSiteProfile, nodes: number): CCRecommendValues => {
  const base = SINGLE_NODE[profile]
  const count = Number.isFinite(nodes) && nodes >= 1 ? Math.floor(nodes) : 1
  return {
    window: base.window,
    minRequests: share(base.minRequests, SHARE_FLOOR.minRequests, count),
    rpsLimit: share(base.rpsLimit, 1, count),
    ratio4xx: base.ratio4xx,
    count4xx: share(base.count4xx, SHARE_FLOOR.count4xx, count),
    uaThreshold: share(base.uaThreshold, SHARE_FLOOR.uaThreshold, count),
    sessionAnomaly: base.sessionAnomaly,
  }
}

/** 当前取值对应哪一档推荐值；与任何一档都不完全一致（任一项被手动改过）即为「自定义」。 */
export const ccMatchProfile = (values: CCRecommendValues, nodes: number): CCSiteProfile | 'custom' => {
  const same = (candidate: CCRecommendValues): boolean => candidate.window === values.window
    && candidate.minRequests === values.minRequests
    && candidate.rpsLimit === values.rpsLimit
    && candidate.ratio4xx === values.ratio4xx
    && candidate.count4xx === values.count4xx
    && candidate.uaThreshold === values.uaThreshold
    && candidate.sessionAnomaly === values.sessionAnomaly
  return CC_SITE_PROFILES.find((profile) => same(ccRecommendValues(profile, nodes))) ?? 'custom'
}
