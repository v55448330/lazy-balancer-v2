// 双场景参数归属与建议值映射（纯函数，零 Vue/i18n 实例依赖）：
// 保留两张场景卡（CC 流量防护 / 异常行为限制），但最终落地为同一组 CC 托管策略行。
// 卡 1 管触发动作、人机验证与速率/窗口；卡 2 管 4xx 比例/次数、样本下限与多 UA 异常判据；
// 两卡共享同一强度档位与 cc_multiplier 松紧系数，规模来源社区版手动、专业版可自动预估。

import { hasOwn } from '../../../utils/hasOwn.ts'

export interface ScenarioSettingsExtra {
  ccMultiplier?: number
  scaleMode?: 'off' | 'manual' | 'smart'
  siteScale?: { mode: 'off' | 'manual' | 'smart'; manualScale: string }
}

export interface CCSuggestedRow {
  window?: number
  min_requests?: number
  rps_limit?: number
  ratio_4xx?: number
  count_4xx?: number
  ua_threshold?: number
}

const CC_SUGGESTED_FIELD_MAP: Record<string, keyof CCSuggestedRow> = {
  cc_window_sec: 'window',
  cc_4xx_ratio: 'ratio_4xx',
  cc_4xx_count: 'count_4xx',
  cc_min_requests: 'min_requests',
  cc_ua_threshold: 'ua_threshold',
}

/** 从后端 scale_effective 真实模板产物行取某参数的建议值（与引擎最终下发值同源）。 */
export const ccSuggestedValueForKey = (row: CCSuggestedRow | null | undefined, paramKey: string): number | null => {
  const field = hasOwn(CC_SUGGESTED_FIELD_MAP, paramKey) ? CC_SUGGESTED_FIELD_MAP[paramKey] : undefined
  if (!row || !field) return null
  const v = row[field]
  return typeof v === 'number' && Number.isFinite(v) ? v : null
}

/** 统计站点列表里最常见的手动规模档（无手动档时默认企业/普通业务档 business）。 */
export const ccDominantManualScale = (sites: ReadonlyArray<{ scale?: string }>): string => {
  const counts = new Map<string, number>()
  for (const s of sites) {
    const k = typeof s.scale === 'string' ? s.scale.trim() : ''
    if (k) counts.set(k, (counts.get(k) ?? 0) + 1)
  }
  for (const k of ['business', 'personal', 'heavy', 'api']) {
    if ((counts.get(k) ?? 0) > 0) {
      let best = k
      for (const c of ['business', 'personal', 'heavy', 'api']) {
        if ((counts.get(c) ?? 0) > (counts.get(best) ?? 0)) best = c
      }
      return best
    }
  }
  return 'business'
}

/** 预览建议值对应的规模档：手动模式看所选规模档；自动模式看当前站点最集中的规模档（无则 business）。 */
export const ccDominantScaleKey = (
  sites: ReadonlyArray<{ protocol?: string; scale?: string; estimated_scale?: string; enabled?: boolean; unsupported?: string[] }>,
  manualScale: string,
  scaleMode: string,
): string => {
  if (scaleMode === 'manual') return manualScale || 'business'
  const counts = new Map<string, number>()
  for (const s of sites) {
    if (s.protocol === 'tcp' || s.enabled === false) continue
    if (Array.isArray(s.unsupported) && s.unsupported.includes('cc')) continue
    const sk = s.scale || s.estimated_scale || ''
    if (sk) counts.set(sk, (counts.get(sk) ?? 0) + 1)
  }
  let best = 'business'
  let bestN = -1
  for (const k of ['personal', 'business', 'heavy', 'api']) {
    const n = counts.get(k) ?? 0
    if (n > bestN && n > 0) { best = k; bestN = n }
  }
  return best
}

export const CC_CARD_OVERRIDE_KEYS = ['cc_window_sec', 'cc_queue_wait_sec'] as const
export const ANOMALY_CARD_OVERRIDE_KEYS = ['cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests', 'cc_4xx_count'] as const

export interface SplitCardOverrideDraft {
  cc_window_sec?: number | null
  cc_queue_wait_sec?: number | null
  cc_4xx_ratio?: number | null
  cc_ua_threshold?: number | null
  cc_min_requests?: number | null
  cc_4xx_count?: number | null
  cc_session_anomaly?: boolean
  status_rate_limit_enabled?: boolean
}

const putOptionalNumber = (target: Record<string, unknown>, key: string, val: number | null | undefined): void => {
  if (val !== null && val !== undefined && Number.isFinite(val)) target[key] = val
  else delete target[key]
}

export const applySplitCardOverrides = (
  baseParams: Record<string, unknown>,
  cardKey: string,
  draft: SplitCardOverrideDraft,
): Record<string, unknown> => {
  const params: Record<string, unknown> = { ...(baseParams ?? {}) }
  if (cardKey === 'cc') {
    for (const k of CC_CARD_OVERRIDE_KEYS) putOptionalNumber(params, k, draft[k])
    // 迁移前可能残留在 cc params 里的异常判据键一并清掉，保证卡 1 只存自己的参数。
    for (const k of ANOMALY_CARD_OVERRIDE_KEYS) delete params[k]
    delete params.cc_session_anomaly
    delete params.status_rate_limit_enabled
    return params
  }
  if (cardKey === 'errorRateLimit') {
    for (const k of ANOMALY_CARD_OVERRIDE_KEYS) putOptionalNumber(params, k, draft[k])
    if (draft.cc_session_anomaly === false) params.cc_session_anomaly = false
    else delete params.cc_session_anomaly
    params.status_rate_limit_enabled = draft.status_rate_limit_enabled === true
    delete params.cc_window_sec
    delete params.cc_queue_wait_sec
    return params
  }
  return params
}

export interface AutotuneRuleMessageInput {
  method: string
  p85: number
  suggestedRps: number
  suggestedBase: number
  coveredHours: number
  sampleEnough: boolean
}

export interface AutotuneRuleMessage {
  key: string
  args: Record<string, string | number>
}

/** 规则算式只产词条键与参数，展示文案全部由 locales 词条按所选语言渲染（禁硬编码中文）。 */
export const buildAutotuneRuleMessage = (spec: AutotuneRuleMessageInput): AutotuneRuleMessage => {
  const basis = String(Math.round(spec.p85 * 10) / 10)
  const target = String(Math.round(spec.suggestedRps * 10) / 10)
  const hours = String(Math.round(spec.coveredHours * 10) / 10)
  const daily = spec.method === 'daily_avg'
  if (!spec.sampleEnough) {
    return {
      key: daily ? 'autotuneRuleColdDaily' : 'autotuneRuleColdHourly',
      args: { hours, base: spec.suggestedBase },
    }
  }
  return {
    key: daily ? 'autotuneRuleDaily' : 'autotuneRuleHourly',
    args: { basis, target, base: spec.suggestedBase },
  }
}
