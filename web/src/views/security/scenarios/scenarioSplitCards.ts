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

export const CC_CARD_OVERRIDE_KEYS = ['cc_queue_wait_sec'] as const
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
  if (cardKey !== 'cc') return params
  for (const k of CC_CARD_OVERRIDE_KEYS) putOptionalNumber(params, k, draft[k])
  // DS-SN-38：窗口/比例/次数/最小样本/UA/多 UA 全部归 level_param_keys（levelDraft）单源提交；
  // 本函数只写非档位的排队覆盖键，避免手改旧 draft 在改回推荐值后绕过 scenarioCommitLevelParams 回写。
  // 4xx 功能合并去重：清除 CC 卡旧状态码限次残键，只留唯一一套 4xx 参数。
  delete params.cc_window_sec
  delete params.status_rate_limit_enabled
  delete params.status_codes
  delete params.window_sec
  delete params.max_requests
  return params
}

/** DS-SN-38：4xx 次数输入归一——0 保持关闭，(0,5) 修正为最小开启值 5，>500 钳到 500。 */
export const normalizeCC4xxCountInput = (value: unknown): number | null => {
  if (value === null || value === undefined || value === '') return null
  const n = Number(value)
  if (!Number.isFinite(n)) return null
  if (n <= 0) return 0
  if (n < 5) return 5
  if (n > 500) return 500
  return Math.round(n)
}

/** DS-SN-38：4xx 次数合法判定（0 或 5–500 整数）。 */
export const isCC4xxCountValid = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && (value === 0 || (value >= 5 && value <= 500))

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
