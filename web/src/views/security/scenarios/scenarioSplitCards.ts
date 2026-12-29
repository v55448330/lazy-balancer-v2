// 双卡拆分参数归属与智能流量预估规则文案（纯函数，零 Vue/i18n 实例依赖）：
// 卡 1（cc 流量防护）只管速率、统计窗口与排队；卡 2（errorRateLimit 异常行为限制）
// 管 4xx 比例/次数、样本下限、多 UA 开关与阈值，以及可选的「指定状态码限次」子开关。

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
