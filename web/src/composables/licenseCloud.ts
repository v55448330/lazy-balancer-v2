type LicenseActivationMethod = 'online' | 'offline'

/** POST /license/activate 与 POST /license/offline 共有的激活结果。 */
interface LicenseActivationResult {
  method: LicenseActivationMethod
  first_community_to_pro: boolean
}

export interface LicenseActivationResponse {
  activation?: LicenseActivationResult
}

/**
 * 只有激活动作明确报告的首次 Community→Pro 迁移才提供后续配置引导。
 * GET /license 的登录/刷新快照没有 activation，永远不会触发。
 */
export const shouldOfferProOnboarding = (data?: LicenseActivationResponse | null): boolean => {
  const activation = data?.activation
  return activation?.first_community_to_pro === true && (activation.method === 'online' || activation.method === 'offline')
}
