import type {
  SecurityHeadersConfig,
  SecurityHeadersCspMode,
} from '../types/rules.ts'
import { tSafe as t } from '../i18n/tSafe.ts'

export type { SecurityHeadersConfig } from '../types/rules.ts'

export const HSTS_DEFAULT_MAX_AGE = 31536000
export const HSTS_MAX_AGE_LIMIT = 63072000
export const CSP_MAX_BYTES = 4096

export type SecurityHeaderMode = 'off' | 'baseline' | 'custom'

export const SECURITY_HEADER_DEFAULTS: Readonly<SecurityHeadersConfig> = Object.freeze({
  security_headers_x_content_type_options: 'off',
  security_headers_referrer_policy: 'off',
  security_headers_x_frame_options: 'off',
  security_headers_hsts_enabled: 0,
  security_headers_hsts_max_age: 0,
  security_headers_hsts_include_subdomains: 0,
  security_headers_csp_mode: 'off',
  security_headers_csp_value: '',
})

export const SECURITY_HEADER_BASELINE: Readonly<SecurityHeadersConfig> = Object.freeze({
  security_headers_x_content_type_options: 'nosniff',
  security_headers_referrer_policy: 'strict-origin-when-cross-origin',
  security_headers_x_frame_options: 'SAMEORIGIN',
  security_headers_hsts_enabled: 0,
  security_headers_hsts_max_age: 0,
  security_headers_hsts_include_subdomains: 0,
  security_headers_csp_mode: 'off',
  security_headers_csp_value: '',
})

const SECURITY_HEADER_FIELDS = Object.keys(SECURITY_HEADER_BASELINE) as Array<keyof SecurityHeadersConfig>

/** 五个主字段全关即 off；其余只有八字段精确等于基线才是 baseline。 */
export const deriveSecurityHeaderMode = (value: SecurityHeadersConfig): SecurityHeaderMode => {
  if (
    value.security_headers_x_content_type_options === 'off'
    && value.security_headers_referrer_policy === 'off'
    && value.security_headers_x_frame_options === 'off'
    && value.security_headers_hsts_enabled === 0
    && value.security_headers_csp_mode === 'off'
  ) return 'off'
  return SECURITY_HEADER_FIELDS.every((field) => value[field] === SECURITY_HEADER_BASELINE[field]) ? 'baseline' : 'custom'
}

/** 从向导/配置视图提取八字段；返回新对象，调用方不得共享表单引用。 */
export const securityHeaderValues = (value: SecurityHeadersConfig): SecurityHeadersConfig => ({
  security_headers_x_content_type_options: value.security_headers_x_content_type_options,
  security_headers_referrer_policy: value.security_headers_referrer_policy,
  security_headers_x_frame_options: value.security_headers_x_frame_options,
  security_headers_hsts_enabled: value.security_headers_hsts_enabled,
  security_headers_hsts_max_age: value.security_headers_hsts_enabled === 1 ? value.security_headers_hsts_max_age : 0,
  security_headers_hsts_include_subdomains: value.security_headers_hsts_enabled === 1 ? value.security_headers_hsts_include_subdomains : 0,
  security_headers_csp_mode: value.security_headers_csp_mode,
  security_headers_csp_value: value.security_headers_csp_mode === 'off' ? '' : value.security_headers_csp_value,
})

/** 基线是完整快照：选择即覆盖五组字段，无额外应用动作。 */
export const applySecurityHeaderBaseline = <T extends SecurityHeadersConfig>(value: T): T => {
  Object.assign(value, SECURITY_HEADER_BASELINE)
  return value
}

/** 只有用户主动开启且当前为 0 时补一年；水合 0 是浏览器移除语义，必须原样保留。 */
export const hstsMaxAgeAfterToggle = (enabled: number, current: number, hydrating: boolean): number =>
  enabled === 1 && current === 0 && !hydrating ? HSTS_DEFAULT_MAX_AGE : current

/** TLS 已关闭时只允许清除既有 HSTS；未启用项不能开启，且不清空任何表单值。 */
export const hstsSwitchDisabled = (tlsEnabled: boolean, hstsEnabled: number): boolean =>
  !tlsEnabled && hstsEnabled !== 1

/** TCP 与表单重置共用：HTTP-only 的八字段全部回到关闭/零值，不保留隐藏草稿。 */
export const clearSecurityHeaders = (value: SecurityHeadersConfig): void => {
  Object.assign(value, SECURITY_HEADER_DEFAULTS)
}

export type SecurityHeaderValidationError = 'hstsRange' | 'cspRequired' | 'cspTooLong' | 'cspControl'

const utf8Encoder = new TextEncoder()
// CSP 是单响应头值：CR/LF 会制造响应头注入，其余 C0/C1 控制字节也不是合法策略文本。
// eslint-disable-next-line no-control-regex
const CSP_CONTROL_BYTES = /[\u0000-\u001f\u007f-\u009f]/

export const validateSecurityHeaders = (value: SecurityHeadersConfig): SecurityHeaderValidationError | null => {
  if (value.security_headers_hsts_enabled === 1) {
    const maxAge = value.security_headers_hsts_max_age
    if (!Number.isInteger(maxAge) || maxAge < 0 || maxAge > HSTS_MAX_AGE_LIMIT) return 'hstsRange'
  }
  const mode: SecurityHeadersCspMode = value.security_headers_csp_mode
  if (mode === 'off') return null
  const csp = value.security_headers_csp_value ?? ''
  if (!csp.trim()) return 'cspRequired'
  if (CSP_CONTROL_BYTES.test(csp)) return 'cspControl'
  if (utf8Encoder.encode(csp).length > CSP_MAX_BYTES) return 'cspTooLong'
  return null
}

/** 向导预览与单规则配置查看器共用同一摘要；关闭项也列出，避免把缺字段误读为已启用。 */
export const securityHeadersSummary = (value: SecurityHeadersConfig): string => {
  const off = t('common.app.rules.common.off')
  const hsts = value.security_headers_hsts_enabled === 1
    ? `max-age=${value.security_headers_hsts_max_age}${value.security_headers_hsts_include_subdomains === 1 ? '; includeSubDomains' : ''}`
    : off
  const cspName = value.security_headers_csp_mode === 'report-only'
    ? 'Content-Security-Policy-Report-Only'
    : 'Content-Security-Policy'
  const csp = value.security_headers_csp_mode === 'off' ? off : value.security_headers_csp_value
  return [
    `X-Content-Type-Options=${value.security_headers_x_content_type_options === 'off' ? off : value.security_headers_x_content_type_options}`,
    `Referrer-Policy=${value.security_headers_referrer_policy === 'off' ? off : value.security_headers_referrer_policy}`,
    `X-Frame-Options=${value.security_headers_x_frame_options === 'off' ? off : value.security_headers_x_frame_options}`,
    `Strict-Transport-Security=${hsts}`,
    `${cspName}=${csp}`,
  ].join(' / ')
}
