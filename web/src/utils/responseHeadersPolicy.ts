import type { ResponseHeadersPolicyData, ResponseHeadersPolicyValues } from '../types/index.ts'

export type ResponseHeadersBaselineMode = 'off' | 'recommended' | 'custom'
type ResponseHeaderPreviewStatus = 'will_set' | 'unmanaged'

interface ResponseHeaderPreviewRow {
  name: string
  value: string
  status: ResponseHeaderPreviewStatus
}

const RESPONSE_HEADERS_HSTS_MAX_AGE_LIMIT = 63_072_000
const RESPONSE_HEADERS_CSP_VALUE_MAX_BYTES = 4_096
const RESPONSE_HEADERS_CSP_CONFIG_MAX_BYTES = 16_384

/** 用户打开 HSTS 开关而尚未填写有效期时的建议值（一年）。 */
export const RESPONSE_HEADERS_HSTS_DEFAULT_MAX_AGE = 31_536_000

/** 全部不管理：新建策略的初始值，也是基线快捷项选择「关闭」后的落库形态。 */
export const emptyResponseHeadersPolicy = (): ResponseHeadersPolicyValues => ({
  response_headers_x_content_type_options: 'off',
  response_headers_referrer_policy: 'off',
  response_headers_x_frame_options: 'off',
  response_headers_hsts_enabled: false,
  response_headers_hsts_max_age: 0,
  response_headers_hsts_include_subdomains: false,
  response_headers_csp_mode: 'off',
  response_headers_csp_value: '',
  response_headers_csp_template: 'custom',
  response_headers_csp_config: '{}',
})

/** 推荐基线：三项标准安全头开启，HSTS 与内容安全策略关闭；不夹带任何隐藏预设值。 */
export const defaultResponseHeadersPolicy = (): ResponseHeadersPolicyValues => ({
  ...emptyResponseHeadersPolicy(),
  response_headers_x_content_type_options: 'nosniff',
  response_headers_referrer_policy: 'strict-origin-when-cross-origin',
  response_headers_x_frame_options: 'SAMEORIGIN',
})

export const normalizeResponseHeadersPolicy = (
  values: ResponseHeadersPolicyData | null | undefined,
): ResponseHeadersPolicyValues => {
  const defaults = emptyResponseHeadersPolicy()
  return {
    response_headers_x_content_type_options: values?.response_headers_x_content_type_options ?? defaults.response_headers_x_content_type_options,
    response_headers_referrer_policy: values?.response_headers_referrer_policy ?? defaults.response_headers_referrer_policy,
    response_headers_x_frame_options: values?.response_headers_x_frame_options ?? defaults.response_headers_x_frame_options,
    response_headers_hsts_enabled: values?.response_headers_hsts_enabled ?? defaults.response_headers_hsts_enabled,
    response_headers_hsts_max_age: values?.response_headers_hsts_max_age ?? defaults.response_headers_hsts_max_age,
    response_headers_hsts_include_subdomains: values?.response_headers_hsts_include_subdomains ?? defaults.response_headers_hsts_include_subdomains,
    response_headers_csp_mode: values?.response_headers_csp_mode ?? defaults.response_headers_csp_mode,
    response_headers_csp_value: values?.response_headers_csp_value ?? defaults.response_headers_csp_value,
    response_headers_csp_template: values?.response_headers_csp_template ?? defaults.response_headers_csp_template,
    response_headers_csp_config: values?.response_headers_csp_config ?? defaults.response_headers_csp_config,
  }
}

export const responseHeadersHaveNonDefault = (values: ResponseHeadersPolicyData): boolean =>
  (!!values.response_headers_x_content_type_options && values.response_headers_x_content_type_options !== 'off')
  || (!!values.response_headers_referrer_policy && values.response_headers_referrer_policy !== 'off')
  || (!!values.response_headers_x_frame_options && values.response_headers_x_frame_options !== 'off')
  || values.response_headers_hsts_enabled === true
  || (values.response_headers_hsts_max_age ?? 0) !== 0
  || values.response_headers_hsts_include_subdomains === true
  || (!!values.response_headers_csp_mode && values.response_headers_csp_mode !== 'off')
  || !!values.response_headers_csp_value
  || (!!values.response_headers_csp_template && values.response_headers_csp_template !== 'custom')
  || (!!values.response_headers_csp_config?.trim() && values.response_headers_csp_config.trim() !== '{}')

/**
 * 基线快捷项统管全部五项设置：关闭 = 五项全部清空（依赖它的配置随之隐藏）；
 * 推荐 = 三项标准安全头 + HSTS/CSP 关闭；自定义 = 保持当前值不动。
 */
export const applyResponseHeadersBaseline = <T extends ResponseHeadersPolicyValues>(
  values: T,
  mode: ResponseHeadersBaselineMode,
): T => {
  if (mode === 'custom') return { ...values }
  const target = mode === 'recommended'
    ? defaultResponseHeadersPolicy()
    : emptyResponseHeadersPolicy()
  return { ...values, ...target } as T
}

/** 按已保存的取值推导基线快捷项：五项全关为关闭，恰好等于推荐基线为推荐，其余为自定义。 */
export const responseHeadersBaselineMode = (
  values: ResponseHeadersPolicyData,
): ResponseHeadersBaselineMode => {
  const current = normalizeResponseHeadersPolicy(values)
  const same = (candidate: ResponseHeadersPolicyValues): boolean =>
    (Object.keys(candidate) as (keyof ResponseHeadersPolicyValues)[])
      .every((key) => current[key] === candidate[key])
  if (same(emptyResponseHeadersPolicy())) return 'off'
  if (same(defaultResponseHeadersPolicy())) return 'recommended'
  return 'custom'
}

/**
 * HSTS 开关的写入侧：开启且有效期为 0 时填入一年建议值——开启状态下
 * max-age=0 的语义是「要求浏览器清除 HSTS 缓存」，不能成为打开开关的默认结果；
 * 关闭只改开关，派生值随保存由后端归零。
 */
export const withResponseHeadersHSTSEnabled = <T extends ResponseHeadersPolicyValues>(
  values: T,
  enabled: boolean,
): T => {
  if (!enabled) return { ...values, response_headers_hsts_enabled: false }
  return {
    ...values,
    response_headers_hsts_enabled: true,
    response_headers_hsts_max_age: values.response_headers_hsts_max_age || RESPONSE_HEADERS_HSTS_DEFAULT_MAX_AGE,
  }
}

export const responseHeaderPreviewRows = (
  input: ResponseHeadersPolicyData,
): ResponseHeaderPreviewRow[] => {
  const values = normalizeResponseHeadersPolicy(input)
  const rows: ResponseHeaderPreviewRow[] = []
  const add = (name: string, value: string | null): void => {
    rows.push(value === null
      ? { name, value: '', status: 'unmanaged' }
      : { name, value, status: 'will_set' })
  }
  add('X-Content-Type-Options', values.response_headers_x_content_type_options === 'off' ? null : values.response_headers_x_content_type_options)
  add('Referrer-Policy', values.response_headers_referrer_policy === 'off' ? null : values.response_headers_referrer_policy)
  add('X-Frame-Options', values.response_headers_x_frame_options === 'off' ? null : values.response_headers_x_frame_options)
  add('Strict-Transport-Security', values.response_headers_hsts_enabled
    ? `max-age=${values.response_headers_hsts_max_age}${values.response_headers_hsts_include_subdomains ? '; includeSubDomains' : ''}`
    : null)
  add('Content-Security-Policy', values.response_headers_csp_mode === 'enforce' ? values.response_headers_csp_value : null)
  add('Content-Security-Policy-Report-Only', values.response_headers_csp_mode === 'report-only' ? values.response_headers_csp_value : null)
  return rows
}

type ResponseHeadersValidationIssue =
  | 'hstsMaxAge'
  | 'cspRequired'
  | 'cspValue'
  | 'cspConfig'

const utf8Bytes = (value: string): number => new TextEncoder().encode(value).length

export const validateResponseHeadersPolicy = (
  input: ResponseHeadersPolicyData,
): ResponseHeadersValidationIssue | null => {
  const values = normalizeResponseHeadersPolicy(input)
  if (!Number.isInteger(values.response_headers_hsts_max_age)
    || values.response_headers_hsts_max_age < 0
    || values.response_headers_hsts_max_age > RESPONSE_HEADERS_HSTS_MAX_AGE_LIMIT) return 'hstsMaxAge'
  if (values.response_headers_csp_mode !== 'off' && values.response_headers_csp_value.trim() === '') return 'cspRequired'
  if (utf8Bytes(values.response_headers_csp_value) > RESPONSE_HEADERS_CSP_VALUE_MAX_BYTES
    || /[\u0000-\u001f\u007f-\u009f]/.test(values.response_headers_csp_value)) return 'cspValue'
  const config = values.response_headers_csp_config.trim()
  if (utf8Bytes(config) > RESPONSE_HEADERS_CSP_CONFIG_MAX_BYTES) return 'cspConfig'
  if (config) {
    try {
      const parsed: unknown = JSON.parse(config)
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return 'cspConfig'
    } catch {
      return 'cspConfig'
    }
  }
  return null
}

interface ResponseHeaderBindingRule {
  protocol: string
  enable_tls?: boolean
}

export const responseHeadersBindingSupportsRule = (
  values: ResponseHeadersPolicyData,
  rule: ResponseHeaderBindingRule,
): boolean => rule.protocol !== 'tcp'
  && (values.response_headers_hsts_enabled !== true || rule.enable_tls === true)
