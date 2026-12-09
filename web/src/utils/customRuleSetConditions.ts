// 自定义规则的集合类条件（请求方法 / 来源 IP）——前端纯函数，与后端
// internal/services/security.go 的校验同源：
//   - 请求方法：固定选项多选（GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS），不允许手填；
//     存储形态=逗号分隔的大写方法名（pattern）。
//   - 来源 IP：引用 IP 名单（ip_list_ids）∪ 直接填写（pattern=逗号分隔的 IP / 网段），
//     两者取并集，至少一项。
//   - 运算符只有 in（属于）/ not_in（不属于），且只允许用在这两个目标上。
import { isValidCidr, isValidV4, isValidV6 } from './ipAddress.ts'

export const HTTP_METHOD_OPTIONS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'] as const

const SET_CONDITION_TARGETS = ['method', 'client_ip'] as const

interface SetConditionLike {
  target: string
  operator: string
  pattern: string
  ip_list_ids?: number[]
}

export const isSetConditionTarget = (target: string): boolean =>
  (SET_CONDITION_TARGETS as readonly string[]).includes(target)


/** 从存储值读出已选方法（只认固定选项，历史/带外值不显示为已选）。顺序固定。 */
export const conditionMethods = (pattern: string): string[] => {
  const chosen = new Set(pattern.split(',').map((s) => s.trim().toUpperCase()))
  return HTTP_METHOD_OPTIONS.filter((m) => chosen.has(m))
}

/** 已选方法 → 存储值（固定选项顺序，去重）。 */
export const patternFromMethods = (methods: readonly string[]): string =>
  HTTP_METHOD_OPTIONS.filter((m) => methods.includes(m)).join(',')

/** 直接填写的多行文本 → IP / 网段数组（空白、逗号、分号都作分隔）。 */
export const parseInlineIps = (text: string): string[] =>
  text.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)

/** 存储值 → 多行文本（每行一个）。 */
export const inlineIpText = (pattern: string): string => (pattern ? pattern.split(',').join('\n') : '')

const isValidIpOrCidr = (value: string): boolean => {
  if (value.includes('/')) return isValidCidr(value)
  return isValidV4(value) || isValidV6(value)
}

type SetConditionError = 'methodRequired' | 'ipRequired' | 'ipInvalid'

/** 集合类条件的保存前校验；返回 null=可保存。与后端 validateCustomRuleSetPattern 同口径。 */
export const validateSetCondition = (cond: SetConditionLike): { error: SetConditionError; detail?: string } | null => {
  if (cond.target === 'method') {
    return conditionMethods(cond.pattern).length === 0 ? { error: 'methodRequired' } : null
  }
  const inline = parseInlineIps(cond.pattern)
  for (const value of inline) {
    if (!isValidIpOrCidr(value)) return { error: 'ipInvalid', detail: value }
  }
  if (inline.length === 0 && !(cond.ip_list_ids && cond.ip_list_ids.length > 0)) return { error: 'ipRequired' }
  return null
}

/** 条件值的摘要（规则列表气泡里「来源 IP 属于 X」后面的 X）。 */
export const summarizeSetValue = (
  cond: SetConditionLike,
  labels: { lists: (n: number) => string; ips: (n: number) => string },
): string => {
  if (cond.target === 'method') return conditionMethods(cond.pattern).join(', ')
  const lists = cond.ip_list_ids && cond.ip_list_ids.length > 0 ? [labels.lists(cond.ip_list_ids.length)] : []
  const ips = parseInlineIps(cond.pattern)
  return [...lists, ...(ips.length > 0 ? [labels.ips(ips.length)] : [])].join(' + ')
}
