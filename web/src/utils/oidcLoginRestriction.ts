// OIDC 登录限制：表单文本 ↔ 载荷数组的解析 / 校验单源（OIDCSettings.vue 的
// load/save 共用；行为契约见 tests/oidcLoginRestrictionForm.spec.ts）。
//
// 2026-12-25 用户裁定：新登录的 OIDC 用户建为待启用，由管理员启用并分配角色；
// 谁能登录由这里的允许 / 拒绝名单决定。因此拒绝名单条目的解析必须与运行时
// 匹配同口径——IdP 以单字符串返回 groups 时按空白 / 逗号 / 分号切分，含分隔符的
// 拒绝组永远不会命中（= 放行），所以拒绝组条目自身不得含分隔符；允许名单下同一
// 特性只是误拒（安全方向），不在此限。
//
// 本地校验与后端 normalizeOIDCAllowed* / normalizeOIDCDenied* 同口径：后端同样
// 400，但保存门会先跑一次 discovery 探测，超限 / 互斥输入不该先花那几秒。

import { tSafe as t } from '../i18n/tSafe.ts'
import { OIDC_ALLOW_LIST_ENTRY_MAX_CHARS, OIDC_ALLOW_LIST_MAX_ENTRIES, formatAllowList } from './oidcAllowList.ts'

/** 六个名单字段的表单键（camelCase）；后端键见 OIDC_RESTRICTION_KEYS。 */
export const OIDC_RESTRICTION_FIELDS = [
  'allowedEmails',
  'allowedEmailDomains',
  'allowedGroups',
  'deniedEmails',
  'deniedEmailDomains',
  'deniedGroups',
] as const
export type OidcRestrictionField = (typeof OIDC_RESTRICTION_FIELDS)[number]

/** 表单字段 → 后端 json tag（读取回填与载荷共用这一份映射；satisfies 保证六个字段不漏不多）。 */
export const OIDC_RESTRICTION_KEYS = {
  allowedEmails: 'allowed_emails',
  allowedEmailDomains: 'allowed_email_domains',
  allowedGroups: 'allowed_groups',
  deniedEmails: 'denied_emails',
  deniedEmailDomains: 'denied_email_domains',
  deniedGroups: 'denied_groups',
} as const satisfies Record<OidcRestrictionField, string>

/** 表单里这六个字段的文本值 + 允许全体开关。 */
export interface OidcRestrictionInput {
  allowAllUsers: boolean
  allowedEmails: string
  allowedEmailDomains: string
  allowedGroups: string
  deniedEmails: string
  deniedEmailDomains: string
  deniedGroups: string
}

/** 六个名单字段 → 已规范化数组（域 / 邮箱按后端口径小写与去重）。 */
type OidcLoginRestriction = Record<OidcRestrictionField, string[]> & { allowAllUsers: boolean }

type OidcListResult = { ok: true; value: string[] } | { ok: false; error: string }
type OidcRestrictionResult = { ok: true; value: OidcLoginRestriction } | { ok: false; error: string }

// 邮箱与域：条目本身不含空白，空白与中英文逗号/分号/顿号一律当分隔符。
// 组：组名可含内部空格与顿号，只按逗号/分号/换行切分（与 oidcAllowList 同口径）。
const EMAIL_SEPARATORS = /[\s,;，、；]+/
const GROUP_SEPARATORS = /[,;，；\r\n]+/
const DOMAIN_RE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/
// 与后端 deniedGroupHasSeparator 同口径：逗号 / 分号 / 任意空白。
const DENIED_GROUP_SEPARATOR_RE = /[,;\s]/

const splitEntries = (raw: string, separators: RegExp): string[] => {
  const seen = new Set<string>()
  const result: string[] = []
  for (const item of raw.split(separators)) {
    const trimmed = item.trim()
    if (!trimmed || seen.has(trimmed)) continue
    seen.add(trimmed)
    result.push(trimmed)
  }
  return result
}

/** 预算：条目数与单条字符数（与后端同口径；超限返回可直接展示的文案）。 */
const budgetError = (label: string, values: readonly string[]): string | null => {
  if (values.length > OIDC_ALLOW_LIST_MAX_ENTRIES) {
    return t('common.app.oidcAllowList.maxEntries', { label, max: OIDC_ALLOW_LIST_MAX_ENTRIES, current: values.length })
  }
  for (const value of values) {
    if ([...value].length > OIDC_ALLOW_LIST_ENTRY_MAX_CHARS) {
      return t('common.app.oidcAllowList.entryTooLong', { label, max: OIDC_ALLOW_LIST_ENTRY_MAX_CHARS })
    }
  }
  return null
}

const invalid = (kind: 'invalidDomain' | 'invalidEmail', entry: string, label: string): OidcListResult =>
  ({ ok: false, error: t(`common.app.oidcLoginRestriction.${kind}`, { entry, label }) })

/** 域名名单：小写、形态校验（与后端 normalizeOIDCAllowedDomains 同口径）。 */
const normalizeDomains = (raw: string): OidcListResult => {
  const out: string[] = []
  const seen = new Set<string>()
  for (const item of raw.split(EMAIL_SEPARATORS)) {
    const d = item.trim().toLowerCase()
    if (!d) continue
    if (!DOMAIN_RE.test(d) || d.includes('..')) return invalid('invalidDomain', item.trim(), '')
    if (seen.has(d)) continue
    seen.add(d)
    out.push(d)
  }
  return { ok: true, value: out }
}

/** 精确邮箱名单：含 @、两侧非空、域形态合法；去重不区分大小写，保留原大小写。 */
const normalizeEmails = (raw: string): OidcListResult => {
  const out: string[] = []
  const seen = new Set<string>()
  for (const item of raw.split(EMAIL_SEPARATORS)) {
    const e = item.trim()
    if (!e) continue
    const at = e.lastIndexOf('@')
    const local = at > 0 ? e.slice(0, at) : ''
    const domain = at > 0 && at < e.length - 1 ? e.slice(at + 1).toLowerCase() : ''
    if (!local.trim() || !DOMAIN_RE.test(domain) || domain.includes('..')) return invalid('invalidEmail', e, '')
    if (seen.has(e.toLowerCase())) continue
    seen.add(e.toLowerCase())
    out.push(e)
  }
  return { ok: true, value: out }
}

/** 拒绝组名单：额外拒绝含分隔符的条目（含分隔符的拒绝组在运行时永不命中 = 放行）。 */
const normalizeDeniedGroups = (raw: string): OidcListResult => {
  const out = splitEntries(raw, GROUP_SEPARATORS)
  for (const group of out) {
    if (DENIED_GROUP_SEPARATOR_RE.test(group)) {
      return { ok: false, error: t('common.app.oidcLoginRestriction.deniedGroupSeparator', { entry: group }) }
    }
  }
  return { ok: true, value: out }
}

const allEmpty = (r: OidcLoginRestriction): boolean =>
  (Object.keys(r) as (keyof OidcLoginRestriction)[]).every((key) => key === 'allowAllUsers' || r[key].length === 0)

/** 校验并类型化登录限制；error 为可直接展示的文案。 */
export const typeOidcLoginRestriction = (input: OidcRestrictionInput): OidcRestrictionResult => {
  if (input.allowAllUsers) {
    // 允许全体与任何名单互斥（后端 400）：表单已隐藏名单字段，这里不解析、载荷恒为空数组。
    const empty: OidcLoginRestriction = {
      allowAllUsers: true,
      allowedEmails: [], allowedEmailDomains: [], allowedGroups: [],
      deniedEmails: [], deniedEmailDomains: [], deniedGroups: [],
    }
    const stray = (Object.keys(input) as (keyof OidcRestrictionInput)[]).some((key) => key !== 'allowAllUsers' && input[key].trim() !== '')
    return stray ? { ok: false, error: t('common.app.oidcLoginRestriction.allowAllWithRestriction') } : { ok: true, value: empty }
  }
  const allowedEmailDomains = normalizeDomains(input.allowedEmailDomains)
  if (!allowedEmailDomains.ok) return allowedEmailDomains
  const allowedEmails = normalizeEmails(input.allowedEmails)
  if (!allowedEmails.ok) return allowedEmails
  const deniedEmailDomains = normalizeDomains(input.deniedEmailDomains)
  if (!deniedEmailDomains.ok) return deniedEmailDomains
  const deniedEmails = normalizeEmails(input.deniedEmails)
  if (!deniedEmails.ok) return deniedEmails
  const allowedGroups = splitEntries(input.allowedGroups, GROUP_SEPARATORS)
  const deniedGroups = normalizeDeniedGroups(input.deniedGroups)
  if (!deniedGroups.ok) return deniedGroups
  const value: OidcLoginRestriction = {
    allowAllUsers: false, allowedEmails: allowedEmails.value, allowedEmailDomains: allowedEmailDomains.value,
    allowedGroups, deniedEmails: deniedEmails.value, deniedEmailDomains: deniedEmailDomains.value, deniedGroups: deniedGroups.value,
  }
  if (allEmpty(value)) return { ok: false, error: t('common.app.oidcLoginRestriction.allowAllRequired') }
  for (const field of OIDC_RESTRICTION_FIELDS) {
    const err = budgetError(t(`common.app.oidcLoginRestriction.label.${field}`), value[field])
    if (err) return { ok: false, error: err }
  }
  return { ok: true, value }
}

/** 构造 PUT 载荷里的登录限制七键（[]=清除）。入参须已通过 typeOidcLoginRestriction。
 *  名单键取自 OIDC_RESTRICTION_KEYS（同一份映射），不在这里再手写一遍。 */
export const buildOidcLoginRestriction = (r: OidcLoginRestriction): Record<string, boolean | string[]> => {
  const payload: Record<string, boolean | string[]> = { allow_all_users: r.allowAllUsers }
  for (const field of OIDC_RESTRICTION_FIELDS) payload[OIDC_RESTRICTION_KEYS[field]] = r[field]
  return payload
}

/** 数组 → 编辑文本（读取回填；后端恒回非 null 数组）。 */
export const restrictionText = (values?: readonly string[] | null): string => formatAllowList(values ?? [])
