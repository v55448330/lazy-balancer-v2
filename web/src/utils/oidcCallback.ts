/**
 * OIDC 回跳 fragment 的接收契约（App.vue / Login.vue 共用单源）。
 *
 * 后端回调成功以 `#/oidc/callback?token=…&expires_at=…&return_to=…` 302 回前端，
 * 令牌不发给服务器。这条 fragment 通道本身**没有任何来源证明**：任意链接都能
 * 携带一条别人的有效 JWT，让受害者浏览器把会话切成攻击者的账号（登录 CSRF /
 * 会话替换）。本模块给出前台能做到的三道门：
 *
 * 1. **来源绑定（nonce 往返）**：发起登录时本标签页生成 nonce 写入
 *    sessionStorage，并把 nonce 塞进 `return_to`（页面键 + `app_nonce` 查询项），
 *    后端原样回显到回调 fragment 的 `return_to`。回调侧只有命中同值才接受令牌
 *    ——构造链接不可能知道受害者浏览器里的 nonce。
 * 2. **载荷过滤**：只接受 `auth_method === 'oidc'` 的令牌，且 fragment 的
 *    `expires_at` 必须与令牌 `exp` 一致（本地账号令牌、改期令牌一律拒绝）。
 *    载荷未验签，仅作形状过滤——令牌真伪仍由服务端 /users/me 决定。
 * 3. **失败文案白名单**：fragment 的 `error` 原文不可信（任意链接可在面板内
 *    投放提示文案），只透出后端固定文案集合与 RFC 6749 标准错误码，其余归一
 *    为通用文案。
 */

import { hasOwn } from './hasOwn.ts'
import { decodeJwtPayload } from './jwt.ts'
import { tSafe as t } from '../i18n/tSafe.ts'

/** 本标签页发起 OIDC 登录的 nonce 键（sessionStorage）。 */
export const OIDC_APP_NONCE_KEY = 'oidc_app_nonce'
/** `return_to` 里承载 nonce 的查询项名。 */
const OIDC_APP_NONCE_PARAM = 'app_nonce'
/** 未命中白名单时统一呈现的失败文案。 */
const OIDC_GENERIC_ERROR = t('common.app.oidc.genericError')

/** 生成 32 位十六进制 nonce（crypto 不可用时退化为时间+随机，仅作一次性标记）。 */
export const createOidcAppNonce = (): string => {
  const bytes = new Uint8Array(16)
  const cryptoApi = globalThis.crypto
  if (cryptoApi && typeof cryptoApi.getRandomValues === 'function') {
    cryptoApi.getRandomValues(bytes)
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256)
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

/** 把 nonce 并入站内回跳路径（`/rules` → `/rules?app_nonce=<nonce>`）。 */
export const withOidcAppNonce = (returnTo: string, nonce: string): string => {
  if (!nonce) return returnTo
  const separator = returnTo.includes('?') ? '&' : '?'
  return `${returnTo}${separator}${OIDC_APP_NONCE_PARAM}=${encodeURIComponent(nonce)}`
}

/**
 * 从回跳路径拆出「页面键 + nonce」。后端只放行站内相对路径，此处再按
 * 查询串剥掉 nonce——页面导航不得带上本轮登录的内部参数。
 */
export const splitOidcReturnTo = (returnTo: string): { path: string; nonce: string } => {
  const at = returnTo.indexOf('?')
  if (at < 0) return { path: returnTo, nonce: '' }
  const path = returnTo.slice(0, at)
  const params = new URLSearchParams(returnTo.slice(at + 1))
  const nonce = params.get(OIDC_APP_NONCE_PARAM) ?? ''
  params.delete(OIDC_APP_NONCE_PARAM)
  const rest = params.toString()
  return { path: rest ? `${path}?${rest}` : path, nonce }
}

/** 解码内核（base64url → 字节 → UTF-8，非 ASCII 正确）单源在 utils/jwt.ts；
 * 本模块只保留 OIDC 回跳的语义谓词（auth_method/expiry/nonce 门）。 */

type OidcTokenRejection =
  | 'malformed'        // 不是三段式 JWT / 载荷不可解析
  | 'not-oidc'         // 载荷未标记 auth_method=oidc（例如他人本地账号令牌）
  | 'expiry-mismatch'  // fragment expires_at 与令牌 exp 不一致
  | 'expired'          // 令牌已过期
  | 'nonce-missing'    // 本浏览器没有发起过登录（或已消费）
  | 'nonce-mismatch'   // 回调 nonce 与本次发起不一致（构造链接）

type OidcTokenVerdict = { ok: true; username: string } | { ok: false; reason: OidcTokenRejection }

/** 各拒绝原因的固定用户文案。 */
export const OIDC_REJECTION_TEXT: Record<OidcTokenRejection, string> = {
  malformed: t('common.app.oidc.rejectMalformed'),
  'not-oidc': t('common.app.oidc.rejectNotOidc'),
  'expiry-mismatch': t('common.app.oidc.rejectExpiryMismatch'),
  expired: t('common.app.oidc.rejectExpired'),
  'nonce-missing': t('common.app.oidc.rejectNonceMissing'),
  'nonce-mismatch': t('common.app.oidc.rejectNonceMismatch'),
}

/**
 * 判定 fragment 携带的令牌能否被本浏览器接受。
 *
 * 调用方在判定为 ok 时方可写会话；拒绝时不得触碰现有会话（localStorage/token）。
 * `expectedNonce` 来自 sessionStorage，消费后必须删除（一次性）。
 */
export const verifyOidcCallbackToken = (input: {
  readonly token: string
  readonly expiresAt: string
  readonly nonce: string
  readonly expectedNonce: string
  readonly now?: number
}): OidcTokenVerdict => {
  const payload = decodeJwtPayload(input.token)
  if (!payload) return { ok: false, reason: 'malformed' }
  if (payload.auth_method !== 'oidc') return { ok: false, reason: 'not-oidc' }
  const tokenExp = payload.exp
  const fragmentExp = Number(input.expiresAt)
  if (typeof tokenExp !== 'number' || !Number.isFinite(tokenExp) || !Number.isFinite(fragmentExp) || tokenExp !== fragmentExp) {
    return { ok: false, reason: 'expiry-mismatch' }
  }
  const now = input.now ?? Math.floor(Date.now() / 1000)
  if (tokenExp <= now) return { ok: false, reason: 'expired' }
  if (!input.expectedNonce) return { ok: false, reason: 'nonce-missing' }
  if (input.nonce !== input.expectedNonce) return { ok: false, reason: 'nonce-mismatch' }
  return { ok: true, username: typeof payload.username === 'string' ? payload.username : '' }
}

/** 后端 fail() 下传的稳定键 → 界面词条（与 auth_oidc.go 的键集合逐条对表，
 *  web/tests/oidcCallback.spec.ts 有跨栈钉测防漂移）。后端只给键，英文界面
 *  不再残留中文；键集合本身仍是安全白名单（任意链接投放的文案不在表内）。 */
const OIDC_BACKEND_MESSAGES: Record<string, string> = {
  'auth.oidcConfigReadFailed': 'common.app.oidc.errConfigReadFailed',
  'auth.oidcNotEnabled': 'common.app.oidc.errNotEnabled',
  'auth.oidcLoginTooFrequent': 'common.app.oidc.errLoginTooFrequent',
  'auth.oidcUnreachable': 'common.app.oidc.errUnreachable',
  'auth.oidcProFeatureRequired': 'common.app.oidc.errProRequired',
  'auth.oidcStateGenerateFailed': 'common.app.oidc.errStateGenerateFailed',
  'auth.oidcNonceGenerateFailed': 'common.app.oidc.errNonceGenerateFailed',
  'auth.oidcStateBrowserMismatch': 'common.app.oidc.rejectBrowserMismatch',
  'auth.oidcStateInvalidOrExpired': 'common.app.oidc.rejectStateInvalid',
  'auth.oidcStateExpired': 'common.app.oidc.rejectStateExpired',
  'auth.oidcTokenExchangeFailed': 'common.app.oidc.errTokenExchangeFailed',
  'auth.oidcMissingIdToken': 'common.app.oidc.errMissingIdToken',
  'auth.oidcIdTokenInvalid': 'common.app.oidc.errIdTokenInvalid',
  'auth.oidcClaimsParseFailed': 'common.app.oidc.errClaimsParseFailed',
  'auth.oidcNonceMismatch': 'common.app.oidc.errNonceMismatch',
  'auth.oidcMissingSubject': 'common.app.oidc.errMissingSubject',
  'auth.oidcAccountNotAllowed': 'common.app.oidc.errAccountNotAllowed',
  'auth.oidcAccountDisabled': 'common.app.oidc.errAccountDisabled',
  'auth.oidcAccountPending': 'common.app.oidc.errAccountPending',
  'auth.oidcFirstLoginMasterOnly': 'common.app.oidc.errFirstLoginMasterOnly',
  'auth.oidcUserProvisionFailed': 'common.app.oidc.errUserProvisionFailed',
  'auth.oidcUserLookupFailed': 'common.app.oidc.errUserLookupFailed',
  'auth.oidcTokenSignFailed': 'common.app.oidc.errTokenSignFailed',
}

/** RFC 6749 / OIDC Core 标准错误码 → 固定中文文案。 */
const OIDC_STANDARD_ERRORS: Record<string, string> = {
  invalid_request: t('common.app.oidc.errInvalidRequest'),
  unauthorized_client: t('common.app.oidc.errUnauthorizedClient'),
  access_denied: t('common.app.oidc.errAccessDenied'),
  unsupported_response_type: t('common.app.oidc.errUnsupportedResponseType'),
  invalid_scope: t('common.app.oidc.errInvalidScope'),
  server_error: t('common.app.oidc.errServerError'),
  temporarily_unavailable: t('common.app.oidc.errTemporarilyUnavailable'),
  interaction_required: t('common.app.oidc.errInteractionRequired'),
  login_required: t('common.app.oidc.errLoginRequired'),
  account_selection_required: t('common.app.oidc.errAccountSelectionRequired'),
  consent_required: t('common.app.oidc.errConsentRequired'),
  invalid_grant: t('common.app.oidc.errInvalidGrant'),
  // 以下 6 码后端 oidcStandardErrorCodes 同样放行（回调 error 参数白名单），
  // 原表缺失会让它们一律落到「授权被拒绝」，把客户端配置类故障说成用户拒绝：
  // 由 oidcCallback.spec 的跨栈码表对表机械钉住（漏一码即红）。
  invalid_request_uri: t('common.app.oidc.errInvalidRequestUri'),
  invalid_request_object: t('common.app.oidc.errInvalidRequestObject'),
  invalid_client: t('common.app.oidc.errInvalidClient'),
  unsupported_grant_type: t('common.app.oidc.errUnsupportedGrantType'),
  unsupported_token_type: t('common.app.oidc.errUnsupportedTokenType'),
  expired_token: t('common.app.oidc.errExpiredToken'),
}

/**
 * fragment/query 里的 `error` 原文 → 可展示文案。
 *
 * 只透出后端固定文案与标准错误码；未知文案（任意链接可投放）归一为通用文案。
 * 不做原文截断回显——截断后的陌生文案仍属不可信内容。
 */
export const oidcErrorMessage = (raw: string): string => {
  const text = raw.trim()
  if (!text) return OIDC_GENERIC_ERROR
  // 提供商标注形态「auth.oidcProviderDenied: <标准码>」（后端 fallback 只放行
  // 标准码）——后缀仍按标准码表翻译，表外的后缀不原文透出。
  const providerPrefix = 'auth.oidcProviderDenied'
  if (text === providerPrefix) return OIDC_STANDARD_ERRORS.access_denied
  const prefixed = text.startsWith(`${providerPrefix}: `)
  const code = prefixed ? text.slice(providerPrefix.length + 2).trim().toLowerCase() : text.toLowerCase()
  // 词表是普通对象：constructor/toString 等原型键必须先过 hasOwn（单源守卫），
  // 否则返回 Object.prototype 上的函数（模板渲染函数源码）。
  if (hasOwn(OIDC_STANDARD_ERRORS, code)) return OIDC_STANDARD_ERRORS[code]
  if (prefixed) return OIDC_STANDARD_ERRORS.access_denied
  // 后端稳定键 → 当前语言词条（键不在表内 = 任意链接投放，归一到通用文案）。
  if (hasOwn(OIDC_BACKEND_MESSAGES, text)) return t(OIDC_BACKEND_MESSAGES[text] as string)
  return OIDC_GENERIC_ERROR
}
