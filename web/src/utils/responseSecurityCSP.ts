import { hasOwn } from './hasOwn.ts'

const RESPONSE_SECURITY_CSP_MODES = ['off', 'report-only', 'enforce'] as const
export type ResponseSecurityCSPMode = (typeof RESPONSE_SECURITY_CSP_MODES)[number]

const RESPONSE_SECURITY_CSP_TEMPLATES = ['custom', 'general', 'static', 'api'] as const
export type ResponseSecurityCSPTemplate = (typeof RESPONSE_SECURITY_CSP_TEMPLATES)[number]
export type GuidedResponseSecurityCSPTemplate = Exclude<ResponseSecurityCSPTemplate, 'custom'>

const RESPONSE_SECURITY_CSP_SOURCE_KEYS = [
  'defaultSrc',
  'scriptSrc',
  'styleSrc',
  'imgSrc',
  'fontSrc',
  'connectSrc',
] as const
export type ResponseSecurityCSPSourceKey = (typeof RESPONSE_SECURITY_CSP_SOURCE_KEYS)[number]

type ResponseSecurityCSPFrameMode = 'same-origin' | 'custom' | 'none'
type ResponseSecurityCSPXFrameGuidance = 'SAMEORIGIN' | 'DENY' | 'off'

export interface ResponseSecurityCSPConfig {
  defaultSrc: string[]
  scriptSrc: string[]
  styleSrc: string[]
  imgSrc: string[]
  fontSrc: string[]
  connectSrc: string[]
  frameAncestors: ResponseSecurityCSPFrameMode
  frameAncestorSources: string[]
}

const forbiddenGuidedSourceCharacters = /[\s;'"\\\u0000-\u001f\u007f-\u009f]/

/** Guided source inputs accept one concrete HTTPS host-source, never a source list. */
export function isSupportedResponseSecurityCSPSource(value: string): boolean {
  if (!value || value.trim() !== value || forbiddenGuidedSourceCharacters.test(value)) return false
  if (!value.startsWith('https://')) return false
  try {
    const source = new URL(value)
    return source.protocol === 'https:' && source.hostname !== '' &&
      source.username === '' && source.password === '' && source.search === '' && source.hash === ''
  } catch {
    return false
  }
}

export function isResponseSecurityCSPSourceList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((source) =>
    typeof source === 'string' && isSupportedResponseSecurityCSPSource(source))
}

const normalizeSources = (sources: readonly string[]): string[] => {
  const unique = [...new Set(sources.map((source) => source.trim()).filter(Boolean))]
  return unique.includes('none') ? ['none'] : unique
}

const sources = (value: unknown, fallback: readonly string[]): string[] => {
  if (!Array.isArray(value)) return [...fallback]
  return normalizeSources(value.filter((entry): entry is string => typeof entry === 'string'))
}

export function defaultResponseSecurityCSPConfig(
  template: ResponseSecurityCSPTemplate,
): ResponseSecurityCSPConfig {
  if (template === 'static') {
    return {
      defaultSrc: ['self'],
      scriptSrc: ['self'],
      styleSrc: ['self', 'unsafe-inline'],
      imgSrc: ['self', 'data'],
      fontSrc: ['self'],
      connectSrc: ['self', 'wss'],
      frameAncestors: 'same-origin',
      frameAncestorSources: [],
    }
  }
  if (template === 'api') {
    return {
      defaultSrc: ['none'],
      scriptSrc: [],
      styleSrc: [],
      imgSrc: [],
      fontSrc: [],
      connectSrc: [],
      frameAncestors: 'none',
      frameAncestorSources: [],
    }
  }
  return {
    defaultSrc: ['self'],
    scriptSrc: ['self', 'unsafe-inline'],
    styleSrc: ['self', 'unsafe-inline'],
    imgSrc: ['self'],
    fontSrc: ['self'],
    connectSrc: ['self', 'wss'],
    frameAncestors: 'same-origin',
    frameAncestorSources: [],
  }
}

/** Guided JSON restores controls only; it is never a second response-rendering source. */
export function parseResponseSecurityCSPConfig(
  raw: string,
  template: GuidedResponseSecurityCSPTemplate,
): ResponseSecurityCSPConfig {
  const defaults = defaultResponseSecurityCSPConfig(template)
  if (!raw.trim()) return defaults
  try {
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return defaults
    const value = parsed as Record<string, unknown>
    return {
      defaultSrc: sources(value.defaultSrc, defaults.defaultSrc),
      scriptSrc: sources(value.scriptSrc, defaults.scriptSrc),
      styleSrc: sources(value.styleSrc, defaults.styleSrc),
      imgSrc: sources(value.imgSrc, defaults.imgSrc),
      fontSrc: sources(value.fontSrc, defaults.fontSrc),
      connectSrc: sources(value.connectSrc, defaults.connectSrc),
      frameAncestors: value.frameAncestors === 'same-origin' || value.frameAncestors === 'custom' || value.frameAncestors === 'none'
        ? value.frameAncestors
        : defaults.frameAncestors,
      frameAncestorSources: sources(value.frameAncestorSources, defaults.frameAncestorSources),
    }
  } catch {
    return defaults
  }
}

export function serializeResponseSecurityCSPConfig(config: ResponseSecurityCSPConfig): string {
  return JSON.stringify({
    defaultSrc: normalizeSources(config.defaultSrc),
    scriptSrc: normalizeSources(config.scriptSrc),
    styleSrc: normalizeSources(config.styleSrc),
    imgSrc: normalizeSources(config.imgSrc),
    fontSrc: normalizeSources(config.fontSrc),
    connectSrc: normalizeSources(config.connectSrc),
    frameAncestors: config.frameAncestors,
    frameAncestorSources: normalizeSources(config.frameAncestorSources),
  })
}

export function setResponseSecurityCSPSource(
  config: ResponseSecurityCSPConfig,
  key: ResponseSecurityCSPSourceKey,
  source: 'self' | 'unsafe-inline' | 'wss' | 'data' | 'blob',
  enabled: boolean,
): ResponseSecurityCSPConfig {
  let next = config[key].filter((entry) => entry !== source)
  if (enabled) next = [...next.filter((entry) => entry !== 'none'), source]
  return { ...config, [key]: normalizeSources(next) }
}

const quotedSourceTokens: Readonly<Record<string, string>> = {
  self: "'self'",
  none: "'none'",
  'unsafe-inline': "'unsafe-inline'",
  'unsafe-eval': "'unsafe-eval'",
  'unsafe-hashes': "'unsafe-hashes'",
  'strict-dynamic': "'strict-dynamic'",
  'report-sample': "'report-sample'",
}

/**
 * 「禁用 WebSocket」的 connect-src 同源放行源：CSP3 的 'self' 按升级语义匹配
 * 同宿主 wss/ws（只去掉 wss: 留 'self' 拦不住同源 WebSocket），因此禁用态改为
 * 显式主机源。主机取网关运行期占位符 {http.request.hostport}（Caddy replacer
 * 按 Host 原值替换，含非默认端口）：多域名规则、非 443 端口与明文 HTTP 站点
 * 全部按实际访问主机覆盖；http/https 主机源不匹配 ws/wss 方案 → 同源与跨源
 * WebSocket 一律拦截，而同源 fetch/XHR 照常放行（引擎实测 W3）。占位符随
 * CSP 值原样保存（保存契约不变：向导文本是唯一事实源），引擎在响应头发射时
 * 展开——static_response 与 headers 处理器均经 ReplaceKnown。
 */
const responseSecurityCSPLiveHostSources = [
  'https://{http.request.hostport}',
  'http://{http.request.hostport}',
] as const

const renderSourceToken = (source: string): string => {
  if (hasOwn(quotedSourceTokens, source)) return quotedSourceTokens[source]
  if (source === 'data' || source === 'blob' || source === 'wss') return `${source}:`
  return source
}

const renderSources = (values: readonly string[]): string => {
  const normalized = normalizeSources(values)
  if (normalized.length === 0) return "'none'"
  return normalized.map(renderSourceToken).join(' ')
}

/** 旧「禁用 WebSocket」引导产物的整条指令形态（逐字节精确匹配——放宽匹配会误改用户手写的其它含 'self' 写法）。 */
const legacyDisabledWebSocketConnectSrc = "connect-src 'self'"

/**
 * 存量策略的加载映射（与后端 models.NormalizeLegacyDisabledWebSocketCSP 同判据
 * 同形态）：旧禁用形态在编辑器打开时即映射为显式主机源，配置预览与编辑器所见
 * 一致，保存落新值（后端不写库迁移）。仅整条指令恰等于旧形态的段被替换；
 * 允许形态与用户手写的其它含 'self' 写法一律不动。
 */
export const normalizeLegacyDisabledWebSocketCSPValue = (value: string): string => {
  if (!value.includes(legacyDisabledWebSocketConnectSrc)) return value
  return value.split(';').map((segment) => {
    const trimmed = segment.trim()
    if (trimmed !== legacyDisabledWebSocketConnectSrc) return segment
    const lead = segment.slice(0, segment.length - segment.trimStart().length)
    return lead + `connect-src ${responseSecurityCSPLiveHostSources.join(' ')}`
  }).join(';')
}

/**
 * connect-src 的渲染值：WebSocket 被禁用（无 wss:）而 'self' 仍在时，'self'
 * 会经 CSP3 升级语义放行同源 WebSocket——以显式主机源顶替（其余来源保持
 * 原序）；其余形态与通用渲染一致。
 */
const connectSourcesValue = (values: readonly string[]): string => {
  const normalized = normalizeSources(values)
  if (!normalized.includes('wss') && normalized.includes('self')) {
    return [
      ...responseSecurityCSPLiveHostSources,
      ...normalized.filter((source) => source !== 'self').map(renderSourceToken),
    ].join(' ')
  }
  return renderSources(values)
}

const directiveNames = {
  defaultSrc: 'default-src',
  scriptSrc: 'script-src',
  styleSrc: 'style-src',
  imgSrc: 'img-src',
  fontSrc: 'font-src',
  connectSrc: 'connect-src',
} as const

const managedDirectiveNames = new Set([
  ...Object.values(directiveNames),
  'object-src',
  'base-uri',
  'frame-ancestors',
])

interface ParsedDirective {
  name: string
  text: string
}

const parseDirectives = (value: string): ParsedDirective[] => value.split(';').flatMap((part) => {
  const text = part.trim()
  if (!text) return []
  const match = text.match(/^([A-Za-z0-9-]+)(?:\s|$)/)
  return [{ name: match?.[1]?.toLowerCase() ?? '', text }]
})

const desiredDirectives = (
  template: GuidedResponseSecurityCSPTemplate,
  config: ResponseSecurityCSPConfig,
): Array<[string, string]> => {
  const desired: Array<[string, string]> = [[directiveNames.defaultSrc, renderSources(config.defaultSrc)]]
  if (template !== 'api') {
    for (const key of RESPONSE_SECURITY_CSP_SOURCE_KEYS.slice(1)) {
      // connect-src 是唯一带 WebSocket 开关的指令：禁用态经显式主机源覆盖
      // 'self'（见 connectSourcesValue）。
      const value = key === 'connectSrc'
        ? connectSourcesValue(config.connectSrc)
        : renderSources(config[key])
      desired.push([directiveNames[key], value])
    }
  }
  desired.push(['object-src', "'none'"])
  desired.push(['base-uri', template === 'api' ? "'none'" : "'self'"])
  const frameValue = config.frameAncestors === 'same-origin'
    ? "'self'"
    : config.frameAncestors === 'none'
      ? "'none'"
      : renderSources(config.frameAncestorSources)
  desired.push(['frame-ancestors', frameValue])
  return desired
}

/**
 * Generates the exact value previewed and saved by the editor. Existing directives
 * outside the guided management set retain their complete trimmed directive text.
 * Custom text is deliberately opaque: matching a template never reclassifies it.
 */
export function buildResponseSecurityCSPValue(
  template: ResponseSecurityCSPTemplate,
  config: ResponseSecurityCSPConfig,
  currentValue = '',
): string {
  if (template === 'custom') return currentValue
  const desired = desiredDirectives(template, config)
  const desiredByName = new Map(desired)
  const rendered = new Set<string>()
  const output: string[] = []
  for (const directive of parseDirectives(currentValue)) {
    if (!managedDirectiveNames.has(directive.name)) {
      output.push(directive.text)
      continue
    }
    if (rendered.has(directive.name)) continue
    rendered.add(directive.name)
    const value = desiredByName.get(directive.name)
    if (value !== undefined) output.push(`${directive.name} ${value}`)
  }
  for (const [name, value] of desired) {
    if (!rendered.has(name)) output.push(`${name} ${value}`)
  }
  return output.join('; ')
}

export function responseSecurityCSPXFrameGuidance(
  config: ResponseSecurityCSPConfig,
): ResponseSecurityCSPXFrameGuidance {
  if (config.frameAncestors === 'same-origin') return 'SAMEORIGIN'
  if (config.frameAncestors === 'none') return 'DENY'
  return 'off'
}
