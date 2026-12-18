// 安全策略测试（安全策略页「策略测试」弹框）的纯逻辑：可参与策略的候选与排序、提交前
// 校验。组件只负责渲染，规则都在这里，便于单测直接执行。

type SecurityTestMode = 'simulate' | 'real'

// 策略阶段（与策略列表的类型域同序）。
const SECURITY_TEST_STAGE_ORDER = ['stage0', 'stage1', 'stage2', 'stage3', 'response_headers', 'mixed'] as const
type SecurityTestPolicyType = (typeof SECURITY_TEST_STAGE_ORDER)[number]

export interface SecurityTestPolicyOption {
  policy_id: number
  name: string
  type: SecurityTestPolicyType
  mode: string
  enabled: boolean
  // 摘要位：界面据此展示「策略大概包含什么」
  waf: boolean
  ip_control: boolean
  geoip: boolean
  custom_rules: number
  cc: boolean
}

// 一组同阶段的策略（界面按阶段分组展示）。
interface SecurityTestPolicyGroup {
  type: SecurityTestPolicyType
  // unbound：模拟请求下未绑定到本规则的策略（排在已绑定的之后）
  policies: { policy: SecurityTestPolicyOption; unbound: boolean }[]
}
export interface SecurityTestRuleOption {
  caddy_id: string
  name: string
  domain: string
  listen_port: number
  enable_tls: boolean
  policies: { policy_id: number; name: string; mode: string }[]
}
export interface SecurityTestOptions { rules: SecurityTestRuleOption[]; policies: SecurityTestPolicyOption[] }

export interface SecurityTestForm {
  mode: SecurityTestMode
  ruleId: string
  policyIds: number[]
  sourceIp: string
  method: string
  uri: string
  clientIp: string
  body: string
  headers: { name: string; value: string }[]
}

// 请求头名称下拉的内置常见项；不在列表里的名称可以直接输入。
export const HTTP_HEADER_OPTIONS = ['Content-Type', 'User-Agent', 'Referer', 'Origin', 'Cookie', 'Authorization', 'Accept', 'Accept-Language', 'X-Requested-With', 'X-Forwarded-For', 'X-Real-IP'] as const

export const emptySecurityTestForm = (): SecurityTestForm => ({
  mode: 'simulate', ruleId: '', policyIds: [], sourceIp: '',
  method: 'GET', uri: '/', clientIp: '203.0.113.1', body: '', headers: [],
})

// 某条规则下可参与的策略，按阶段分组、组内保持执行序：
//   真实请求=只限该规则绑定的启用策略（请求走线上链路，策略集合改不了）；
//   模拟请求=绑定的在前，其余启用策略按返回顺序排在其后（未绑定的也允许选，标注 unbound）。
export const policyOptionsFor = (mode: SecurityTestMode, rule: SecurityTestRuleOption | null, all: SecurityTestPolicyOption[]): SecurityTestPolicyOption[] => {
  return groupPolicyOptions(mode, rule, all).flatMap((g) => g.policies.map((x) => x.policy))
}

export const groupPolicyOptions = (mode: SecurityTestMode, rule: SecurityTestRuleOption | null, all: SecurityTestPolicyOption[]): SecurityTestPolicyGroup[] => {
  const byId = new Map(all.map((p) => [p.policy_id, p]))
  const bound: { policy: SecurityTestPolicyOption; unbound: boolean }[] = []
  for (const p of rule?.policies ?? []) {
    const full = byId.get(p.policy_id)
    if (full && full.enabled) bound.push({ policy: full, unbound: false })
  }
  const items = [...bound]
  if (mode === 'simulate') {
    const boundIds = new Set(bound.map((x) => x.policy.policy_id))
    for (const p of all) {
      if (p.enabled && !boundIds.has(p.policy_id)) items.push({ policy: p, unbound: true })
    }
  }
  const stageOf = (p: SecurityTestPolicyOption): SecurityTestPolicyType => (SECURITY_TEST_STAGE_ORDER.includes(p.type) ? p.type : 'mixed')
  return SECURITY_TEST_STAGE_ORDER.map((type) => ({ type, policies: items.filter((x) => stageOf(x.policy) === type) })).filter((g) => g.policies.length > 0)
}

// 已选策略按阶段分组（保持执行序），供字段下方展示摘要。
export const groupSelectedPolicies = (selected: number[], options: SecurityTestPolicyOption[], unboundIds: ReadonlySet<number> = new Set()): SecurityTestPolicyGroup[] => {
  const byId = new Map(options.map((p) => [p.policy_id, p]))
  const items = selected.map((id) => byId.get(id)).filter((p): p is SecurityTestPolicyOption => !!p)
  // 阶段值不在已知五类里的按混合处理（存量旧值），不得让策略从列表里消失
  const stageOf = (p: SecurityTestPolicyOption): SecurityTestPolicyType => (SECURITY_TEST_STAGE_ORDER.includes(p.type) ? p.type : 'mixed')
  return SECURITY_TEST_STAGE_ORDER
    .map((type) => ({ type, policies: items.filter((p) => stageOf(p) === type).map((policy) => ({ policy, unbound: unboundIds.has(policy.policy_id) })) }))
    .filter((g) => g.policies.length > 0)
}

// 切换规则 / 请求方式后，已选策略里不再可参与的项剔除；一项不剩时回到「不选=全部绑定策略」。
export const clampPolicyIds = (selected: number[], options: SecurityTestPolicyOption[]): number[] => {
  const allowed = new Set(options.map((p) => p.policy_id))
  return selected.filter((id) => allowed.has(id))
}

const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/
// 允许末段内嵌 IPv4（点分十进制），段级校验在 isIpLiteral 里做
const IPV6 = /^[0-9a-fA-F:.]+$/

// 合法 IPv4 / IPv6 字面量（与后端 net.ParseIP 的常见形态一致；前缀 / 非数字拒绝）。
const isIpv4Literal = (s: string): boolean => {
  const m = IPV4.exec(s)
  return !!m && m.slice(1).every((part) => Number(part) <= 255)
}

export const isIpLiteral = (raw: string): boolean => {
  const s = raw.trim()
  if (isIpv4Literal(s)) return true
  if (!s.includes(':') || !IPV6.test(s)) return false
  // 末段内嵌 IPv4（::ffff:192.0.2.1）：先按 IPv4 校验并摘掉，剩余部分按纯十六进制段校验
  let v6 = s
  const lastColon = s.lastIndexOf(':')
  if (s.slice(lastColon + 1).includes('.')) {
    if (!isIpv4Literal(s.slice(lastColon + 1))) return false
    v6 = s.slice(0, lastColon)
    if (v6.endsWith(':') && !v6.endsWith('::')) v6 = v6.slice(0, -1)
  }
  // 每段 1–4 位十六进制，「::」最多出现一次
  const parts = v6.split('::')
  if (parts.length > 2) return false
  return parts.every((part) => part === '' || part.split(':').every((seg) => seg.length > 0 && seg.length <= 4 && /^[0-9a-fA-F]+$/.test(seg)))
}

type SecurityTestError = 'ruleRequired' | 'sourceIpRequired' | 'sourceIpInvalid' | 'uriRequired'

// 提交前校验，按用户看到的字段顺序返回第一个问题；通过返回 null。
export const validateSecurityTest = (form: SecurityTestForm): SecurityTestError | null => {
  if (!form.ruleId) return 'ruleRequired'
  if (form.mode === 'real') {
    const ip = form.sourceIp.trim()
    if (!ip) return 'sourceIpRequired'
    if (!isIpLiteral(ip)) return 'sourceIpInvalid'
  }
  return form.uri.trim() ? null : 'uriRequired'
}

// 不参与策略多选=交给后端取该规则绑定的全部启用策略；真实请求下规则没有绑定策略时后端会 400。
export const payloadFor = (form: SecurityTestForm): Record<string, unknown> => {
  const base: Record<string, unknown> = { rule_id: form.ruleId }
  if (form.policyIds.length) base.policy_ids = [...form.policyIds]
  if (form.mode === 'real') base.source_ip = form.sourceIp.trim()
  {
    const request: Record<string, unknown> = {
      method: form.method.trim().toUpperCase() || 'GET',
      uri: form.uri.trim() || '/',
      body: form.body,
      headers: form.headers.filter((hd) => hd.name.trim()).map((hd) => ({ name: hd.name.trim(), value: hd.value })),
    }
    // 来源只属于模拟求值；真实请求的来源是 source_ip，带上模拟残留的值会被后端按非法 IP 拒绝
    if (form.mode === 'simulate') request.client_ip = form.clientIp.trim() || '203.0.113.1'
    base.request = request
  }
  return base
}
