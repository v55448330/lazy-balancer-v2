// 阶段化安全流水线共享投影（v2.3.1 阶段化重构）。
// 锁弹框 / 流程抽屉 / 策略向导预览 / SecurityBindingEditor 四处消费同一分组模型，避免第二数据源。
// 阶段词汇（四阶段，2026-11-12 约定）：阶段 0 = 信任名单；阶段 1 = IP 访问
// 控制 + 地域拦截（预检）；阶段 2 = CC 防护（人机挑战 + CC 异常检测）；
// 阶段 3 = 内容防护（WAF：自定义 + CRS）。拦截页按策略配置逐策略归因；
// 规则级阶段页覆盖（481/482）已退役。
import type { RuleFlowPathRule } from '@/types/rules'
import { hasOwn } from './hasOwn.ts'
import { conditionTargetLabel, CUSTOM_RULE_MAX_CONDITIONS } from './customRuleLimits.ts'
import { normalizeCrsGroups } from './crsGroups.ts'
import { crsCategoryLabel } from './crsCategories.ts'
import { sameBareIpAddress, toV4Long, toV6BigInt } from './ipAddress.ts'
import { tSafe as t } from '../i18n/tSafe.ts'
import { defaultPresetRowLabel } from './defaultPresets.ts'
import { responseHeadersHaveNonDefault } from './responseHeadersPolicy.ts'
import type { ResponseHeadersPolicyData } from '../types/index.ts'

interface SecurityStageIPListEntry { value: string; remark?: string }
export interface SecurityStageIPList {
  id: number
  name?: string
  /** 预置名单显示名稳定码（威胁情报库/自动封禁名单/默认地址列表才有）。 */
  name_key?: string
  entry_count?: number
  entries?: SecurityStageIPListEntry[]
}

export interface SecurityStageBlockPage {
  id: number
  name: string
  content?: string
  /** 内置页显示名稳定码（后端下发；自定义页为空）。 */
  name_key?: string
}

// 策略摘要（GET /security/policies 返回形状的消费面）
export interface SecurityStagePolicy extends ResponseHeadersPolicyData {
  id: number
  name: string
  /** 预置策略显示名稳定码（默认策略才有；用户自建为空串）。 */
  name_key?: string
  mode: string
  enabled: boolean
  has_ip_control: boolean
  has_geoip: boolean
  /** 场景防护托管的策略键（非空 = 托管；列表接口下发） */
  scenario_key?: string
  scenario_keys?: string[]
  has_custom_rules: boolean
  geoip_countries: string
  custom_rules_count: number
  ip_acl_mode: string
  ip_acl_list: string
  ip_whitelist: string
  ip_blacklist?: string
  ip_acl_list_refs?: string
  ip_whitelist_refs?: string
  ip_whitelist_enabled?: boolean
  ip_acl_enabled?: boolean
  geoip_mode?: string
  geoip_crawler_exempt?: boolean
  geoip_crawler_engines?: string
  // 实体类型列（后端并行新增）；缺省时由 inferPolicyType 按内容推断
  policy_type?: string
  has_waf?: boolean
  // 阶段 0 信任名单策略：false=直通上游（零安全事件）；true=保留检测记录（事件动作=检测）
  trust_detection?: boolean
  // CRS 规则组选择（摘要原生数组或 JSON 文本；阶段 3 概览「CRS 组 N」计数用）
  crs_rule_groups?: string | string[]
  // 策略级拦截页（2026-09-25 约定 stage1/stage2 均可配；投影面此前未呈现）
  block_page_id?: number
  block_status_code?: number
  // 人机验证（阶段 2 CC 防护，2026-11-12）
  human_verify_mode?: string
  human_verify_type?: string
  human_verify_ttl?: number
  human_exempt_paths?: string[] | string
  human_exempt_ips?: string[] | string
  cc_detect_enabled?: boolean
  cc_rps_limit?: number
  cc_rps_window?: number
  cc_4xx_ratio?: number
  cc_min_requests?: number
  cc_4xx_count?: number
  cc_session_anomaly?: boolean
  cc_session_ua_threshold?: number
  cc_trigger_action?: string
  cc_queue_wait_sec?: number
}

// 规则-策略绑定（GET /security/bindings 值数组元素）
export interface SecurityStageBinding {
  policy_id: number
  name: string
  /** 预置策略显示名稳定码（默认策略才有；用户自建为空串）。 */
  name_key?: string
  mode: string
  enabled: boolean
  block_page_id?: number
  block_status_code?: number
}

// 规则行的消费面（Rules.vue 两处 buildStageModel 直接传规则行）：protocol 携带
// 协议——阶段 1 拦截页行按协议分流：TCP（L4）拒绝=断连，拦截页整族
// （策略页/绑定链兜底）都不参与渲染。规则级阶段页覆盖 4 字段已随触发归因
// 约定退役（后端保留列停用，前端不再消费）。
interface RuleStagePages {
  protocol?: string
}

interface StageRow { label: string; detail: string }

export interface StagePolicyGroup {
  key: number
  order: number
  name: string
  /** 预置策略显示名稳定码（随绑定行下发；用户自建策略为空）。 */
  name_key?: string
  enabled: boolean
  scenario_key?: string
  scenario_keys?: string[]
  rows: StageRow[]
  // 明细懒加载模型：仅流程抽屉展开时由 attachStageDetails 附着；锁弹框/策略页投影恒 undefined
  details?: StagePolicyDetails
}

// ── 明细懒加载模型（决策 C：现有只读端点前端拼装，不新增后端端点） ──

interface StageDetailEntry {
  value: string
  remark?: string
  source?: string // '内联' | '列表：名称'
}

interface StageCustomRuleDetail {
  id: number
  name: string
  action: string
  targets: string
  score: number
  enabled: boolean
}

interface StagePolicyDetails {
  // aclLists=引用名单汇总（名称+条数，entry_count 口径，不拉条目值）；
  // aclInlineCount=内联去重条数。两者替代原逐条 aclEntries。
  aclLists?: Array<{ name: string; count: number }>
  aclInlineCount?: number
  // 遗留独立黑名单（ip_blacklist）条目：与 ACL 开关无关、恒参与阶段 1 拒绝
  // 判定；摘要「独立黑名单 N 条仍生效」必须能在明细则对账。
  blacklistEntries?: string[]
  trustEntries?: StageDetailEntry[]
  geoipRegions?: string[]
  customRules?: StageCustomRuleDetail[]
  crsGroups?: string[]
}

export interface CrsRuleFileOption { filename: string; category: string }

/**
 * CRS 规则文件名 → 阶段与两位组码（如 REQUEST-942-… / RESPONSE-955-…）。
 * 存储契约用两位组码（'42'），展示用 '9' 前缀（'942'）；文件名不符合
 * REQUEST|RESPONSE + '-9<dd>-' 形态时返回 null，由调用方决定回退。
 * 文件名解析（组码/相位）在全仓只此一份——向导选项、级联叶、ghost 标签、
 * 阶段明细标签共用，避免外部命名契约变更时多点漏改。
 */
interface CrsFilenameInfo { readonly phase: string; readonly code: string }

export const parseCrsFilename = (filename: string): CrsFilenameInfo | null => {
  const match = /^(REQUEST|RESPONSE)-9(\d{2})-/i.exec(filename)
  if (!match) return null
  return { phase: match[1].toUpperCase() === 'RESPONSE' ? t('common.app.views.stages.crsPhaseResponse') : t('common.app.views.stages.crsPhaseRequest'), code: match[2] }
}

/**
 * CRS 规则源码片段定位（只读排障展示）：按 `id:<ruleId>` 精确 ID 边界匹配，
 * 取命中行上下文 ±contextLines 行；未命中返回空串。
 *
 * 边界为何必须：`id:942100` 是 `id:9421000` 的子串，纯 includes 会把片段中心
 * 落到更长的 ID 行上（CRS 短 ID 与长 ID 混存时展示的不是触发规则）。ID 后
 * 不得再接数字——可选引号先吞掉再判边界，兼容 `id:942100,` / `id:'942100'` /
 * `id:"942100"` 三种写法。
 */
export const extractCrsRuleSnippet = (content: string, ruleId: string, contextLines = 10): string => {
  const id = (ruleId ?? '').trim()
  if (id === '' || content === '') return ''
  const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const pattern = new RegExp(`\\bid\\s*:\\s*["']?${escaped}["']?(?!\\d)`)
  const lines = content.split('\n')
  const idx = lines.findIndex((line) => pattern.test(line))
  if (idx === -1) return ''
  return lines.slice(Math.max(0, idx - contextLines), Math.min(lines.length, idx + contextLines + 1)).join('\n')
}

// GET /security/rules/:caddy_id/policy 直接序列化 models.SecurityPolicy——json.RawMessage
// 字段以原生 JSON（id 数组/组码数组）出现，按 unknown 接收再解析
export interface SecurityStagePolicyDetail {
  id: number
  custom_rules?: unknown
  crs_rule_groups?: unknown
  // 场景防护（仅详情下发）：路径限流规则 / 等待室配置（JSON 文本）/ 检查方向。
  cc_path_rules?: string
  queue_config?: string
  crs_direction?: string
}

export interface SecurityStageCustomRule {
  id: number
  name: string
  action?: string
  score?: number
  enabled?: boolean
  condition_logic?: 'and' | 'or'
  conditions?: Array<{ target: string; operator?: string; pattern?: string; ref_target?: string; ref_header_name?: string; ref_host_only?: boolean; header_name?: string; negate?: boolean }>
}

export interface StageDetailSources {
  fullPolicies?: ReadonlyMap<number, SecurityStagePolicyDetail>
  customRules?: readonly SecurityStageCustomRule[]
  crsFiles?: readonly CrsRuleFileOption[]
}

export interface StageGroup {
  stage: 0 | 1 | 2 | 3
  title: string
  enabled: boolean
  groups: StagePolicyGroup[]
  footnote?: string
}

export interface RuleStageModel {
  hasAnyPolicy: boolean
  /** Bound response-header policies, projected independently of the fixed request-stage tuple. */
  responsePolicyIds?: number[]
  // 规则已禁用：控制面不为 enabled=0 的规则渲染任何路由（安全链不进入运行
  // 配置），锁摘要/流程弹框必须显式降级——否则巡检得到「四阶段在位」的结论
  // 而实际该域名零 listener（误判方向是高估防护）。
  ruleDisabled: boolean
  stages: [StageGroup, StageGroup, StageGroup, StageGroup]
}

// 流程弹框的展示目标（规则行入口；caddyId 存在时才拉取阶段计数与证书信息）
export interface RuleFlowUpstream {
  host: string
  port: number
  protocol: string
  weight: number
  max_connections: number
  enabled: boolean
}

export interface RuleFlowTarget {
  caddyId?: string
  name: string
  protocol: 'http' | 'tcp'
  listenPort: number
  enableTls: boolean
  // 接入卡富化：规则全部域名（chips 展示，逗号分隔解析由调用方完成）
  domains?: string[]
  // 接入卡富化：TLS 来源（manual/acme_dns）与 ACME 配置名（调用方从证书配置列表解析）
  tlsSource?: string
  acmeConfigName?: string
  // 上游卡富化：后端域名（空 = 透传原始 Host）与上游明细行
  hostHeader?: string
  upstreamSummary: string
  upstreams?: RuleFlowUpstream[]
  // 健康口径：规则级计数 + 逐上游状态映射（host:port 键）；无探针数据时调用方不传
  health?: { healthy: number; unhealthy: number; degraded: number; unknown: number; na: number; total: number }
  upstreamHealth?: Record<string, { healthy: boolean; unknown: boolean; degraded?: boolean; dynamic?: boolean }>
  // 自定义路径规则分发（流程弹框「路由分发」节点）；缺省/空 = 仅主路由，流程图不出该节点
  pathRules?: RuleFlowPathRule[]
  /** Main-route response metadata supplied by Rules.vue; older callers retain upstream fallback. */
  responseSource?: { mode?: '' | 'forward' | 'static' | 'redirect'; status?: number; redirectTo?: string }
  forwardAuth?: { enabled: boolean; upstream?: string }
}

// 阶段编号体系（四阶段，2026-11-12 约定）：
//   阶段 0 · 信任名单 → 阶段 1 · IP 访问控制 → 阶段 2 · CC 防护（配额 + 人机挑战）
//   → 阶段 3 · 内容防护（WAF）。
// 人机验证不再是独立阶段：挑战是 CC 防护的动作之一；旧 stage4（WAF）读入时由
// normalizePolicyType 归一为 stage3。
export const STAGE_TITLES: Record<0 | 1 | 2 | 3, string> = {
  0: t('common.app.views.stages.title0'),
  1: t('common.app.views.stages.title1'),
  2: t('common.app.views.stages.title2'),
  3: t('common.app.views.stages.title3waf'),
}

/** 旧编号归一（stage4 → stage3）；其余原样返回。 */
export const normalizePolicyType = (t: string): string => (t === 'stage4' ? 'stage3' : t)

// 阶段副标题（流程弹框节点）与阶段 1 脚注：渲染链语义的唯一文案源。
// 阶段 1 副标题/脚注此前漏列 v2.3.8 爬虫校验（豁免 id 810000-849999 /
// 伪装拦截 850000-899999），脚注另漏列遗留黑名单字段 ip_blacklist（id:4 仍由
// security.go 发射）。链序按发射顺序：信任(id:3/5/12) → 黑名单(id:2) → 遗留黑名单
// (id:4) → 白名单外拒绝(id:7) → 白名单豁免 → 爬虫校验 → 地域拦截(id:800000+)。
// id:5 只在「IP ACL 绕过模式占用 id:3」时承载同一信任名单并集
// （security.go trustID 分支）——归信任族，不是白名单外拒绝。
export const stageSubLabel = (stage: 1 | 2 | 3): string => {
  if (stage === 1) return t('common.app.views.stages.sub1')
  if (stage === 2) return t('common.app.views.stages.sub2')
  return t('common.app.views.stages.sub3')
}

/**
 * 阶段 1 脚注；`trustDetectionBound` = 绑定了信任检测策略（脚注是否追加跳段/
 * 降级说明）。信任 IP 命中按策略类型分流：类型=信任名单（stage0）跳过本段与
 * 全部安全阶段，由独立轻量检测事务记录；mixed 等其他类型在生产引擎走 id:3
 * 引擎内检测降级（不跳段），文案必须据此限定。
 *
 * 白名单豁免面必须写成「其后全部预检」：引擎发射的豁免规则是
 * `pass,nolog,skipAfter:SECURITY_RULES_END`，命中后跳过预检段内其后的一切规则
 * （逐策略 GeoIP 链与爬虫伪装族一并跳过）。旧文案「豁免地域拦截」会让读者以为
 * 白名单成员仍会被爬虫校验拦下，排障时误判「规则失效」。
 */
export const stage1FootnoteText = (trustDetectionBound: boolean): string => {
  const base = t('common.app.views.stages.footnote1Base')
  return trustDetectionBound
    ? t('common.app.views.stages.footnote1TrustBound', { base })
    : base
}

// 阶段页状态码选项（与策略表单返回状态码同集；0 = 跟随策略不在此列出，由调用方单独提供）
export const STAGE_BLOCK_STATUS_OPTIONS: ReadonlyArray<{ value: number; label: string }> = [
  { value: 400, label: '400 Bad Request' },
  { value: 401, label: '401 Unauthorized' },
  { value: 403, label: '403 Forbidden' },
  { value: 404, label: '404 Not Found' },
  { value: 503, label: '503 Service Unavailable' },
]

// 带外/导入 JSON 的字符串数组统一 trim；空项与非字符串一律丢弃。
export const normalizeStringEntries = (raw: unknown): string[] => {
  if (!Array.isArray(raw)) return []
  return raw
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim())
    .filter((item) => item !== '')
}

// ip 名单 JSON 文本 → 字符串数组（坏数据回退空数组，不得炸渲染路径）
export const parseIPList = (raw: string | undefined): string[] => {
  if (!raw) return []
  try {
    return normalizeStringEntries(JSON.parse(raw) as unknown)
  } catch {
    return []
  }
}

// refs 字段为 JSON 数字数组文本（如 "[1,5]"）——字符串过滤会丢弃数字 id，需独立解析
export const parseRefIds = (raw: string | undefined): number[] => {
  if (!raw) return []
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.map(Number).filter((n) => Number.isInteger(n) && n > 0)
  } catch { return [] }
}

// GeoIP 区域 JSON 文本 → 区域数（同 parseIPList 守卫口径）
const parseGeoipCountryCount = (raw: string): number => {
  if (!raw) return 0
  try {
    const parsed: unknown = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.length : 0
  } catch {
    return 0
  }
}

// 条数-only 合并口径（列表载荷不内联 entries 后的计数面——锁摘要/流程弹框
// 标题条数）：内联去重数 + Σ引用名单 entry_count。与 mergeIpEntries 的去重
// 合计在「内联与引用重叠」时略有出入；仅作展示计数，精确明细由
// mergeIpEntryDetails（按需详情拉取后）承担。
export const mergeIpEntryCount = (
  ipLists: readonly SecurityStageIPList[],
  inline: readonly string[],
  refs: readonly number[],
): number => {
  const inlineCount = new Set(inline.map((v) => v.trim()).filter((v) => v !== '')).size
  return refs.reduce((sum, id) => sum + (ipLists.find((l) => l.id === id)?.entry_count ?? 0), inlineCount)
}

// 生效条目合并内核：内联 ∪ 引用条目组（每项 trim 后按精确字符串去重，空串剔除）。
// 三处调用方（本文件 / SecurityPolicies 向导 / IPLocationAction 处置页）数据源
// 成形不同，各自薄包装后共用本内核。
export const mergeIpEntryValues = (
  inline: readonly string[],
  refEntryGroups: Iterable<readonly string[]>,
): string[] => {
  const set = new Set(inline.map((v) => v.trim()).filter((v) => v !== ''))
  for (const entries of refEntryGroups) {
    for (const v of entries) {
      const trimmed = v.trim()
      if (trimmed !== '') set.add(trimmed)
    }
  }
  return [...set]
}

// 合并内联 + 引用列表条目（按精确字符串去重），缺失的引用列表跳过（防御性回退为仅内联）
export const mergeIpEntries = (
  ipLists: readonly SecurityStageIPList[],
  inline: readonly string[],
  refs: readonly number[],
): string[] =>
  mergeIpEntryValues(
    inline,
    refs.map((id) => (ipLists.find((l) => l.id === id)?.entries ?? []).map((e) => e.value)),
  )

// 信任名单非空谓词（阶段 0 能力：内联 ∪ 引用，内联/引用任一非空即算）
export const hasTrustEntries = (p: { ip_whitelist?: string; ip_whitelist_refs?: string }): boolean =>
  parseIPList(p.ip_whitelist).length > 0 || parseRefIds(p.ip_whitelist_refs).length > 0

// 阶段 1 · IP 访问控制谓词（信任除外——2026-09-21 约定：信任恒归独立阶段 0）：
// 能力口径以 **`ip_acl_enabled && (内联 ∪ 引用非空)`，或遗留黑名单非空** 为准
// （与后端 models.PolicyTypeFeatures 同源）；原始字段缺失时回退 `has_ip_control`
// 摘要标志。摘要标志含信任（镜像后端发射语义），阶段归属判定不得直接消费它，
// 否则纯信任策略会在阶段 1 投出空行并被误判为 mixed。
//
// （分层命名，有意分歧，勿「统一」）：本函数是**内容门**（类型推断 +
// 阶段能力投影），不是摘要展示口径。deny/绕过 + 空名单不产生拦截，内容门排除
// 空组与后端效果等价；allow + 空名单则是引擎否定空集、**fail-closed 恒拒**。
// 保存路径已放开为 warning-not-block（约定）：空白名单不再被写门硬阻断，
// 前端保存流以 ElMessageBox.confirm 显性告知「关联规则将拒绝所有请求」后照常
// 保存；本函数仍不为该形态虚增空组，但不得再把所有空名单统称为「零渲染安全等价」。
// 拦截页能力门：ACL 是否会产生拒绝。allow 模式即使生效集合为空，引擎也
// 否定空集（恒拒），因此不能按「条目数 > 0」判不可拦截；deny/绕过仍按条目门。
export const aclProducesBlocking = (
  enabled: boolean | undefined,
  mode: string | undefined,
  effectiveCount: number,
): boolean =>
  enabled === true && (mode === 'allow' || (mode !== '绕过' && effectiveCount > 0))

export const hasIPACLControl = (p: {
  has_ip_control?: boolean
  ip_acl_enabled?: boolean
  ip_acl_list?: string
  ip_acl_list_refs?: string
  ip_blacklist?: string
}): boolean => {
  // 原始字段齐备时按定义判定（对齐后端：ACL 启用 ∧
  // 内联∪引用非空，或黑名单非空——旧形态只按启用位判定，会使启用但空名单
  // 的策略在兜底推断路径归 stage1、后端归 stage3，SecurityBindingEditor 组位
  // 分叉）；缺失（如精简绑定载荷）回退摘要标志。
  if (p.ip_acl_enabled !== undefined || p.ip_blacklist !== undefined || p.ip_acl_list !== undefined) {
    const hasEntries = parseIPList(p.ip_acl_list ?? '').length > 0 || parseRefIds(p.ip_acl_list_refs ?? '').length > 0
    return (p.ip_acl_enabled === true && hasEntries) || parseIPList(p.ip_blacklist ?? '').length > 0
  }
  return p.has_ip_control === true
}

// 阶段 1 · 地域拦截谓词（同后端 services.PolicyHasGeoIP：mode≠off 且区域非空）：
// 原始字段齐备时按定义判定；缺失（如精简绑定载荷）回退 has_geoip 摘要标志。
export const hasGeoIPControl = (p: {
  has_geoip?: boolean
  geoip_mode?: string
  geoip_countries?: string
}): boolean => {
  if (p.geoip_mode !== undefined || p.geoip_countries !== undefined) {
    return p.geoip_mode !== '' && p.geoip_mode !== 'off' && parseGeoipCountryCount(p.geoip_countries ?? '') > 0
  }
  return p.has_geoip === true
}

/**
 * 阶段 3 · WAF 谓词——与后端 models.PolicyTypeFeatures 的 G3 逐字对齐：
 * mode ∈ {blocking, detection, custom_only} ∪ custom_rules 引用非空（不看
 * mode=off、不看规则启用态）。customRuleRefs 必须是「引用条目数」；
 * 摘要接口的 custom_rules_count 只数启用规则，仅在该边界形态下略窄。
 */
export const hasStage3Features = (mode: string, customRuleRefs: number): boolean =>
  mode === 'blocking' || mode === 'detection' || mode === 'custom_only' || customRuleRefs > 0

// 信任命中语义单源：阶段 0 策略按 trust_detection 决定「直通上游 / 保留检测」；
// **任何非阶段 0 策略**的信任名单在引擎侧恒发 DetectionOnly（services/security.go
// id:3），与 trust_detection 无关（该字段仅阶段 0 有语义）——展示与豁免归因必须
// 共用本谓词，不得各自读取 trust_detection。
// policyType 缺省（精简载荷/旧摘要）时回落 trust_detection 旧口径。
type TrustHitMode = 'passthrough' | 'detection'
export const trustHitMode = (policyType: string | undefined, trustDetection: boolean | undefined): TrustHitMode => {
  if (policyType !== undefined && policyType !== '' && policyType !== 'stage0') return 'detection'
  return trustDetection === true ? 'detection' : 'passthrough'
}

/**
 * 阶段 1 脚注的「绑定链存在信任检测」判定（绑定链口径）——只决定脚注是否显示，
 * 脚注正文按策略类型分流（见 stage1FootnoteText）。
 * 命中条件 = 该策略被本规则绑定 ∧ 策略启用 ∧ 信任名单启用且条目非空（否则
 * 引擎不发射信任规则）∧ trustHitMode 为检测（阶段 0 看 trust_detection；mixed
 * 存量信任恒 DetectionOnly，见 security.go 的 id:3 并集）。判定必须与阶段 0
 * 模式行同源，不得退回 policy_type === 'stage0' 等值判断——mixed 策略的信任
 * 同样降级但不满足该等值。注意「跳过全部安全阶段」只对 stage0 成立：生产
 * stage0TrustSets 只收 stage0 策略（services/security.go 同名采集函数），
 * mixed 与其他类型的信任命中走 id:3 引擎内检测降级、不跳段——脚注正文必须
 * 据此限定，不得对 mixed 场景复用未限定的跳段话术。
 */
export const hasTrustDetectionBinding = (
  boundIds: ReadonlySet<number>,
  policies: readonly Pick<SecurityStagePolicy, 'id' | 'enabled' | 'ip_whitelist_enabled' | 'ip_whitelist' | 'ip_whitelist_refs' | 'policy_type' | 'trust_detection'>[],
): boolean =>
  policies.some((p) =>
    boundIds.has(p.id)
    && p.enabled
    && p.ip_whitelist_enabled === true
    && hasTrustEntries(p)
    && trustHitMode(p.policy_type, p.trust_detection) === 'detection')

// 阶段 0 · 信任名单行：条目数（空=未配置，任务 G 口径）+ 直通/保留检测模式
const buildStage0Rows = (policy: SecurityStagePolicy | undefined, ipLists: readonly SecurityStageIPList[]): StageRow[] => {
  const rows: StageRow[] = []
  if (!policy || !hasTrustEntries(policy)) return rows
  const trustCount = mergeIpEntryCount(ipLists, parseIPList(policy.ip_whitelist), parseRefIds(policy.ip_whitelist_refs))
  rows.push({ label: t('common.app.views.stages.trustListLabel'), detail: trustCount === 0 ? t('common.app.views.stages.notConfigured') : t('common.app.views.stages.countLine', { count: trustCount }) + (policy.ip_whitelist_enabled === false ? t('common.app.views.stages.trustDisabledSuffix') : '') })
  rows.push({ label: t('common.app.views.stages.modeLabel'), detail: trustHitMode(policy.policy_type, policy.trust_detection) === 'detection' ? t('common.app.views.stages.trustModeDetection') : t('common.app.views.stages.trustModePassthrough') })
  return rows
}

// 阶段 1 · IP 访问控制摘要（2026-09-24 约定「所有统计类型数据必须是真实
// 数据」）：deny 模式的生效黑名单 = 名单侧（内联 ∪ 引用，须 ip_acl_enabled）
// + 独立 ip_blacklist 字段，两源合计如实呈现。锁摘要/流程弹框/策略列表共用。
// 收窄：①名单侧计数必须过 ip_acl_enabled
// 门——ACL 已关闭（保留名单）时名单不生效（渲染 buildIPPrecheckDirectives
// security.go:996 同门）；②独立黑名单无模式/开关门（security.go:1004-1006，
// 既有有意约定）——allow/绕过 模式下摘要不得隐去它仍在拦截的事实。
// 全仓零外部消费——以下五个仅模块内使用的实现去掉 export
// （parseGeoipCountryCount/aclEffectiveCounts/mergeIpEntryDetails/crsGroupLabel/
// ipInCidr），消费面复核记录在修复报告
const aclEffectiveCounts = (
  ipLists: readonly SecurityStageIPList[],
  policy: { ip_acl_enabled?: boolean; ip_acl_mode?: string; ip_acl_list?: string; ip_acl_list_refs?: string; ip_blacklist?: string },
): { aclCount: number; blCount: number; effective: number; inlineCount: number; refCount: number } => {
  const inline = policy.ip_acl_enabled === false ? [] : parseIPList(policy.ip_acl_list)
  const refs = policy.ip_acl_enabled === false ? [] : parseRefIds(policy.ip_acl_list_refs)
  const inlineCount = new Set(inline.map((v) => v.trim()).filter((v) => v !== '')).size
  const refCount = refs.reduce((sum, id) => sum + (ipLists.find((l) => l.id === id)?.entry_count ?? 0), 0)
  const aclCount = policy.ip_acl_enabled === false ? 0 : inlineCount + refCount
  const blCount = parseIPList(policy.ip_blacklist).length
  return { aclCount, blCount, effective: policy.ip_acl_mode === 'deny' ? aclCount + blCount : aclCount, inlineCount, refCount }
}

export const formatAclModeDetail = (
  ipLists: readonly SecurityStageIPList[],
  policy: { ip_acl_enabled?: boolean; ip_acl_mode?: string; ip_acl_list?: string; ip_acl_list_refs?: string; ip_blacklist?: string },
): string => {
  const { aclCount, blCount, effective, inlineCount, refCount } = aclEffectiveCounts(ipLists, policy)
  // 独立黑名单无模式门——非 deny 模式下如实追告「仍在生效」（渲染侧照常拦截）
  const blAlive = blCount > 0 && policy.ip_acl_mode !== 'deny' ? t('common.app.views.stages.blAliveSuffix', { count: blCount }) : ''
  // 计数分解（2026-09-25 约定，通俗口径）：直接填写 vs 引用列表——只给一个
  // 总数时用户无法对账「我只加了 1 个 IP 为什么显示上万条」（引用列表含内置威胁
  // 名单，条目量巨大）。仅当两个来源同时存在时才展开；纯引用时标注来源；纯内联
  // 无歧义保持原形。
  const breakdown = inlineCount > 0 && refCount > 0
    ? t('common.app.views.stages.countBreakdown', { inline: inlineCount, ref: refCount })
    : inlineCount === 0 && refCount > 0
      ? t('common.app.views.stages.countFromRefsOnly')
      : ''
  const total = breakdown !== '' ? t('common.app.views.stages.totalWithBreakdown', { count: effective, breakdown }) : t('common.app.views.stages.countLine', { count: effective })
  // allow 空生效集 = 引擎否定算子空集（恒拒）：空白名单可经确认式保存落库
  // （warning-not-block，约定），摘要必须显性警示，否则用户看到「0 条」
  // 不会察觉全站被拒。但该告警以「ACL 在渲染」为前提——ip_acl_enabled=false
  // 时渲染侧整块不发射（security.go 的 IPACLEnabled 门），名单只是保留态，
  // 告警在此形态是误报；两条结论（恒拒 / 独立黑名单仍生效）互不替代，
  // 零生效集分支同样要追告。
  if (policy.ip_acl_mode === 'allow') {
    if (policy.ip_acl_enabled === false) return t('common.app.views.stages.allowDisabledAcl', { suffix: blAlive })
    return effective === 0 ? t('common.app.views.stages.allowRejectAll', { total, suffix: blAlive }) : t('common.app.views.stages.allowTotal', { total, suffix: blAlive })
  }
  if (policy.ip_acl_mode === '绕过') return t('common.app.views.stages.bypassMode', { total, suffix: blAlive })
  // 空/未知模式：名单存在但渲染侧不发射任何拒绝规则（空模式 ACL 零发射）——
  // 如实显示「未配置模式」而非「黑名单模式」，免误导用户以为名单在拦截。
  if (policy.ip_acl_mode !== 'deny' && aclCount > 0) return t('common.app.views.stages.unsetMode', { total, suffix: blAlive })
  if (aclCount > 0 && blCount > 0) return t('common.app.views.stages.denyModeSplit', { effective, acl: aclCount, bl: blCount })
  return t('common.app.views.stages.denyModeTotal', { total })
}

// IP 快捷弹框「加入名单」动作的模式门控：ip_acl_list_refs 是黑/白
// 共用字段——名单本身没有黑白属性，语义完全由 ip_acl_mode 决定（渲染侧
// security.go:414-423 仅 allow/deny 发射拒绝规则；绕过 为免检测、空模式不发射）。
// 因此在共用字段上同时提供「拦截」「放行」两个动作会反转用户意图：
//   · allow 策略上点「拦截」→ 条目进入白名单，ACL 一启用即变成放行；
//   · deny 策略上点「放行」→ 条目进入黑名单，变成拦截。
// 动作集合按当前模式收窄：deny→仅拦截；allow→仅放行；绕过/空/未知→不给动作
// （绕过 条目语义是免检测，空模式 ACL 不发射任何拒绝规则）。
// 拦截页回落文案（i18n 单源）：渲染侧的真实回落不是「默认 403」——403 错误
// 路由取**绑定链中首个「启用且有非空页」的策略**（internal/services/caddy.go
// buildBlockPageErrorRoute），可能正是同链其他策略；
// 逐策略归因由 resolveBlockPageAttribution 单源计算。行文案不得断言「回落默认」，
// 否则多策略绑定下会显示错误目标（排障时误判用户看到哪张拦截页）。
const BLOCK_PAGE_UNSET_403 = t('common.app.views.stages.blockPageUnset403')
const BLOCK_PAGE_BROKEN_403 = t('common.app.views.stages.blockPageBroken403')
const BLOCK_PAGE_BROKEN_STAGE2 = t('common.app.views.stages.blockPageBrokenStage2')
const buildStage1Rows = (
  policy: SecurityStagePolicy | undefined,
  ipLists: readonly SecurityStageIPList[],
  blockPages: readonly SecurityStageBlockPage[],
  isTcp?: boolean,
): StageRow[] => {
  const rows: StageRow[] = []
  // 内容门：deny/绕过 + 空名单不产生拦截，故不出空组；allow + 空名单虽 fail-closed
  // 恒拒，但正常写门不可达，此处同样维持已约定的内容投影分层。
  if (policy && hasIPACLControl(policy)) {
    // 阶段 1 不再承载信任名单（阶段 0 独立；契约：阶段 1 策略创建/显式切换时服务端归一清除）
    rows.push({ label: t('common.app.views.stages.aclRowLabel'), detail: formatAclModeDetail(ipLists, policy) })
  }
  // 地域拦截（启用态）：启用 → 区域数；关闭但保留区域 → 已关闭（保留 N 区域）
  const geoCount = parseGeoipCountryCount(policy?.geoip_countries ?? '')
  if (policy?.has_geoip || geoCount > 0) {
    const geoModeLabel = policy?.geoip_mode === 'allow' ? t('common.app.views.stages.geoAllowMode') : t('common.app.views.stages.geoDenyMode')
    rows.push({ label: t('common.app.views.stages.geoRowLabel'), detail: policy?.has_geoip ? t('common.app.views.stages.geoActive', { mode: geoModeLabel, count: geoCount }) : t('common.app.views.stages.geoClosed', { count: geoCount }) })
  }
  // 爬虫豁免属于阶段 1 真实渲染面：仅在存在阶段 1 能力时显示「未启用」，
  // 避免给纯阶段 2/3 策略虚增阶段 1 组；显式空引擎集=全部引擎。
  if (policy && (policy.geoip_crawler_exempt === true || rows.length > 0)) {
    const engineCount = parseIPList(policy.geoip_crawler_engines ?? '').length
    const detail = policy.geoip_crawler_exempt === true
      ? t('common.app.views.stages.crawlerEnabled', { detail: engineCount > 0 ? t('common.app.views.stages.crawlerExemptEngines', { count: engineCount }) : t('common.app.views.stages.crawlerAllEngines') })
      : t('common.app.views.stages.crawlerOff')
    rows.push({ label: t('common.app.views.stages.crawlerRowLabel'), detail })
  }
  // 拦截页行（策略级页，触发归因口径）：HTTP 渲染面（403 错误路由与逐策略归因）。
  // TCP（L4）拒绝=断连，拦截页整族不参与——统一「不支持」，不得用
  // 「未配置（跟随绑定链首个有效页…）」这类 HTTP 语义误导排障（2026-10-31 约定）。
  if (isTcp) {
    if (rows.length > 0) rows.push({ label: t('common.app.views.stages.blockPageRowLabel'), detail: t('common.app.views.stages.tcpNotSupported') })
    return rows
  }
  // 拦截页行（策略级页，触发归因口径）：已配 → 页名（状态码）；页已删/内容空 →
  // 失效回落文案；未配 → 未配置文案。真实回落目标=兜底路由取绑定链首个有页
  // 策略（见 BLOCK_PAGE_* 注释）。已配页恒出行（配置可见性不因能力行缺失而静默）；
  // 未配时仅携带于有能力行的策略组——空能力不虚增阶段 1 组。
  const s1PageId = policy?.block_page_id ?? 0
  if (s1PageId > 0 || rows.length > 0) {
    const page = s1PageId > 0 ? blockPages.find((p) => p.id === s1PageId) : undefined
    const broken = s1PageId > 0 && (!page || (page.content ?? '') === '')
    rows.push({
      label: t('common.app.views.stages.blockPageRowLabel'),
      detail: s1PageId <= 0 ? BLOCK_PAGE_UNSET_403
        : broken ? BLOCK_PAGE_BROKEN_403
        : t('common.app.views.stages.pageWithStatus', { name: page?.name, status: policy?.block_status_code || 403 }),
    })
  }
  return rows
}

// WAF 模式展示词单源：策略列表摘要 / 触发详情策略行 / 阶段 3 流程投影三处共用。
// 此前三份实现措辞互斥（拦截 vs 阻断、仅自定义 vs 仅自定义规则），同一策略在
// 列表、事件详情、流程弹框需要人工翻译；未登记的新 mode 回落原文 token
// （fail-visible：不会静默显示空串）。
export const WAF_MODE_TEXT: Readonly<Record<string, string>> = {
  blocking: t('common.app.views.stages.wafBlocking'),
  detection: t('common.app.views.stages.wafDetection'),
  custom_only: t('common.app.views.stages.wafCustomOnly'),
  off: t('common.app.views.stages.wafOff'),
}

/**
 * WAF 模式展示词（未登记 mode 回落原文；空值回落空串，由调用方决定占位符）。
 *
 * 查表键可能来自库值（带外改库/备份还原可产生 `constructor`/`toString` 形态），
 * 裸下标会命中原型链上的函数——`??` 兜底被绕过、模板渲染出函数源码；故先经
 * `hasOwn` 守卫（视图侧一律调用本函数，不得自行裸下标查表）。
 */
export const wafModeLabel = (mode: string | null | undefined): string =>
  mode ? (hasOwn(WAF_MODE_TEXT, mode) ? WAF_MODE_TEXT[mode] : mode) : ''

const buildStage3Rows = (
  binding: SecurityStageBinding,
  policy: SecurityStagePolicy | undefined,
  blockPages: readonly SecurityStageBlockPage[],
): StageRow[] => {
  const rows: StageRow[] = []
  const mode = policy ? policy.mode : binding.mode
  // WAF 全关（off）= CRS 与自定义规则均不生效，阶段 3 引擎不为该策略渲染——
  // 拦截页归因无从谈起，整组不出组（实体单职化后阶段外能力同此裁剪）
  if (mode === 'off') return rows
  // 模式行词取 WAF_MODE_TEXT（与列表摘要/触发详情同源），明细行各模式专属
  const modeWord = wafModeLabel(mode)
  if (mode === 'blocking') rows.push({ label: t('common.app.views.stages.wafRowLabel', { mode: modeWord }), detail: t('common.app.views.stages.wafDetailBlocking') })
  else if (mode === 'detection') rows.push({ label: t('common.app.views.stages.wafRowLabel', { mode: modeWord }), detail: t('common.app.views.stages.wafDetailDetection') })
  // 仅自定义：CRS 不参与评估由模式名承载，明细行保持短句不折行（2026-09-21 约定）
  else if (mode === 'custom_only') rows.push({ label: t('common.app.views.stages.wafRowLabel', { mode: modeWord }), detail: t('common.app.views.stages.wafDetailCustomOnly') })
  // 「CRS 规则组」行（blocking/detection 才有 CRS 评估；0=全部默认）
  if (mode === 'blocking' || mode === 'detection') {
    const crsRaw = policy?.crs_rule_groups
    // 组数口径与策略列表/编辑器写回同源（normalizeCrsGroups）：历史文件名前缀、
    // 重复值、系统基础组（01/49/59）不得把组数说大——同一策略在锁摘要/流程抽屉
    // 与列表摘要显示不同组数会让用户无从判断哪份是生效配置。
    const crsCount = normalizeCrsGroups(Array.isArray(crsRaw) ? crsRaw : parseIPList(typeof crsRaw === 'string' ? crsRaw : undefined)).length
    rows.push({ label: t('common.app.views.stages.crsGroupsRowLabel'), detail: crsCount > 0 ? t('common.app.views.stages.crsGroupsCount', { count: crsCount }) : t('common.app.views.stages.crsGroupsAll') })
  }
  if (policy?.has_custom_rules) rows.push({ label: t('common.app.views.stages.customRulesRowLabel'), detail: t('common.app.views.stages.customRulesCount', { count: policy.custom_rules_count }) })
  // 「拦截页」行（触发归因口径）：仅策略级页——已配 → 页名（状态码 X）；
  // 页已删/内容空 → 已失效（回落绑定链首个有效页 = BLOCK_PAGE_BROKEN_403）；
  // 未配 → BLOCK_PAGE_UNSET_403。真实回落目标由绑定链兜底路由决定
  // （见 BLOCK_PAGE_* 注释）；「哪个页面会显示」的逐策略判定单源在
  // resolveBlockPageAttribution。
  const pageId = binding.block_page_id ?? 0
  const page = pageId > 0 ? blockPages.find((p) => p.id === pageId) : undefined
  const pageBroken = pageId > 0 && (!page || (page.content ?? '') === '')
  rows.push({
    label: t('common.app.views.stages.blockPageRowLabel'),
    detail: pageId <= 0 ? BLOCK_PAGE_UNSET_403
      : pageBroken ? BLOCK_PAGE_BROKEN_403
      : t('common.app.views.stages.pageWithStatus', { name: page?.name, status: binding.block_status_code || 403 }),
  })
  return rows
}

// 三阶段分组投影：bindings 顺序即执行顺序（读路径按 rank ASC 返回，rank=提交序；
// policy_id 仅作遗留 rank=0 行的并列兜底）；禁用策略保留显示（灰态由消费方渲染）。
// ruleEnabled：规则自身的启用态（false=控制面不渲染任何路由，安全链未进入
// 运行配置）。缺省视为启用——未知态不得宣称「已禁用」。
export const buildStageModel = (
  bindings: readonly SecurityStageBinding[],
  policies: readonly SecurityStagePolicy[],
  ipLists: readonly SecurityStageIPList[],
  blockPages: readonly SecurityStageBlockPage[],
  stagePages?: RuleStagePages | null,
  ruleEnabled?: boolean,
): RuleStageModel => {
  const stage0Groups: StagePolicyGroup[] = []
  const stage1Groups: StagePolicyGroup[] = []
  const stage2Groups: StagePolicyGroup[] = []
  const stage3Groups: StagePolicyGroup[] = []
  const responsePolicyIds: number[] = []

  bindings.forEach((binding, index) => {
    const policy = policies.find((p) => p.id === binding.policy_id)
    const base = { key: binding.policy_id, order: index + 1, name: binding.name, name_key: binding.name_key, enabled: binding.enabled, scenario_key: policy?.scenario_key ?? '', scenario_keys: policy?.scenario_keys ?? (policy?.scenario_key ? [policy.scenario_key] : []) }
    // 协议随规则行（stagePages）携带：TCP 阶段 1 拦截页行「不支持」口径（L4 断连无页）
    const isTcp = stagePages?.protocol === 'tcp'
    if (policy && inferPolicyType(policy) === 'response_headers') {
      responsePolicyIds.push(policy.id)
      return
    }

    const s0rows = buildStage0Rows(policy, ipLists)
    if (s0rows.length > 0) {
      stage0Groups.push({ ...base, rows: s0rows })
    } else if (policy && inferPolicyType(policy) === 'stage0') {
      // 阶段 0 启用判定=「绑定链上存在阶段 0 策略」（binding 口径，与阶段 1/2/3
      // 对齐）：名单为空的阶段 0 策略只能经 API/带外导入形成，内容门会把它判成
      // 「未启用」，与「绑定链上存在该策略」矛盾。仍出灰态行，不虚报信任面。
      stage0Groups.push({
        ...base,
        rows: [
          { label: t('common.app.views.stages.trustListLabel'), detail: t('common.app.views.stages.notConfigured') },
          { label: t('common.app.views.stages.modeLabel'), detail: trustHitMode(policy.policy_type, policy.trust_detection) === 'detection' ? t('common.app.views.stages.trustModeDetection') : t('common.app.views.stages.trustModePassthrough') },
        ],
      })
    }

    const s1rows = buildStage1Rows(policy, ipLists, blockPages, isTcp)
    if (s1rows.length > 0) stage1Groups.push({ ...base, rows: s1rows })

    // 阶段 2 · CC 防护（2026-11-12 约定）：只有阶段 2 策略（或携带 CC/人机
    // 能力的混合策略）进入本组；阶段 3 策略即便配了拦截页也不得串场。
    const humanOn = !!policy?.human_verify_mode && policy.human_verify_mode !== 'off'
    // CC 阶段组与渲染载体同门：lb_human 只在 human_verify_mode 非 off 时发射，
    // cc_detect_enabled=true 而 human_verify_mode=off 的组合没有 CC 载体，
    // 处理流程不得再为该组合画 CC 阶段组（与模拟面板 siteTestNotSimulated 同门）。
    // humanOn 本身即载体门：孤立的 cc_detect_enabled 不得作为独立成立条件。
    const s2Capable = !!policy && (inferPolicyType(policy) === 'stage2' || humanOn)
    if (s2Capable) {
      const s2rows: StageRow[] = []
      if (policy?.human_verify_mode && policy.human_verify_mode !== 'off') {
        s2rows.push({ label: t('common.app.views.stages.humanModeLabel'), detail: t('common.app.views.stages.humanMode_' + policy.human_verify_mode) })
        // 处置动作（force 恒挑战；auto 按 cc_trigger_action）——queue/reject 策略
        // 在预览/规则流程抽屉可见，不再只显示模式/方式/阈值。
        const effAction = policy.human_verify_mode === 'force' ? 'challenge' : (policy.cc_trigger_action ?? 'challenge')
        s2rows.push({ label: t('common.app.views.stages.ccActionRowLabel'), detail: t('common.app.views.stages.ccAction_' + effAction) })
        if (effAction === 'challenge') {
          if (policy.human_verify_type) {
            s2rows.push({ label: t('common.app.views.stages.humanTypeLabel'), detail: t('common.app.views.stages.humanType_' + policy.human_verify_type) })
          }
          if (policy.human_verify_ttl) {
            s2rows.push({ label: t('common.app.views.stages.humanTtlLabel'), detail: t('common.app.views.stages.humanTtlValue', { ttl: policy.human_verify_ttl }) })
          }
        }
        if (effAction === 'queue') {
          // 等待 0=自动取 CC 窗口（与表单 ccQueueWaitTip 同口径）——最常见
          // 配置不得整行隐去，披露「自动（N 秒）」。
          const waitSec = policy.cc_queue_wait_sec ?? 0
          const detail = waitSec > 0
            ? t('common.app.views.stages.ccQueueWaitRowValue', { sec: waitSec })
            : t('common.app.views.stages.ccQueueWaitAutoValue', { sec: policy.cc_rps_window ?? 0 })
          s2rows.push({ label: t('common.app.views.stages.ccQueueWaitRowLabel'), detail })
        }
      }
      // 异常触发三条件（突刺/4xx/会话）只在启用 CC 检测且挑战开启时可观测；
      // 逐条件独立行（标签对齐 UI），4xx=0（关闭）/会话未启用不虚增行。
      if (policy?.cc_detect_enabled && policy?.human_verify_mode && policy.human_verify_mode !== 'off') {
        s2rows.push({ label: t('common.app.views.stages.ccSpikeRowLabel'), detail: t('common.app.views.stages.ccSpikeSummary', { n: policy.cc_rps_limit ?? 0, sec: policy.cc_rps_window ?? 0, total: ccWindowBudget(policy.cc_rps_limit, policy.cc_rps_window) }) })
        if ((policy.cc_4xx_ratio ?? 0) > 0) {
          s2rows.push({ label: t('common.app.views.stages.cc4xxRowLabel'), detail: t('common.app.views.stages.cc4xxSummary', { n: policy.cc_4xx_ratio ?? 0, min: policy.cc_min_requests ?? 20 }) })
        }
        if ((policy.cc_4xx_count ?? 0) > 0) {
          s2rows.push({ label: t('common.app.views.stages.cc4xxCountRowLabel'), detail: t('common.app.views.stages.cc4xxCountSummary', { n: policy.cc_4xx_count ?? 0 }) })
        }
        if (policy.cc_session_anomaly) {
          s2rows.push({ label: t('common.app.views.stages.ccSessionRowLabel'), detail: t('common.app.views.stages.ccSessionSummary', { n: policy.cc_session_ua_threshold ?? 0, min: policy.cc_min_requests ?? 20 }) })
        }
      }
      // 策略级拦截页（阶段 2：挑战页与封禁响应共用模板；未配不虚增行）
      const s2PageId = binding.block_page_id ?? policy?.block_page_id ?? 0
      if (s2PageId > 0) {
        const page = blockPages.find((p) => p.id === s2PageId)
        const broken = !page || (page.content ?? '') === ''
        s2rows.push({
          label: t('common.app.views.stages.stage2PageLabel'),
          detail: broken ? BLOCK_PAGE_BROKEN_STAGE2 : t('common.app.views.stages.pageOnStage2', { name: page.name }),
        })
      }
      if (s2rows.length > 0) stage2Groups.push({ ...base, rows: s2rows })
    }

    // 阶段 3 · 内容防护（WAF）
    const s3rows = buildStage3Rows(binding, policy, blockPages)
    if (s3rows.length > 0) stage3Groups.push({ ...base, rows: s3rows })
  })

  return {
    hasAnyPolicy: bindings.length > 0,
    ...(responsePolicyIds.length > 0 ? { responsePolicyIds } : {}),
    ruleDisabled: ruleEnabled === false,
    stages: [
      {
        stage: 0,
        title: STAGE_TITLES[0],
        enabled: stage0Groups.length > 0,
        groups: stage0Groups,
      },
      {
        stage: 1,
        title: STAGE_TITLES[1],
        enabled: stage1Groups.length > 0,
        groups: stage1Groups,
      },
      {
        stage: 2,
        title: STAGE_TITLES[2],
        enabled: stage2Groups.length > 0,
        groups: stage2Groups,
        footnote: t('common.app.views.stages.stage2Footnote'),
      },
      {
        stage: 3,
        title: STAGE_TITLES[3],
        enabled: stage3Groups.length > 0,
        groups: stage3Groups,
      },
    ],
  }
}

/**
 * CC 请求速率的窗口预算 = 速率（次/秒）× 统计窗口秒数。引擎在同一规则 × 同一 IP
 * 的窗口内累计请求**超过**该值才挑战；界面各渲染点用它给出「窗口内总数」，避免把
 * 「N 次/秒 × W 秒」读成「W 秒内 N 次」（默认 40×10 时相差 10 倍）。缺值按 0。
 */
export const ccWindowBudget = (rpsLimit?: number | null, windowSec?: number | null): number =>
  (Number(rpsLimit) || 0) * (Number(windowSec) || 0)

// ── 明细拼装（流程抽屉首次展开时调用；纯函数，不持有缓存） ──

// 内联 ∪ 引用逐条明细（精确字符串去重，内联优先；引用条目携带 remark 与来源列表名）
const mergeIpEntryDetails = (
  ipLists: readonly SecurityStageIPList[],
  inline: readonly string[],
  refs: readonly number[],
): StageDetailEntry[] => {
  const seen = new Set<string>()
  const out: StageDetailEntry[] = []
  for (const raw of inline) {
    const v = raw.trim()
    if (v === '' || seen.has(v)) continue
    seen.add(v)
    out.push({ value: v, source: t('common.app.views.stages.sourceInline') })
  }
  for (const id of refs) {
    const list = ipLists.find((l) => l.id === id)
    if (!list) continue
    for (const entry of list.entries ?? []) {
      const v = entry.value.trim()
      if (v === '' || seen.has(v)) continue
      seen.add(v)
      // 名单来源标注：预置名单按 name_key 渲染（用户自建名单无键 → 原文）。
      const listName = list.name_key ? defaultPresetRowLabel({ name: list.name ?? '', name_key: list.name_key }, 'name', t) : (list.name ?? `#${id}`)
      out.push({ value: v, remark: entry.remark || undefined, source: t('common.app.views.stages.sourceList', { name: listName }) })
    }
  }
  return out
}

// CRS 组码 → 「请求 · 942 · SQL 注入」式标签（与安全策略页组名表同口径，由规则文件列表推导；
// 列表未加载/组已消失时回退裸组码，不阻断明细区）
const crsGroupLabel = (groupCode: string, crsFiles: readonly CrsRuleFileOption[]): string => {
  // 组码逐字比较（原实现把组码拼进 RegExp，畸形存量组码含元字符会抛错崩溃抽屉；
  // 解析走 parseCrsFilename，不再构造正则）
  const file = crsFiles.find((r) => parseCrsFilename(r.filename)?.code === groupCode)
  if (!file) return groupCode
  const info = parseCrsFilename(file.filename)
  return t('common.app.views.stages.crsGroupTag', { phase: info?.phase ?? t('common.app.views.stages.crsPhaseRequest'), code: groupCode, category: crsCategoryLabel(file.category) })
}

// 原生 JSON（/security/rules/:id/policy 的 RawMessage 字段）→ 数字 id 数组
//（兼容对象形态 [{id:…}]；自此导出为单源——SecurityPolicies 的
// custom_rules 文本解析 JSON.parse 后同样走本守卫，不再各持一份同构实现）
export const parseUnknownIds = (raw: unknown): number[] => {
  if (!Array.isArray(raw)) return []
  return raw.map((item) => {
    if (typeof item === 'number') return item
    if (typeof item === 'object' && item !== null && 'id' in item) {
      // 'id' in 收窄后 TS 推为 unknown，再经 typeof 判定——不做未校验断言
      return typeof item.id === 'number' ? item.id : 0
    }
    return 0
  }).filter((n) => Number.isInteger(n) && n > 0)
}

// 字符串数组字段的宽松解析（原生数组 / JSON 文本两形态）：RawMessage 字段按
// unknown 接收后统一走本入口；空项与非字符串丢弃，坏 JSON 回退空数组。
export const parseUnknownStrings = (raw: unknown): string[] => {
  if (Array.isArray(raw)) return normalizeStringEntries(raw)
  if (typeof raw === 'string') return parseIPList(raw)
  return []
}

const buildGroupDetails = (
  policy: SecurityStagePolicy | undefined,
  stage: 0 | 1 | 2 | 3,
  ipLists: readonly SecurityStageIPList[],
  sources: StageDetailSources | undefined,
): StagePolicyDetails | undefined => {
  if (!policy) return undefined
  // 阶段 0 · 信任名单：条目逐条（内联∪引用带 source/remark）
  if (stage === 0) {
    if (!hasTrustEntries(policy)) return undefined
    return { trustEntries: mergeIpEntryDetails(ipLists, parseIPList(policy.ip_whitelist), parseRefIds(policy.ip_whitelist_refs)) }
  }
  if (stage === 1) {
    const details: StagePolicyDetails = {}
    // 同门：ACL 已关闭（保留名单）时名单
    // 不生效——明细与摘要（aclEffectiveCounts:355）及渲染（security.go:996）
    // 共用同一 ip_acl_enabled 门，否则「黑名单 1 条」摘要旁挂「合计 100 条」明细。
    if (policy.has_ip_control && policy.ip_acl_enabled !== false) {
      const inline = new Set(parseIPList(policy.ip_acl_list).map((v) => v.trim()).filter((v) => v !== ''))
      if (inline.size > 0) details.aclInlineCount = inline.size
      const refs = parseRefIds(policy.ip_acl_list_refs)
      const lists = refs.map((id) => {
        const l = ipLists.find((x) => x.id === id)
        return { name: l?.name ?? t('common.app.views.stages.listNameFallback', { id }), count: l?.entry_count ?? 0 }
      })
      if (lists.length > 0) details.aclLists = lists
    }
    // 遗留独立黑名单：不受 ip_acl_enabled 门控（ip_blacklist 恒参与阶段 1 拒绝
    // 判定），摘要对非 deny 模式提示的「独立黑名单 N 条仍生效」在此对账。
    const blacklist = [...new Set(parseIPList(policy.ip_blacklist).map((v) => v.trim()).filter((v) => v !== ''))]
    if (blacklist.length > 0) details.blacklistEntries = blacklist
    const regions = parseIPList(policy.geoip_countries)
    if (policy.has_geoip || regions.length > 0) details.geoipRegions = regions
    return details
  }
  if (stage === 2) return undefined
  // 阶段 3：自定义规则逐条（按策略 custom_rules id 引用 join 自定义规则库）+ CRS 组 chips
  const details: StagePolicyDetails = {}
  const full = sources?.fullPolicies?.get(policy.id)
  if (full) {
    const customIds = parseUnknownIds(full.custom_rules)
    if (customIds.length > 0) {
      details.customRules = customIds.map((id) => {
        const rule = sources?.customRules?.find((r) => r.id === id)
        return rule
          ? { id, name: rule.name, action: rule.action || 'block', targets: (rule.conditions ?? []).map((c) => conditionTargetLabel(c.target, c.header_name)).join(' / '), score: rule.score ?? 0, enabled: rule.enabled !== false }
          : { id, name: t('common.app.views.stages.ruleNameFallback', { id }), action: '-', targets: '', score: 0, enabled: true }
      })
    }
    const groups = parseUnknownStrings(full.crs_rule_groups)
    if (groups.length > 0) details.crsGroups = groups.map((code) => crsGroupLabel(code, sources?.crsFiles ?? []))
  }
  return details
}

// 明细附着：在既有投影模型上按策略回填逐条明细（不重建模型——键 = policy_id + 阶段，
// 调用方在抽屉展开且数据源就绪后调用一次，结果直接替换展示模型）
export const attachStageDetails = (
  model: RuleStageModel,
  input: {
    policies: readonly SecurityStagePolicy[]
    ipLists: readonly SecurityStageIPList[]
    sources?: StageDetailSources
  },
): RuleStageModel => {
  // map 产出 StageGroup[]，而 stages 是定长四元组（阶段 0/1/2/3）——逐阶段一一对应不增不减，
  // 属「结构相同但推断无法合一」的合法断言（先落命名常量再整体返回）
  const stages = model.stages.map((stage) => ({
    ...stage,
    groups: stage.groups.map((group) => ({
      ...group,
      details: buildGroupDetails(input.policies.find((p) => p.id === group.key), stage.stage, input.ipLists, input.sources),
    })),
  })) as [StageGroup, StageGroup, StageGroup, StageGroup]
  return { ...model, stages }
}

// ── 策略类型（实体单职化：policy_type 列由后端携带；缺省时按内容推断兜底，前后端同一份逻辑形状） ──

// 四阶段（2026-11-12 约定）。旧编号 stage4 只在读入侧由 normalizePolicyType
// 归一为 stage3，不再进入类型域——留在类型里会让 Record 强制要求一个恒空的
// 第 5 桶（绑定编辑器据此长出「阶段 4 · WAF」死分区）。
export type SecurityPolicyType = 'stage0' | 'stage1' | 'stage2' | 'stage3' | 'response_headers' | 'mixed'

// 阶段文案单一事实源=STAGE_TITLES。
export const POLICY_TYPE_LABELS: Record<SecurityPolicyType, string> = {
  stage0: STAGE_TITLES[0],
  stage1: STAGE_TITLES[1],
  stage2: STAGE_TITLES[2], // 阶段 2 · CC 防护
  stage3: STAGE_TITLES[3], // 阶段 3 · 内容防护
  response_headers: t('app.security.policies.responseHeaders.typeLabel'),
  mixed: t('common.app.views.stages.mixedPolicyLabel'),
}

export const POLICY_TYPE_SHORT_LABELS: Record<SecurityPolicyType, string> = {
  stage0: t('common.app.views.stages.shortStage0'),
  stage1: t('common.app.views.stages.shortStage1'),
  stage2: t('common.app.views.stages.shortStage2'),
  stage3: t('common.app.views.stages.shortStage3'),
  response_headers: t('app.security.policies.responseHeaders.typeShort'),
  mixed: t('common.app.views.stages.shortMixed'),
}

// 策略列表默认 tab：按阶段顺序取第一个有条目的类型（阶段 0 → 1 → 2 → 3 → 混合），
// 全空回落阶段 1（列表初始态）。首屏/保存后/迁移后共用本谓词——硬编码阶段 1 会让
// 只部署其他类型策略的站点看到空表 +「暂无安全策略」，把「策略存在」误读为「保存失败」。
export const pickDefaultPolicyTab = (counts: Readonly<Partial<Record<SecurityPolicyType, number>>>): SecurityPolicyType => {
  const order: readonly SecurityPolicyType[] = ['stage0', 'stage1', 'stage2', 'stage3', 'response_headers', 'mixed']
  for (const type of order) {
    if ((counts[type] ?? 0) > 0) return type
  }
  return 'stage1'
}

// 推断输入形状（策略类型组件/列表/抽屉共用；SecurityStagePolicy 与策略页 PolicySummary 均结构满足）
export interface SecurityPolicyTypeInput extends ResponseHeadersPolicyData {
  policy_type?: string
  // 人机验证（阶段 2 CC 防护）：off 之外=启用人机验证特征
  human_verify_mode?: string
  has_ip_control: boolean
  has_geoip?: boolean
  cc_detect_enabled?: boolean
  has_waf?: boolean
  has_custom_rules: boolean
  mode?: string
  // 阶段 0 推断（g0=信任名单启用且非空）：内联 JSON 文本或引用 id 数组文本
  ip_whitelist?: string
  ip_whitelist_refs?: string
  ip_whitelist_enabled?: boolean
  // 阶段 1 信任除外判定（可选原始字段；缺省时回退 has_ip_control 摘要标志）
  ip_acl_enabled?: boolean
  ip_acl_list?: string
  ip_acl_list_refs?: string
  ip_blacklist?: string
  // 阶段 1 地域拦截（可选原始字段；缺省时回退 has_geoip 摘要标志）
  geoip_mode?: string
  geoip_crawler_exempt?: boolean
  geoip_crawler_engines?: string
  geoip_countries?: string
  // 阶段 3 自定义规则（可选原始计数；缺省时回退 has_custom_rules 摘要标志）
  custom_rules_count?: number
}

// 推断形状：阶段 0 = 信任名单非空；阶段 1 = IP 访问控制或地域拦截；阶段 2 = CC 挑战；
// 阶段 3 = WAF 或自定义规则。恰好一个阶段 → 该类型；跨阶段 → mixed（存量混合兼容组）；
// 零能力 → stage3（存量空策略的 mode 字段定义其为 WAF 策略关闭态）。
export const inferPolicyType = (p: SecurityPolicyTypeInput): SecurityPolicyType => {
  const declared = normalizePolicyType(p.policy_type ?? '')
  if (declared === 'stage0' || declared === 'stage1' || declared === 'stage2' || declared === 'stage3' || declared === 'response_headers' || declared === 'mixed') {
    return declared
  }
  const responseOn = responseHeadersHaveNonDefault(p)
  // 人机验证策略（human_verify_mode != off）：无其他阶段特征时归 stage2（CC 防护；
  // human 为已退役的类型名，不再作为推断输出）。
  // 与其他阶段特征并存 → mixed（与后端 InferPolicyType 同口径）
  const humanOn = p.human_verify_mode !== undefined && p.human_verify_mode !== '' && p.human_verify_mode !== 'off'
  if (humanOn) {
    const s0h = p.ip_whitelist_enabled === undefined ? hasTrustEntries(p) : p.ip_whitelist_enabled && hasTrustEntries(p)
    const s1h = hasIPACLControl(p) || hasGeoIPControl(p)
    const customOn = p.custom_rules_count !== undefined ? p.custom_rules_count > 0 : p.has_custom_rules
    const s3h = p.mode === 'blocking' || p.mode === 'detection' || p.mode === 'custom_only' || customOn
    // 人机挑战与 CC 检测同属阶段 2（CC 防护），不再视为混合。
    if (!responseOn && !s0h && !s1h && !s3h && humanOn) return 'stage2'
    return 'mixed'
  }
  // 兜底推断与后端 models.PolicyTypeFeatures 逐条同形（收敛，
  // 原两处口径差异已消除）：=信任名单启用且内联∪引用非空；=IP ACL 启用且
  // 非空 / 黑名单非空 / 地域拦截生效；=人机验证开启或 CC 检测启用；=mode∈三态或
  // 自定义规则非空。原始字段齐备时按定义判定，缺失（如精简绑定载荷）回退摘要
  // 标志：不可直接用 has_waf（仅 blocking|detection，漏 custom_only），自定义
  // 规则不可直接用 has_custom_rules（含 off=全关口径，比窄）。
  const s0 =
    p.ip_whitelist_enabled === undefined ? hasTrustEntries(p) : p.ip_whitelist_enabled && hasTrustEntries(p)
  // s1 用内容门：与后端 PolicyTypeFeatures/ 同形；摘要标志
  // has_ip_control 开启即 true 且含信任，直接消费会把空 ACL 策略误归阶段 1。
  const s1 = hasIPACLControl(p) || hasGeoIPControl(p)
  // 空串 mode 当 off（与同函数人机分支 :995 及后端 models.InferPolicyType 的
  // `HumanVerifyMode != "" && != "off"` 同口径）——缺省/空串不是启用态，否则
  // 零能力空策略被误归 stage2 而非 stage3。
  const s2 = (p.human_verify_mode !== undefined && p.human_verify_mode !== '' && p.human_verify_mode !== 'off') || p.cc_detect_enabled === true
  const s3 =
    p.mode === 'blocking' || p.mode === 'detection' || p.mode === 'custom_only'
      ? true
      : p.custom_rules_count !== undefined
        ? p.custom_rules_count > 0
        : p.has_custom_rules
  const stageCount = [s0, s1, s2, s3].filter(Boolean).length
  if (responseOn && stageCount > 0 || stageCount > 1) return 'mixed'
  if (s0) return 'stage0'
  if (s1) return 'stage1'
  if (s2) return 'stage2'
  if (responseOn) return 'response_headers'
  // 零能力：内容防护（WAF）关闭态——与后端 InferPolicyType 默认一致。
  return 'stage3'
}

// compareVersion 语义化版本比较：日期形态（2026.09.24）与
// semver（v2.3.3）均可——逐段数值比较，非数值段字典序兜底；缺段与空段按 0
// （1.2 与 1.2.0 等价）——Go compareLibraryVersion 同口径，双方测试同读
// web/tests/fixtures/version-compare.tsv（跨栈夹具，改语义两栈同时红）。
// 注意：预发布段（如 -beta vs 空）按字典序判 beta > 正式版（semver 反直觉）——
// 当前消费方只比较日期/纯数字形态，无预发布版本号，无实际影响（声明）。
export const compareVersion = (a: string, b: string): number => {
  const pa = a.replace(/^v/, '').split(/[.-]/)
  const pb = b.replace(/^v/, '').split(/[.-]/)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const rawA = pa[i]; const rawB = pb[i]
    const na = rawA === undefined ? 0 : Number(rawA)
    const nb = rawB === undefined ? 0 : Number(rawB)
    if (!Number.isNaN(na) && !Number.isNaN(nb)) {
      if (na !== nb) return na - nb
    } else {
      const sa = rawA ?? ''; const sb = rawB ?? ''
      if (sa !== sb) return sa < sb ? -1 : 1
    }
  }
  return 0
}

// —— CIDR 感知 IP 匹配（验收：威胁库条目为 CIDR，精确串匹配漏报） ——
// 地址解析单源 in utils/ipAddress：事件侧需要 %zone 宽容与「按数值收前导零」
// 的历史口径（引擎上报形态），由 toV4Long / toV6BigInt 显式表达。

// 补正：IPv6 CIDR 按前 N 位比较——此前仅 IPv4，IPv6 CIDR
// 条目在命中定位/残余信任判定侧恒漏报（取消信任后 CIDR 仍信任却报「已恢复拦截」）。
type ParsedCidr =
  | { readonly family: 4; readonly base: number; readonly bits: number }
  | { readonly family: 6; readonly base: bigint; readonly bits: number }

// v4-mapped IPv6（::ffff:0:0/96 映射族）折算单源——与 ipAddress.cidrContains
// 同口径：仅该 96 位前缀的 mapped 形态折算为等价 v4，普通 IPv6（含 ::ffff:0:x
// 兼容族）不折。事件侧与写侧查询对同一地址的命中结论必须一致，否则详情弹框
// 「命中/已恢复拦截」与名单 CIDR 查询分叉。
const V4_MAPPED_BASE = 0xffff00000000n
const V4_MAPPED_MASK = 0xffffffff00000000n

/** 128 位值 → mapped 族内的 32 位 v4；非 mapped 返回 null。 */
const mappedV4Of = (value: bigint): number | null =>
  (value & V4_MAPPED_MASK) === V4_MAPPED_BASE ? Number(value & 0xffffffffn) : null

const parseCidrUncached = (cidr: string): ParsedCidr | null => {
  const idx = cidr.indexOf('/')
  if (idx < 0) return null
  const base = cidr.slice(0, idx).trim()
  const bits = Number(cidr.slice(idx + 1).trim())
  if (!Number.isInteger(bits) || bits < 0) return null
  if (base.includes(':')) {
    if (bits > 128) return null
    const baseLong = toV6BigInt(base)
    if (baseLong === null) return null
    // mapped 前缀折算：/112 ≡ v4 /16、/120 ≡ v4 /24；前缀不足 96 无法折算为
    // v4 前缀（cidrContains 同口径返回不命中），解析为 null 由调用方判 false。
    const mapped = mappedV4Of(baseLong)
    if (mapped !== null) {
      if (bits < 96) return null
      return { family: 4, base: mapped, bits: bits - 96 }
    }
    return { family: 6, base: baseLong, bits }
  }
  if (bits > 32) return null
  const baseLong = toV4Long(base)
  if (baseLong < 0) return null
  return { family: 4, base: baseLong, bits }
}

// CIDR 解析缓存：命中判定对同一批名单条目重复执行（事件详情多结论扫描），
// 逐条目即时重解析 BigInt/正则在数万条内置威胁名单上是主线程卡顿源。
// cidr 串 → 解析结果是纯函数（不随条目内容失效），缓存只需上限防内存膨胀；
// invalidateSharedEntriesCache 时一并清空（名单内容换代，保持同生命周期语义）。
const CIDR_PARSE_CACHE_MAX = 50_000
const cidrParseCache = new Map<string, ParsedCidr | null>()
const parseCidr = (cidr: string): ParsedCidr | null => {
  const cached = cidrParseCache.get(cidr)
  if (cached !== undefined) return cached
  const parsed = parseCidrUncached(cidr)
  if (cidrParseCache.size >= CIDR_PARSE_CACHE_MAX) cidrParseCache.clear()
  cidrParseCache.set(cidr, parsed)
  return parsed
}

const parsedCidrContains = (parsed: ParsedCidr, ip: string): boolean => {
  if (parsed.family === 4) {
    // 探针双形态收：裸 v4 与 mapped v6（::ffff:a.b.c.d）都折算到 v4 参与比较。
    let ipLong = toV4Long(ip.trim())
    if (ipLong < 0) {
      const v6 = toV6BigInt(ip)
      ipLong = v6 === null ? -1 : (mappedV4Of(v6) ?? -1)
    }
    if (ipLong < 0) return false
    const mask = parsed.bits === 0 ? 0 : (~0 << (32 - parsed.bits)) >>> 0
    return (ipLong & mask) === (parsed.base & mask)
  }
  const ipLong = toV6BigInt(ip)
  if (ipLong === null) return false
  if (parsed.bits === 0) return true
  const shift = BigInt(128 - parsed.bits)
  return (ipLong >> shift) === (parsed.base >> shift)
}

const ipInCidr = (ip: string, cidr: string): boolean => {
  const parsed = parseCidr(cidr)
  return parsed !== null && parsedCidrContains(parsed, ip)
}

/**
 * 预解析 IP 的批量命中判定器：同一 IP 对 N 条名单条目判定时，IP 侧只解析一次
 * （CIDR 侧走 parseCidr 缓存）。事件详情弹框的多结论扫描必须走此入口——
 * 逐条 entryMatchesIp 会把 IP 解析重复 N 次。
 */
export const createIpMatcher = (ip: string): ((entry: string) => boolean) => {
  const trimmed = ip.trim()
  let v4 = toV4Long(trimmed)
  let v6: bigint | null = null
  if (v4 < 0) {
    v6 = toV6BigInt(trimmed)
    // mapped v6 探针折算为 v4（与 parsedCidrContains 同口径）——裸 v4 条目/
    // 折算后的 mapped CIDR 都能命中同一地址的不同书写形态。
    if (v6 !== null) v4 = mappedV4Of(v6) ?? -1
  }
  return (entry) => {
    if (entry === trimmed || entry.toLowerCase() === trimmed.toLowerCase()) return true
    if (!entry.includes('/')) return sameBareIpAddress(entry, trimmed)
    const parsed = parseCidr(entry)
    if (parsed === null) return false
    if (parsed.family === 4) {
      if (v4 < 0) return false
      const mask = parsed.bits === 0 ? 0 : (~0 << (32 - parsed.bits)) >>> 0
      return (v4 & mask) === (parsed.base & mask)
    }
    if (v6 === null) return false
    if (parsed.bits === 0) return true
    const shift = BigInt(128 - parsed.bits)
    return (v6 >> shift) === (parsed.base >> shift)
  }
}

/** 条目匹配：精确 IP 或 CIDR 包含（IPv4/IPv6 双栈，CIDR 仅作用于同族） */
export const entryMatchesIp = (entry: string, ip: string): boolean => {
  if (entry === ip || entry.toLowerCase() === ip.toLowerCase()) return true
  if (entry.includes('/')) return ipInCidr(ip, entry)
  return sameBareIpAddress(entry, ip)
}

// —— 跨组件共享条目缓存：IPLocationAction 与 TriggerDetailDialog
// 共用，写入动作（useTrustAssociation/useIpListAdd 链路）调用 invalidate 清空 ——
// invalidate 同时通知订阅者（已打开弹框的本地副本即时
// 失效重拷——曾失效触不到本地 ref，开放窗口叠开 IP 处置后徽标滞留旧值）。
export const sharedEntriesCache: Record<number, string[]> = {}
// 条目年龄：缓存值由本页写入动作失效，但**外部**变更（另一标签页/另一管理员
// 增删条目）不会触达本页——只靠写动作失效会让本页事件详情/「取消信任」计划
// 长期陈旧。给每条名单记加载时刻，超过 TTL 即视为缺失并在下次 ensure 重拉。
// 恢复可见时把已缓存条目标记为陈旧（见下方 visibilitychange 绑定）。
const SHARED_ENTRIES_TTL_MS = 60_000
const sharedEntriesLoadedAt = new Map<number, number>()
// 缓存代际。invalidate 递增代际，在途 loader 落地时校验代际——
// 写动作后旧请求的返回值不得回填缓存（否则后续 ensure 命中失效前的旧条目）。
let entriesCacheGeneration = 0
type EntriesCacheListener = () => void
const entriesCacheListeners = new Set<EntriesCacheListener>()
function notifyEntriesCache(): void {
  for (const fn of entriesCacheListeners) fn()
}
export const subscribeSharedEntriesCache = (fn: EntriesCacheListener): (() => void) => {
  entriesCacheListeners.add(fn)
  return () => entriesCacheListeners.delete(fn)
}
const inflightEntries = new Map<number, { generation: number; promise: Promise<void> }>()

/** 该 id 的缓存值是否仍在 TTL 内（无加载时刻=陈旧，按缺失重取）。 */
const isSharedEntryFresh = (id: number): boolean => {
  if (!(id in sharedEntriesCache)) return false
  const loadedAt = sharedEntriesLoadedAt.get(id)
  return loadedAt !== undefined && Date.now() - loadedAt < SHARED_ENTRIES_TTL_MS
}

/** 写入单名单条目并通知订阅者（加载完成/IP 处置后回写共用）。
 *  模块内私有——缓存写只允许经 loadSharedEntry / invalidate 路径，
 *  外泄第二写入口会绕开代际守卫（零外部消费即去 export）。 */
function writeSharedEntries(id: number, values: string[]): void {
  sharedEntriesCache[id] = values
  sharedEntriesLoadedAt.set(id, Date.now())
  notifyEntriesCache()
}

/** 以当前代际发起一次加载（并发同代际调用方复用同一条 in-flight 请求）。 */
async function loadSharedEntry(id: number, loader: (id: number) => Promise<string[]>): Promise<void> {
  const generation = entriesCacheGeneration
  const pending = (async () => {
    try {
      const values = await loader(id)
      // 代际已变（期间发生写动作 invalidate）→ 丢弃迟到结果，保持未缓存待重取。
      if (generation !== entriesCacheGeneration) return
      writeSharedEntries(id, values)
    } catch {
      /* 单名单失败：保持未缓存，下一次调用重试 */
    }
  })()
  const entry = { generation, promise: pending }
  inflightEntries.set(id, entry)
  try {
    await pending
  } finally {
    // 仅清自己的条目：代际更替后可能已有更晚的加载接管（勿误删其 in-flight）。
    if (inflightEntries.get(id) === entry) inflightEntries.delete(id)
  }
}

/**
 * 缺失条目的名单 id：`ensureSharedEntries` 对单名单失败保持「未缓存」而不抛出
 * （下次调用可重试），调用方据此把加载失败显性化——否则条目缺失会退化成
 * 「未命中名单」的业务结论。非正 id、已缓存且在 TTL 内的 id 均不计入；
 * 超过 TTL 的缓存按缺失处理（外部变更不经本页写入失效，必须按期重拉）。
 */
export const missingSharedEntryIds = (ids: Iterable<number>): number[] =>
  [...new Set(ids)].filter((id) => id > 0 && !isSharedEntryFresh(id))

/**
 * 按需补齐名单条目：只对「不在缓存」的 id 发请求，
 * 并发调用去重（in-flight 复用）；单名单失败不阻塞其他名单且不留失败缓存
 * （下次调用可重试）。loader 由调用方注入（axios 请求），本模块保持纯状态机。
 *
 * 代际守卫必须覆盖「复用方」——原实现只让发起者校验代际，写动作
 * invalidate 后紧随的 ensure 会命中原 in-flight，唤醒后发现代际已变、结果被丢弃
 * 且自身不补取，调用方返回时缓存仍为空（IP 处置弹框把该 IP 显示为「未在名单」）。
 * 现口径：
 * - 复用的 in-flight 必须与**本次调用时代际**一致；跨代际在途请求不复用（其结果
 *   按守卫必被丢弃），直接按当前代际发起；
 * - 等待同代际请求期间再次失效 → 按新代际补取一次（有界，单次）。
 * 发起者自己的请求被丢弃时不自动重取（保持 「丢弃、待重取」语义）。
 */
export async function ensureSharedEntries(ids: Iterable<number>, loader: (id: number) => Promise<string[]>): Promise<void> {
  const todo = missingSharedEntryIds(ids)
  if (todo.length === 0) return
  const generation = entriesCacheGeneration
  await Promise.all(todo.map(async (id) => {
    // 过期缓存先丢弃（不发通知）：失败后该 id 回到「未缓存」，调用方的失败
    // 判定（missingSharedEntryIds）与既有的「失败不缓存」契约才能成立；
    // 成功后 writeSharedEntries 立刻回填并通知。
    if (id in sharedEntriesCache) {
      delete sharedEntriesCache[id]
      sharedEntriesLoadedAt.delete(id)
    }
    const existing = inflightEntries.get(id)
    if (existing && existing.generation === generation) {
      await existing.promise
      // 等待期间发生写动作：复用的结果被代际守卫丢弃，本调用方不会自行重取，
      // 必须在此按新代际补取一次——否则「await 返回即已缓存」契约断裂。
      if (!isSharedEntryFresh(id) && entriesCacheGeneration !== generation) {
        await loadSharedEntry(id, loader)
      }
      return
    }
    await loadSharedEntry(id, loader)
  }))
}

/**
 * 补齐条目并回报**补齐后**仍未就绪的名单 id（空数组 = 全部就绪）。
 *
 * `ensureSharedEntries` 对单名单失败保持「未缓存」而不抛出——调用方必须把这种
 * 缺失显性化为失败（禁用动作/拒绝出结论），否则条目缺失会退化成「未命中名单」
 * 或「无残余信任」的业务结论。本函数是该失败判定的单源：命中展示
 * （IPLocationAction 加载态）与写后核对两条通路共用，避免各自
 * 手写 `!(id in sharedEntriesCache)` 时的口径漂移。
 *
 * 注意：这里判的是「补齐后仍不新鲜」而不只是「不在缓存里」——过期缓存同样不可
 * 用于结论（TTL 到期即按缺失重拉，见 ensureSharedEntries）。
 */
export async function ensureSharedEntriesMissing(ids: Iterable<number>, loader: (id: number) => Promise<string[]>): Promise<number[]> {
  await ensureSharedEntries(ids, loader)
  return missingSharedEntryIds(ids)
}

export const invalidateSharedEntriesCache = (): void => {
  entriesCacheGeneration++
  for (const k of Object.keys(sharedEntriesCache)) delete sharedEntriesCache[Number(k)]
  sharedEntriesLoadedAt.clear()
  cidrParseCache.clear()
  notifyEntriesCache()
}

/**
 * 把已缓存条目标记为陈旧（保留值、不通知订阅者）：恢复可见时调用——期间他页
 * /他人可能已增删条目，但正在展示的弹框不应突然变成「空名单」（那会把未命中
 * 渲染成业务结论）。下次 `ensureSharedEntries` 按 TTL 判定重拉。
 */
const markSharedEntriesStale = (): void => {
  sharedEntriesLoadedAt.clear()
}

// 跨标签页/外部变更的可见性入口：不可轮询，只能在「离开后回来」时感知。
// 与 stores/auth 的 visible 补查同范式（单次绑定；node 单测无 document 时跳过）。
if (typeof document !== 'undefined') {
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) markSharedEntriesStale()
  })
}

/**
 * 事件详情弹框需要预取的地址列表 id：属主策略的 ACL refs（命中列表/
 * 内联判定只读本策略）+ 信任 refs（本策略命中/跨策略豁免判定）。
 * 消费方按事件类别与动作传入 scope 收窄预取面（WAF/请求体/爬虫事件的
 * ACL 条目零消费，属主策略引用威胁库时曾每次无谓下载数百 KB）。
 * 省略 scope = 全集（既有调用/测试口径不变）。
 */
interface EventDetailRefScope {
  /** 属主策略 ACL 引用（命中列表与内联判定，仅 kind∈{acl,geo} 消费） */
  ownerAcl?: boolean
  /** 属主策略信任引用（信任命中展示 + 豁免归因） */
  ownerTrust?: boolean
  /** 其他启用策略的信任引用（跨策略豁免归因，仅未拦截事件需要） */
  otherTrust?: boolean
}

export const eventDetailRefIds = (
  policy: { ip_acl_list_refs?: string; ip_whitelist_refs?: string } | null,
  otherPolicies: ReadonlyArray<{ ip_whitelist_refs?: string }>,
  scope?: EventDetailRefScope,
): number[] => {
  // 逐项 `?? true`：spread 会把显式 `ownerAcl: undefined` 当「已提供」覆写掉
  // 默认全集——省略语义必须只对「键缺席」成立。
  const use = {
    ownerAcl: scope?.ownerAcl ?? true,
    ownerTrust: scope?.ownerTrust ?? true,
    otherTrust: scope?.otherTrust ?? true,
  }
  const ids: number[] = []
  const seen = new Set<number>()
  const add = (raw: string | undefined): void => {
    for (const id of parseRefIds(raw)) {
      if (id <= 0 || seen.has(id)) continue
      seen.add(id)
      ids.push(id)
    }
  }
  if (policy) {
    if (use.ownerAcl) add(policy.ip_acl_list_refs)
    if (use.ownerTrust) add(policy.ip_whitelist_refs)
  }
  if (use.otherTrust) {
    for (const p of otherPolicies) add(p.ip_whitelist_refs)
  }
  return ids
}

// —— 后端批量端点上限（与 internal/handlers 同口径）：前端按上限分片提交 ——
// /security/policies/:id/bindings/bulk 的 bind+unbind 合计 ≤100。
// 超限整批 400，原样重试仍失败。（/rules/batch-block-pages 的 ruleBlockPages=500
// 已随规则级阶段页覆盖退役移除——前端不再调用该端点。）
export const SECURITY_BULK_LIMITS = { policyBindings: 100 } as const

// 单规则可绑定的策略条数上限（后端 maxBindingsPerRule 的前端单源镜像，跨栈对表钉 securityBulk D1）：
// SecurityBindingEditor（规则侧计数/选择器上限）与 SecurityPolicies（向导
// 冲突检测注释/夹紧）共用，前两份本地常量各写一遍，后端调整时易漏改。
export const MAX_POLICIES_PER_RULE = 16

// ── TCP（L4）绑定阶段门（阶段 0/1 放开） ──
// TCP 规则仅可绑定阶段 0（信任名单）/阶段 1（IP 访问控制/地域拦截）单职策略；
// CC 防护（stage2）/WAF（stage3）/混合（mixed）含 TCP 不支持的能力（L4 无请求语义，
// 无 CC 防护/WAF 引擎面）。与后端绑定校验同源（400 文案同款），拒绝动作=断连。
// SecurityBindingEditor（规则侧分区置灰 + 策略侧选择器）与 SecurityPolicies
// （向导关联规则选择器）共用本谓词，禁止第二份类型清单。
export const TCP_BIND_UNSUPPORTED_REASON = t('common.app.views.stages.tcpUnsupportedReason')
export const policySupportsTcp = (type: SecurityPolicyType | undefined): boolean =>
  type === 'stage0' || type === 'stage1'

/** 绑定行的最小形状（策略类型由策略摘要推断，精简载荷缺摘要时按 stage3 处理）。
 *  仅作本文件 hasOtherStage2Binding 的入参约束——形状不外泄，故不导出
 *  （谓词本身由规则侧编辑器与策略向导两处导入）。 */
interface PolicyBindingRef {
  policy_id: number
  name?: string
  name_key?: string
}

/**
 * 每条规则最多绑定一条阶段 2（CC 防护）策略——后端 bulk 端点对冲突整批 400
 * （不是逐条跳过），故所有选择/提交入口都必须在发送前用本谓词置灰或拦截。
 * 返回该规则是否已绑定「本策略之外」的阶段 2 策略；`typeOf` 由调用方用
 * inferPolicyType 建表（与后端 policy_type 列同口径），摘要缺该类型时按 stage3
 * 处理（不误判为阶段 2）。
 */
export const hasOtherStage2Binding = (
  bindings: readonly PolicyBindingRef[],
  selfPolicyId: number | null,
  typeOf: (policyId: number) => SecurityPolicyType | undefined,
): boolean => bindings.some((binding) =>
  binding.policy_id !== selfPolicyId
  && (typeOf(binding.policy_id) ?? 'stage3') === 'stage2')

/** Return the response-header binding occupying a rule, including disabled policies. */
export const otherResponseHeadersBinding = <T extends PolicyBindingRef>(
  bindings: readonly T[],
  selfPolicyId: number | null,
  typeOf: (policyId: number) => SecurityPolicyType | undefined,
): T | undefined => bindings.find((binding) =>
  binding.policy_id !== selfPolicyId
  && typeOf(binding.policy_id) === 'response_headers')

/** Response headers have one writer per rule, including disabled bindings. */
export const hasOtherResponseHeadersBinding = (
  bindings: readonly PolicyBindingRef[],
  selfPolicyId: number | null,
  typeOf: (policyId: number) => SecurityPolicyType | undefined,
): boolean => otherResponseHeadersBinding(bindings, selfPolicyId, typeOf) !== undefined

/**
 * 规则侧绑定保存的「清空全部安全策略」确认判据（可用性变更必须披露）。
 * 规则模式的保存是按提交集**全量替换**：该规则原本有绑定、本次选择合计为零时，
 * WAF / CC 防护 / 信任名单 / IP 访问控制整族对它静默失效——必须二次确认；
 * 原本无绑定（缺省/空数组）→ 零到零不是变更（纯新增走另一方向），不弹。
 * 死引用与 mixed 预选同样计为「原有绑定」（保存会把它们清理掉），语义仍属变更。
 */
export const needsUnbindAllConfirm = (
  bindings: readonly PolicyBindingRef[] | null | undefined,
  ruleModeTotal: number,
): boolean => (bindings?.length ?? 0) > 0 && ruleModeTotal === 0

/** 按单次上限切分待提交项（顺序保持；空数组→空切分）。 */
export function chunkForBulk<T>(items: readonly T[], limit: number): T[][] {
  if (limit <= 0) return []
  const chunks: T[][] = []
  for (let i = 0; i < items.length; i += limit) chunks.push(items.slice(i, i + limit))
  return chunks
}

// ── 绑定链执行序（规则侧展平与向导 orders 合并单源） ──
// PUT /security/rules/:caddy_id/policies 与 bulk orders 的语义都是「提交序即执行序」
// （后端按提交序持久化 rank，读路径 GET /security/bindings 返回 rank 序，
// security.go:5840 ORDER BY rank ASC）。此前规则侧编辑器提交把阶段桶按固定
// 阶段序聚集展平，会把用户在策略向导自定义的交错执行序静默重置；向导侧
// orders 载荷取暂存序原样提交，会把暂存未涉及的并发新增成员从整链重建中
// 静默剔除。两个展平/合并内核收敛到本文件，供组件与 spec 直测共用。

/** 阶段桶：阶段归属 + 该阶段当前选中成员（桶内序 = 用户勾选序，仅对新增成员有意义）。 */
export interface StageOrderBucket { stage: SecurityPolicyType; ids: readonly number[] }

/**
 * 规则侧绑定编辑器提交序展平：
 *  - 基线（props.bindings[rule.caddy_id]，rank 序）中仍被选中的成员按**基线相对
 *    位次**保留——跨阶段交错序不因阶段桶展平而重置（阶段桶只承载阶段归属展示）；
 *  - 新增成员（不在基线）插入其阶段在基线序中**首个**同阶段成员之后，同阶段
 *    多个新增按桶序整体插锚点后（不逆序）；
 *  - 无同阶段锚点的新增按阶段桶序（stage0→stage3）尾插；
 *  - 已取消勾选/mixed（不进可写桶）/死引用自动落出；结果防重复（保首见）。
 * 纯展示性重开 + 零改动保存 → 输出与基线逐位一致（幂等）。
 */
export const flattenBindingOrder = (
  baseline: readonly number[],
  buckets: readonly StageOrderBucket[],
): number[] => {
  const baselineSet = new Set(baseline)
  const selected = new Set<number>()
  const selectedStage = new Map<number, SecurityPolicyType>()
  for (const bucket of buckets) {
    for (const id of bucket.ids) {
      selected.add(id)
      selectedStage.set(id, bucket.stage)
    }
  }
  // 基线保留序：result 成员全部来自选择桶（selectedStage 可查其阶段）——
  // 锚点查找命中「首个仍被选中的同阶段基线成员」，被取消勾选的成员不充当锚点。
  const result: number[] = baseline.filter((id) => selected.has(id))
  const tail: number[] = []
  for (const bucket of buckets) {
    const newIds = bucket.ids.filter((id) => !baselineSet.has(id))
    if (newIds.length === 0) continue
    // mixed 不进可写桶（调用方构造保证）；防御性无锚点尾插
    const anchorIdx = bucket.stage === 'mixed'
      ? -1
      : result.findIndex((id) => selectedStage.get(id) === bucket.stage)
    if (anchorIdx >= 0) result.splice(anchorIdx + 1, 0, ...newIds)
    else tail.push(...newIds)
  }
  result.push(...tail)
  return [...new Set(result)]
}

/**
 * 严格阶段序归一（2026-11-12 四阶段）：stage0→stage3，mixed 垫底；
 * 同阶段保留原 rank 相对序。旧编号 stage4 由 normalizePolicyType 在读入侧
 * 归一为 stage3，本表不再保留其别名。
 */
export const normalizePolicyChainOrder = (
  ids: readonly number[],
  stageOf: (id: number) => SecurityPolicyType | undefined,
): number[] => {
  const order: Record<string, number> = { stage0: 0, stage1: 1, stage2: 2, stage3: 3, response_headers: 4, mixed: 5 }
  return ids.slice().sort((a, b) => {
    const oa = order[stageOf(a) ?? 'mixed'] ?? 5, ob = order[stageOf(b) ?? 'mixed'] ?? 5
    return oa - ob // 同阶段保持原相对序（sort 稳定性由调用方数组序保证）
  })
}

/**
 * 向导顺序保存 orders 载荷合并：把 staged 对「打开时基线」的相对重排
 * 应用到**当前最新基线链**（保存前刷新的 GET /security/bindings + 本次 bulk bind
 * 结果）。staged 中仍存在于最新链的成员按 staged 相对序保留；最新链中 staged
 * 未涉及的成员（并发新增/本次新绑定）按策略身份插入——跟在合并结果中**最近
 * 同阶段成员**之后，无同阶段锚点尾插；staged 中已不在最新链的成员落出。
 * 最终经阶段 0 置顶归一（与旧 orderedChainPolicyIds 同一不变式）；空 staged
 * 退化为最新基线归一（与旧 fallback 行为等价）。
 */
export const mergeChainOrder = (
  staged: readonly number[],
  latestBaseline: readonly number[],
  stageOf: (id: number) => SecurityPolicyType | undefined,
): number[] => {
  const stagedSet = new Set(staged)
  const latestSet = new Set(latestBaseline)
  const merged: number[] = staged.filter((id) => latestSet.has(id))
  for (const id of latestBaseline) {
    if (stagedSet.has(id)) continue
    const stage = stageOf(id)
    let anchor = -1
    if (stage !== undefined) {
      for (let i = merged.length - 1; i >= 0; i--) {
        if (stageOf(merged[i]!) === stage) {
          anchor = i
          break
        }
      }
    }
    if (anchor >= 0) merged.splice(anchor + 1, 0, id)
    else merged.push(id)
  }
  return normalizePolicyChainOrder(merged, stageOf)
}

/** 数组求交（按 a 顺序、去重）：Set 查表替代 includes——万级名单下避免 O(A×D)。 */
export function entriesIntersect(a: readonly string[], b: ReadonlySet<string>): string[] {
  const out: string[] = []
  const seen = new Set<string>()
  for (const entry of a) {
    if (!b.has(entry) || seen.has(entry)) continue
    seen.add(entry)
    out.push(entry)
  }
  return out
}

// formatDurationUs 安全处理耗时格式化(微秒→人类可读,分级精度):
// <1ms 用微秒精度(0.042ms);1-10ms 一位小数(1.5ms);≥10ms 整数毫秒(42ms/329ms)。
export const formatDurationUs = (us: number | undefined): string => {
  const v = us ?? 0
  if (v <= 0) return '—'
  if (v < 1000) return (v / 1000).toFixed(3) + 'ms'
  if (v < 10000) return (v / 1000).toFixed(1) + 'ms'
  return Math.round(v / 1000) + 'ms'
}

// IP 地址列表分类预设——SecurityRules「提取为列表」与 SecurityPolicies 分类
// 选择共用同一组选项。
export const IP_LIST_CATEGORIES = ['搜索引擎爬虫', 'CDN 节点', '云服务商', '办公网络', '数据中心', '可信地址', '恶意 IP', '其他'] as const

/** 搜索引擎爬虫名单的类别值：与后端播种值（crawler_snapshot.go 写入的 category）逐字一致。引用名单分组据此把爬虫名单与威胁名单分开。 */
export const CRAWLER_LIST_CATEGORY = '搜索引擎爬虫'

// triggerStageFamily 触发 id→阶段族归类（收敛：TriggerDetailDialog kind 与
// SecurityEvents stageCategory 的平行实现统一改引本函数）。
//
// 映射必须与后端 v2.3.8 权威分类同步——
//   ① attackFamilyClassOf（internal/handlers/security.go）——ID 形态族：
//      5 位任意 = 自定义（发射 id=crID+10000 落 10000-99999；CRS 恒 6 位）；
//      6 位 1-7 开头 = DB 自定义规则 id 10000-789999 发射 id+10000；
//      7 位+ 1 开头 = 无 id 规则合成 id 1000000+n；更高独立段 = OR 条件分支。
//      OR 分支由 customRuleEventDbID 回解同一 DB 父规则，不归 CRS。
//      原实现只认 5 位与 1 开头≥7 位 → 6 位自定义（100000-799999）落 other，
//      详情弹框按 default 误归 ACL。
//   ② triggerTypeForRule（internal/handlers/security_threat_screen.go）——数值段：
//      爬虫两族 [810000,900000)（豁免 [810000,850000) + 伪装 [850000,900000)）
//      独立于地域 [800000,810000)；原实现把整段 800000-899999 归 geoip，
//      爬虫事件详情显示「地域拦截规则（区域：…）」。
//   ③ 固定 SecRule id 的族归属单一事实源 = handlers 的 legacyRuleFamilies 表
//      （id:2/4/7/14 IP 访问控制——14 是 v2.3.x 威胁情报库预检拦截的历史段，
//      2026-11-25 起并入 IP 访问控制、3/5/12 信任名单、8 地域拦截、11 请求体异常、
//      429 CC 防护存量）。id:5 是「IP ACL 绕过模式占用 id:3 时的信任
//      名单并集」（services/security.go trustID 分支，pass,nolog）——归信任族；
//      曾按白名单外拒绝记账，与本表及发射侧语义分叉。
// 返回（细粒度，消费方各自投影）:
//   'trust'|'ipAcl'|'geoip'|'crawler'|'wafCustom'|'wafCrs'|'body'|'other'
// 视图投影：SecurityEvents —— trust→trust，crawler→crawler（独立阶段标签「爬虫
// 校验」），ipAcl/geoip→acl（阶段 1 合并口径：黑白名单、地域同列），wafCrs/
// wafCustom→waf，body→body；TriggerDetailDialog —— geoip→geo、
// crawler→crawler、wafCrs→waf-crs、wafCustom→waf-custom。
//   合成自定义 id 上界段 [900000,1000000)（DB 规则 id
//   ≥90000 → 触发 id ≥910000，会与 9\d{5} CRS 段重叠）——自定义规则 id 达 9 万
//   不现实（不可达），边界不修，仅登记留痕。
//   429 存量与 human_*/cc_rate_reject 同归 CC 防护族（后端双筛选键「CC防护」/
//   「CC 防护」同归 humanFamilyCondition + 429 精确）；本函数 429 数字 id 归
//   other 仅影响详情弹框阶段投影，列表筛选/攻击族分布以后端为准。
// （有意设计，勿"统一"）：id '8' 例外——本函数归 ipAcl，而后端权威分类
// （attackFamilyClassOf）把 8 归 GeoIP。这是 历史共享 id 口径，现代引擎
// 地域事件已改发 800xxx、不再走 id 8，无现实影响；triggerFamily.spec.ts 与
// TriggerDetailDialog 注释已显式钉住该例外，不得按「与后端同步」改回 geoip。
export type TriggerStageFamily = 'trust' | 'ipAcl' | 'geoip' | 'crawler' | 'wafCustom' | 'wafCrs' | 'body' | 'human' | 'other'

const CUSTOM_RULE_OR_CONDITION_ID_BASE = 3000000
// OR 条件分支 emit id 的除数与写侧条件数上限同源（customRuleLimits 单源，
// 跨栈对表 Go customRuleMaxConditions）——双份字面量后端变更漏一处会静默错解父 id。

// 规范十进制解析单源（与后端 attackFamilyClassOf canonicalDecimal 同口径：
// 全 ASCII 数字且无前导零，"0" 除外）：宽松 Number() 接受 '+3000001'/
// '03000001' 符号/前导零带外形，而 SQL GLOB 首位判据拒收——带外行不得经
// 数值段归族/回解父规则（视图/筛选分叉）。非规范形返回 NaN，仅 msg/前缀
// 分支仍可归族（与后端收敛前同口径）。
const parseCanonicalTriggerID = (t: string): number =>
  /^(?:0|[1-9]\d*)$/.test(t) ? Number(t) : Number.NaN

// 普通 emit id 与 OR 条件分支 emit id 都回解到同一 DB 父规则；旧内嵌合成 id 无父行。
export const customRuleEventDbID = (ruleTriggered: string): number => {
  const n = parseCanonicalTriggerID((ruleTriggered ?? '').trim())
  if (!Number.isInteger(n)) return Number.NaN
  if (n > 10000 && n < 800000) return n - 10000
  if (n >= CUSTOM_RULE_OR_CONDITION_ID_BASE) {
    const parentEmitID = Math.floor((n - CUSTOM_RULE_OR_CONDITION_ID_BASE) / CUSTOM_RULE_MAX_CONDITIONS)
    if (parentEmitID > 10000 && parentEmitID < 800000) return parentEmitID - 10000
  }
  return Number.NaN
}

export const triggerStageFamily = (ruleTriggered: string): TriggerStageFamily => {
  const t = (ruleTriggered ?? '').trim()
  if (!t) return 'other'
  // 阶段 2 CC 防护：ingest-human 写入 human_challenge/human_failed（人机挑战）
  // 与 cc_rate_reject（限流拒绝）——先于数字解析，避免归 other 后详情弹框按
  // default 误归 ACL。与后端 attackFamilyClassOf human_/cc_ 分支同口径。
  if (t.startsWith('human_') || t.startsWith('cc_')) return 'human'
  if (t === '11') return 'body'
  const n = parseCanonicalTriggerID(t)
  if (!Number.isFinite(n)) return 'other'
  // ⓪ 阶段 1 预检逐策略链段（1500000+policyID ACL / 1510000+policyID 黑名单）
  //    落在「≥1000000 合成」形态区间内，必须先于自定义形态正则排除——镜像
  //    后端 securityEventsRuleIsCustomFamily 的 IsACLPrecheckRuleID 显式排除
  //    （securityevents.go:1376）与 attackFamilyClassOf 的链段先行分支
  //    （security.go:4984）。缺此排除时 IP ACL/威胁库黑名单拒绝事件被误标
  //    WAF·自定义（2026-11-05 生产实测：1500002 落「旧版合成规则」兜底文案）。
  if (n >= 1500000 && n < 1520000) return 'ipAcl'
  // ① 自定义规则 ID 形态（与后端 attackFamilyClassOf 分支同序）
  if (/^\d{5}$/.test(t)) return 'wafCustom'
  if (/^[1-7]\d{5}$/.test(t)) return 'wafCustom'
  if (/^1\d{6,}$/.test(t)) return 'wafCustom'
  // CRS 恒 6 位 9 开头（5 位 9xxxx 已由上方自定义分支覆盖）
  if (/^9\d{5}$/.test(t)) return 'wafCrs'
  if (n >= CUSTOM_RULE_OR_CONDITION_ID_BASE) return 'wafCustom'
  // ② 固定 id 族（后端 legacyRuleFamilies 表派生口径）
  if (n === 3 || n === 5 || n === 12) return 'trust'
  // ③ 数值段：爬虫两族与地域段互斥（后端口径）
  if (n >= 810000 && n < 900000) return 'crawler'
  if (n >= 800000 && n < 810000) return 'geoip'
  if (n === 2 || n === 4 || n === 7 || n === 8 || n === 14) return 'ipAcl'
  return 'other'
}

/**
 * 「所属策略为检测模式（命中只记录）」能否解释本类事件的 logged 动作。
 * 后端 detection 的 ctl:ruleEngine=DetectionOnly（buildCorazaDirectivesWithIndex
 * 的 id:6 SecAction）在 IP ACL/遗留黑名单/自定义规则之后、CRS 与请求体规则之前
 * 发射——所以只有 WAF 族（CRS/自定义含 body 目标）的 logged 可由检测模式解释；
 * 阶段 1 族（IP ACL/地域/威胁/爬虫）的 denial 与模式无关，logged 的真实成因是
 * 信任保留检测（唯一事件发射 = 信任保留检测路由 → buildTrustDetectDirectives
 * 最小检测引擎 id:12 nolog,auditlog；buildCorazaDirectivesWithIndex 与
 * buildIPPrecheckDirectives 的同号 id:12 为防御性发射、因路由层 subroute 短路
 * 永不匹配），必须走跨策略信任豁免文案，不能归因「检测模式」。
 * 信任族事件本身不展示该说明（kind='trust' 由调用方先短路）。
 */
export const detectionModeExplains = (kind: string): boolean => kind === 'waf-crs' || kind === 'waf-custom'

/**
 * WAF 族「耗时加和」判定（事件列表请求上下文弹框 / 触发详情弹框共用）：
 * WAF 段独立计时，事件行 duration_us = WAF 段耗时，precheck_us = 预检耗时，
 * 展示时二者加和并分解；预检族（IP ACL/信任/地域/威胁/爬虫）duration_us
 * ≡ precheck_us 单值，加和会翻倍。
 * 与 detectionModeExplains 的集合有意不同（后者不含 body——请求体异常不归因
 * 检测模式），两处集合差异必须各自命名，不得合并。
 */
export const isWafDurationFamily = (family: TriggerStageFamily): boolean =>
  family === 'wafCrs' || family === 'wafCustom' || family === 'body'

/**
 * 跨策略信任豁免判定的候选策略：事件详情端点不过滤 enabled，属主
 * 策略可能事后被禁用——禁用策略不渲染、不可能放行，不得参与豁免归因。
 * 判定按 trustHitMode：非阶段 0 存量信任引擎恒 DetectionOnly（可产生 logged
 * 事件 → 可解释豁免）；阶段 0 直通模式不产生后续阶段事件，故不参与归因。
 */
export const isTrustExemptionCandidate = (p: {
  enabled?: boolean
  ip_whitelist_enabled?: boolean
  trust_detection?: boolean
  policy_type?: string
}): boolean => p.enabled !== false && !!p.ip_whitelist_enabled && trustHitMode(p.policy_type, p.trust_detection) === 'detection'

// ── 拦截页归因 ─────────────────────────────────────────────
// 后端渲染事实（internal/services/caddy.go，触发归因口径——约定：触发哪条
// 策略 → 显示该策略自己配置的拦截页；未配 → 兜底 = 绑定链首个「启用且有非空页」
// 策略，与页面归属和策略顺序解耦）：
//  - 阶段 1 按触发子源分流：ACL deny 链 / 独立黑名单链 / GeoIP 链逐策略归因
//    （触发策略有页 → 逐策略合成码显示该策略页）；allow 白名单交集外恒拒走
//    兜底路由（无归属语义）。
//  - 阶段 3：WAF 段逐策略合成码 483+（policySynthetic），页面归属=触发策略自身。
//  - 阶段 2：CC 防护的挑战与封禁由 lb_human 插件直接响应（挑战页取策略配置的
//    拦截页，未配则按验证方式回退内置人机验证页），不经本兜底错误路由。
//  - 阶段 1/3 兜底统一：buildBlockPageErrorRoute 取绑定链（执行序）首个
//    「有非空页」策略；全链无页 → Caddy 默认响应。
//  - 规则级阶段页覆盖（481/482）已退役：无规则级覆盖层。
// 本函数把上述口径收敛为单源判定（前端只消费结果，不得另写第三份归因）。
export type BlockPageStage = 1 | 2 | 3
type BlockPageEffective = 'self' | 'peer' | 'none'

export interface BlockPageChainPolicy {
  policyId: number | null
  name: string
  enabled: boolean
  /** 链中是否为本策略（编辑中的策略以表单实时值参与） */
  isSelf?: boolean
  /** 策略配置的拦截页 id（0=不使用自定义页面） */
  blockPageId?: number
  /** 该页是否存在且内容非空（后端 blockPageByID 非空才算有效页） */
  pageHasContent?: boolean
  /**
   * 仅 isSelf 消费：本策略在阶段 1 是否发射可触发拦截的 deny 链
   * （deny 模式 ACL 有条目 ∪ 独立黑名单非空 ∪ GeoIP 启用且有区域）。
   * allow 模式 ACL 只参与交集外恒拒（兜底路由），无归属语义——不贡献触发归属。
   */
  stage1DenyContributor?: boolean
}

export interface BlockPageAttribution {
  stage: BlockPageStage
  effective: BlockPageEffective
  /** effective === 'peer' 时：实际显示页面的策略名 */
  winnerName?: string
}

/** 有效页 = 页 id>0 且页内容非空（后端对空内容页视为无页）。 */
const chainHasValidPage = (p: BlockPageChainPolicy): boolean => (p.blockPageId ?? 0) > 0 && p.pageHasContent === true

/**
 * 「该阶段在当前配置下能否产生拦截」能力门。
 *
 * resolveBlockPageAttribution 只判「页有效 + 绑定链位置」，不看阶段是否有
 * 拒绝规则——stage3 默认 mode=off、stage1 无 ACL/地域/黑名单时永远不会触发
 * 拦截，页面配置得再好也不会显示。向导注记必须先过本门，否则会与同页
 * 「WAF 关闭」「未启用 ACL」的摘要自相矛盾。
 *
 * 引擎口径：
 *  - 阶段 2：CC 防护的挑战与封禁由 lb_human 插件产生（挑战失败/超限即响应），
 *    不依赖 WAF 模式或 ACL 条目，恒 true。
 *  - 阶段 3：mode=off 无 deny；detection/custom_only 只有自定义规则动作为
 *    block 时才阻断（CRS 在检测模式仅记录）。
 *  - 阶段 1：ACL（非绕过且有条目）/独立黑名单/地域任一成立才发射预检 deny。
 */
interface BlockPageStageCapability {
  stage: BlockPageStage
  /** 阶段 3 WAF 模式（off/detection/blocking/custom_only） */
  mode?: string
  /** 阶段 3：至少一条启用且动作为 block 的自定义规则 */
  hasBlockingCustomRule?: boolean
  /** 阶段 1：ACL 已启用且会产生拒绝（allow 空集恒拒；deny 需有效条目；绕过不拦截） */
  hasAclEntries?: boolean
  /** 阶段 1：独立遗留黑名单非空 */
  hasBlacklistEntries?: boolean
  /** 阶段 1：地域拦截启用且区域非空 */
  hasGeoip?: boolean
}

export const blockPageStageCanIntercept = (input: BlockPageStageCapability): boolean => {
  // 阶段 2 · CC 防护：挑战与封禁由 lb_human 插件响应（拦截页生效）→ 可拦截。
  if (input.stage === 2) return true
  // 阶段 3 · 内容防护（WAF）：仅拦截模式或有可阻断自定义规则时真的产生拒绝；
  // 注意调用方传 order=3 与 4 时同义（旧编号兼容由 stageOf 归一）。
  if (input.stage === 3) {
    const mode = input.mode ?? 'off'
    if (mode === 'off') return false
    return mode === 'blocking' || input.hasBlockingCustomRule === true
  }
  return input.hasAclEntries === true || input.hasBlacklistEntries === true || input.hasGeoip === true
}

/** 自定义规则是否能在指定 WAF 模式下产生真实阻断；detection 的 phase 2 body 规则仅记录。 */
export const customRuleCanBlockInMode = (mode: string, rule: SecurityStageCustomRule): boolean => {
  if (rule.enabled === false || (rule.action ?? 'block') !== 'block') return false
  return mode !== 'detection' || !(rule.conditions ?? []).some((condition) => condition.target === 'body')
}

/** 地址级允许×拒绝提示：阶段 0 信任全局优先；ACL 与存量非阶段 0 信任仍属策略本地。 */
export const addressAllowDenyConflictText = (input: {
  kind: 'acl' | 'trust'
  policyType?: string
  trustDetection?: boolean
  denyPolicyName: string
}): string => {
  if (input.kind === 'trust' && input.policyType === 'stage0') {
    return input.trustDetection === true
      ? t('common.app.views.stages.conflictTrustDetection')
      : t('common.app.views.stages.conflictTrustPassthrough')
  }
  const allowance = input.kind === 'trust' ? t('common.app.views.stages.allowanceTrust') : t('common.app.views.stages.allowanceAllow')
  return t('common.app.views.stages.conflictNotCrossPolicy', { allowance, policy: input.denyPolicyName })
}

/**
 * 「拦截页缺失/内容为空」判定。
 *
 * loaded=false（拦截页列表尚未成功落地过一次）时**不得判定缺失**——辅助端点部分
 * 失败会让所有启用策略挂上「页面已删除或内容为空」的假警告。pageId<=0（未配置
 * 自定义页）不是缺失。
 *
 * 同时是归因与空页预告的共用谓词（单一真相，避免两处各写一份）。
 */
export const blockPageMissing = (
  pageId: number,
  pages: readonly { id: number; content?: string }[],
  loaded: boolean,
): boolean => {
  if (!loaded || pageId <= 0) return false
  const page = pages.find((p) => p.id === pageId)
  return !page || (page.content ?? '') === ''
}

/**
 * 计算「本策略配置的拦截页在某个阶段是否真的会显示」，与 caddy.go 逐条对齐。
 *
 * chain 顺序即绑定执行序（视图侧按 GET /security/bindings 的 rank 序传入，
 * 兜底扫描按入参顺序取首个命中——视图不得传乱序链）。
 */
export const resolveBlockPageAttribution = (
  stage: BlockPageStage,
  chain: readonly BlockPageChainPolicy[],
): BlockPageAttribution => {
  const enabled = chain.filter((p) => p.enabled)
  // 阶段 2：CC 挑战页由 lb_human 插件直接渲染（取策略自身 block_page_id），
  // 不经错误路由归因 → 本函数恒 none（页面仍生效，只是不走本归因链）。
  if (stage === 2) return { stage, effective: 'none' }
  // 触发归因（阶段 1 deny 链 / 阶段 3 WAF 段逐策略合成码）：命中策略有有效页
  // → 显示该策略页。阶段 1 的 allow 交集外恒拒无归属语义，直接落兜底。
  const self = chain.find((p) => p.isSelf)
  const selfOwnsTrigger = !!self && self.enabled && (stage === 3 || self.stage1DenyContributor === true)
  if (selfOwnsTrigger && chainHasValidPage(self)) return { stage, effective: 'self' }
  // 兜底：绑定链（执行序）首个「启用且有有效页」策略的页（触发策略未配页 /
  // 无归属语义的触发源 → 兜底路由目标）。兜底目标恰为本策略（如本策略为链首
  // 有页策略）同样判 self——用户视角「我的页会显示」。
  const fallback = enabled.find(chainHasValidPage)
  if (!fallback) return { stage, effective: 'none' }
  return fallback.isSelf ? { stage, effective: 'self' } : { stage, effective: 'peer', winnerName: fallback.name }
}
