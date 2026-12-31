// 场景防护接口客户端（DS-SN-1…9；契约 local://scenario-api-contract.md）。
// 后端只返回语言无关的稳定键与结构化数据，展示文案归前端词条（I18N.md §0）。
// 字段名与稳定码以契约为准，一经发布不得擅改。

import { ApiRequestError, request } from '@/utils/api'
import type { APIResponse } from '@/types'

/** 页签稳定键（internal/models：SecurityScenarioTab*）。 */
export type ScenarioTab = 'protect' | 'traffic' | 'access'

/** 目录条目：一个场景的稳定事实（internal/services/security_scenarios_catalog.go）。 */
export interface SecurityScenarioCatalogEntry {
  key: string
  tab: string
  default_on: boolean
  has_card: boolean
  /** 全局生效场景（受信代理 / 后台保护 / 自动封禁）：不涉及单站三态覆盖，单站弹框不渲染假开关。 */
  global_only?: boolean
  produces: string[]
  settings: string[]
  shares_policy_with: string
  supports_tcp: boolean
  /** 能力标志（与后端目录同义，单一事实源）：强度档位是否真的改变本场景产物参数。 */
  has_strength: boolean
  /** 是否有「拦截 / 仅观察」处置语义。 */
  has_mode: boolean
  /** 处置是否由「触发动作」表达（CC 家族），与 has_mode 互斥。 */
  has_trigger_action: boolean
  /** 该场景默认参数（后端 DefaultParams 单源）：设置弹框数值兜底只从这里取。 */
  default_params: Record<string, unknown>
  /** 档位参数顶层键清单（切档重置这些键；非档位业务选择不在内）。 */
  level_param_keys?: string[]
  /** 误报类别目录（仅 falsePositive 非空）：类别键 / 默认勾选 / 对应规则 ID。 */
  false_positive_categories?: SecurityScenarioFalsePositiveCategory[]
  /** 敏感文件类别目录（仅 sensitiveFiles 非空）：类别键 + 命中样例。 */
  sensitive_file_categories?: SecurityScenarioSensitiveFileCategory[]
}

/** 敏感文件类别（后端单源；前端按键取词条）。 */
export interface SecurityScenarioSensitiveFileCategory {
  key: string
  samples: string[]
}

/** 误报类别（后端单源；前端按键取词条）。 */
export interface SecurityScenarioFalsePositiveCategory {
  key: string
  default: boolean
  rule_ids: string[]
}

/** 场景生效范围（internal/models SecurityScenarioScope）。 */
export interface SecurityScenarioScope {
  all: boolean
  excluded: string[]
}

/** 用户意图（security_scenario_state 单行的 JSON 形状）。「已启用」不存意图——从站点绑定事实推导。 */
export interface SecurityScenarioIntent {
  strength: string
  strength_overrides: Record<string, number>
  mode: string
  /** 每场景档位覆盖：场景键 → blocking|detection；缺键 = 继承全局 mode（契约 2026-12-28）。 */
  mode_overrides: Record<string, string>
  /** 每场景强度档覆盖：场景键 → 五档键；缺键 = 继承全局 strength（契约 2026-12-28）。 */
  level_overrides: Record<string, string>
  scope: SecurityScenarioScope
  enabled: Record<string, boolean>
  customize_allowed: Record<string, boolean>
  params: Record<string, Record<string, unknown>>
  sites: Record<string, { scale?: string; enabled?: Record<string, boolean> }>
}

/** 强度档参数（internal/services SecurityScenarioStrength；Level 为基准档键）。 */
export interface SecurityScenarioStrengthLevel {
  level: string
  waf_anomaly_threshold: number
  request_groups: string
  autoban_enabled: boolean
  autoban_profile: string
  cc_multiplier: number
  login_failures: number
  waiting_room_multiplier: number
  /** 自动封禁档位的解析值（后端同一函数产出，前端只读展示，不硬编码）。 */
  autoban_threshold: number
  autoban_duration: string
  autoban_escalation: string
  autoban_counting: string  /** 4xx 异常限流：按档位监控的状态码集合与次数阈值（60 秒窗口）。 */
  error_rate_codes?: number[]
  error_rate_count?: number
}

/** 规模档（前端只消费档位键；阈值细节归引擎）。 */
export interface SecurityScenarioScaleOption {
  key: string
}

/** 场景状态：enabled 只从站点绑定事实推导（DS-SN-3）。 */
export interface SecurityScenarioState {
  key: string
  enabled: boolean
  customized: boolean
  /** params 与默认模板不同（契约 2026-12-28；与 customized 一起点亮「自定义」标签）。 */
  params_customized: boolean
  policy_ids: number[]
  /** 已绑定该场景策略的站点数（=生效数）。 */
  site_count: number
  /** 全部站点数。 */
  site_total: number
  /** 范围内站点数（全部 − 意图排除）。 */
  site_in_scope: number
  /** 该场景生效强度档下的四档规模推荐值（档位序与 scales[] 一致；仅 CC 家族 /
   * 等待室非空）。前端只显示不重算。 */
  scale_effective: SecurityScenarioScaleEffective[]
  /** 响应安全头在「站点类型 × 生效档位」下的推荐值（仅 responseHeaders 非零值）。 */
  headers_effective: SecurityScenarioHeadersEffective
  /** 该场景生效的拦截页与拦截方式（卡片摘要「拦截页 X · 自适应」）；无拦截行为为零值。 */
  block_page: SecurityScenarioBlockPage
  /** 管理后台保护卡并入显示的「安全与访问」三项事实（只读；仅 adminProtect 非零）。 */
  panel_guard: SecurityScenarioPanelGuard
  /** 威胁情报「引用哪些名单」的内置名单选项（仅 threatIntel 非空；数字 list_id 写入 list_refs）。 */
  threat_lists?: ScenarioThreatListOption[] | null
  /** 是否可用（如虚拟补丁需专业版授权；不可用则开关禁用）。 */
  available?: boolean
  /** 不可用原因稳定码（如 pro_required）。 */
  unavailable_reason?: string
  /** 内置信任名单当前条目数（trustSources）。 */
  trust_entry_count?: number
  /** 依赖全局现状的当前参数（如 dataLeak.hide_server_tokens、adminProtect 两个开关现状）。 */
  current_params?: Record<string, unknown>
  /** 威胁情报共享黑名单名单 id（手动黑名单地址列表，与 IP 快捷处置加黑同源；仅 threatIntel 非零）。 */
  blacklist_list_id?: number
}

export interface ScenarioThreatListOption {
  source: string
  name_key: string
  list_id: number
  entry_count: number
  lazy: boolean
  selectable: boolean
  reason: string
}

/** 面板安全三项事实（并入显示用；开关在基础设置页）。 */
export interface SecurityScenarioPanelGuard {
  mfa_write_guard: boolean
  mfa_lockout_enabled: boolean
  admin_tls_enabled: boolean
}

/** 生效拦截页（显式参数 > 托管行 > 内置默认页；后端解析）。 */
export interface SecurityScenarioBlockPage {
  id: number
  /** 内置页显示名稳定码（自定义页空串）。 */
  name_key?: string
  name: string
  /** 内容类型短名（html / json / 其它）。 */
  content_type: string
  /** 拦截方式：auto / html / json。 */
  response_mode: string
}

/** 响应安全头推荐值（后端与模板同源产出；显式参数优先）。 */
export interface SecurityScenarioHeadersEffective {
  hsts_enabled: boolean
  hsts_max_age: number
  csp_mode: string
  csp_template: string
  frame_ancestors: string
  /** 隐藏服务器标识（并入的全局项；显式参数优先，否则全局列现状）。 */
  hide_server_tokens?: boolean
}

/** 规模档在某一强度档下的推荐值（后端与模板同口径产出）。 */
export interface SecurityScenarioScaleEffective {
  window: number
  min_requests: number
  rps_limit: number
  base_rps_limit?: number
  queue_wait_sec?: number
  ratio_4xx: number
  count_4xx: number
  ua_threshold: number
  session_anomaly: boolean
  max_active: number
  queue_capacity: number
  queue_ttl_minutes: number
}

/** 站点视图（DS-SN-7 站点适配表的数据源）。caddy_id 是站点稳定标识：
 * intent.sites 的键与 scope.excluded 的元素都取它（契约第 3 处出入）。 */
export interface SecurityScenarioSite {
  site_id: number
  caddy_id: string
  name: string
  protocol: string
  domain: string
  scale: string
  scale_source: 'auto' | 'manual'
  estimated_scale?: string
  requests_per_second: number
  requests_7d: number
  stats_available?: boolean
  estimate_method?: string
  enabled?: boolean
  protected_count: number
  bound: Record<string, boolean>
  unsupported: string[]
  enable_tls?: boolean
}

/** 提示/冲突：code 是稳定码（契约提示码清单），detail 是名称/域名等数据值。 */
export interface SecurityScenarioNotice {
  code: string
  scenario: string
  site_id: number
  policy_id: number
  detail: string
}

/** 动作：op 是动作码（契约动作码清单）。 */
export interface SecurityScenarioAction {
  op: string
  scenario: string
  policy_id: number
  site_id: number
  name: string
  /** 本次意图直接变更（true）还是托管状态同步对齐（false）。 */
  direct?: boolean
}

/** 应用结果：dry_run=true 只返回预览清单（DS-SN-6）。 */
export interface SecurityScenarioApplyResult {
  dry_run: boolean
  applied: boolean
  reloaded: boolean
  actions: SecurityScenarioAction[]
  notices: SecurityScenarioNotice[]
}

/** GET /security/scenarios 的返回（目录、意图、强度、状态、站点视图、冲突）。 */
export interface SecurityScenarioView {
  catalog: SecurityScenarioCatalogEntry[]
  intent: SecurityScenarioIntent
  strength: Partial<SecurityScenarioStrengthLevel>
  strength_levels: SecurityScenarioStrengthLevel[]
  scales: SecurityScenarioScaleOption[]
  /** traffic_autotune 专业版权益是否允许自动预估站点规模（社区版 false，默认手动规模）。 */
  autotune_allowed?: boolean
  node_count?: number
  scenarios: SecurityScenarioState[]
  sites: SecurityScenarioSite[]
  conflicts: SecurityScenarioNotice[]
  /** 五档各自的档位参数推荐值（键 = 场景键 → 档位 → 参数 map）。 */
  level_defaults_by_level?: Record<string, Record<string, Record<string, unknown>>>
  /** HSTS 有效期候选（天数与秒值由后端给出）。 */
  hsts_max_age_options?: Array<{ days: number; seconds: number }>

}

function requiredScenarioData<T>(response: APIResponse<T>): T {
  if (response.data === undefined) throw new ApiRequestError('security.scenarioViewUnavailable', 500, response)
  return response.data
}

/** 读取场景防护视图（目录 + 意图 + 各场景状态 + 站点视图 + 冲突）。 */
export async function getSecurityScenarios(): Promise<SecurityScenarioView> {
  const response = await request.get<APIResponse<SecurityScenarioView>>('/security/scenarios')
  return requiredScenarioData(response)
}

/** 提交意图；dry_run=true 只返回预览清单（不写任何配置）。 */
export async function applySecurityScenarios(intent: SecurityScenarioIntent, dryRun: boolean): Promise<SecurityScenarioApplyResult> {
  const response = await request.put<APIResponse<SecurityScenarioApplyResult>>(
    `/security/scenarios/apply?dry_run=${dryRun ? 'true' : 'false'}`,
    { intent },
  )
  return requiredScenarioData(response)
}

/** 恢复标准：该场景托管策略回到模板值（服务端动作，随后调用方重新读取页面数据）。 */
export async function resetSecurityScenario(key: string): Promise<SecurityScenarioApplyResult> {
  const response = await request.post<APIResponse<SecurityScenarioApplyResult>>(`/security/scenarios/${encodeURIComponent(key)}/reset`)
  return requiredScenarioData(response)
}

/** 设置弹框实时预览：按草稿强度档与参数返回各规模档实际生效阈值（纯只读计算，与模板同源）。 */
export async function previewScenarioScale(input: { key?: string; level?: string; params?: Record<string, unknown> }): Promise<SecurityScenarioScaleEffective[]> {
  const query = new URLSearchParams()
  if (input.key) query.set('key', input.key)
  if (input.level) query.set('level', input.level)
  if (input.params) query.set('params', JSON.stringify(input.params))
  const response = await request.get<APIResponse<{ key: string; items: SecurityScenarioScaleEffective[] }>>(`/security/scenarios/scale-preview?${query.toString()}`, { silent: true })
  return requiredScenarioData(response).items ?? []
}

export interface TrafficAutotuneSiteItem {
  site_id: number
  caddy_id: string
  name: string
  domain: string
  current_scale: string
  scale_source: string
  locked: boolean
  current_rps_limit: number
  suggested_scale: string
  suggested_rps: number
  suggested_rps_limit: number
  p85_rps: number
  daily_avg_rps: number
  covered_hours: number
  sample_enough: boolean
  method: string
  stats_available: boolean
  status: string
}

export interface TrafficAutotuneView {
  licensed: boolean
  mode: string
  stored_mode: string
  license_fallback: boolean
  last_eval_at: string
  stats_available: boolean
  summary: { personal: number; business: number; heavy: number; pending: number }
  sites: TrafficAutotuneSiteItem[]
  history: Array<{ time: string; source: string; changed_sites: number; reason?: string }>
  timeline: {
    caddy_id?: string
    points: Array<{ ts: number; rps: number }>
    current_rps_limit: number
    suggested_rps_limit: number
  }
}

export async function getTrafficAutotune(caddyId?: string): Promise<TrafficAutotuneView> {
  const query = new URLSearchParams()
  if (caddyId) query.set('caddy_id', caddyId)
  const qs = query.toString()
  const response = await request.get<APIResponse<TrafficAutotuneView>>(`/security/scenarios/autotune${qs ? `?${qs}` : ''}`)
  return requiredScenarioData(response)
}

export async function updateTrafficAutotuneMode(mode: string): Promise<TrafficAutotuneView> {
  const response = await request.put<APIResponse<TrafficAutotuneView>>('/security/scenarios/autotune', { mode })
  return requiredScenarioData(response)
}

export async function applyTrafficAutotuneAction(action: 'apply_suggested' | 'unlock_site' | 'revert', caddyId?: string): Promise<TrafficAutotuneView> {
  const response = await request.put<APIResponse<TrafficAutotuneView>>('/security/scenarios/autotune/apply', { action, caddy_id: caddyId ?? '' })
  return requiredScenarioData(response)
}
