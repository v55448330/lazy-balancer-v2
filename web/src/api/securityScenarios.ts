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
  sites: Record<string, { scale?: string }>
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
  autoban_counting: string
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
  requests_per_second: number
  protected_count: number
  bound: Record<string, boolean>
  unsupported: string[]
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
  scenarios: SecurityScenarioState[]
  sites: SecurityScenarioSite[]
  conflicts: SecurityScenarioNotice[]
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
