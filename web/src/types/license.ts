// 授权与云端 / 安全策略规则包的 REST 契约类型（单一事实源，对应主仓
// internal/handlers/license.go、security_rulepacks.go 与 internal/entitlement）。
// 消费方：views/settings/LicenseCloudSettings.vue、views/security/SecurityPolicies.vue、
// composables/useUpdateCheck.ts（SystemInfo.update）。

/** 授权可携带的特性标识（与签发侧清单一一对应）。 */
export type LicenseFeature =
  | 'unlimited_nodes'
  | 'oidc'
  | 'commercial_waf'
  | 'commercial_ip'
  | 'cloud_mgmt'
  | 'auto_update'
  | 'crowd_telemetry'

/** GET /license 的 status。 */
interface LicenseStatus {
  edition: 'community' | 'pro'
  active: boolean
  in_grace: boolean
  activation_supported: boolean
  license_key?: string
  customer?: string
  features: LicenseFeature[]
  /** 0 = 不限。 */
  max_slave_nodes: number
  expires_at?: string
  fingerprint: string
}

/** 众包情报上报的自愿开关与进度。 */
interface CrowdTelemetryState {
  opt_in: boolean
  licensed: boolean
  eligible: boolean
  last_report_at: string
  last_accepted: number
  last_skipped: number
}

/** 商业 IP 情报库最近一次成功同步的状态。 */
interface IPFeedState {
  version: string
  generated_at: string
  sha256: string
  tier1_count: number
  tier2_count: number
  synced_at: string
}

/** 商业规则的单条透明元数据（不含任何规则正文）。 */
export interface RuleMeta {
  rule_id: string
  group_code: string
  group_name_en: string
  group_name_zh: string
  name_en: string
  name_zh: string
  summary_en: string
  summary_zh: string
  cve_ids: string[]
  severity: string
  phase: string
  default_action: string
  updated_at: string
}

/** 一个商业规则包的目录信息。 */
export interface RulePackInfo {
  pack_id: string
  slug: string
  name_en: string
  name_zh: string
  description_en: string
  description_zh: string
  tier: string
  version: string
  updated_at: string
  rule_count: number
  rules: RuleMeta[]
}

/** 一条规则的排除范围（全部 / 路径前缀 / 来源 IP）。 */
export interface RuleExclusion {
  rule_id: string
  path_prefix?: string
  client_ip?: string
}

/** 一条安全策略对某个商业规则包的使用方式。 */
export interface RulePackSelection {
  pack_id: string
  version?: string
  selected_groups?: string[]
  selected_rules?: string[]
  excluded_rules?: RuleExclusion[]
  detection_only?: boolean
}

/** GET /license。 */
export interface LicenseOverview {
  status: LicenseStatus
  crowd_telemetry: CrowdTelemetryState
  ip_feed: IPFeedState
  rule_packs: RulePackInfo[]
  manifest_key_configured: boolean
  cloud_url: string
}
