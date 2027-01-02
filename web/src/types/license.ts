// 授权与云端 / 安全策略规则包的 REST 契约类型（单一事实源，对应主仓
// internal/handlers/license.go、security_rulepacks.go 与 internal/entitlement）。
// 消费方：views/settings/BasicSettings.vue、views/security/SecurityRules.vue、
// views/security/SecurityPolicies.vue。

/** 授权可携带的特性标识（与签发侧清单一一对应）。 */
export type LicenseFeature =
  | 'unlimited_nodes'
  | 'oidc'
  | 'commercial_waf'
  | 'commercial_ip'
  | 'cloud_mgmt'
  | 'security_audit'
  | 'crowd_telemetry'
  | 'technical_support'
  | 'traffic_autotune'

/** 授权期限类型（缺省 = annual，按年；仅在类型契约内消费，不跨文件导出）。 */
type LicenseTermType = 'annual' | 'perpetual'

/** GET /license 的 status。 */
interface LicenseStatus {
  edition: 'community' | 'pro'
  active: boolean
  in_grace: boolean
  activation_supported: boolean
  license_key?: string
  customer?: string
  features: LicenseFeature[]
  /** 全量专业能力目录：社区版同样返回九项，enabled 表达当前授权。 */
  feature_catalog?: LicenseFeatureCatalogEntry[]
  expires_at?: string
  /** 按年 = 有效期即更新服务期；永久 = 以 update_service_until 为准。 */
  term_type?: LicenseTermType
  /** 永久授权的内容更新服务截止时刻（RFC3339 UTC）。 */
  update_service_until?: string
  /** 永久授权且更新服务期已过：功能保留，规则包/情报库/新版本不再下发。 */
  update_service_expired?: boolean
  /** 续期时递增；在线节点发现不一致即调刷新。 */
  license_revision?: number
  fingerprint: string
}

/** 专业版能力目录项（稳定键 + 授权态 + 生效范围）。 */
export interface LicenseFeatureCatalogEntry {
  key: LicenseFeature
  enabled: boolean
  scope: 'node' | 'cloud'
}

/** rejected：节点自身授权有效，但云端以 401/403 拒绝了它的凭据（云端吊销或停用）。 */
export type CloudConnectionState = 'disabled' | 'not_configured' | 'connecting' | 'online' | 'degraded' | 'unauthorized' | 'rejected'

export interface CloudConnectionStatus {
  state: CloudConnectionState
  connected: boolean
  last_heartbeat_at: string
  last_error_key: string
}

/** 一次众包同意记录（文本版本 + 同意时刻 + 界面语言；仅在类型契约内消费）。 */
interface CrowdConsentRecord {
  version: string
  consented_at: string
  locale: string
}

/** GET /license/crowd-consent：当前授权文本版本与本地同意状态。 */
export interface CrowdConsentInfo {
  text_version: string
  consented: CrowdConsentRecord | null
  region: string
}

/** 众包情报上报的自愿开关与进度。 */
interface CrowdTelemetryState {
  opt_in: boolean
  licensed: boolean
  eligible: boolean
  last_report_at: string
  last_accepted: number
  last_skipped: number
  /** 最近一次同意记录（C9：crowd_telemetry 块增 consent）。 */
  consent?: CrowdConsentRecord
  /** 开关开着但同意记录落后于当前文本版本（或缺失）：外发已暂停，界面引导重新确认。 */
  consent_stale?: boolean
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
  /** 规则状态（C2）：active | canary | retired，缺省 active；canary = 试点 · 仅记录。 */
  status?: string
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

/** 一条规则的排除范围（全部 / 路径前缀 / 来源 IP / IP 名单）。 */
export interface RuleExclusion {
  rule_id: string
  path_prefix?: string
  client_ip?: string
  listRefs?: number[]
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

/** 一类托管内容的当前版本、last-known-good 与稳定错误码。 */
export interface ManagedDefenseContentStatus {
  version: string
  last_known_good_version: string
  error_code?: string
  auto_update: boolean
  auto_update_known: boolean
}

/** 托管防护服务：一个聚合策略版本 + 两类内容各自的状态 + 定时更新排程。 */
interface ManagedDefenseStatus {
  policy_version: string
  rule_packs: ManagedDefenseContentStatus
  ip_feed: ManagedDefenseContentStatus
  /** 定时更新排程（星期 1=周一…7=周日 + HH:MM），与其它规则库同一形态。 */
  schedule_days: number[]
  schedule_time: string
  /** false = 排程不可读：界面禁用排程编辑，不得用默认值冒充。 */
  schedule_known: boolean
}

/** GET /license。 */
export interface LicenseOverview {
  status: LicenseStatus
  crowd_telemetry: CrowdTelemetryState
  ip_feed: IPFeedState
  rule_packs: RulePackInfo[]
  managed_defense: ManagedDefenseStatus
  manifest_key_configured: boolean
  /** 旧响应字段：仅作传输兼容，界面禁止展示。 */
  cloud_url: string
  /** 云服务开关的活状态：LicenseCard 的开关控件与基础设置的云服务状态标签都消费它。 */
  cloud_opt_in: boolean
  /** 此刻能否操作云服务开关：授权含 cloud_mgmt 且持有云端凭据；离线授权节点为 false，界面据此置灰。 */
  cloud_opt_in_available?: boolean
  /** 当前能否向云端发起云服务请求（在线节点云服务有效开启时为 true；云服务关闭、确认过期或离线无凭据节点为 false，云备份/众包/远控据此提示不可用）。 */
  cloud_services_usable?: boolean
  /** 当前云服务隐私确认文本版本：开启云服务的请求与确认框必须携带它，界面不得写死。 */
  consent_text_version?: string
  /** 开关开着但确认记录落后于当前文本版本：云服务暂停，界面引导重新确认。 */
  consent_stale?: boolean
  /** 云备份开关的本地设置（只读本地库，不触发云端请求）。 */
  cloud_backup_enabled?: boolean
  cloud_connection?: CloudConnectionStatus
}

/** 关闭云服务确认弹框里的一项影响：名称、后果与当前状态（active = 此刻在用）。 */
export interface CloudOffImpactItem {
  key: string
  name: string
  effect: string
  state: string
  active: boolean
}

/** 一份云端备份的透明元数据（密文；云端零知识，不可解密）。 */
export interface CloudBackupItem {
  backup_id: string
  node_id?: string
  node_name?: string
  created_at: string
  /** 密文大小（字节）。键名与节点接口 GET /settings/cloud-backup 的清单行一致。 */
  size: number
  lb_version?: string
  /** 备份范围（上传时登记的分类键）。 */
  sections?: string[]
}

/** GET /settings/cloud-backup：设置 + 最近执行状态 + 云端备份清单。 */
export interface CloudBackupSettingsResponse {
  /** 授权态（顶层冗余；false = 云备份不可用，界面按专业版提示处理）。 */
  licensed?: boolean
  /** 本节点已持有租户恢复公钥（true 不代表用户仍离线保存着私钥/恢复密钥）。 */
  recovery_key_initialized?: boolean
  enabled: boolean
  /** 计划与本地自动备份同一组字段（两个页签共用一份表单）。 */
  frequency: string
  time: string
  day: number
  keep: number
  /** 备份范围的分类键；缺省 = 全部分区。 */
  sections?: string[]
  /** 后端原始运行态；normalizeCloudBackupStatus 展开给弹框。 */
  state?: {
    last_run_at?: string
    last_result?: string
    last_error_key?: string
  }
  last_run_at?: string
  /** 最近一次执行结果的稳定码（success / failed / …；未知码原样显示）。 */
  last_result?: string
  /** 失败时的稳定错误键（经 apiMessages 渲染）。 */
  last_error_key?: string
  /** 云备份任务此刻是否在运行（恒下发）：「立即备份」按它停转圈。 */
  running?: boolean
  next_run_at?: string
  backups?: CloudBackupItem[]
  /** 云端备份清单读取失败时的稳定错误键（清单可缺省，其余状态照常渲染）。 */
  backups_error_key?: string
}
