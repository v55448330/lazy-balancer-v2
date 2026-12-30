package services

import (
	"encoding/json"
	"strings"
)

// 地址列表下发目标分级（云控与节点端共用同一枚举）。
const (
	IPListTargetForbidden    = "forbidden"
	IPListTargetAppendOnly   = "append_only"
	IPListTargetScenarioWarn = "scenario_warn"
	IPListTargetNormal       = "normal"
)

const (
	IPListRiskNone            = "none"
	IPListRiskRuleRefAppend   = "rule_ref_append"
	IPListRiskTrustProxy      = "trust_proxy"
	IPListRiskTrustWhitelist  = "trust_whitelist"
	IPListRiskBlacklistBlock  = "blacklist_block"
	IPListRiskScenarioGeneric = "scenario_generic"
	IPListRiskAdminLockout    = "admin_lockout"
)

const (
	IPListReasonBuiltinReadonly        = "builtin_readonly"
	IPListReasonCrawlerList            = "crawler_list"
	IPListReasonAutobanPool            = "autoban_pool"
	IPListReasonCustomRuleReferenced   = "custom_rule_referenced"
	IPListReasonScenarioReplaceConfirm = "scenario_replace_confirm"
)

// CloudIPListSummary 上报给云控的目标地址列表摘要（不含全量条目）。
type CloudIPListSummary struct {
	ID                    int64  `json:"id"`
	Name                  string `json:"name"`
	Category              string `json:"category"`
	ListKind              string `json:"list_kind"`
	ScenarioKey           string `json:"scenario_key"`
	System                bool   `json:"system"`
	EntryCount            int    `json:"entry_count"`
	TargetClass           string `json:"target_class"`
	RiskKind              string `json:"risk_kind"`
	ReasonKey             string `json:"reason_key"`
	RefPolicyCount        int    `json:"ref_policy_count"`
	RefEnabledPolicyCount int    `json:"ref_enabled_policy_count"`
	CustomRuleRefCount    int    `json:"custom_rule_ref_count"`
	TrustedProxyRef       bool   `json:"trusted_proxy_ref"`

	// 仅本地判定的辅助输入，不序列化上报。
	AutobanPreset      bool `json:"-"`
	CloudManaged       bool `json:"-"`
	Crawler            bool `json:"-"`
	IsTrustedProxyName bool `json:"-"`
	HasWhitelistRef    bool `json:"-"`
	HasDenyPolicyRef   bool `json:"-"`
}

// ResolveIPListKind 返回地址列表的稳定英文类型键（scenario / blacklist / whitelist / custom），
// 供云控前端与后端按类型标签展示与筛选，避免把中文 category 文本当判断条件。
func ResolveIPListKind(s CloudIPListSummary) string {
	// 类型标签反映列表自身的黑白名单属性，不被场景引用覆盖成笼统「场景」。
	switch s.RiskKind {
	case IPListRiskTrustWhitelist:
		return "whitelist"
	case IPListRiskBlacklistBlock:
		return "blacklist"
	}
	if s.Category == "白名单" {
		return "whitelist"
	}
	if s.Category == "黑名单" {
		return "blacklist"
	}
	if strings.TrimSpace(s.ScenarioKey) != "" {
		return "scenario"
	}
	return "custom"
}

// ClassifyCloudIPListTarget 根据本地列表属性与引用面判定可下发级别、作用风险与原因 key。
// 规则（用户裁定）：
//  1. 内置只读/爬虫/自动封禁池 -> forbidden（任何模式禁止）；
//  2. 被自定义规则引用 -> append_only（禁止 replace，append 提示规则消费）；
//  3. 场景列表/受信代理/白名单引用 -> scenario_warn（replace 需按 risk_kind 警告并 confirm）；
//  4. 其余普通自建/云端托管列表 -> normal。
func ClassifyCloudIPListTarget(in CloudIPListSummary) (targetClass, riskKind, reasonKey string) {
	lowerCat := strings.ToLower(in.Category)
	switch {
	case in.Crawler || strings.Contains(in.Category, "爬虫") || strings.Contains(lowerCat, "crawler"):
		return IPListTargetForbidden, IPListRiskNone, IPListReasonCrawlerList
	case in.AutobanPreset:
		return IPListTargetForbidden, IPListRiskNone, IPListReasonAutobanPool
	case in.System && !in.AutobanPreset && !in.CloudManaged:
		return IPListTargetForbidden, IPListRiskNone, IPListReasonBuiltinReadonly
	case in.CustomRuleRefCount > 0:
		return IPListTargetAppendOnly, IPListRiskRuleRefAppend, IPListReasonCustomRuleReferenced
	}

	isScenario := in.ScenarioKey != ""
	isTrustProxy := in.TrustedProxyRef || in.IsTrustedProxyName || in.ScenarioKey == "trustedProxy" || strings.Contains(in.Name, "受信代理")
	isAdminProtect := in.ScenarioKey == "adminProtect" || strings.Contains(in.Name, "管理后台允许")
	if isScenario || isTrustProxy || in.HasWhitelistRef || isAdminProtect {
		switch {
		case isAdminProtect:
			return IPListTargetScenarioWarn, IPListRiskAdminLockout, IPListReasonScenarioReplaceConfirm
		case isTrustProxy:
			return IPListTargetScenarioWarn, IPListRiskTrustProxy, IPListReasonScenarioReplaceConfirm
		case in.Category == "内网" || in.Category == "白名单" || strings.Contains(in.Category, "信任") || in.HasWhitelistRef:
			return IPListTargetScenarioWarn, IPListRiskTrustWhitelist, IPListReasonScenarioReplaceConfirm
		case in.Category == "黑名单" || strings.Contains(in.Category, "拦截") || in.HasDenyPolicyRef:
			return IPListTargetScenarioWarn, IPListRiskBlacklistBlock, IPListReasonScenarioReplaceConfirm
		default:
			return IPListTargetScenarioWarn, IPListRiskScenarioGeneric, IPListReasonScenarioReplaceConfirm
		}
	}
	return IPListTargetNormal, IPListRiskNone, ""
}

// CloudInventory 本机主机资产信息（心跳上报）。
type CloudInventory struct {
	Hostname      string   `json:"hostname"`
	OSVersion     string   `json:"os_version"`
	CaddyVersion  string   `json:"caddy_version"`
	LocalIPs      []string `json:"local_ips"`
	MemoryPercent float64  `json:"memory_percent"`
	Arch          string   `json:"arch"`
	CPUCores      int      `json:"cpu_cores"`

	// 拓扑运行指标（供云端拓扑展示）：活跃 TCP 连接数、请求速率 RPS 与累计进出字节数。
	ActiveConnections int64   `json:"active_connections"`
	RPS               float64 `json:"rps"`
	BytesIn           uint64  `json:"bytes_in"`
	BytesOut          uint64  `json:"bytes_out"`
}

// CloudCertSummaryItem 单域名证书状态摘要（绝不包含 PEM / 私钥 / DNS 凭据）。
type CloudCertSummaryItem struct {
	RuleID        string `json:"rule_id"`
	Domain        string `json:"domain"`
	Issuer        string `json:"issuer"`
	NotAfter      string `json:"not_after"`
	DaysRemaining int    `json:"days_remaining"`
	Status        string `json:"status"` // valid | expiring | expired | failed | issuing
	TLSSource     string `json:"tls_source"`
	JobStatus     string `json:"job_status"`
	ErrorCode     string `json:"error_code,omitempty"`
}

// CloudProxyRuleSummary 反代规则摘要（绝不包含 tls_key / 认证头）。
type CloudProxyRuleSummary struct {
	CaddyID         string   `json:"caddy_id"`
	Name            string   `json:"name"`
	Domain          string   `json:"domain"`
	Protocol        string   `json:"protocol"`
	ListenPort      int      `json:"listen_port"`
	Enabled         bool     `json:"enabled"`
	EnableTLS       bool     `json:"enable_tls"`
	TLSSource       string   `json:"tls_source"`
	UpstreamTotal   int      `json:"upstream_total"`
	UpstreamEnabled int      `json:"upstream_enabled"`
	PolicyCount     int      `json:"policy_count"`
	PolicyNames     []string `json:"policy_names"`
}

// CloudAssetsPayload 心跳/资产上报的资产摘要集合。
type CloudAssetsPayload struct {
	IPLists      []CloudIPListSummary    `json:"ip_lists"`
	Certs        []CloudCertSummaryItem  `json:"certs"`
	CertSummary  map[string]int          `json:"cert_summary"`
	ProxyRules   []CloudProxyRuleSummary `json:"proxy_rules"`
	ProxySummary map[string]int          `json:"proxy_summary"`
}

// CloudOpsHost 云控扩展能力与资产采集的宿主接口，由 handlers 的 cloudCommandHost 实现。
// services 侧通过类型断言 host.(CloudOpsHost) 调用，保持旧 fake host 测试编译兼容。
type CloudOpsHost interface {
	CloudHostInventory() CloudInventory
	CloudAssetSummary() CloudAssetsPayload
	SyncIPListTarget(payload json.RawMessage) (any, error)
	PrecheckSecurityPolicy(payload json.RawMessage) (any, error)
	ApplySecurityPolicy(payload json.RawMessage) (any, error)
	ProxyRuleAction(payload json.RawMessage) (any, error)
	CertAction(payload json.RawMessage) (any, error)
	RunCloudBackupNow(payload json.RawMessage) (any, error)
}

// CloudBackupPreviewOpsHost 可选云备份只读预览能力（独立子接口断言，旧 fake 宿主无需实现）。
type CloudBackupPreviewOpsHost interface {
	PreviewCloudBackup(payload json.RawMessage) (any, error)
}
