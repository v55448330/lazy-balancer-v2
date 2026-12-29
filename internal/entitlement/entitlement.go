// Package entitlement 是本实例「能做什么」的单一运行期权威。
//
// 它只定义契约与未接入 Provider 时的社区默认值：一切 Pro 特性关闭、从节点
// 上限为社区上限。统一镜像由私有 overlay 接入 Provider，由它完成签名授权的
// 验证、离线包导入、商业规则包的安装与指令渲染；未激活时仍报告 community。
// 各处判断一律经本包读取，业务代码不得自行推断版本或特性。
//
// 规则包渲染契约：Provider.RulePackIncludes 只返回不透明的 Include 行，
// 商业规则的明文永不出现在渲染结果、配置预览或 last_good 快照里。
package entitlement

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// CommunitySlaveNodeLimit 社区版允许的从节点数（主节点恒为 1，不在此列）。
const CommunitySlaveNodeLimit = 1

// ErrNotSupported 运行期未接入 Provider（裸主仓开发/测试）时，激活类入口不可用。
// 错误文本保持稳定，避免把既有 API 错误映射改坏。
var ErrNotSupported = errors.New("license activation is not available in this build")

// LicenseRevisionStaleError 集群同步授权修订号回退冲突：待应用声明的
// license_revision 低于本节点在位记录（签名有效、同一 license key）。
// 类型在主仓声明，Pro 叠加层的哨兵 ErrLicenseRevisionStale 是本类型的值——
// 主仓不能 import Pro 包，集群同步按 errors.As 类型识别冲突（禁止按错误
// 文案子串分类），保留本节点较新授权并继续应用其余节。
type LicenseRevisionStaleError struct{}

func (e *LicenseRevisionStaleError) Error() string {
	return "授权修订号低于当前记录：拒绝旧授权降级"
}

// IsLicenseRevisionStale 报告 err 链上是否存在授权修订号回退冲突。
func IsLicenseRevisionStale(err error) bool {
	var stale *LicenseRevisionStaleError
	return errors.As(err, &stale)
}

// 授权声明可携带的特性标识，与签发侧的清单逐一对应。
const (
	FeatureUnlimitedNodes = "unlimited_nodes"
	FeatureOIDC           = "oidc"
	FeatureCommercialWAF  = "commercial_waf"
	FeatureCommercialIP   = "commercial_ip"
	FeatureCloudMgmt      = "cloud_mgmt"
	FeatureSecurityAudit  = "security_audit"
	FeatureCrowdTelemetry = "crowd_telemetry"
	// FeatureTechnicalSupport 技术支持服务（授权服务项）：展示归「云端管理与持续服务」组
	// （scope=cloud）；服务本身不依赖云端连接。
	FeatureTechnicalSupport = "technical_support"
	// FeatureTrafficAutotune 智能流量预估：本地按近 7 天净业务流量自动保守调整 CC 阈值的第 9 项能力，
	// 支持纯离线授权包授予，不依赖云端连接或 AgentToken。
	FeatureTrafficAutotune = "traffic_autotune"
)

// AllFeatures 签发侧可授予的全部特性（顺序即对外的展示顺序）。
var AllFeatures = []string{
	FeatureUnlimitedNodes,
	FeatureOIDC,
	FeatureCommercialWAF,
	FeatureCommercialIP,
	FeatureCloudMgmt,
	FeatureSecurityAudit,
	FeatureCrowdTelemetry,
	FeatureTechnicalSupport,
	FeatureTrafficAutotune,
}

// Status 当前实例的授权状态。
type Status struct {
	Edition             string     `json:"edition"`               // community | pro
	Active              bool       `json:"active"`                // 授权有效（含宽限期）
	InGrace             bool       `json:"in_grace"`              // 已过有效期、仍在宽限期内
	ActivationSupported bool       `json:"activation_supported"`  // 当前构建是否带 Provider
	LicenseKey          string     `json:"license_key,omitempty"` // 授权密钥（脱敏由提供方决定）
	Customer            string     `json:"customer,omitempty"`
	Features            []string   `json:"features"`
	MaxSlaveNodes       int        `json:"max_slave_nodes"` // 0 = 不限
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	Fingerprint         string     `json:"fingerprint"` // 机器指纹，离线授权包据此绑定
	// 授权期限（声明 v2）：annual 按年、perpetual 永久；永久授权的内容服务截止由
	// UpdateServiceUntil 表达，过期后功能保留、内容冻结（不再下发新规则包与情报库）。
	TermType             string     `json:"term_type,omitempty"`            // annual | perpetual；空 = annual
	UpdateServiceUntil   *time.Time `json:"update_service_until,omitempty"` // 内容服务截止
	UpdateServiceExpired bool       `json:"update_service_expired"`         // 内容服务已到期
	LicenseRevision      int64      `json:"license_revision,omitempty"`     // 续期递增，节点据此刷新声明
}

// FeatureCatalogEntry 是一项能力的完整展示投影：社区版也返回全部能力，
// enabled 如实为 false；scope 区分纯本节点能力与需要云端连接的能力。
type FeatureCatalogEntry struct {
	Key     string `json:"key"`
	Enabled bool   `json:"enabled"`
	Scope   string `json:"scope"` // node | cloud
}

// FeatureCatalog 按稳定展示顺序返回全部能力，而不是只返回已授予子集。
func FeatureCatalog() []FeatureCatalogEntry {
	provider := currentProvider()
	out := make([]FeatureCatalogEntry, 0, len(AllFeatures))
	for _, feature := range AllFeatures {
		scope := "node"
		switch feature {
		case FeatureCloudMgmt, FeatureSecurityAudit, FeatureCrowdTelemetry, FeatureTechnicalSupport:
			scope = "cloud"
		}
		out = append(out, FeatureCatalogEntry{Key: feature, Enabled: provider.FeatureEnabled(feature), Scope: scope})
	}
	return out
}

// ClusterLicenseSync 是主节点发给从节点的授权载荷。签名授权与集群注册秘密
// 可以共享；任何节点的 AgentToken/NodeID/TenantID 都刻意不在此结构内。
type ClusterLicenseSync struct {
	// License 无签名授权时必须省略：nil 的 RawMessage 若上线成字面量 null，
	// 接收端按长度判空会失效，把「主节点回到社区态」当成一份授权去验签。
	License         json.RawMessage `json:"license,omitempty"`
	ClusterID       string          `json:"cluster_id"`
	EnrollmentToken string          `json:"enrollment_token"`
}

// ClusterProvider 是支持集群授权传播与逐节点云端注册的 Provider 扩展。
// 旧 Provider/测试替身不实现时，对应集群字段保持缺省，不影响原有契约。
type ClusterProvider interface {
	ClusterLicenseSync() (ClusterLicenseSync, error)
	ApplyClusterLicenseSync(ClusterLicenseSync) error
	ClusterID() string
	EnrollmentToken() string
	NodeKey() string
}

// CurrentClusterLicense 导出主节点签名授权与集群身份；不导出本节点代理凭据。
func CurrentClusterLicense() (ClusterLicenseSync, bool, error) {
	p, ok := currentProvider().(interface {
		ClusterLicenseSync() (ClusterLicenseSync, error)
	})
	if !ok {
		return ClusterLicenseSync{}, false, nil
	}
	payload, err := p.ClusterLicenseSync()
	return payload, true, err
}

// ApplyClusterLicense 应用经集群快照认证的主节点授权，保留本节点代理凭据。
func ApplyClusterLicense(payload ClusterLicenseSync) (bool, error) {
	p, ok := currentProvider().(interface {
		ApplyClusterLicenseSync(ClusterLicenseSync) error
	})
	if !ok {
		return false, nil
	}
	return true, p.ApplyClusterLicenseSync(payload)
}

// ClusterID 当前集群的云身份。
func ClusterID() string {
	if p, ok := currentProvider().(interface{ ClusterID() string }); ok {
		return p.ClusterID()
	}
	return ""
}

// EnrollmentToken 当前集群的注册秘密；仅用于本节点向云端 enroll，绝不等于 agent token。
func EnrollmentToken() string {
	if p, ok := currentProvider().(interface{ EnrollmentToken() string }); ok {
		return p.EnrollmentToken()
	}
	return ""
}

// NodeKey 当前节点在云端集群内的稳定键（enroll 后的 node_id）。
func NodeKey() string {
	if p, ok := currentProvider().(interface{ NodeKey() string }); ok {
		return p.NodeKey()
	}
	return ""
}

// RuleExclusion 单条商业规则的排除范围（与 CRS 排除同义：全部 / 路径前缀 / 来源 IP / IP 名单）。
// ListRefs 是持久化的名单 ID；ResolvedIPs 只由渲染层按当前名单内容填充，
// 不进入 API/数据库 JSON，但专业版会把其计入选择哈希以生成新的规则文件。
type RuleExclusion struct {
	RuleID      string   `json:"rule_id"`
	PathPrefix  string   `json:"path_prefix,omitempty"`
	ClientIP    string   `json:"client_ip,omitempty"`
	ListRefs    []int64  `json:"listRefs,omitempty"`
	ResolvedIPs []string `json:"-"`
}

// RulePackSelection 一条安全策略对某个商业规则包的使用方式。
type RulePackSelection struct {
	PackID         string          `json:"pack_id"`
	Version        string          `json:"version,omitempty"`         // 为空时使用已安装的最新版
	SelectedGroups []string        `json:"selected_groups,omitempty"` // 为空 = 包内全部分组
	SelectedRules  []string        `json:"selected_rules,omitempty"`
	ExcludedRules  []RuleExclusion `json:"excluded_rules,omitempty"`
	DetectionOnly  bool            `json:"detection_only,omitempty"`
}

// RuleMeta 单条商业规则的透明元数据（不含任何规则正文）。
type RuleMeta struct {
	RuleID        string   `json:"rule_id"`
	GroupCode     string   `json:"group_code"`
	GroupNameEN   string   `json:"group_name_en"`
	GroupNameZH   string   `json:"group_name_zh"`
	NameEN        string   `json:"name_en"`
	NameZH        string   `json:"name_zh"`
	SummaryEN     string   `json:"summary_en"`
	SummaryZH     string   `json:"summary_zh"`
	CVEIDs        []string `json:"cve_ids"`
	Severity      string   `json:"severity"`
	Phase         string   `json:"phase"`
	DefaultAction string   `json:"default_action"`
	UpdatedAt     string   `json:"updated_at"`
	// 规则状态（声明 v2，随包目录逐条透传）：active | canary | retired，
	// 缺省（空）= active；canary 由专业版渲染层按仅记录发射、retired 不发射。
	Status string `json:"status,omitempty"`
}

// RulePackInfo 一个商业规则包的目录信息（名称、更新时间、规则数量与逐条元数据）。
type RulePackInfo struct {
	PackID        string     `json:"pack_id"`
	Slug          string     `json:"slug"`
	NameEN        string     `json:"name_en"`
	NameZH        string     `json:"name_zh"`
	DescriptionEN string     `json:"description_en"`
	DescriptionZH string     `json:"description_zh"`
	Tier          string     `json:"tier"`
	Version       string     `json:"version"`
	UpdatedAt     string     `json:"updated_at"`
	RuleCount     int        `json:"rule_count"`
	Rules         []RuleMeta `json:"rules"`
}

// OfflineSummary 离线授权包导入后的结果摘要。
type OfflineSummary struct {
	LicenseKey    string   `json:"license_key,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	RulePacks     []string `json:"rule_packs"`
	IPFeedVersion string   `json:"ip_feed_version,omitempty"`
}

// Provider 由专业版模块实现并经 SetProvider 接入；业务代码只经本包的包级函数读取。
type Provider interface {
	Status() Status
	FeatureEnabled(feature string) bool
	// SlaveNodeLimit 返回从节点上限，0 表示不限。
	SlaveNodeLimit() int
	Fingerprint() string
	// Activate 应用一次在线激活的应答（签名的授权声明与云端代理凭据）。
	Activate(activation json.RawMessage) (Status, error)
	// ImportOffline 导入离线授权包（签名归档：授权 + 规则包 + 情报库清单）。
	ImportOffline(pack json.RawMessage) (OfflineSummary, error)
	Deactivate() error
	// AgentToken 云端集中纳管与情报下载使用的节点凭据，未激活时为空。
	AgentToken() string
	InstallRulePack(pack []byte) (RulePackInfo, error)
	RulePackCatalog() []RulePackInfo
	// RulePackIncludes 把一条策略对规则包的使用方式渲染成不透明的 Include 行。
	RulePackIncludes(selection RulePackSelection) ([]string, error)
}

// communityProvider 未接入运行期 Provider 时的安全默认实现。
type communityProvider struct{}

func (communityProvider) Status() Status {
	return Status{
		Edition:             "community",
		Active:              false,
		ActivationSupported: false,
		Features:            []string{},
		MaxSlaveNodes:       CommunitySlaveNodeLimit,
	}
}

func (communityProvider) FeatureEnabled(string) bool { return false }

func (communityProvider) SlaveNodeLimit() int { return CommunitySlaveNodeLimit }

func (communityProvider) Fingerprint() string { return "" }

func (communityProvider) Activate(json.RawMessage) (Status, error) {
	return Status{}, ErrNotSupported
}

func (communityProvider) ImportOffline(json.RawMessage) (OfflineSummary, error) {
	return OfflineSummary{}, ErrNotSupported
}

func (communityProvider) Deactivate() error { return ErrNotSupported }

func (communityProvider) AgentToken() string { return "" }

func (communityProvider) InstallRulePack([]byte) (RulePackInfo, error) {
	return RulePackInfo{}, ErrNotSupported
}

func (communityProvider) RulePackCatalog() []RulePackInfo { return nil }

func (communityProvider) RulePackIncludes(RulePackSelection) ([]string, error) { return nil, nil }

var (
	providerMu sync.RWMutex
	provider   Provider = communityProvider{}
)

// SetProvider 接入或替换 Provider；传 nil 恢复社区版默认实现。
func SetProvider(p Provider) {
	providerMu.Lock()
	defer providerMu.Unlock()
	if p == nil {
		p = communityProvider{}
	}
	provider = p
}

func currentProvider() Provider {
	providerMu.RLock()
	defer providerMu.RUnlock()
	return provider
}

// Current 返回当前的 Provider 引用。要同时读取多个值（例如状态与从节点上限）时
// 取一次引用再读，保证各值出自同一位提供方；下面的每个包级函数各自取一次引用，
// 两次调用之间可能发生替换。
func Current() Provider { return currentProvider() }

// CurrentStatus 当前授权状态。
func CurrentStatus() Status { return currentProvider().Status() }

// FeatureEnabled 某特性当前是否可用。
func FeatureEnabled(feature string) bool { return currentProvider().FeatureEnabled(feature) }

// SlaveNodeLimit 当前从节点上限，0 表示不限。
func SlaveNodeLimit() int { return currentProvider().SlaveNodeLimit() }

// Fingerprint 本机机器指纹，社区构建为空。
func Fingerprint() string { return currentProvider().Fingerprint() }

// CommercialContentKey 授权声明携带的商业内容密钥（32 字节）：商业规则包与商业地址库
// 静态加密共用的密钥根，随签名授权下发。只有当前授权含 commercial_ip 能力时提供方才
// 给出它；未接入提供方、未激活或声明不带密钥时返回 nil——调用方据此拒绝任何需要
// 密封的写入，不得退回明文落盘。旧提供方与测试替身不实现该扩展时恒为 nil。
func CommercialContentKey() []byte {
	if p, ok := currentProvider().(interface{ CommercialContentKey() []byte }); ok {
		return p.CommercialContentKey()
	}
	return nil
}

// Activate 应用一次在线激活应答。
func Activate(activation json.RawMessage) (Status, error) {
	return currentProvider().Activate(activation)
}

// ImportOffline 导入离线授权包。
func ImportOffline(pack json.RawMessage) (OfflineSummary, error) {
	return currentProvider().ImportOffline(pack)
}

// Deactivate 清除授权并回到社区版。
func Deactivate() error { return currentProvider().Deactivate() }

// AgentToken 云端代理凭据。
func AgentToken() string { return currentProvider().AgentToken() }

// InstallRulePack 安装一个商业规则包。
func InstallRulePack(pack []byte) (RulePackInfo, error) {
	return currentProvider().InstallRulePack(pack)
}

// RulePackCatalog 已安装规则包的目录。
func RulePackCatalog() []RulePackInfo { return currentProvider().RulePackCatalog() }

// RulePackIncludes 渲染一条策略对规则包的不透明 Include 行。
func RulePackIncludes(selection RulePackSelection) ([]string, error) {
	return currentProvider().RulePackIncludes(selection)
}
