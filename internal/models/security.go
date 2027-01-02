package models

import (
	"encoding/json"
	"net/netip"
)

// 策略实体单职化（2026-09-20 约定「实体拆分」）：policy_type ∈
// stage0（信任名单策略）/ stage1（IP 访问控制策略：ACL/黑名单/GeoIP+拦截页）/
// stage2（CC 防护策略：人机挑战 + CC 异常检测，可选拦截页——2026-09-25 约定）/
// stage3（内容防护/WAF 策略：模式/阈值/CRS/自定义+拦截页）/
// mixed（存量混合策略兼容组——可编辑不可新建）。类型是编辑约束与分组元数据；
// 渲染侧仍按功能字段发射（行为零变化）。
const (
	PolicyTypeStage0 = "stage0"
	PolicyTypeStage1 = "stage1"
	PolicyTypeStage2 = "stage2"
	// 四阶段（2026-11-12 约定）：阶段 2 = CC 防护（人机挑战 + CC 异常检测；
	// 配额限流已下线），阶段 3 = 内容防护（WAF）。PolicyTypeStage4 是 WAF 的旧
	// 编号，仅作存量兼容（读/导入），写路径经 NormalizePolicyType 归一到 stage3。
	PolicyTypeStage3 = "stage3" // 内容防护（WAF）
	PolicyTypeStage4 = "stage4" // 旧 WAF 编号（仅存量兼容）
	// PolicyTypeResponseHeaders 是独立的响应安全头策略，不属于请求阶段 0–3。
	PolicyTypeResponseHeaders = "response_headers"
	PolicyTypeMixed           = "mixed"
)

// PolicyFeatureSet 策略内容的阶段特征组：G0=信任名单（启用且内联/引用非空），
// G1=IP ACL（启用且内联/引用非空）/黑名单非空/GeoIP 生效，G2=CC 防护（人机验证
// 开启或 CC 检测启用；配额限流 2026-11-12 已下线），G3=WAF（mode∈blocking/
// detection/custom_only 或自定义规则引用非空）。
// 推断（InferPolicyType）与拆分迁移（split 按组生成子策略）共用同一份分组
// 判定，禁止第二份实现。阶段 0（2026-09-20 约定）：信任名单独立成策略
// 类型——默认直通上游（trust_detection=0，不过后续任何流程），保留检测记录
// 时（trust_detection=1）按 DetectionOnly 全评估全记录不拦。
type PolicyFeatureSet struct {
	G0, G1, G2, G3 bool
	GResponse      bool
}

// PolicyTypeFeatures 见 PolicyFeatureSet 注释。
func PolicyTypeFeatures(p *SecurityPolicy) PolicyFeatureSet {
	var fs PolicyFeatureSet
	if p == nil {
		return fs
	}
	// raw 统一按 []byte 接收：JSON 原生列（json.RawMessage）零转换直传，
	// 仅 TEXT 扫描的 string 列（ip_acl_list/*_refs）需 []byte 包装一次——
	// 各列 Go 类型统一（全 RawMessage）留待下一大版本，先收敛判定入口计量。
	jsonListNonEmpty := func(raw []byte) bool {
		var entries []json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			return false
		}
		return len(entries) > 0
	}
	fs.G0 = p.IPWhitelistEnabled && (jsonListNonEmpty(p.IPWhitelist) || jsonListNonEmpty([]byte(p.IPWhitelistRefs)))
	fs.G1 = (p.IPACLEnabled && (jsonListNonEmpty([]byte(p.IPACLList)) || jsonListNonEmpty([]byte(p.IPACLListRefs)))) ||
		jsonListNonEmpty(p.IPBlacklist) ||
		(p.GeoIPMode != "" && p.GeoIPMode != "off" && jsonListNonEmpty(p.GeoIPCountries))
	// G2 = 阶段 2 能力（CC 防护）：与渲染载体同门（CCDetectCarrierOn）——
	// 人机验证开启即载体在场；cc_detect_enabled=true 而 human_verify_mode=off
	// 的矛盾形态无 lb_human 载体、渲染层静默失效，不得构成阶段 2 能力。
	fs.G2 = CCDetectCarrierOn(p)
	fs.G3 = p.Mode == "blocking" || p.Mode == "detection" || p.Mode == "custom_only" || CustomRulesRefCount(p.CustomRules) > 0
	fs.GResponse = p.ResponseHeaderPolicyValues().HasNonDefault()
	return fs
}

// CCDetectCarrierOn 判定 CC 检测是否有运行时载体（单源）：lb_human 只在
// human_verify_mode 非 off 时发射（services buildHumanHandler 同门），
// cc_detect_enabled=true 而 human_verify_mode=off 的矛盾形态（仅 API/导入/
// 带外可造；表单与写侧已归一成对）在渲染层静默失效——G2 特征、类型推断、
// 测试面板摘要位等消费面必须经本判据，不得以孤立的 cc 位宣称「CC 防护」。
func CCDetectCarrierOn(p *SecurityPolicy) bool {
	return p.HumanVerifyMode != "" && p.HumanVerifyMode != "off"
}

// CustomRulesRefCount 返回策略的自定义规则引用条目数（不看启用态与发射
// 缺陷）。它只服务「阶段 3 是否成立」的判定——与 PolicyTypeFeatures 的 G3
// 「custom_rules 引用非空」同一个门；摘要的 custom_rules_count 数的是
// 启用且可发射的规则（发射侧口径），前端阶段 3 判定用它会在「mode=off 且
// 引用规则全部禁用」的边界形态少标一条子策略。
func CustomRulesRefCount(raw json.RawMessage) int {
	var entries []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return 0
	}
	return len(entries)
}

// InferPolicyType 按内容特征推断策略类型——backfill、写侧缺省提交、旧快照/
// 旧备份导入的共同单一事实源。恰好一组→对应类型，多组→mixed，
// 零组→stage3（WAF 是安全策略默认心智，空策略归此）。
func InferPolicyType(p *SecurityPolicy) string {
	if p == nil {
		// 与 PolicyTypeFeatures 的 nil 守卫同口径:零能力→stage3
		// (WAF 是安全策略默认心智),不得解引用 panic。
		return PolicyTypeStage3
	}
	fs := PolicyTypeFeatures(p)
	ccStage := CCDetectCarrierOn(p)
	// 全关的响应策略仍是显式响应策略；零请求特征不得把它重推断成空 WAF。
	if p.PolicyType == PolicyTypeResponseHeaders && !(fs.G0 || fs.G1 || ccStage || fs.G3) {
		return PolicyTypeResponseHeaders
	}
	// 四阶段（2026-11-12）：阶段 2 = CC 防护（人机挑战 + CC 异常检测），
	// 阶段 3 = 内容防护（WAF）。跨阶段能力组合仍是 mixed（存量兼容形态）。
	switch {
	case fs.GResponse && (fs.G0 || fs.G1 || ccStage || fs.G3):
		return PolicyTypeMixed
	case fs.G0 && (fs.G1 || ccStage || fs.G3):
		return PolicyTypeMixed
	case fs.G1 && (ccStage || fs.G3):
		return PolicyTypeMixed
	case ccStage && fs.G3:
		return PolicyTypeMixed
	case fs.G0:
		return PolicyTypeStage0
	case fs.G1:
		return PolicyTypeStage1
	case ccStage:
		return PolicyTypeStage2
	case fs.G3:
		return PolicyTypeStage3
	case fs.GResponse:
		return PolicyTypeResponseHeaders
	default:
		// 零能力：内容防护（WAF）关闭态——与后端历史默认一致，不再回落到已退役的人机阶段。
		return PolicyTypeStage3
	}
}

// NormalizePolicyType 把旧编号归一到四阶段体系（stage4 → stage3）。创建/更新
// 写路径必须经此归一，避免新数据继续携带退役编号。
func NormalizePolicyType(t string) string {
	if t == PolicyTypeStage4 {
		return PolicyTypeStage3
	}
	return t
}

// SecurityPolicyIPListIndex 是事件归因成员判定的名单解析快照（内部字段，
// 不序列化，与 CRSRuleGroupsParsed 同构）：名单条目在策略首次判定时解析
// 一次并聚合为「升序、去重、不相交」前缀集，同一 tick 内「事件×候选策略」
// 循环复用，成员判定走二分（与引擎 @ipListFast 同模型），不再逐事件对
// 全名单做字符串重解析。
type SecurityPolicyIPListIndex struct {
	// Prefixes 是聚合后的前缀集（升序、去重、不相交）——二分检索的前提，
	// 由 wafiplist.AggregateParsedPrefixes 单源产出。
	Prefixes []netip.Prefix
	// Entries 是名单来源的原始条目数（含空白/不可解析条目）——归因
	// 「名单非空」判据与逐元素实现同口径。
	Entries int
	// NonEmpty 是聚合后发射面非空判据（mergedACLList 输出非空）。
	NonEmpty bool
	// Built 标记快照已构建；OK=false 表示名单来源 JSON 畸形（判定按既有的
	// 「不认领」口径，不猜测内容）。
	Built bool
	OK    bool
}

type SecurityPolicy struct {
	ID                 int             `json:"id"`
	Name               string          `json:"name"`
	NameKey            string          `json:"name_key"` // 预置策略显示名稳定码（只下发、不落库：仅 is_default_policy=1 默认行由服务端按 models.DefaultCatalogPresetIdentities 派生；用户自建策略为空串）
	Description        string          `json:"description"`
	Mode               string          `json:"mode"`
	AnomalyThreshold   int             `json:"anomaly_threshold"`
	IPACLMode          string          `json:"ip_acl_mode"`
	IPACLList          string          `json:"ip_acl_list"`
	IPACLEnabled       bool            `json:"ip_acl_enabled"`
	IPWhitelist        json.RawMessage `json:"ip_whitelist"`
	IPWhitelistEnabled bool            `json:"ip_whitelist_enabled"`
	// CustomRulesCache/CustomRulesCached：生成期自定义规则解析缓存（内部字段，
	// 不序列化）——批量路径对去重策略解析一次，防 (规则×策略) 对重复查询。
	CustomRulesCache  []CustomRule `json:"-"`
	CustomRulesCached bool         `json:"-"`
	// 事件归因 contains 判定的解析缓存（内部字段，不序列化，与
	// CustomRulesCache 同构）：crs_rule_groups/custom_rules 原始 JSON 在策略
	// 首次判定时解析一次，同 tick 内「事件×候选策略」循环复用，不再逐事件
	// 重复 Unmarshal。CRSRuleGroupsOK/CustomRuleIDsOK=false 表示原始 JSON
	// 畸形（判定按不认领）。
	CRSRuleGroupsSet    map[string]struct{} `json:"-"`
	CRSRuleGroupsParsed bool                `json:"-"`
	CRSRuleGroupsOK     bool                `json:"-"`
	CustomRuleEmitIDs   map[int]struct{}    `json:"-"`
	CustomRuleIDsParsed bool                `json:"-"`
	CustomRuleIDsOK     bool                `json:"-"`
	IPBlacklist         json.RawMessage     `json:"ip_blacklist"`
	CRSRuleGroups       json.RawMessage     `json:"crs_rule_groups"`
	CRSExcludedRules    json.RawMessage     `json:"crs_excluded_rules"`
	CustomRules         json.RawMessage     `json:"custom_rules"`
	BlockPageID         int                 `json:"block_page_id"`
	BlockStatusCode     int                 `json:"block_status_code"`
	BlockResponseMode   string              `json:"block_response_mode"`
	Enabled             bool                `json:"enabled"`
	UpdatedBy           int                 `json:"updated_by"`
	CreatedAt           string              `json:"created_at"`
	UpdatedAt           string              `json:"updated_at"`
	GeoIPCountries      json.RawMessage     `json:"geoip_countries"`
	GeoIPMode           string              `json:"geoip_mode"`
	// v2.3.8 爬虫豁免：地域拦截豁免已验证搜索引擎/AI 爬虫（方案 B：UA+PTR
	// 双跳，360=官方 IP 段）。Engines=豁免引擎 ID 数组（geoipnames 注册表）。
	GeoIPCrawlerExempt  bool            `json:"geoip_crawler_exempt"`
	GeoIPCrawlerEngines json.RawMessage `json:"geoip_crawler_engines"`
	WAFCheckResponse    bool            `json:"waf_check_response"`
	LogRequestBody      bool            `json:"log_request_body"`
	// IPACLListRefs / IPWhitelistRefs：引用的 security_ip_lists id 数组（JSON 文本，
	// 与 IPACLList 同为原始 string 列、同扫描机制）。生成期与 inline 条目取并集。
	// 人机验证（阶段 2 CC 防护，2026-11-12）：模式/方式/有效期/豁免——CC 检测
	// 阈值同属本策略（自动封禁引用）。
	HumanVerifyMode  string          `json:"human_verify_mode"`  // off | auto | force
	HumanVerifyType  string          `json:"human_verify_type"`  // slider | js
	HumanVerifyTTL   int             `json:"human_verify_ttl"`   // 分钟
	HumanExemptPaths json.RawMessage `json:"human_exempt_paths"` // 路径前缀数组
	// CC 检测阈值（阶段 2 触发源，2026-11-12 约定：在策略配置，自动封禁引用）
	CCDetectEnabled      bool `json:"cc_detect_enabled"`
	CCRPSLimit           int  `json:"cc_rps_limit"`
	CCRPSWindow          int  `json:"cc_rps_window"`
	CC4xxRatio           int  `json:"cc_4xx_ratio"`
	CCMinRequests        int  `json:"cc_min_requests"`
	CC4xxCount           int  `json:"cc_4xx_count"`
	CCSessionAnomaly     bool `json:"cc_session_anomaly"`
	CCSessionUAThreshold int  `json:"cc_session_ua_threshold"`
	// CC 触发动作（challenge=人机验证/queue=排队等待页/reject=429 拒绝页）；
	// 等待秒数 0=自动取 CC 窗口（域 [0,300]）。
	CCTriggerAction string `json:"cc_trigger_action"`
	CCQueueWaitSec  int    `json:"cc_queue_wait_sec"`
	// 场景防护（批次 A）：CC 路径规则数组与等待室配置（阶段 2 CC 防护族），
	// 原样透传 lb_human（形状由引擎模块校验）；crs_direction 是 CRS 渲染方向
	// （阶段 3 CRS 族，见 CRSDirection* 常量）。库默认 '[]' / '{}' / 'both'。
	CCPathRules  json.RawMessage `json:"cc_path_rules"`
	QueueConfig  json.RawMessage `json:"queue_config"`
	CRSDirection string          `json:"crs_direction"`
	// 场景防护（批次 B）：托管身份两列。ScenarioKey 是旧默认策略回填/场景
	// 应用写入的场景标识，ManagedHash 是场景应用上次写入的模板字段哈希
	// （''=尚未被场景应用写过，即未自定义）；两者只由场景应用链写入，不进
	// 用户创建/更新请求。库默认 ''。
	ScenarioKey string `json:"scenario_key"`
	ManagedHash string `json:"managed_hash"`
	// PolicyAuxConfig 托管策略扩展配置 JSON（受信代理/隐藏标识等策略行参数载体）。
	PolicyAuxConfig json.RawMessage `json:"policy_aux_config"`

	IPACLListRefs   string `json:"ip_acl_list_refs"`
	IPWhitelistRefs string `json:"ip_whitelist_refs"`
	// RulePackRefs 商业规则包选择（JSON 数组文本，专业版）：只有详情读取路径填充
	// （独立的规则包选择读取），列表/渲染路径不携带；空=不序列化。
	RulePackRefs string `json:"rule_pack_refs,omitempty"`
	// MergedACLList / MergedWhitelist 是生成期由策略加载路径附加的「inline ∪ 引用
	// IP 列表条目」合并集（去重、inline 优先）；nil 表示该策略未经引用解析
	//（无引用或非生成路径加载），发射端回退 inline-only。不参与 JSON 序列化。
	MergedACLList   []string `json:"-"`
	MergedWhitelist []string `json:"-"`
	// IPACLRefsNonEmpty 是摘要/列表路径的轻量判定：引用的 IP 名单中是否有含
	// 生效条目的名单（只查条数，不装载条目内容）。空白名单判定（ACL 开启 +
	// allow + 生效条目为零 → 绑定即全拒）不得为此复用渲染装载函数——读端点
	// 不得写副作用、也不该为摘要全量展开名单。不参与 JSON 序列化。
	IPACLRefsNonEmpty bool `json:"-"`
	// IPRefMissing（RDB 文件化严格模式）：引用的威胁库 .iplist 文件缺失时置位，
	// 渲染发射端跳过该策略并记 ERROR+审计——宁缺勿假（绝不以空条目集静默收窄
	// ACL 保护面）。不参与 JSON 序列化。
	IPRefMissing bool `json:"-"`
	// IPWhitelistRefsNonEmpty 是摘要/列表路径的轻量判定：引用的 IP 名单中是否
	// 有含条目的名单（只查条数，不装载条目内容）。渲染路径恒 false——那里
	// MergedWhitelist 已携带真实合并集，判定优先走合并集。不参与 JSON 序列化。
	IPWhitelistRefsNonEmpty bool `json:"-"`
	// PolicyType：策略类型（单职化分组元数据，见 InferPolicyType 注释）；''
	// 为待推断存量态（读侧各入口/backfill 归一，不得长期滞留）。
	PolicyType string `json:"policy_type"`
	// TrustDetection：阶段 0（信任名单策略）的「保留检测记录」开关——0=信任 IP
	// 直通上游（不过后续任何流程，零安全事件）；1=保留检测（DetectionOnly
	// 全评估全记录不拦）。仅 stage0 策略消费；其他类型恒 0。
	TrustDetection bool `json:"trust_detection"`
	// 响应安全头策略的显式持久化字段。CSPConfig 只保存向导状态；渲染唯一消费
	// CSPValue 这份已生成文本，不把向导 JSON 当第二渲染源。
	ResponseHeadersXContentTypeOptions   string `json:"response_headers_x_content_type_options"`
	ResponseHeadersReferrerPolicy        string `json:"response_headers_referrer_policy"`
	ResponseHeadersXFrameOptions         string `json:"response_headers_x_frame_options"`
	ResponseHeadersHSTSEnabled           bool   `json:"response_headers_hsts_enabled"`
	ResponseHeadersHSTSMaxAge            int    `json:"response_headers_hsts_max_age"`
	ResponseHeadersHSTSIncludeSubdomains bool   `json:"response_headers_hsts_include_subdomains"`
	ResponseHeadersCSPMode               string `json:"response_headers_csp_mode"`
	ResponseHeadersCSPValue              string `json:"response_headers_csp_value"`
	ResponseHeadersCSPTemplate           string `json:"response_headers_csp_template"`
	ResponseHeadersCSPConfig             string `json:"response_headers_csp_config"`
	// IP 名单成员判定的解析快照（内部字段，不序列化，与上面的 CRS 解析缓存
	// 同构）：ACLIPIndex 覆盖 ip_acl_list（inline；有 refs 合并集时取合并集），
	// IPBlacklistIPIndex 覆盖遗留 ip_blacklist。两者都在策略首次判定时构建
	// 一次，同 tick 内逐事件二分检索。
	ACLIPIndex         SecurityPolicyIPListIndex `json:"-"`
	IPBlacklistIPIndex SecurityPolicyIPListIndex `json:"-"`
}

type SecurityPolicySummary struct {
	HumanVerifyMode      string `json:"human_verify_mode"`
	HumanVerifyType      string `json:"human_verify_type"`
	HumanVerifyTTL       int    `json:"human_verify_ttl"`
	HumanExemptPaths     string `json:"human_exempt_paths"`
	CCDetectEnabled      bool   `json:"cc_detect_enabled"`
	CCRPSLimit           int    `json:"cc_rps_limit"`
	CCRPSWindow          int    `json:"cc_rps_window"`
	CC4xxRatio           int    `json:"cc_4xx_ratio"`
	CCMinRequests        int    `json:"cc_min_requests"`
	CC4xxCount           int    `json:"cc_4xx_count"`
	CCSessionAnomaly     bool   `json:"cc_session_anomaly"`
	CCSessionUAThreshold int    `json:"cc_session_ua_threshold"`
	CCTriggerAction      string `json:"cc_trigger_action"`
	CCQueueWaitSec       int    `json:"cc_queue_wait_sec"`
	ID                   int    `json:"id"`
	Name                 string `json:"name"`
	NameKey              string `json:"name_key"` // 预置策略显示名稳定码（只下发；用户自建策略为空串）
	Mode                 string `json:"mode"`
	Enabled              bool   `json:"enabled"`
	RuleCount            int    `json:"rule_count"`
	HasWAF               bool   `json:"has_waf"`
	HasIPControl         bool   `json:"has_ip_control"`
	AnomalyThreshold     int    `json:"anomaly_threshold"`
	IPACLMode            string `json:"ip_acl_mode"`
	IPACLEnabled         bool   `json:"ip_acl_enabled"`
	IPACLList            string `json:"ip_acl_list"`
	ACLEmptyAllow        bool   `json:"acl_empty_allow"`
	IPWhitelist          string `json:"ip_whitelist"`
	IPWhitelistEnabled   bool   `json:"ip_whitelist_enabled"`
	IPBlacklist          string `json:"ip_blacklist"`
	CRSExcludedCount     int    `json:"crs_excluded_count"`
	// 摘要携带 CRS 规则组原始 JSON——前端向导跨策略重复告警直接消费摘要，
	// 不再对每条启用策略 N+1 拉取详情。
	CRSRuleGroups json.RawMessage `json:"crs_rule_groups"`
	// CRSStaleSelections：crs_rule_groups 含本地规则索引中已不存在的组号/
	// 规则 ID（CRS 更替后的陈旧选择——该部分保护静默失效，渲染侧仅
	// skip+WARN）。列表给出可观测标记，供 UI 标注「选择已失效」。
	CRSStaleSelections bool `json:"crs_stale_selections"`
	// 追加（多策略绑定根因 1）：ruleProtections 的 GeoIP/自定义
	// 规则行此前永远没有数据（接口只给 has_ip_control）。
	HasGeoIP         bool `json:"has_geoip"`
	HasCustomRules   bool `json:"has_custom_rules"`
	CustomRulesCount int  `json:"custom_rules_count"`
	// CustomRulesRefCount 是自定义规则引用条目数（含禁用/不可发射条目）——
	// 阶段 3 判定与后端 PolicyTypeFeatures.G3 逐字对齐的消费口径；
	// CustomRulesCount（启用且可发射）只用于展示「实际生效 N 条」。
	CustomRulesRefCount int    `json:"custom_rules_ref_count"`
	UpdatedBy           int    `json:"updated_by"`
	UpdatedAt           string `json:"updated_at"`
	GeoIPCountries      string `json:"geoip_countries"`
	GeoIPMode           string `json:"geoip_mode"`
	GeoIPCrawlerExempt  bool   `json:"geoip_crawler_exempt"`
	GeoIPCrawlerEngines string `json:"geoip_crawler_engines"`
	WAFCheckResponse    bool   `json:"waf_check_response"`
	LogRequestBody      bool   `json:"log_request_body"`
	IPACLListRefs       string `json:"ip_acl_list_refs"`
	IPWhitelistRefs     string `json:"ip_whitelist_refs"`
	PolicyType          string `json:"policy_type"`
	// ScenarioKey 场景托管身份（与详情 DTO 同名同义；非托管策略为空串）。
	ScenarioKey     string   `json:"scenario_key"`
	ScenarioKeys    []string `json:"scenario_keys"`
	QueueConfig     string   `json:"queue_config"`
	CCPathRules     string   `json:"cc_path_rules"`
	PolicyAuxConfig string   `json:"policy_aux_config"`
	TrustDetection  bool     `json:"trust_detection"`
	Blocked24h      int      `json:"blocked_24h"`
	// Trigger24h：近 24h 归因该策略的 blocked+logged 事件数（「24h 触发」列，
	// 归因口径同 Blocked24h：policy_id>0）。
	Trigger24h                           int    `json:"trigger_24h"`
	ResponseHeadersXContentTypeOptions   string `json:"response_headers_x_content_type_options"`
	ResponseHeadersReferrerPolicy        string `json:"response_headers_referrer_policy"`
	ResponseHeadersXFrameOptions         string `json:"response_headers_x_frame_options"`
	ResponseHeadersHSTSEnabled           bool   `json:"response_headers_hsts_enabled"`
	ResponseHeadersHSTSMaxAge            int    `json:"response_headers_hsts_max_age"`
	ResponseHeadersHSTSIncludeSubdomains bool   `json:"response_headers_hsts_include_subdomains"`
	ResponseHeadersCSPMode               string `json:"response_headers_csp_mode"`
	ResponseHeadersCSPValue              string `json:"response_headers_csp_value"`
	ResponseHeadersCSPTemplate           string `json:"response_headers_csp_template"`
	ResponseHeadersCSPConfig             string `json:"response_headers_csp_config"`
}

type CreateSecurityPolicyRequest struct {
	Name                string `json:"name" binding:"required"`
	Description         string `json:"description"`
	Mode                string `json:"mode"`
	AnomalyThreshold    int    `json:"anomaly_threshold"`
	IPACLMode           string `json:"ip_acl_mode"`
	IPACLList           string `json:"ip_acl_list"`
	IPACLEnabled        bool   `json:"ip_acl_enabled"`
	IPWhitelist         string `json:"ip_whitelist"`
	IPWhitelistEnabled  *bool  `json:"ip_whitelist_enabled"`
	IPBlacklist         string `json:"ip_blacklist"`
	CRSRuleGroups       string `json:"crs_rule_groups"`
	CRSExcludedRules    string `json:"crs_excluded_rules"`
	CustomRules         string `json:"custom_rules"`
	BlockPageID         int    `json:"block_page_id"`
	BlockStatusCode     int    `json:"block_status_code"`
	BlockResponseMode   string `json:"block_response_mode"`
	Enabled             *bool  `json:"enabled"`
	GeoIPCountries      string `json:"geoip_countries"`
	GeoIPMode           string `json:"geoip_mode"`
	GeoIPCrawlerExempt  bool   `json:"geoip_crawler_exempt"`
	GeoIPCrawlerEngines string `json:"geoip_crawler_engines"`
	WAFCheckResponse    bool   `json:"waf_check_response"`
	LogRequestBody      bool   `json:"log_request_body"`
	// PolicyType：可选，∈ {stage0,stage1,stage2,stage3}；缺省（""）按内容推断；
	// 类型确定后（显式提交或缺省推断）阶段外字段归一零值；显式 mixed 拒绝（兼容组不可新建）。
	PolicyType string `json:"policy_type"`
	// TrustDetection：阶段 0「保留检测记录」开关（默认 false=直通上游）。
	TrustDetection bool `json:"trust_detection"`
	// 人机验证（阶段 2 CC 防护，2026-11-12）：模式/方式/有效期/豁免——CC 检测
	// 阈值同属本策略（自动封禁引用）。
	HumanVerifyMode      string `json:"human_verify_mode"`  // off | auto | force
	HumanVerifyType      string `json:"human_verify_type"`  // slider | js
	HumanVerifyTTL       int    `json:"human_verify_ttl"`   // 分钟
	HumanExemptPaths     string `json:"human_exempt_paths"` // 路径前缀数组 JSON 文本
	CCDetectEnabled      bool   `json:"cc_detect_enabled"`
	CCRPSLimit           int    `json:"cc_rps_limit"`
	CCRPSWindow          int    `json:"cc_rps_window"`
	CC4xxRatio           *int   `json:"cc_4xx_ratio"`    // 指针：nil=省略→缺省 80（db.DefaultCC4xxRatio），显式 0=关闭（与 Update 同口径）
	CCMinRequests        int    `json:"cc_min_requests"` // ≤0 回落治理缺省 20；[1,4] 抬到 5
	CC4xxCount           int    `json:"cc_4xx_count"`    // 0=关（缺省）
	CCSessionAnomaly     bool   `json:"cc_session_anomaly"`
	CCSessionUAThreshold int    `json:"cc_session_ua_threshold"`
	CCTriggerAction      string `json:"cc_trigger_action"`
	CCQueueWaitSec       int    `json:"cc_queue_wait_sec"`
	CCPathRules          string `json:"cc_path_rules"` // JSON 数组文本（形状由写侧校验）
	QueueConfig          string `json:"queue_config"`  // JSON 对象文本（形状由写侧校验）
	CRSDirection         string `json:"crs_direction"` // CRS 渲染方向（空串归 both）
	IPACLListRefs        string `json:"ip_acl_list_refs"`
	IPWhitelistRefs      string `json:"ip_whitelist_refs"`

	ResponseHeadersXContentTypeOptions   string `json:"response_headers_x_content_type_options"`
	ResponseHeadersReferrerPolicy        string `json:"response_headers_referrer_policy"`
	ResponseHeadersXFrameOptions         string `json:"response_headers_x_frame_options"`
	ResponseHeadersHSTSEnabled           bool   `json:"response_headers_hsts_enabled"`
	ResponseHeadersHSTSMaxAge            int    `json:"response_headers_hsts_max_age"`
	ResponseHeadersHSTSIncludeSubdomains bool   `json:"response_headers_hsts_include_subdomains"`
	ResponseHeadersCSPMode               string `json:"response_headers_csp_mode"`
	ResponseHeadersCSPValue              string `json:"response_headers_csp_value"`
	ResponseHeadersCSPTemplate           string `json:"response_headers_csp_template"`
	ResponseHeadersCSPConfig             string `json:"response_headers_csp_config"`
}

type UpdateSecurityPolicyRequest struct {
	Name                *string `json:"name"`
	Description         *string `json:"description"`
	Mode                *string `json:"mode"`
	AnomalyThreshold    *int    `json:"anomaly_threshold"`
	IPACLMode           *string `json:"ip_acl_mode"`
	IPACLList           *string `json:"ip_acl_list"`
	IPACLEnabled        *bool   `json:"ip_acl_enabled"`
	IPWhitelist         *string `json:"ip_whitelist"`
	IPWhitelistEnabled  *bool   `json:"ip_whitelist_enabled"`
	IPBlacklist         *string `json:"ip_blacklist"`
	CRSRuleGroups       *string `json:"crs_rule_groups"`
	CRSExcludedRules    *string `json:"crs_excluded_rules"`
	CustomRules         *string `json:"custom_rules"`
	BlockPageID         *int    `json:"block_page_id"`
	BlockStatusCode     *int    `json:"block_status_code"`
	BlockResponseMode   *string `json:"block_response_mode"`
	Enabled             *bool   `json:"enabled"`
	GeoIPCountries      *string `json:"geoip_countries"`
	GeoIPMode           *string `json:"geoip_mode"`
	GeoIPCrawlerExempt  *bool   `json:"geoip_crawler_exempt"`
	GeoIPCrawlerEngines *string `json:"geoip_crawler_engines"`
	WAFCheckResponse    *bool   `json:"waf_check_response"`
	LogRequestBody      *bool   `json:"log_request_body"`
	IPACLListRefs       *string `json:"ip_acl_list_refs"`
	IPWhitelistRefs     *string `json:"ip_whitelist_refs"`
	// PolicyType：nil=按合并后内容重推断；显式 stage1/2/3=切换类型并归一
	// 阶段外字段；显式 mixed 拒绝。
	PolicyType *string `json:"policy_type"`
	// TrustDetection：阶段 0「保留检测记录」开关；nil=保留现值。
	TrustDetection *bool `json:"trust_detection"`
	// 人机验证（阶段 2 CC 防护）：指针语义（nil=保持现值）
	HumanVerifyMode      *string `json:"human_verify_mode"`
	HumanVerifyType      *string `json:"human_verify_type"`
	HumanVerifyTTL       *int    `json:"human_verify_ttl"`
	HumanExemptPaths     *string `json:"human_exempt_paths"`
	CCDetectEnabled      *bool   `json:"cc_detect_enabled"`
	CCRPSLimit           *int    `json:"cc_rps_limit"`
	CCRPSWindow          *int    `json:"cc_rps_window"`
	CC4xxRatio           *int    `json:"cc_4xx_ratio"`
	CCMinRequests        *int    `json:"cc_min_requests"`
	CC4xxCount           *int    `json:"cc_4xx_count"`
	CCSessionAnomaly     *bool   `json:"cc_session_anomaly"`
	CCSessionUAThreshold *int    `json:"cc_session_ua_threshold"`
	CCTriggerAction      *string `json:"cc_trigger_action"`
	CCQueueWaitSec       *int    `json:"cc_queue_wait_sec"`
	// 场景防护三列（指针语义：nil=保持现值）。cc 族两列属阶段 2 CC 防护族，
	// crs_direction 属阶段 3 CRS 族（写侧按阶段矩阵归零/判冲突）。
	CCPathRules  *string `json:"cc_path_rules"`
	QueueConfig  *string `json:"queue_config"`
	CRSDirection *string `json:"crs_direction"`

	ResponseHeadersXContentTypeOptions   *string `json:"response_headers_x_content_type_options"`
	ResponseHeadersReferrerPolicy        *string `json:"response_headers_referrer_policy"`
	ResponseHeadersXFrameOptions         *string `json:"response_headers_x_frame_options"`
	ResponseHeadersHSTSEnabled           *bool   `json:"response_headers_hsts_enabled"`
	ResponseHeadersHSTSMaxAge            *int    `json:"response_headers_hsts_max_age"`
	ResponseHeadersHSTSIncludeSubdomains *bool   `json:"response_headers_hsts_include_subdomains"`
	ResponseHeadersCSPMode               *string `json:"response_headers_csp_mode"`
	ResponseHeadersCSPValue              *string `json:"response_headers_csp_value"`
	ResponseHeadersCSPTemplate           *string `json:"response_headers_csp_template"`
	ResponseHeadersCSPConfig             *string `json:"response_headers_csp_config"`
}

// CRS 渲染方向枚举（场景防护批次 A）：规则组选择为空时决定加载方向——
// both 按响应检查开关动态（现状语义）；request 恒请求方向；response 恒响应
// 方向全集 + 基础组。库默认 both（db DDL/newColumns 同值）。
const (
	CRSDirectionBoth     = "both"
	CRSDirectionRequest  = "request"
	CRSDirectionResponse = "response"
)

// CRSDirectionOrDefault 读侧归一：空串/缺列回退 both（带外脏行按库默认呈现）。
func CRSDirectionOrDefault(v string) string {
	switch v {
	case CRSDirectionRequest, CRSDirectionResponse:
		return v
	}
	return CRSDirectionBoth
}

// QueueConfigWaitingRoomOn 报告 queue_config 是否启用等待室（max_active>0）。
// 载荷缺失/畸形按未启用（不宣称存在模拟不了的载体）。
func QueueConfigWaitingRoomOn(raw json.RawMessage) bool {
	var cfg struct {
		MaxActive int `json:"max_active"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return false
	}
	return cfg.MaxActive > 0
}

// SecurityEventFeedItem 威胁大屏增量事件流条目（GET /security/events/feed）：
// 仅携带大屏渲染富化字段；攻击族经 categorizeAttack 后端单源归因（前端零复制
// 家族逻辑），同时下发 trigger_type 与 rule_triggered；rule_msg 不下发。
type SecurityEventFeedItem struct {
	ID         int    `json:"id"`
	EventTime  string `json:"event_time"`
	ClientIP   string `json:"client_ip"`
	IPLocation string `json:"ip_location"`
	Action     string `json:"action"`
	RuleName   string `json:"rule_name"`
	AttackType string `json:"attack_type"`
	// v2.3.8 大屏攻击弹框：event_type 保留原始事件类别，阶段权威=trigger_type；
	// 处理耗时（μs→ms）/异常分（危险等级真实数据源：≥12 高危、6-11 中危、<6 低危）
	EventType     string `json:"event_type"`
	DurationUs    int64  `json:"duration_us"`
	AnomalyScore  int    `json:"anomaly_score"`
	RuleTriggered string `json:"rule_triggered"`
	// TriggerType 触发类型显示语义（爬虫Bot/地域拦截/CC 防护/IP 访问控制/WAF/请求体异常）
	TriggerType string `json:"trigger_type"`
}

type SecurityEvent struct {
	ID            int    `json:"id"`
	EventTime     string `json:"event_time"`
	RuleCaddyID   string `json:"rule_caddy_id"`
	PolicyID      int    `json:"policy_id"`
	ClientIP      string `json:"client_ip"`
	IPLocation    string `json:"ip_location"`
	Method        string `json:"method"`
	URI           string `json:"uri"`
	EventType     string `json:"event_type"`
	RuleTriggered string `json:"rule_triggered"`
	RuleMsg       string `json:"rule_msg"`
	Action        string `json:"action"`
	AnomalyScore  int    `json:"anomaly_score"`
	RuleName      string `json:"rule_name"`
	PolicyName    string `json:"policy_name"`
	// 规则包归因（读时按已安装规则包目录关联，不落库）：由 Lazy 规则库的规则触发时，
	// 带出库名、规则标题与严重程度。只有透明元数据，不含规则正文；非规则包规则
	// 触发的事件三者为空（JSON 省略）。
	PackNameZH   string `json:"pack_name_zh,omitempty"`
	PackNameEN   string `json:"pack_name_en,omitempty"`
	RuleTitleZH  string `json:"rule_title_zh,omitempty"`
	RuleTitleEN  string `json:"rule_title_en,omitempty"`
	RuleSeverity string `json:"rule_severity,omitempty"`
	// DurationUs：安全链处理耗时（微秒；审计写插件注入本行顶层 lb_timing 字段
	// 直取——历史侧车退役;历史行/缺席为 0，前端显示为「—」;亚毫秒精度
	// 0.xxx ms 展示）。
	DurationUs int64 `json:"duration_us"`
	// PrecheckUs：该请求预检段耗时快照（µs）——WAF 事件的触发详情弹框显示
	// 「预检+WAF」完整分解;预检事件与 DurationUs 同值。
	PrecheckUs int64 `json:"precheck_us"`
	// RequestHeaders：事件请求的完整头（JSON 文本，64KB 截断——上限见
	// services.securityEventsHeadersCap；本字段**原文落库**，敏感头掩码只发生在前端
	// 展示层，备份/导出/库内读取均为原文）——
	// 摄入恒落库；
	// RequestBody：仅策略开 log_request_body 后有值（64KB 截断，非 UTF-8 转
	// base64 并带标记前缀）。敏感头掩码是前端展示层姿态，库内为原文。
	RequestHeaders string `json:"request_headers"`
	RequestBody    string `json:"request_body"`
	// CCEvidence 仅在 CC 触发时持久化的窗口证据；旧事件缺省，前端明确显示不可用。
	CCEvidence json.RawMessage `json:"cc_evidence,omitempty"`
	// Hits 是本事件的全部命中规则明细（子表批量填充，主表分页无 JOIN）。
	Hits []SecurityEventHit `json:"hits,omitempty"`
	// TriggerType 触发类型显示语义（爬虫Bot/地域拦截/CC 防护/IP 访问控制/WAF/请求体异常）
	TriggerType string `json:"trigger_type"`
}

// SecurityEventHit 是一种规则在一次事件中的命中汇总。
type SecurityEventHit struct {
	RuleID     string `json:"rule_id"`
	RuleMsg    string `json:"rule_msg"`
	SampleData string `json:"sample_data"`
	HitCount   int    `json:"hit_count"`
}

type SecurityOverview struct {
	TodayBlocked int `json:"today_blocked"`
	// TodayDetected 是今日检测数（攻击口径：logged 且非爬虫放行族、非保留
	// 检测 id:12——信任名单命中是可见性记录而非攻击，2026-11-04 约定；可见
	// 性由 TCP 检测拆分列与事件列表承载）。
	TodayDetected int `json:"today_detected"`
	// TodayChallenged 今日人机挑战发放数（action='challenged' 且
	// rule_triggered='human_challenge'）：挑战是独立结果，不计拦截/检测；
	// 原始表直算（人机事件逐请求落库——2026-11-13 约定取消每分钟限流上报；
	// 今日窗口走 action+event_time 索引范围，量级由保留期/行帽约束）。
	TodayChallenged int `json:"today_challenged"`
	// TodayHumanFail 今日挑战失败数（action='challenged'，rule_triggered='human_failed'）。
	// 挑战成功（human_pass）自 2026-11-13 约定起不计入安全事件，故本响应不再
	// 提供今日通过数——通过率/通过数由 /security/human/stats（进程累计）承载。
	TodayHumanFail int `json:"today_human_fail"`
	// TodayBlockedTCP 是今日拦截的 TCP 协议拆分（event_type='tcp'，原始表
	// 直算——rollup 表无 event_type 维度；TCP 为新增事件族，行帽裁剪对历史
	// 无影响）。HTTP 拆分由消费方按 合计−TCP 计算（契约 C5）。
	TodayBlockedTCP int `json:"today_blocked_tcp"`
	// TodayDetectedTCP 是今日检测的 TCP 协议拆分（event_type='tcp' AND
	// action='trust'，原始表直算；来源=L4 信任检测 trust_detect，审计行经
	// 摄取升格 logged→trust）。TCP 检测可能产生数据就必须如实统计与显示。
	// 口径披露：本列属可见性拆分，不计入攻击口径 TodayDetected（trust 整类
	// 排除）——HTTP 侧不得按 合计−TCP 推导（会得到负值/错值），HTTP 检测
	// 份额以 TodayDetected 自身为准。
	TodayDetectedTCP int `json:"today_detected_tcp"`
	// YesterdayBlocked/YesterdayDetected 昨日拦截/检测合计（本地日界窗口
	// [昨日 0 点, 今日 0 点)，原始表直算，攻击面谓词同今日直算分支）。口径
	// 披露：走原始表单日窗口，保留期/行帽极端裁剪下可能少计（覆盖起点由
	// raw_coverage_from 既有披露承载）；计入口径与 trend 一致（含保留地址）。
	YesterdayBlocked int `json:"yesterday_blocked"`
	// YesterdayBlockedTCP 昨日拦截的 TCP 协议拆分（event_type='tcp' AND
	// action='blocked'，原始表窗口直算）。
	YesterdayBlockedTCP int `json:"yesterday_blocked_tcp"`
	YesterdayDetected   int `json:"yesterday_detected"`
	// YesterdayDetectedTCP 昨日 TCP 检测数：L4 信任检测（trust_detect）审计行
	// 经摄取升格为 tcp+trust 后计入（与 HTTP stage0 DetectionOnly 对齐）；无该
	// 形态时为 0。口径同 TodayDetectedTCP：可见性拆分，不计入攻击口径
	// YesterdayDetected，不得按 合计−TCP 推导 HTTP 份额。
	YesterdayDetectedTCP int `json:"yesterday_detected_tcp"`
	// NormalToday 今日正常请求 = HTTP+TCP 合计口径（HTTP 侧：规则级
	// requests_total 累计差分 − 今日 per-rule requests_blocked 累计差分 −
	// 今日 per-rule requests_logged 检测放行差分；TCP 侧同 NormalTodayTCP。
	// HTTP 三列互斥可加和=总差分；TCP 侧 2026-11-08 约定：信任检测
	// 连接是成功代理流量计入正常列，不再与拦截/检测互斥）。
	// 口径披露：①与安全事件表不逐一对账（含限
	// 流 429 等差异）；②计数器随 /load/重启归零，差分已钳制（区间内样本值下
	// 降视为重置，增量取后端样本当前值，不出现负数）；③指标历史样本不足（短
	// 于 2 天，锚不到昨日起点前样本）时返回 0（样本积累中）；④requests_logged
	// 列随 2026-11 版本引入，历史数据不回溯——切换点前检测放行计入正常列，
	// 前后口径断裂（apidocs 已披露）；⑤已验证爬虫放行流量计入检测放行
	// （logged）差分、从正常列剔除，而同屏「今日检测」按攻击面谓词不含爬虫
	// 放行——该类流量不入拦截/检测任一列（总览 KPI 双数据源混排的可见口径
	// 差异，apidocs 已披露）；⑥开启认证网关（forward_auth）的规则，网关拒绝
	// 的未认证请求不计入总览任一 KPI 列——网关子请求先于规则指标与安全链，
	// per-rule 差分不含该流量，仅网关侧可见（apidocs 已披露）；⑦读路径自日聚合持久化承载
	// （2026-11）：采集侧每轮把钳制差分增量按本地日历日入账（metrics_daily_agg，
	// checkpoint 语义），apply 链在真实 /load 前做重载前快照——重载零丢失，
	// 容器崩溃丢 ≤30s 增量为物理下限；窗口内无聚合行（历史日/功能上线前/新装）
	// 回落累计锚点差分（本字段 ①-⑥ 对锚点通道成立；日聚合激活当日仅覆盖
	// 激活后时段，激活前时段走锚点通道；切换点前后统计口径断裂，
	// apidocs 已披露）。
	NormalToday int `json:"normal_today"`
	// NormalTodayHTTP 今日正常 HTTP 请求（HTTP 差分口径，不等于 NormalToday
	// 合计——NormalToday 为 HTTP+TCP 合计；字段为前端「HTTP/TCP」布局对称保留）。
	NormalTodayHTTP int `json:"normal_today_http"`
	// NormalTodayTCP 今日正常 TCP 连接 = lb_l4_conn_history 全局行（rule_id=''
	// ）allowed 的今日本地日界差分（2026-11-08 约定：信任检测 trust_detect
	// 连接是成功代理流量，计入正常列——不再从 allowed 扣减同源 logged 差分，
	// logged 列保留为归因明细；写侧 30s 差分落库时已含 /load 归零钳制：
	// 重置后首个差分取当前值，不出现负数）。
	NormalTodayTCP int `json:"normal_today_tcp"`
	// NormalYesterday/NormalYesterdayHTTP/NormalYesterdayTCP 昨日同口径
	// （HTTP=总请求差分−被拦差分−检测放行差分；样本不足同返回 0；
	// TCP=allowed 日差分）。
	NormalYesterday     int    `json:"normal_yesterday"`
	NormalYesterdayHTTP int    `json:"normal_yesterday_http"`
	NormalYesterdayTCP  int    `json:"normal_yesterday_tcp"`
	ActivePolicies      int    `json:"active_policies"`
	CRSVersion          string `json:"crs_version"`
	// CRSAvailable/IP2RegionAvailable：库文件级可用性（缺库降级感知面，
	// 2026-09-24 约定）——版本号是历史更新记录，库缺失时前端状态标签改「缺失」
	CRSAvailable       bool                 `json:"crs_available"`
	IP2RegionAvailable bool                 `json:"ip2region_available"`
	UpdateStatus       string               `json:"update_status"`
	Trend              []SecurityTrendPoint `json:"trend"`
	TopIPs             []SecurityTopIP      `json:"top_ips"`
	AttackTypes        []SecurityAttackType `json:"attack_types"`
	// AttackTypesStage 阶段五桶（信任名单/IP 访问控制/WAF/请求体异常/其他）——
	// 历史约定：总览分布图默认按阶段，取消勾选切回具体分类
	AttackTypesStage []SecurityAttackType `json:"attack_types_stage"`
}

type SecurityTrendPoint struct {
	Date     string `json:"date"`
	Blocked  int    `json:"blocked"`
	Detected int    `json:"detected"`
}

type SecurityTopIP struct {
	IP         string `json:"ip"`
	IPLocation string `json:"ip_location"`
	Blocked    int    `json:"blocked"`
	Detected   int    `json:"detected"`
	// Recent10m / Recent1h / Recent24h 是该 IP 在近 10 分钟 / 1 小时 / 24 小时
	// 窗口内的事件数（与 Top 10 的 7 天排序窗口独立）：用于展示攻击频率，避免
	// 只看 7 天总量无法判断“最近是否仍在活跃”。
	Recent10m  int    `json:"recent_10m"`
	Recent1h   int    `json:"recent_1h"`
	Recent24h  int    `json:"recent_24h"`
	LastTime   string `json:"last_time"`
	AttackType string `json:"attack_type"`
	// AttackTypeStage 是该 IP 的阶段化攻击类型（后端 stageCategorizeAttack
	// 单源产出,消除前端 familyToStage 硬编码映射——后端新增 family 时不再静默
	// 落「其他」)。
	AttackTypeStage string `json:"attack_type_stage"`
}

type SecurityAttackType struct {
	Name  string `json:"name"`
	Value int    `json:"value"`
}

type CRSInfo struct {
	Version       string `json:"version"`
	ServerVersion string `json:"server_version"`
	AutoUpdate    bool   `json:"auto_update"`
	LastChecked   string `json:"last_checked"`
	UpdatedAt     string `json:"updated_at"`
	NextUpdate    string `json:"next_update"`
	RuleCount     int    `json:"rule_count"`
	// IsLatest 三态:nil=未知(冷启动未取到 latest/解析失败),
	// false=有更新, true=已是最新——此前未知态默认 true 属新鲜度信任 fail-open。
	IsLatest     *bool  `json:"is_latest,omitempty"`
	UpdateStatus string `json:"update_status"`
	Message      string `json:"message"`
	// Available：规则目录真实可用（探针文件在）——缺库降级（2026-09-24 约定）
	// 的前端感知面；false 时安全链整体不渲染（渲染门判据见
	// services.SecurityLibraryStatus 的两类库布尔）。
	Available bool   `json:"available"`
	Trigger   string `json:"trigger"`
	// 定时更新排程（v2.3.x）：星期集（1=周一…7=周日）+ HH:MM，时区遵循基础设置。
	ScheduleDays []int  `json:"schedule_days"`
	ScheduleTime string `json:"schedule_time"`
}

type IP2RegionInfo struct {
	Version string `json:"version"`
	// Available：库文件存在非空（缺库降级感知面，同 CRSInfo.Available）
	Available    bool   `json:"available"`
	DbSize       int    `json:"db_size"`
	UpdatedAt    string `json:"updated_at"`
	AutoUpdate   bool   `json:"auto_update"`
	UpdateStatus string `json:"update_status"`
	Message      string `json:"message"`
	Trigger      string `json:"trigger"`
	LastChecked  string `json:"last_checked"`
	NextUpdate   string `json:"next_update"`
	// 定时更新排程（v2.3.x）：同 CRSInfo。
	ScheduleDays []int  `json:"schedule_days"`
	ScheduleTime string `json:"schedule_time"`
	// IPv6 数据源（单任务双源）：开关/版本/条目数/源独立终态。v6 关闭时
	// 前端显示「未启用」而非错误（Enabled=false 是配置态非故障态）。
	V6Enabled      bool   `json:"v6_enabled"`
	V6Version      string `json:"v6_version"`
	V6DbSize       int    `json:"v6_db_size"`
	V6UpdatedAt    string `json:"v6_updated_at"`
	V6UpdateStatus string `json:"v6_update_status"`
	V6Message      string `json:"v6_message"`
}

type CustomRuleCondition struct {
	Target   string `json:"target"`
	Operator string `json:"operator"`
	Pattern  string `json:"pattern"`
	// HeaderName 仅 target=headers 时消费：限定匹配的请求头名（空=全部头的
	// 值，存量规则兼容）。发射为 SecRule REQUEST_HEADERS:<name>（与内置
	// Content-Type 判定同形）。
	HeaderName string `json:"header_name,omitempty"`
	// IPListIDs 仅 target=client_ip 时消费：引用的 security_ip_lists id；与 pattern
	// 里直接填写的 IP/网段（逗号分隔）取并集。
	IPListIDs []int64 `json:"ip_list_ids,omitempty"`
	// Negate 取反开关：该条件的判定结果取非，对全部算子统一生效（Coraza 算子
	// 前置 !，引擎按值翻转算子结果；与 not_in 叠加即双重否定=属于，不特殊处理）。
	// 存量规则缺键=false，渲染结果逐字节不变。
	Negate bool `json:"negate,omitempty"`
	// TreatMissingAsEmpty 为 true 时左值变量缺失按空字符串参与算子求值（编译器经可信预置
	// TX 键实现，使否定条件在空 Origin/Referer 等头缺失时也按空串语义确定命中，而非变量缺失静默不命中）。
	TreatMissingAsEmpty bool `json:"treat_missing_as_empty,omitempty"`
	// RefTarget 非空时右值引用指定请求字段而非 pattern 字面量（受控白名单），
	// 支持「字段对字段」比较（如 Referer 与请求 Host 比较）；用户手写 pattern 的宏禁令不因此放开。
	RefTarget string `json:"ref_target,omitempty"`
	// RefHeaderName 仅 RefTarget=="header" 时必填：右值引用的请求头名（限合法头名 token）。
	RefHeaderName string `json:"ref_header_name,omitempty"`
	// RefHostOnly 为 true 时比较两端只取主机部分（去 scheme、去端口、统一小写）后再比较。
	RefHostOnly bool `json:"ref_host_only,omitempty"`
	// IPRefsResolved / ResolvedIPEntries 是渲染期由引用解析填充的内部字段（不序列化）：
	// ResolvedIPEntries=引用名单条目的并集；IPRefsResolved=本条件已完成解析。
	IPRefsResolved    bool     `json:"-"`
	ResolvedIPEntries []string `json:"-"`
}

type CustomRule struct {
	ID             int                   `json:"id"`
	Name           string                `json:"name"`
	Enabled        bool                  `json:"enabled"`
	Conditions     []CustomRuleCondition `json:"conditions"`
	ConditionLogic string                `json:"condition_logic"`
	Action         string                `json:"action"`
	Score          int                   `json:"score"`
	Target         string                `json:"target,omitempty"`
	Operator       string                `json:"operator,omitempty"`
	Pattern        string                `json:"pattern,omitempty"`
	// Embedded 该规则来自策略 custom_rules 的内嵌对象形状（不是按 ID 数组解析出的库行）。
	// 内嵌对象的 id 由载荷自带，两条策略可以带同 id 不同内容的对象，来源 IP 投影的 scope
	// 必须编入策略身份（见 services.customRuleProjectionScope）。渲染期填充，不序列化。
	Embedded bool `json:"-"`
}

type SecurityCustomRule struct {
	ID             int                   `json:"id"`
	Name           string                `json:"name"`
	Description    string                `json:"description"`
	Conditions     []CustomRuleCondition `json:"conditions"`
	ConditionLogic string                `json:"condition_logic"`
	Action         string                `json:"action"`
	Score          int                   `json:"score"`
	Enabled        bool                  `json:"enabled"`
	UpdatedBy      int                   `json:"updated_by"`
	CreatedAt      string                `json:"created_at"`
	UpdatedAt      string                `json:"updated_at"`
	ScenarioKey    string                `json:"scenario_key"`
	OwnerPolicyID  int64                 `json:"owner_policy_id,omitempty"`
}

// CreateCustomRuleRequest 自定义规则创建请求：enabled 用
// 指针——JSON 省略即按「启用」落库（与 CreateSecurityPolicy 的 enabled 默认
// true 同口径）。此前直接绑定 SecurityCustomRule 的 bool，MCP 无约束 body
// （server.go create_custom_rule）省略 enabled 会创建一条静默禁用的 WAF 规则，
// 而审计显示创建成功；UI 恒发送 enabled=true 故仅 API/MCP 面可达。
type CreateCustomRuleRequest struct {
	Name           string                `json:"name"`
	Description    string                `json:"description"`
	Conditions     []CustomRuleCondition `json:"conditions"`
	ConditionLogic *string               `json:"condition_logic"`
	Action         string                `json:"action"`
	Score          int                   `json:"score"`
	Enabled        *bool                 `json:"enabled"`
}

// UpdateCustomRuleRequest 自定义规则更新请求：全字段指针——省略即
// 保持现值。此前直接绑定 SecurityCustomRule（bool/值类型），省略 enabled 的
// 部分更新（MCP 无约束 body 的现实路径）会把零值 false 直写落库，静默禁用
// 规则且审计无痕迹；与 UpdateSecurityPolicyRequest 同口径。
type UpdateCustomRuleRequest struct {
	Name           *string                `json:"name"`
	Description    *string                `json:"description"`
	Conditions     *[]CustomRuleCondition `json:"conditions"`
	ConditionLogic *string                `json:"condition_logic"`
	Action         *string                `json:"action"`
	Score          *int                   `json:"score"`
	Enabled        *bool                  `json:"enabled"`
}

type SecurityBlockPage struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
	// JSONContent 是同一页面的 API 变体响应体（2026-11-12 约定：
	// 拦截页支持 HTML + JSON 双档——文档导航返回 HTML，API/XHR 返回 JSON）。
	// 空串 = 引擎按状态码生成最小 JSON（{code,message}），不阻断 API 客户端。
	JSONContent string `json:"json_content"`
	// ContentType 拦截响应的内容类型，可配置（2026-09-25 约定）；
	// 白名单见 BlockPageContentTypeWhitelist，空值按 DefaultBlockPageContentType 归一。
	ContentType string `json:"content_type"`
	IsDefault   bool   `json:"is_default"`
	IsBuiltin   bool   `json:"is_builtin"`
	CreatedBy   int    `json:"created_by"`
	CreatedAt   string `json:"created_at"`
	UpdatedBy   int    `json:"updated_by"`
	UpdatedAt   string `json:"updated_at"`
	// RuleRefCount 规则引用数（仅列表端点返回）：引用本页的规则去重计数
	// （启用策略经绑定 ∪ 规则级阶段 1/3 覆盖）。
	RuleRefCount int `json:"rule_ref_count"`
}

// 内置拦截页固定 id（播种身份判据；新增内置页在这里加常量与清单条目）。
const (
	// BlockPageDefaultID 默认页（is_default=1，内容由 branding 渲染）。
	BlockPageDefaultID = 1
	// BlockPageRatelimitID 429 限流页（备选模板）。
	BlockPageRatelimitID = 9001
	// BlockPageMaintenanceID 维护页（备选模板）。
	BlockPageMaintenanceID = 9002
	// BlockPageHumanSliderID 滑块人机验证页（{{human_verify_widget}}）。
	BlockPageHumanSliderID = 9005
	// BlockPageHumanJSID JS 人机验证页（{{human_js_widget}}）。
	BlockPageHumanJSID = 9006
	// BlockPageRatelimitQueueID 排队等待页（{{queue_widget}}，CC 动作=queue 缺省）。
	BlockPageRatelimitQueueID = 9007
)

// BuiltinBlockPageIdentity 是一个内置拦截页的身份单源：固定 id、下发前端的
// 显示键（NameKey）、中文库存名（种子/自愈/审计母本）、渲染变体（branding
// 渲染器的库存内容形态）。
type BuiltinBlockPageIdentity struct {
	ID          int
	NameKey     string
	Name        string
	Description string
	// Variant 为空表非「备选模板」播种页（仅默认页）：默认页内容由 branding
	// 渲染，不参与内置备选页播种循环。
	Variant string
}

// BuiltinBlockPageIdentities 是内置拦截页身份的唯一清单。
//
// NameKey 是语言无关的稳定码：`block_page.` + 前端词条后缀（
// web/src/locales/{zh,en}/security.ts 的 app.security.blockPages.builtin.<后缀>）。
// 中文名只作库存母本（审计明细恒中文、播种/自愈判身份），不得作为展示依据。
var BuiltinBlockPageIdentities = []BuiltinBlockPageIdentity{
	{BlockPageDefaultID, "block_page.default", "默认拦截页面", "系统默认 403 拦截页面", ""},
	{BlockPageRatelimitID, "block_page.ratelimit", "限流拦截页面", "系统内置 429 限流拦截页面（备选，手动选用后生效）", "ratelimit"},
	{BlockPageMaintenanceID, "block_page.maintenance", "系统维护页面", "系统内置维护页面（备选，手动选用后生效）", "maintenance"},
	{BlockPageHumanSliderID, "block_page.humanVerifySlider", "滑块人机验证页面", "系统内置滑块人机验证挑战页（{{human_verify_widget}} 占位符由 lb_human 替换为滑块组件；策略选择本页后生效）", "human"},
	{BlockPageHumanJSID, "block_page.humanVerifyJs", "JS 人机验证页面", "系统内置 JS 人机验证挑战页（{{human_js_widget}} 占位符由 lb_human 替换为 JS 验证组件；策略选择本页后生效）", "human_js"},
	{BlockPageRatelimitQueueID, "block_page.ratelimitQueue", "限流排队等待页", "系统内置限流排队等待页（{{queue_widget}} 占位符由 lb_human 替换为倒计时组件；CC 触发动作=排队时生效）", "queue"},
}

// BuiltinBlockPageIdentityByID 按固定 id 取内置页身份；非内置 id 返回 false。
func BuiltinBlockPageIdentityByID(id int) (BuiltinBlockPageIdentity, bool) {
	for _, identity := range BuiltinBlockPageIdentities {
		if identity.ID == id {
			return identity, true
		}
	}
	return BuiltinBlockPageIdentity{}, false
}

// BuiltinBlockPageDisplayKey 返回内置页显示名稳定码；非内置页返回空串。
func BuiltinBlockPageDisplayKey(id int) string {
	if identity, ok := BuiltinBlockPageIdentityByID(id); ok {
		return identity.NameKey
	}
	return ""
}

// DefaultBlockPageContentType 拦截页默认 （内置三页同此）。
const DefaultBlockPageContentType = "text/html; charset=utf-8"

// 拦截页可选内容类型白名单（含编码；创建/更新写侧校验）。
//
// 白名单以常量声明而不是导出可变切片：切片形态下任意包都能
// append/改写，ValidBlockPageContentType 的封闭性随之失效且无测试会红。
const (
	BlockPageContentTypeJSON  = "application/json; charset=utf-8"
	BlockPageContentTypeXML   = "application/xml; charset=utf-8"
	BlockPageContentTypePlain = "text/plain; charset=utf-8"
)

// BlockPageContentTypeWhitelist 返回白名单副本（调用方可遍历/对表，
// 但无法经返回值改写白名单本身）。
func BlockPageContentTypeWhitelist() []string {
	return []string{
		DefaultBlockPageContentType,
		BlockPageContentTypeJSON,
		BlockPageContentTypeXML,
		BlockPageContentTypePlain,
	}
}

// ValidBlockPageContentType 报告 contentType 是否在白名单内（空串视为默认合法）。
func ValidBlockPageContentType(contentType string) bool {
	if contentType == "" {
		return true
	}
	switch contentType {
	case DefaultBlockPageContentType, BlockPageContentTypeJSON, BlockPageContentTypeXML, BlockPageContentTypePlain:
		return true
	}
	return false
}

// IPListEntry 是 IP 地址列表的单个条目：value 必须是合法的 IP 或 CIDR
// （netip.ParsePrefix / netip.ParseAddr 双形态），remark 为自由备注。
// created_at/expires_at可选：expires_at 非空且
// 已到期时投影层（loadIPListEntriesVia）不再下发该条目（到期即自动解封）；
// 手动条目两者留空。
type IPListEntry struct {
	Value     string `json:"value"`
	Remark    string `json:"remark"`
	CreatedAt string `json:"created_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type CreateIPListRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	Entries     string `json:"entries"`
}

type UpdateIPListRequest struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Category    *string `json:"category"`
	Entries     *string `json:"entries"`
}

type AddIPToListRequest struct {
	Value string `json:"value"`
}
