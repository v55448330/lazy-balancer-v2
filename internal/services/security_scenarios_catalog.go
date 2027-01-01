package services

// 场景防护目录（计划第 1 节）：16 个场景键的稳定事实单源——页签、默认开、
// 落地成什么（Produces 稳定标识）、设置项键、共用策略与 TCP 站点支持面。
// 纯函数层：不读写数据库、不做接口；名称等展示文案归前端词条（按 Key 配置）。
//
// 消费方：场景应用/迁移（按 Produces 与 SharesPolicyWith 组装托管策略行）、
// 接口层（GET /security/scenarios 目录下发）、前端（按 Key 配词条）。

import (
	"encoding/json"

	"lazy-balancer-v2/internal/models"
)

// Produces 稳定标识（场景落地物）：目录与模板层的接口契约，前端按码渲染。
const (
	SecurityScenarioProduceWAF             = "waf"              // WAF 请求方向策略（CRS 规则组留空=请求全集）
	SecurityScenarioProduceWAFResponse     = "waf_response"     // WAF 响应方向策略
	SecurityScenarioProduceResponseHeaders = "response_headers" // 基础响应安全头策略
	SecurityScenarioProduceCustomRules     = "custom_rules"     // 自定义规则策略（内嵌规则）
	SecurityScenarioProduceSiteRules       = "site_rules"       // 每站点「站点规则」（防盗链+CSRF 合并）
	SecurityScenarioProduceCC              = "cc"               // CC 策略（家族四档共用）
	SecurityScenarioProduceAutoban         = "autoban"
	SecurityScenarioProduceTrustedProxy    = "trusted_proxy"  // 全局自动封禁配置（非策略行）
	SecurityScenarioProduceAccessControl   = "access_control" // 访问控制策略（ACL/GeoIP/名单联动）
	SecurityScenarioProduceCRSExclusions   = "crs_exclusions" // 写进 WAF 策略的 CRS 规则排除
	SecurityScenarioProduceRulePacks       = "rule_packs"     // 只带规则库选择的策略（不加载内置规则库）
	SecurityScenarioProducePanelGuard      = "panel_guard"    // 面板管理端口守卫（非策略行，先例=autoban）
)

// 设置项键（场景设置弹框的稳定码；参数 JSON 形状见 SecurityScenarioDefaultParams）。
const (
	ScenarioSettingProtectedExtensions     = "protected_extensions"      // hotlink：保护扩展名
	ScenarioSettingAllowedOrigins          = "allowed_origins"           // hotlink/csrf：允许来源
	ScenarioSettingMethods                 = "methods"                   // csrf：校验方法
	ScenarioSettingStrictness              = "strictness"                // csrf：防护严格度（session_cookie 带 Cookie 请求 / all_requests 全部受保护请求）
	ScenarioSettingTriggerAction           = "trigger_action"            // cc：触发动作
	ScenarioSettingEntries                 = "entries"                   // pathRateLimit：条目表
	ScenarioSettingLoginPaths              = "login_paths"               // loginProtect：登录路径
	ScenarioSettingStatusCodes             = "status_codes"              // errorRateLimit：状态码
	ScenarioSettingWindowSec               = "window_sec"                // errorRateLimit：窗口
	ScenarioSettingMaxRequests             = "max_requests"              // errorRateLimit：次数
	ScenarioSettingMaxActive               = "max_active"                // waitingRoom：站点进入名额
	ScenarioSettingCapacity                = "capacity"                  // waitingRoom：队列上限
	ScenarioSettingRegions                 = "regions"                   // geo：地区
	ScenarioSettingAdminPaths              = "admin_paths"               // adminProtect：后台路径
	ScenarioSettingAllowedAddresses        = "allowed_addresses"         // adminProtect：允许地址
	ScenarioSettingXContentTypeOptions     = "x_content_type_options"    // responseHeaders：X-Content-Type-Options
	ScenarioSettingReferrerPolicy          = "referrer_policy"           // responseHeaders：Referrer-Policy
	ScenarioSettingXFrameOptions           = "x_frame_options"           // responseHeaders：X-Frame-Options
	ScenarioSettingHSTS                    = "hsts"                      // responseHeaders：HSTS（开关/有效期/含子域）
	ScenarioSettingCSP                     = "csp"                       // responseHeaders：CSP（模式/模板/值/配置）
	ScenarioSettingBlockPage               = "block_page"                // 通用：拦截页引用（缺省=场景默认页）
	ScenarioSettingTTLMinutes              = "ttl_minutes"               // waitingRoom：排队通行有效期（分钟，0=跟随规模档基准）
	ScenarioSettingTrustListRefs           = "trust_list_refs"           // trustSources：内置信任名单之外的引用名单（存量意图参数，模板仍读取；场景不再提供选择入口）
	ScenarioSettingTrustDetection          = "trust_detection"           // trustSources：保留检测记录（true=DetectionOnly 记录不拦截，false=直通）
	ScenarioSettingBlockStatusCode         = "block_status_code"         // 非 CC 拦截场景：拦截状态码（0=默认 403，值域见 ValidBlockStatusCode）
	ScenarioSettingWAFCheckResponse        = "waf_check_response"        // webAttack：检查响应体
	ScenarioSettingCCMinRequests           = "cc_min_requests"           // cc：最小触发请求数覆盖
	ScenarioSettingCC4xxCount              = "cc_4xx_count"              // cc：4xx 计数阈值覆盖（0=不按次数）
	ScenarioSettingCCQueueWaitSec          = "cc_queue_wait_sec"         // cc：排队等待时长秒数覆盖（0=自动取 CC 窗口）
	ScenarioSettingCCSessionAnomaly        = "cc_session_anomaly"        // errorRateLimit：多 UA 会话异常检测开关（默认开，关闭写 false 生效）
	ScenarioSettingCCWindowSec             = "cc_window_sec"             // cc：统计窗口秒数覆盖（跟随规模档基准可留空）
	ScenarioSettingScaleMode               = "scale_mode"                // cc：规模方式 off（只强度模板）/ manual（手动规模）/ smart（专业版智能流量预估）
	ScenarioSettingCC4xxRatio              = "cc_4xx_ratio"              // errorRateLimit：4xx 比例阈值覆盖（0=不按比例）
	ScenarioSettingCCUAThreshold           = "cc_ua_threshold"           // errorRateLimit：多 UA 数阈值覆盖
	ScenarioSettingStatusRateLimitEnabled  = "status_rate_limit_enabled" // errorRateLimit：折叠子区「指定状态码限次」独立开关
	ScenarioSettingDetectionOnly           = "detection_only"            // virtualPatch：规则包按仅检测模式运行
	ScenarioSettingTrustEntries            = "trust_entries"             // trustSources：内置信任名单的条目编辑（增删 / 导入导出，直接编辑固定名单）
	ScenarioSettingGeoMode                 = "mode"                      // geo：拦截所选（deny）/仅允许所选（allow）
	ScenarioSettingCrawlerExempt           = "crawler_exempt"            // geo：搜索引擎爬虫豁免
	ScenarioSettingCrawlerEngines          = "crawler_engines"           // geo：豁免引擎清单（空=全部）
	ScenarioSettingExemptPaths             = "exempt_paths"              // cc：人机验证路径豁免
	ScenarioSettingHumanVerifyType         = "human_verify_type"         // cc：人机验证方式（slider/js；challenge 子参数）
	ScenarioSettingAutobanThreshold        = "autoban_threshold"         // autoban：触发阈值（次/窗口），覆盖档位值
	ScenarioSettingAutobanDuration         = "autoban_duration"          // autoban：封禁时长，覆盖档位值
	ScenarioSettingSiteType                = "site_type"                 // responseHeaders：站点类型（general / static / api）
	ScenarioSettingFalsePositiveCategories = "fp_categories"             // falsePositive：误报类别清单（类别稳定码数组）
	ScenarioSettingHideServerTokens        = "hide_server_tokens"        // dataLeak：隐藏服务器标识
	ScenarioSettingTPHeaders               = "tp_headers"                // trustedProxy：接受的请求头
	ScenarioSettingMFAWriteGuard           = "mfa_write_guard"           // adminProtect：写操作验证
	ScenarioSettingMFALockout              = "mfa_lockout_enabled"       // adminProtect：登录失败锁定
	ScenarioSettingSensitiveCategories     = "sf_categories"             // sensitiveFiles：拦截类别清单（缺省全部）
	ScenarioSettingTrustedProxyRanges      = "tp_ranges"                 // trustedProxy：受信网段（内联 + 引用名单）
	ScenarioSettingTrustedProxyStrict      = "tp_strict"                 // trustedProxy：严格模式（只信任受信代理传来的 XFF）
	ScenarioSettingThreatListRefs          = "list_refs"                 // threatIntel：勾选的名单数字 id（缺省=全部社区威胁名单）
	ScenarioSettingThreatACLMode           = "acl_mode"                  // threatIntel：仅拦截名单内（deny）/仅放行名单内（allow）
	ScenarioSettingBlockResponseMode       = "block_response_mode"       // 通用：拦截响应形态（auto/html/json）
)

// SecurityScenarioCatalogEntry 目录条目：一个场景的稳定事实。
type SecurityScenarioCatalogEntry struct {
	// Key 场景稳定键（models.SecurityScenario* 常量）。
	Key string
	// Tab 页签（models.SecurityScenarioTab*；名单联动无卡片=空串）。
	Tab string
	// DefaultOn 首次推荐的默认开。
	DefaultOn bool
	// HasCard 是否有独立场景卡片（名单联动自动随任一场景、无卡片）。
	HasCard bool
	// GlobalOnly 全局生效场景（受信代理 / 后台保护 / 自动封禁）：不涉及单站三态覆盖，
	// 前端不在单站场景配置弹框渲染按站假开关（视图经 SecurityScenarioCatalogItem 下发）。
	GlobalOnly bool
	// Produces 落地物稳定标识（SecurityScenarioProduce*）。
	Produces []string
	// Settings 设置项键（ScenarioSetting*；nil=无业务设置项）。
	Settings []string
	// HasStrength 本场景的强度档位是否真的改变产物参数。false=档位对本场景
	// 无效（模板不消费 strength），设置弹框不得渲染档位选择器——否则用户
	// 选了档却什么都没变。只有模板真实消费强度字段的场景才为 true。
	HasStrength bool
	// HasMode 本场景是否有「拦截 / 仅观察」处置语义。false=产物没有可切换
	// 的记录模式（放行类名单、纯头策略、全局配置、面板守卫），不得渲染处置
	// 选择器。CC 家族的处置由触发动作表达，不在此列（HasTriggerAction）。
	HasMode bool
	// HasTriggerAction 本场景的处置由「触发动作」表达（CC 家族：拒绝 /
	// 人机验证 / 排队）。与 HasMode 互斥。
	HasTriggerAction bool
	// SharesPolicyWith 共用策略指向的场景键：CC 家族四场景都写进 cc 的四条
	// 策略（每站点 CC 是单选位），不出独立策略；其余为空。
	SharesPolicyWith string
	// SupportsTCP TCP 站点支持：内容防护、CC 与响应安全头不支持（TCP 无 HTTP
	// 语义）；访问控制里的名单类（威胁情报/自动封禁/名单联动）与 GeoIP 支持
	// ——L4 安全路由逐策略消费 GeoIP（l4_security_render.go）、绑定能力门放行
	// （security.go tcpSecurityBindingGate 只拒 CC/WAF/响应安全头）。
	SupportsTCP bool
	// LevelParamKeys 档位参数键清单（只增不改）。
	LevelParamKeys []string
}

// securityScenarioCatalog 是目录的唯一清单（顺序=计划第 1 节目录序）。
// HasStrength / HasMode / HasTriggerAction 逐场景取值依据 = 模板真实消费的
// 字段（security_scenarios_templates.go），不是产品直觉；改模板消费面时
// 必须同步这三列，否则弹框会渲染出改不动任何东西的选择器。
var securityScenarioCatalog = []SecurityScenarioCatalogEntry{
	// webAttack 没有设置弹框项：它的全部可配置项是规则选择（按组 / 按条），归场景
	// 规则弹框；intent.params.webAttack.attack_types 仍由模板消费。
	{Key: models.SecurityScenarioWebAttack, Tab: models.SecurityScenarioTabProtect, DefaultOn: true, HasCard: true,
		Produces: []string{SecurityScenarioProduceWAF}, Settings: []string{ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingWAFCheckResponse, ScenarioSettingBlockStatusCode},
		HasStrength: true, HasMode: true},
	{Key: models.SecurityScenarioDataLeak, Tab: models.SecurityScenarioTabProtect, DefaultOn: false, HasCard: true,
		Produces: []string{SecurityScenarioProduceWAFResponse}, Settings: []string{ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingHideServerTokens, ScenarioSettingBlockStatusCode},
		HasStrength: true, HasMode: true},
	{Key: models.SecurityScenarioResponseHeaders, Tab: models.SecurityScenarioTabProtect, DefaultOn: true, HasCard: true,
		Produces:    []string{SecurityScenarioProduceResponseHeaders},
		Settings:    []string{ScenarioSettingSiteType},
		HasStrength: true},
	{Key: models.SecurityScenarioSensitiveFiles, Tab: models.SecurityScenarioTabProtect, DefaultOn: true, HasCard: true,
		Produces: []string{SecurityScenarioProduceCustomRules},
		Settings: []string{ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingSensitiveCategories, ScenarioSettingBlockStatusCode},
		HasMode:  true},
	{Key: models.SecurityScenarioHotlink, Tab: models.SecurityScenarioTabProtect, DefaultOn: false, HasCard: true,
		Produces: []string{SecurityScenarioProduceSiteRules},
		Settings: []string{ScenarioSettingBlockResponseMode, ScenarioSettingProtectedExtensions, ScenarioSettingAllowedOrigins, ScenarioSettingBlockPage, ScenarioSettingBlockStatusCode},
		HasMode:  true},
	{Key: models.SecurityScenarioCSRF, Tab: models.SecurityScenarioTabProtect, DefaultOn: false, HasCard: true,
		Produces: []string{SecurityScenarioProduceSiteRules},
		Settings: []string{ScenarioSettingBlockResponseMode, ScenarioSettingMethods, ScenarioSettingStrictness, ScenarioSettingAllowedOrigins, ScenarioSettingExemptPaths, ScenarioSettingBlockPage, ScenarioSettingBlockStatusCode},
		HasMode:  true},
	{Key: models.SecurityScenarioFalsePositive, Tab: models.SecurityScenarioTabProtect, DefaultOn: true, HasCard: true,
		Produces: []string{SecurityScenarioProduceCRSExclusions}, Settings: []string{ScenarioSettingFalsePositiveCategories}},
	{Key: models.SecurityScenarioCC, Tab: models.SecurityScenarioTabTraffic, DefaultOn: true, HasCard: true,
		Produces: []string{SecurityScenarioProduceCC},
		Settings: []string{
			ScenarioSettingTriggerAction, ScenarioSettingHumanVerifyType, ScenarioSettingScaleMode,
			ScenarioSettingCCWindowSec, ScenarioSettingCCQueueWaitSec,
			ScenarioSettingCC4xxRatio, ScenarioSettingCC4xxCount, ScenarioSettingCCMinRequests,
			ScenarioSettingCCSessionAnomaly, ScenarioSettingCCUAThreshold,
			ScenarioSettingExemptPaths, ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage,
		},
		HasStrength: true, HasTriggerAction: true},
	{Key: models.SecurityScenarioPathRateLimit, Tab: models.SecurityScenarioTabTraffic, DefaultOn: false, HasCard: true,
		Produces: []string{SecurityScenarioProduceCC}, Settings: []string{ScenarioSettingEntries, ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage},
		SharesPolicyWith: models.SecurityScenarioCC},
	{Key: models.SecurityScenarioLoginProtect, Tab: models.SecurityScenarioTabTraffic, DefaultOn: false, HasCard: true,
		Produces: []string{SecurityScenarioProduceCC}, Settings: []string{ScenarioSettingLoginPaths, ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage},
		SharesPolicyWith: models.SecurityScenarioCC, HasStrength: true},
	{Key: models.SecurityScenarioWaitingRoom, Tab: models.SecurityScenarioTabTraffic, DefaultOn: false, HasCard: true,
		Produces:         []string{SecurityScenarioProduceCC},
		Settings:         []string{ScenarioSettingMaxActive, ScenarioSettingCapacity, ScenarioSettingTTLMinutes},
		SharesPolicyWith: models.SecurityScenarioCC, HasStrength: true},
	{Key: models.SecurityScenarioAutoban, Tab: models.SecurityScenarioTabTraffic, DefaultOn: false, HasCard: true, GlobalOnly: true,
		Produces: []string{SecurityScenarioProduceAutoban},
		Settings: []string{ScenarioSettingAutobanThreshold, ScenarioSettingAutobanDuration, ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingBlockStatusCode}, SupportsTCP: true,
		HasStrength: true},
	{Key: models.SecurityScenarioThreatIntel, Tab: models.SecurityScenarioTabAccess, DefaultOn: true, HasCard: true,
		Produces: []string{SecurityScenarioProduceAccessControl},
		Settings: []string{ScenarioSettingThreatListRefs, ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingBlockStatusCode}, SupportsTCP: true},
	{Key: models.SecurityScenarioGeo, Tab: models.SecurityScenarioTabAccess, DefaultOn: false, HasCard: true,
		Produces:    []string{SecurityScenarioProduceAccessControl},
		Settings:    []string{ScenarioSettingBlockResponseMode, ScenarioSettingRegions, ScenarioSettingGeoMode, ScenarioSettingCrawlerExempt, ScenarioSettingCrawlerEngines, ScenarioSettingBlockPage, ScenarioSettingBlockStatusCode},
		SupportsTCP: true},
	{Key: models.SecurityScenarioAdminProtect, Tab: models.SecurityScenarioTabAccess, DefaultOn: false, HasCard: true, GlobalOnly: true,
		Produces: []string{SecurityScenarioProducePanelGuard},
		Settings: []string{ScenarioSettingAllowedAddresses, ScenarioSettingMFAWriteGuard, ScenarioSettingMFALockout}},
	// 信任地址：固定名单（内置「信任名单地址列表」）强制引用、不可删除；用户只编辑
	// 它的条目，不在场景里选引用名单（存量 trust_list_refs 参数模板仍读取、不丢）。
	{Key: models.SecurityScenarioTrustSources, Tab: models.SecurityScenarioTabAccess, DefaultOn: true, HasCard: true,
		Produces: []string{SecurityScenarioProduceAccessControl}, Settings: []string{ScenarioSettingTrustEntries, ScenarioSettingTrustDetection}, SupportsTCP: true},
	{Key: models.SecurityScenarioTrustedProxy, Tab: models.SecurityScenarioTabAccess, DefaultOn: false, HasCard: true, GlobalOnly: true,
		Produces: []string{SecurityScenarioProduceTrustedProxy}, Settings: []string{ScenarioSettingTrustedProxyRanges, ScenarioSettingTrustedProxyStrict, ScenarioSettingTPHeaders},
		SupportsTCP: true},
	// virtualPatch：管理全部已安装的 Lazy 规则库（商业 WAF 规则集与虚拟补丁库）。
	// 没有设置弹框项：全部可配置项是规则选择（整库开关 + 单条排除），归场景
	// 规则弹框。需要专业版授权：默认不推荐开启（新实例的推荐组合里不含它），
	// 无授权时应用层拒绝新打开。
	{Key: models.SecurityScenarioVirtualPatch, Tab: models.SecurityScenarioTabProtect, DefaultOn: false, HasCard: true,
		Produces: []string{SecurityScenarioProduceRulePacks}, Settings: []string{ScenarioSettingBlockResponseMode, ScenarioSettingBlockPage, ScenarioSettingDetectionOnly, ScenarioSettingBlockStatusCode}},
	{Key: models.SecurityScenarioListLinkage, DefaultOn: true, HasCard: false,
		Produces: []string{SecurityScenarioProduceAccessControl}, SupportsTCP: true},
}

// SecurityScenarioCatalog 返回目录全量（副本；调用方可自由排序/改写）。
func SecurityScenarioCatalog() []SecurityScenarioCatalogEntry {
	out := make([]SecurityScenarioCatalogEntry, len(securityScenarioCatalog))
	copy(out, securityScenarioCatalog)
	return out
}

// SecurityScenarioCatalogByKey 按稳定键取目录条目；未登记键返回 false。
func SecurityScenarioCatalogByKey(key string) (SecurityScenarioCatalogEntry, bool) {
	for _, e := range securityScenarioCatalog {
		if e.Key == key {
			return e, true
		}
	}
	return SecurityScenarioCatalogEntry{}, false
}

// SecurityScenarioCatalogKeys 返回全部场景稳定键（目录序）。
func SecurityScenarioCatalogKeys() []string {
	out := make([]string, 0, len(securityScenarioCatalog))
	for _, e := range securityScenarioCatalog {
		out = append(out, e.Key)
	}
	return out
}

// scenarioGeoDefaultRegion / scenarioGeoDefaultCountries 地域拦截场景的默认
// 地区（与 db 默认策略种子同值；常量形态脱离调用上下文，展示词条归前端按
// 场景键渲染）。
const (
	scenarioGeoDefaultRegion    = "海外"
	scenarioGeoDefaultCountries = `["海外"]`
)

// hotlinkDefaultProtectedExtensions 防盗链默认保护扩展名：图片、字体、音视频、
// 文档、压缩包五类（模板据此构建扩展名正则；前端设置弹框同源展示）。
var hotlinkDefaultProtectedExtensions = []string{
	// 图片
	"jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "ico",
	// 字体
	"woff", "woff2", "ttf", "otf", "eot",
	// 音视频
	"mp4", "webm", "mov", "avi", "mkv", "flv", "wmv", "mp3", "wav", "ogg", "flac", "aac",
	// 文档
	"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv",
	// 压缩包
	"zip", "rar", "7z", "tar", "gz",
}

// SecurityScenarioDefaultParams 返回场景业务参数的默认值（JSON 形状与
// intent.Params[场景键] 及模板解析一致；前端设置弹框与模板同源）。
// 未登记参数的场景返回 ok=false。
func securityScenarioBaseDefaultParams(scenarioKey string) (json.RawMessage, bool) {
	marshal := func(v any) json.RawMessage {
		raw, err := json.Marshal(v)
		if err != nil {
			return json.RawMessage("{}")
		}
		return raw
	}
	switch scenarioKey {
	case models.SecurityScenarioWebAttack:
		return json.RawMessage("{}"), true
	case models.SecurityScenarioHotlink:
		return marshal(map[string]any{
			"protected_extensions": hotlinkDefaultProtectedExtensions,
			"allowed_origins":      []string{},
		}), true
	case models.SecurityScenarioCSRF:
		return marshal(map[string]any{
			"methods":         []string{"POST", "PUT", "PATCH", "DELETE"},
			"strictness":      "session_cookie",
			"allowed_origins": []string{},
			"exempt_paths":    []string{},
		}), true
	case models.SecurityScenarioPathRateLimit:
		return marshal(map[string]any{"entries": []any{}}), true
	case models.SecurityScenarioLoginProtect:
		return marshal(map[string]any{"login_paths": []string{"/login"}}), true
	case models.SecurityScenarioFalsePositive:
		return marshal(map[string]any{"categories": []string{"non_ascii_body", "sql_char_anomaly"}}), true
	case models.SecurityScenarioTrustedProxy:
		return marshal(map[string]any{"strict": false, "tp_headers": []string{}}), true
	case models.SecurityScenarioDataLeak:
		return marshal(map[string]any{"hide_server_tokens": false}), true
	case models.SecurityScenarioThreatIntel:
		return marshal(map[string]any{"block_response_mode": "auto", "block_page": models.BlockPageDefaultID}), true
	case models.SecurityScenarioSensitiveFiles:
		return marshal(map[string]any{"categories": []string{"version_control", "env", "htpasswd", "key_dirs", "editor", "dump", "exposed_entry"}}), true
	case models.SecurityScenarioErrorRateLimit:
		return marshal(map[string]any{
			"status_codes":              []int{401, 403, 404, 429},
			"window_sec":                60,
			"max_requests":              60,
			"status_rate_limit_enabled": false,
			"cc_session_anomaly":        true,
		}), true
	case models.SecurityScenarioWaitingRoom:
		// 名额/容量按规模档×强度在模板层计算；ttl_minutes=0 跟随规模档通行有效期基准。
		return marshal(map[string]any{"ttl_minutes": 0}), true
	case models.SecurityScenarioGeo:
		return marshal(map[string]any{
			"regions":         []string{scenarioGeoDefaultRegion},
			"mode":            "deny",
			"crawler_exempt":  false,
			"crawler_engines": []string{},
		}), true
	case models.SecurityScenarioCC:
		return marshal(map[string]any{
			"trigger_action": "challenge", "human_verify_type": "slider", "exempt_paths": []string{},
			"cc_session_anomaly": true,
		}), true
	case models.SecurityScenarioTrustSources:
		return marshal(map[string]any{"trust_list_refs": []int64{}}), true
	case models.SecurityScenarioResponseHeaders:
		// csp.mode 与标准档档位推荐（仅报告 report-only）一致；旧 csp 对象仅作兼容读取。
		return marshal(map[string]any{
			"csp": map[string]any{"mode": models.SecurityHeadersCSPReportOnly, "template": models.ResponseHeadersCSPTemplateCustom, "value": "", "config": "{}"},
		}), true
	case models.SecurityScenarioAdminProtect:
		return marshal(map[string]any{"allowed_addresses": []string{}}), true
	}
	return nil, false
}

// scenarioLevelParamKeysByScenario 各场景「档位参数」顶层键清单（弹框切档按此重置、
// 自定义判定按此比对；非档位业务参数不在此列）。
var scenarioLevelParamKeysByScenario = map[string][]string{
	models.SecurityScenarioWebAttack:       {"anomaly_threshold", "attack_types", "excluded_categories"},
	models.SecurityScenarioDataLeak:        {"anomaly_threshold", "hide_server_tokens"},
	models.SecurityScenarioResponseHeaders: {"hsts_enabled", "hsts_max_age", "csp_mode", "x_frame_options", "x_content_type_options", "hsts_include_subdomains", "referrer_policy"},
	models.SecurityScenarioCC:              {"cc_multiplier", "cc_window_sec", "cc_4xx_ratio", "cc_min_requests", "cc_ua_threshold", "cc_4xx_count", "cc_session_anomaly"},
	models.SecurityScenarioLoginProtect:    {"login_failures"},
	models.SecurityScenarioErrorRateLimit:  {"status_codes", "window_sec", "max_requests"},
	models.SecurityScenarioWaitingRoom:     {"max_active", "capacity"},
	models.SecurityScenarioAutoban:         {"autoban_threshold", "autoban_duration_minutes", "autoban_window_minutes", "autoban_escalation"},
}

func SecurityScenarioDefaultParams(scenarioKey string) (json.RawMessage, bool) {
	raw, ok := securityScenarioBaseDefaultParams(scenarioKey)
	if !ok {
		return raw, ok
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return raw, true
	}
	switch scenarioKey {
	case models.SecurityScenarioWebAttack, models.SecurityScenarioDataLeak, models.SecurityScenarioSensitiveFiles,
		models.SecurityScenarioHotlink, models.SecurityScenarioCSRF, models.SecurityScenarioGeo,
		models.SecurityScenarioThreatIntel, models.SecurityScenarioVirtualPatch, models.SecurityScenarioAutoban:
		if _, has := m["block_response_mode"]; !has {
			m["block_response_mode"] = "auto"
		}
		if _, has := m["block_status_code"]; !has {
			m["block_status_code"] = 0
		}
	case models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit:
		// 路径规则消费响应方式与拦截页，HTTP 拒绝码固定 429（不预填不生效的状态码键）。
		if _, has := m["block_response_mode"]; !has {
			m["block_response_mode"] = "auto"
		}
	case models.SecurityScenarioTrustSources:
		m["trust_detection"] = false
	}
	if scenarioKey == models.SecurityScenarioWebAttack {
		m["waf_check_response"] = false
	}
	if scenarioKey == models.SecurityScenarioVirtualPatch {
		m["detection_only"] = false
	}
	b, err := json.Marshal(m)
	if err != nil {
		return raw, true
	}
	return b, true
}

func init() {
	for i := range securityScenarioCatalog {
		if keys := scenarioLevelParamKeysByScenario[securityScenarioCatalog[i].Key]; len(keys) > 0 {
			securityScenarioCatalog[i].LevelParamKeys = append([]string(nil), keys...)
		}
	}
}
