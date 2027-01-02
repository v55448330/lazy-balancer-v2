package services

// 场景防护模板（计划第 1/8a 节）：把每个场景落地成 models.SecurityPolicy 的
// 字段值。纯函数：不读写数据库、不做接口；除读模块缓存与源码外无 I/O。
//
// 契约要点（供「应用与迁移」「接口」批次直接使用）：
//   - 全局策略模板不含 id、不含绑定；Name 取 internal/db/security_scenario_names.go
//     的中文常量；其余字段一律取读侧 COALESCE 归一后的生效值（模板行与
//     读回行逐字段一致，托管哈希因此稳定）。
//   - CC 家族共用一条策略：cc 出四条（按规模，personal/business/heavy/api）；
//     pathRateLimit / loginProtect / errorRateLimit / waitingRoom 只往这四条的
//     CCPathRules / QueueConfig 写规则贡献，不出独立策略——应用层以 cc 模板
//     为基线、把启用家族场景的规则贡献合并到同四行（基础字段逐字段一致，
//     合并即拼接 CCPathRules 并按 QueueConfig 覆盖）。
//   - 路径规则/等待室的值域以写侧唯一口径为准（internal/handlers/security.go
//     validateAndNormalizeCCPathRules / validateAndNormalizeQueueConfig，只读）：
//     条数 ≤50、id ^[a-z0-9_-]{1,32}$ 唯一、前缀 1–8 条且以 / 开头、方法枚举
//     （CustomRuleConditionOptions 单源）、窗口 [1,86400]、次数 [1,100000]、
//     状态码 [400,499]、动作 challenge/queue/reject、max_active/capacity
//     [0,1000000] 且启用时 ttl_minutes [1,1440]。规则 id 以场景键小写为前缀，
//     避免多场景贡献合并后互相撞 id。
//   - adminProtect 的「管理后台允许地址」名单由后续批次创建（稳定名单名
//     db.SecurityScenarioPolicyNameAdminProtect 对应的托管名单）；模板只产出
//     内联地址条件，应用层创建名单后把名单 id 追加进 client_ip 条件的
//     IPListIDs（与内联地址取并集，语义不变）。

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"lazy-balancer-v2/geoipnames"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// SecurityScenarioSiteFacts 站点规则模板的站点事实（应用层从站点行提取）。
type SecurityScenarioSiteFacts struct {
	SiteID     int      // 站点 id
	Domain     string   // 主域名
	AltDomains []string // 其它域名
}

// scenarioPathRule cc_path_rules 数组元素：与写侧 ccPathRulePayload（handlers，
// 值域唯一口径）同形状；面板侧只校验值域，形状消费在引擎。
type scenarioPathRule struct {
	ID                string   `json:"id"`
	PathPrefixes      []string `json:"path_prefixes"`
	Methods           []string `json:"methods"`
	WindowSec         int      `json:"window_sec"`
	MaxRequests       int      `json:"max_requests"`
	StatusCodes       []int    `json:"status_codes"`
	Action            string   `json:"action"`
	BlockPageHTML     string   `json:"block_page_html,omitempty"`
	BlockResponseMode string   `json:"block_response_mode,omitempty"`
	Hosts             []string `json:"hosts,omitempty"`
}

// scenarioQueueConfig queue_config 对象（与写侧 ccQueueConfigPayload 同形状）。
type scenarioQueueConfig struct {
	MaxActive  int      `json:"max_active"`
	Capacity   int      `json:"capacity"`
	TTLMinutes int      `json:"ttl_minutes"`
	Hosts      []string `json:"hosts,omitempty"`
}

var scenarioValidActions = map[string]bool{"challenge": true, "queue": true, "reject": true}

// scenarioStage3Modes stage3 策略的处置模式枚举（写侧 validateSecurityPolicyEnums）。
var scenarioStage3Modes = map[string]bool{"off": true, "blocking": true, "detection": true, "custom_only": true}

// scenarioModeDetection 观察模式（意图级）的取值：引擎按
// ctl:ruleEngine=DetectionOnly 全量只记录（security.go Mode=="detection" 分支）。
const scenarioModeDetection = "detection"

// scenarioObservationMode 意图是否观察模式（只记录不拦截）。
func scenarioObservationMode(intent models.SecurityScenarioIntent) bool {
	return intent.Mode == scenarioModeDetection
}

// scenarioEffectiveModeFor 场景的生效处置模式：每场景覆盖优先，缺键继承全局。
func scenarioEffectiveModeFor(intent models.SecurityScenarioIntent, key string) string {
	if v, ok := intent.ModeOverrides[key]; ok && (v == models.SecurityScenarioModeBlocking || v == scenarioModeDetection) {
		return v
	}
	return intent.Mode
}

// scenarioObservationModeFor 场景生效档是否观察（只记录不拦截）。
func scenarioObservationModeFor(intent models.SecurityScenarioIntent, key string) bool {
	return scenarioEffectiveModeFor(intent, key) == scenarioModeDetection
}

// scenarioBlockPageParam 解析场景参数的拦截页引用（int >0；缺键/0=继承场景默认页）。
func scenarioBlockPageParam(intent models.SecurityScenarioIntent, key string) (int, bool, error) {
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return 0, false, nil
	}
	var params struct {
		BlockPage int `json:"block_page"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return 0, false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	if params.BlockPage < 0 {
		return 0, false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	if params.BlockPage == 0 {
		return 0, false, nil
	}
	return params.BlockPage, true, nil
}

// scenarioBlockPageExists 校验拦截页在 security_block_pages 中存在（模板/计划共用）。
func scenarioBlockPageExists(page int) error {
	if db.DB == nil {
		return nil
	}
	var known int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_block_pages WHERE id=?`, page).Scan(&known); err != nil {
		return err
	}
	if known == 0 {
		return &ValidationError{Key: "security.scenarioBlockPageInvalid", Args: []any{page}}
	}
	return nil
}

// scenarioBlockPageHTMLByID 读拦截页 HTML 内容（与渲染预载 blockPageByID 同源列）。
func scenarioBlockPageHTMLByID(id int) (string, bool, error) {
	if db.DB == nil {
		return "", false, nil
	}
	var content string
	err := db.DB.QueryRow(`SELECT COALESCE(content,'') FROM security_block_pages WHERE id=?`, id).Scan(&content)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return content, true, nil
}

// scenarioBlockPageHTMLFor 路径规则 reject 使用的拦截页 HTML：显式 params.block_page（>0，
// 须存在于库中，不存在报 scenarioBlockPageInvalid）优先，缺省/0 取内置默认页；若页面含
// {{human_ 人机挑战占位符或内容为空，回退默认普通拦截页（路径规则 reject 不渲染挑战组件）。
func scenarioBlockPageHTMLFor(intent models.SecurityScenarioIntent, key string) (string, error) {
	page, set, err := scenarioBlockPageParam(intent, key)
	if err != nil {
		return "", err
	}
	if db.DB == nil {
		return "", nil
	}
	target := models.BlockPageDefaultID
	if set {
		target = page
	}
	html, found, err := scenarioBlockPageHTMLByID(target)
	if err != nil {
		return "", err
	}
	if set && !found {
		return "", &ValidationError{Key: "security.scenarioBlockPageInvalid", Args: []any{target}}
	}
	if !found || strings.TrimSpace(html) == "" || strings.Contains(html, "{{human_") {
		defHTML, defFound, err := scenarioBlockPageHTMLByID(models.BlockPageDefaultID)
		if err != nil {
			return "", err
		}
		if defFound {
			return defHTML, nil
		}
		return "", nil
	}
	return html, nil
}

// scenarioPathRuleBlockFields 计算路径规则的拦截页 HTML 与响应形态（按场景自身参数）。
func scenarioPathRuleBlockFields(intent models.SecurityScenarioIntent, key string) (string, string, error) {
	html, err := scenarioBlockPageHTMLFor(intent, key)
	if err != nil {
		return "", "", err
	}
	mode, err := scenarioBlockResponseModeFor(intent, key)
	if err != nil {
		return "", "", err
	}
	return html, mode, nil
}

// scenarioAllCRSGroupExclusions 全部 CRS 规则组的排除条目（请求方向 15 组 +
// 响应方向 8 组，组序确定）：观察模式下自定义规则策略改走 detection——CRS
// 若照常加载会与 webAttack 重复出事件，按组全部排除后仅剩自定义规则的检测
// 计分（security.go customActive 分支）。
func scenarioAllCRSGroupExclusions() []CRSExcludedEntry {
	responseGroups := []string{"50", "51", "52", "53", "54", "55", "56", "80"}
	out := make([]CRSExcludedEntry, 0, len(scenarioRequestGroupsAllCodes)+len(responseGroups))
	for _, group := range scenarioRequestGroupsAllCodes {
		out = append(out, CRSExcludedEntry{Target: group, Scope: "all", ListRefs: []int64{}})
	}
	for _, group := range responseGroups {
		out = append(out, CRSExcludedEntry{Target: group, Scope: "all", ListRefs: []int64{}})
	}
	return out
}

// scenarioCustomRuleAction 自定义规则的动作：观察模式下用 log（引擎对
// action=block 直接发射 deny，先于 id:6 的 DetectionOnly SecAction 生效，
// security.go:1728/:618——动作层必须自己切 log 才真正只记录）；拦截模式 block。
// key=策略所属场景（每场景档位覆盖）。
func scenarioCustomRuleAction(intent models.SecurityScenarioIntent, key string) string {
	if scenarioObservationModeFor(intent, key) {
		return "log"
	}
	return "block"
}

// scenarioApplyObservationCustomPolicy 自定义规则策略的观察形态：Mode 改
// detection（只记录）并把 CRS 全组排除（只留自定义规则检测，不与 webAttack
// 重复）。拦截模式回到 custom_only。key=策略所属场景（每场景档位覆盖）。
func scenarioApplyObservationCustomPolicy(p *models.SecurityPolicy, intent models.SecurityScenarioIntent, key string) {
	if !scenarioObservationModeFor(intent, key) {
		return
	}
	p.Mode = scenarioModeDetection
	if raw, err := json.Marshal(scenarioAllCRSGroupExclusions()); err == nil {
		p.CRSExcludedRules = raw
	}
}

// SecurityScenarioPolicyTemplates 场景的全局策略模板（不含 id、不含绑定）。
// 未知场景键返回错误；allowed_addresses 为空的 adminProtect 返回零策略
// （场景视为未启用，非错误）；autoban / falsePositive 不产独立策略（空切片）。
func SecurityScenarioPolicyTemplates(scenarioKey string, intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	intent = intent.Normalized()
	// 模板层一律消费「补齐目录缺省」的启用集合（缺键 → DefaultOn）：
	// 误报优化等无独立行、写进别处的场景靠它拿到缺省开（主审夹具实录：
	// 直接读原始 Enabled 会把缺键当 false）。
	intent.Enabled = scenarioEnabledWithDefaults(intent.Enabled)
	if !scenarioStage3Modes[intent.Mode] {
		return nil, &ValidationError{Key: "security.scenarioModeInvalid", Args: []any{intent.Mode}}
	}
	if _, err := SecurityScenarioResolveStrength(intent); err != nil {
		return nil, err
	}
	scenarioStrength, err := SecurityScenarioStrengthFor(intent, scenarioKey)
	if err != nil {
		return nil, err
	}
	var out []models.SecurityPolicy
	switch scenarioKey {
	case models.SecurityScenarioWebAttack:
		out, err = scenarioWebAttackTemplate(intent, scenarioStrength)
	case models.SecurityScenarioDataLeak:
		out, err = scenarioDataLeakTemplates(intent, scenarioStrength)
	case models.SecurityScenarioSensitiveFiles:
		out, err = scenarioSensitiveFilesTemplate(intent)
	case models.SecurityScenarioHotlink:
		out, err = scenarioHotlinkTemplate(intent)
	case models.SecurityScenarioCSRF:
		out, err = scenarioCSRFProtectionTemplate(intent)
	case models.SecurityScenarioTrustSources:
		out, err = scenarioTrustSourcesTemplate(intent)
	case models.SecurityScenarioCC, models.SecurityScenarioPathRateLimit,
		models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit,
		models.SecurityScenarioWaitingRoom:
		out, err = scenarioCCFamilyTemplates(scenarioKey, intent, scenarioStrength)
	case models.SecurityScenarioThreatIntel:
		var policy models.SecurityPolicy
		policy, err = scenarioThreatIntelTemplate(intent)
		out = []models.SecurityPolicy{policy}
	case models.SecurityScenarioGeo:
		out, err = scenarioGeoTemplate(intent)
	case models.SecurityScenarioAdminProtect:
		out, err = scenarioAdminProtectTemplates(intent)
	case models.SecurityScenarioListLinkage:
		out = scenarioListLinkageTemplates(
			scenarioObservationModeFor(intent, models.SecurityScenarioThreatIntel),
			scenarioObservationModeFor(intent, models.SecurityScenarioAutoban))
	case models.SecurityScenarioAutoban:
		var p models.SecurityPolicy
		p, err = scenarioAutobanPolicyTemplate(intent)
		out = []models.SecurityPolicy{p}
	case models.SecurityScenarioFalsePositive:
		out = []models.SecurityPolicy{}
	case models.SecurityScenarioVirtualPatch:
		out, err = scenarioVirtualPackTemplate(intent, entitlement.RulePackCatalog())
	case models.SecurityScenarioResponseHeaders:
		out, err = scenarioResponseHeadersTemplate(intent)
	default:
		return nil, &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{scenarioKey}}
	}
	if err != nil {
		return nil, err
	}
	if scenarioKey != models.SecurityScenarioAutoban && scenarioKey != models.SecurityScenarioFalsePositive {
		respMode, errRM := scenarioBlockResponseModeFor(intent, scenarioKey)
		if errRM != nil {
			return nil, errRM
		}
		for i := range out {
			// 非 stage2 策略行统一消费 block_response_mode；stage2 人机组件响应由组件决定（与策略页一致）。
			if out[i].PolicyType != "stage2" {
				out[i].BlockResponseMode = respMode
			}
		}
	}
	return out, nil
}

// SecurityScenarioPolicyTemplatesForPacks 与 SecurityScenarioPolicyTemplates 同，
// 另接受「节点已安装的规则库清单」：只有虚拟补丁场景消费它（按已安装的库写选择）。
// 应用层与测试用它把库清单显式传进来，模板层自己不读全局。
func SecurityScenarioPolicyTemplatesForPacks(scenarioKey string, intent models.SecurityScenarioIntent, packs []entitlement.RulePackInfo) ([]models.SecurityPolicy, error) {
	if scenarioKey != models.SecurityScenarioVirtualPatch {
		return SecurityScenarioPolicyTemplates(scenarioKey, intent)
	}
	resolved := intent.Normalized()
	resolved.Enabled = scenarioEnabledWithDefaults(resolved.Enabled)
	if !scenarioStage3Modes[resolved.Mode] {
		return nil, &ValidationError{Key: "security.scenarioModeInvalid", Args: []any{resolved.Mode}}
	}
	return scenarioVirtualPackTemplate(resolved, packs)
}

// scenarioVirtualPackParams 虚拟补丁场景的参数：只记关掉的（空 = 全选）。
// disabled_packs = 整库关闭的库标识；excluded_rules = 按库的单条排除规则 ID。
type scenarioVirtualPackParams struct {
	DisabledPacks []string            `json:"disabled_packs"`
	ExcludedRules map[string][]string `json:"excluded_rules"`
	DetectionOnly bool                `json:"detection_only"`
}

// scenarioVirtualPackTemplate 虚拟补丁：一条 custom_only 策略，带「每个已安装库一条
// 规则选择」。默认库内全部规则选中（选择留空）；整库关闭 = 不写该库；单条关闭 =
// 进该库的排除清单。未安装任何库时产零策略（社区版不动作、不报错）。
// 关闭清单里引用已卸载的库可忽略（意图仍合法）；排除的规则 ID 不在该库里报参数无效。
func scenarioVirtualPackTemplate(intent models.SecurityScenarioIntent, packs []entitlement.RulePackInfo) ([]models.SecurityPolicy, error) {
	var params scenarioVirtualPackParams
	if raw, ok := intent.Params[models.SecurityScenarioVirtualPatch]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{err.Error()}}
		}
	}
	disabled := make(map[string]bool, len(params.DisabledPacks))
	for _, id := range params.DisabledPacks {
		disabled[id] = true
	}
	selections := make([]entitlement.RulePackSelection, 0, len(packs))
	for _, pack := range packs {
		if disabled[pack.PackID] {
			continue
		}
		sel := entitlement.RulePackSelection{PackID: pack.PackID, DetectionOnly: params.DetectionOnly}
		known := make(map[string]bool, len(pack.Rules))
		for _, rule := range pack.Rules {
			known[rule.RuleID] = true
		}
		for _, id := range params.ExcludedRules[pack.PackID] {
			if !known[id] {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{pack.PackID + ":" + id}}
			}
			sel.ExcludedRules = append(sel.ExcludedRules, entitlement.RuleExclusion{RuleID: id})
		}
		selections = append(selections, sel)
	}
	if len(selections) == 0 {
		return []models.SecurityPolicy{}, nil
	}
	refs, err := json.Marshal(selections)
	if err != nil {
		return nil, err
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameVirtualPatch, models.PolicyTypeStage3)
	p.Mode = "custom_only"
	p.RulePackRefs = string(refs)
	p.BlockPageID = models.BlockPageDefaultID
	respModeVP, errRMVP := scenarioBlockResponseModeFor(intent, models.SecurityScenarioVirtualPatch)
	if errRMVP != nil {
		return nil, errRMVP
	}
	p.BlockResponseMode = respModeVP
	bscVP, errBscVP := scenarioBlockStatusCodeParam(intent, models.SecurityScenarioVirtualPatch)
	if errBscVP != nil {
		return nil, errBscVP
	}
	p.BlockStatusCode = bscVP
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioVirtualPatch); err != nil {
		return nil, err
	} else if set {
		p.BlockPageID = page
	}
	return []models.SecurityPolicy{p}, nil
}

// scenarioBasePolicy 场景托管策略的基线：全字段取读侧 COALESCE 生效值
// （模板行 == 读回行，托管哈希稳定）。
func scenarioBasePolicy(name, policyType string) models.SecurityPolicy {
	return models.SecurityPolicy{
		Name:                 name,
		Mode:                 "off",
		AnomalyThreshold:     5,
		IPACLList:            "[]",
		IPWhitelist:          json.RawMessage("[]"),
		IPWhitelistEnabled:   true,
		IPBlacklist:          json.RawMessage("[]"),
		CRSRuleGroups:        json.RawMessage("[]"),
		CRSExcludedRules:     json.RawMessage("[]"),
		CustomRules:          json.RawMessage("[]"),
		BlockResponseMode:    "auto",
		Enabled:              true,
		GeoIPCountries:       json.RawMessage("[]"),
		GeoIPMode:            "off",
		GeoIPCrawlerEngines:  json.RawMessage("[]"),
		IPACLListRefs:        "[]",
		IPWhitelistRefs:      "[]",
		PolicyType:           policyType,
		HumanVerifyMode:      "off",
		HumanVerifyType:      db.DefaultHumanVerifyType,
		HumanVerifyTTL:       db.DefaultHumanVerifyTTL,
		HumanExemptPaths:     json.RawMessage("[]"),
		CCDetectEnabled:      false,
		CCRPSLimit:           db.DefaultCCRPSLimit,
		CCRPSWindow:          db.DefaultCCRPSWindow,
		CC4xxRatio:           db.DefaultCC4xxRatio,
		CCMinRequests:        db.DefaultCCMinRequests,
		CC4xxCount:           db.DefaultCC4xxCount,
		CCSessionUAThreshold: db.DefaultCCSessionUAThreshold,
		CCTriggerAction:      "challenge",
		CCPathRules:          json.RawMessage("[]"),
		QueueConfig:          json.RawMessage("{}"),
		CRSDirection:         models.CRSDirectionBoth,
		// 规则库选择缺省为空数组：与写入侧的缺省值一致（模板行 == 读回行，托管哈希稳定）。
		RulePackRefs: "[]",
		// 响应安全头列取读侧 COALESCE 默认（未配置=off/custom/{}），模板行与
		// 读回行逐字段一致（托管哈希稳定）。
		ResponseHeadersXContentTypeOptions: "off",
		ResponseHeadersReferrerPolicy:      "off",
		ResponseHeadersXFrameOptions:       "off",
		ResponseHeadersCSPMode:             "off",
		ResponseHeadersCSPTemplate:         "custom",
		ResponseHeadersCSPConfig:           "{}",
	}
}

// scenarioEnabledWithDefaults 意图启用映射补目录缺省：缺键取目录条目的
// DefaultOn，显式 true/false 原样保留。模板层与视图/应用的「解析后启用集合」
// 同一口径，禁止直接读原始 Enabled 映射。
func scenarioEnabledWithDefaults(enabled map[string]bool) map[string]bool {
	out := make(map[string]bool, len(securityScenarioCatalog))
	for _, entry := range securityScenarioCatalog {
		if v, ok := enabled[entry.Key]; ok {
			out[entry.Key] = v
		} else {
			out[entry.Key] = entry.DefaultOn
		}
	}
	return out
}

// scenarioRequestGroupCategory 组号 → CRS 分类稳定码（CategorizeCRSFile 单源）：
// 合成文件名走同一归类器，禁止另抄一份组号→码映射。
func scenarioRequestGroupCategory(group string) string {
	return CategorizeCRSFile("REQUEST-9" + group + "-INDEX.conf")
}

// scenarioRequestGroupSet 请求方向组号集合（合并排除时的成员判定）。
var scenarioRequestGroupSet = func() map[string]bool {
	out := make(map[string]bool, len(scenarioRequestGroupsAllCodes))
	for _, group := range scenarioRequestGroupsAllCodes {
		out[group] = true
	}
	return out
}()

// scenarioAttackTypeGroups 分类稳定码 → 组号（请求方向 15 组，包级初始化一次）。
var scenarioAttackTypeGroups = func() map[string]string {
	out := make(map[string]string, len(scenarioRequestGroupsAllCodes))
	for _, group := range scenarioRequestGroupsAllCodes {
		out[scenarioRequestGroupCategory(group)] = group
	}
	return out
}()

// scenarioDisabledAttackTypeGroups 解析 webAttack 的 attack_types 设置项
// （intent.params.webAttack.attack_types：启用的攻击类型稳定码数组，稳定码=
// CategorizeCRSFile；缺省或空=全部启用）。返回被关闭攻击类型的组号集合
// ——按组规则排除表达（crs_rule_groups 恒留空=方向全集，规则库升级新增组
// 自动覆盖，计划 1a）。
func scenarioDisabledAttackTypeGroups(intent models.SecurityScenarioIntent) (map[string]bool, error) {
	const key = models.SecurityScenarioWebAttack
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return nil, nil
	}
	var params struct {
		AttackTypes []string `json:"attack_types"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	if len(params.AttackTypes) == 0 {
		return nil, nil
	}
	enabled := make(map[string]bool, len(params.AttackTypes))
	for _, code := range params.AttackTypes {
		if _, known := scenarioAttackTypeGroups[code]; !known {
			return nil, &ValidationError{Key: "security.scenarioAttackTypeInvalid", Args: []any{code}}
		}
		enabled[code] = true
	}
	disabled := make(map[string]bool)
	for _, group := range scenarioRequestGroupsAllCodes {
		if !enabled[scenarioRequestGroupCategory(group)] {
			disabled[group] = true
		}
	}
	return disabled, nil
}

// scenarioExcludedRuleIDs 解析 webAttack 的 excluded_rule_ids 设置项
// （intent.params.webAttack.excluded_rule_ids：被单条排除的规则 ID 字符串数组；
// 缺省 = 无排除）。口径与策略写侧的排除校验一致：移除基础设施规则的 ID
// （CRSExclusionTargetRemovesInfra，901 初始化）拒收；规则索引可用时校验 ID 存在。
// 输出保持输入顺序并去重（排除清单参与托管哈希，顺序必须稳定）。
func scenarioExcludedRuleIDs(intent models.SecurityScenarioIntent) ([]string, error) {
	raw, ok := intent.Params[models.SecurityScenarioWebAttack]
	if !ok || len(raw) == 0 {
		return nil, nil
	}
	var params struct {
		ExcludedRuleIDs []string `json:"excluded_rule_ids"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioWebAttack}}
	}
	if len(params.ExcludedRuleIDs) == 0 {
		return nil, nil
	}
	index := GetCRSRuleIndex()
	seen := make(map[string]bool, len(params.ExcludedRuleIDs))
	out := make([]string, 0, len(params.ExcludedRuleIDs))
	for _, id := range params.ExcludedRuleIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if CRSExclusionTargetRemovesInfra(id) || (index != nil && !index.Has(id)) {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioWebAttack}}
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// scenarioRuleIDExclusions 单条排除的规则 ID → 全量作用域排除条目（保持传入顺序）。
func scenarioRuleIDExclusions(ids []string) []CRSExcludedEntry {
	out := make([]CRSExcludedEntry, 0, len(ids))
	for _, id := range ids {
		out = append(out, CRSExcludedEntry{Target: id, Scope: "all", ListRefs: []int64{}})
	}
	return out
}

// attackGroupExclusions 被关闭攻击类型的组号集合 → 全量作用域排除条目
// （按请求方向组序输出，顺序确定）。
func attackGroupExclusions(groups map[string]bool) []CRSExcludedEntry {
	if len(groups) == 0 {
		return nil
	}
	out := make([]CRSExcludedEntry, 0, len(groups))
	for _, group := range scenarioRequestGroupsAllCodes {
		if groups[group] {
			out = append(out, CRSExcludedEntry{Target: group, Scope: "all", ListRefs: []int64{}})
		}
	}
	return out
}

// scenarioCCLevelCountAndSession 强度档的 4xx 次数基准与多 UA 检测默认开关：
// 越严格的档位给越紧的 4xx 次数基准；宽松档默认关多 UA 降低误伤，其余档默认开启。
func scenarioCCLevelCountAndSession(level string) (int, bool) {
	switch level {
	case models.SecurityScenarioStrengthRelaxed:
		return 60, false
	case models.SecurityScenarioStrengthLenient:
		return 45, true
	case models.SecurityScenarioStrengthStrict:
		return 20, true
	case models.SecurityScenarioStrengthTightest:
		return 10, true
	default:
		return 30, true
	}
}

// mergeScenarioGroupExclusions 合并多路组排除：组号条目去重后按请求方向组序
// 规范输出，非组号条目（规则 ID 作用域条目等）保留原相对顺序排在组条目之后
// ——排除清单参与托管哈希，顺序必须稳定。
func mergeScenarioGroupExclusions(lists ...[]CRSExcludedEntry) []CRSExcludedEntry {
	groups := map[string]bool{}
	seenOther := map[string]bool{}
	var others []CRSExcludedEntry
	for _, list := range lists {
		for _, e := range list {
			if scenarioRequestGroupSet[e.Target] {
				groups[e.Target] = true
				continue
			}
			key := e.Target + "\x00" + e.Scope + "\x00" + e.Path
			if seenOther[key] {
				continue
			}
			seenOther[key] = true
			others = append(others, e)
		}
	}
	out := make([]CRSExcludedEntry, 0, len(groups)+len(others))
	for _, group := range scenarioRequestGroupsAllCodes {
		if groups[group] {
			out = append(out, CRSExcludedEntry{Target: group, Scope: "all", ListRefs: []int64{}})
		}
	}
	out = append(out, others...)
	if len(out) == 0 {
		return nil
	}
	return out
}

// scenarioWebAttackTemplate WAF 请求方向全集策略：规则组留空，强度分组与
// attack_types 关闭的攻击类型都用规则排除表达（取并集），误报优化的规则
// 排除按开关并入。
func scenarioWebAttackTemplate(intent models.SecurityScenarioIntent, strength SecurityScenarioStrength) ([]models.SecurityPolicy, error) {
	lvWeb, errLvWeb := scenarioLevelParamsEffective(intent, models.SecurityScenarioWebAttack)
	if errLvWeb != nil {
		return nil, errLvWeb
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameWebAttack, models.PolicyTypeStage3)
	p.Mode = scenarioEffectiveModeFor(intent, models.SecurityScenarioWebAttack)
	p.AnomalyThreshold = lvWeb["anomaly_threshold"].(int)
	p.BlockPageID = models.BlockPageDefaultID
	chkResp, errCR := scenarioBoolParamDefault(intent, models.SecurityScenarioWebAttack, "waf_check_response", false)
	if errCR != nil {
		return nil, errCR
	}
	p.WAFCheckResponse = chkResp
	// 响应检查开关与 CRS 方向同生共死：开启时必须 both（加载响应方向规则），
	// 关闭时 request（与策略 API 的「request 与响应检查互斥」不变量一致）。
	if chkResp {
		p.CRSDirection = models.CRSDirectionBoth
	} else {
		p.CRSDirection = models.CRSDirectionRequest
	}
	bsc, errBSC := scenarioBlockStatusCodeParam(intent, models.SecurityScenarioWebAttack)
	if errBSC != nil {
		return nil, errBSC
	}
	p.BlockStatusCode = bsc
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioWebAttack); err != nil {
		return nil, err
	} else if set {
		p.BlockPageID = page
	}
	if intent.Enabled[models.SecurityScenarioFalsePositive] {
		if err := scenarioFalsePositiveValidate(intent); err != nil {
			return nil, err
		}
	}
	attackExcluded, err := scenarioDisabledAttackTypeGroups(intent)
	if err != nil {
		return nil, err
	}
	excludedRuleIDs, err := scenarioExcludedRuleIDs(intent)
	if err != nil {
		return nil, err
	}
	// 误报优化（falsePositive）不在此写全局 scope=all 排除；由场景 Apply 按「对该子场景
	// 有效开启的站点域名集合」以 scope=host 作用域写入本行 crs_excluded_rules（见 planScenarioApply）。
	exclusions := mergeScenarioGroupExclusions(
		scenarioLevelRequestGroupExclusions(intent, strength),
		attackGroupExclusions(attackExcluded),
		scenarioRuleIDExclusions(excludedRuleIDs),
		scenarioExtraCategoryExclusions(intent),
	)
	if len(exclusions) > 0 {
		raw, err := json.Marshal(exclusions)
		if err != nil {
			return nil, err
		}
		p.CRSExcludedRules = raw
	}
	return []models.SecurityPolicy{p}, nil
}

// scenarioAutobanPolicyTemplate 自动封禁的标准黑名单策略行模板（stage1 deny 引用自动封禁名单）。
// 策略行与绑定由场景应用维护；网段条目由后台封禁任务写入自动封禁名单，Caddy 经阶段 1 名单引用拦截。
func scenarioAutobanPolicyTemplate(intent models.SecurityScenarioIntent) (models.SecurityPolicy, error) {
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameAutoban, models.PolicyTypeStage1)
	p.Mode = scenarioEffectiveModeFor(intent, models.SecurityScenarioAutoban)
	if p.Mode == "off" || p.Mode == "custom_only" {
		p.Mode = "blocking"
	}
	// 观察档只停新增封禁（autoban_dry_run=1），同时关闭托管名单拦截 ACL——
	// 名单条目保留供切回拦截档恢复，但既有封禁 IP 不在观察期被阶段 1 预检硬拦。
	p.IPACLEnabled = !scenarioObservationModeFor(intent, models.SecurityScenarioAutoban)
	p.IPACLMode = "deny"
	p.IPACLList = "[]"
	p.IPACLListRefs = "[]"
	if rm, err := scenarioBlockResponseModeFor(intent, models.SecurityScenarioAutoban); err == nil {
		if rm != "auto" {
			p.BlockResponseMode = rm
		}
	} else {
		return p, err
	}
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioAutoban); err != nil {
		return p, err
	} else if set {
		p.BlockPageID = page
	}
	if bsc, setBsc, err := scenarioBlockStatusCodeOptional(intent, models.SecurityScenarioAutoban); err != nil {
		return p, err
	} else if setBsc {
		p.BlockStatusCode = bsc
	}
	return p, nil
}

// scenarioDataLeakTemplates 信息防泄漏一条：WAF 响应方向全集（响应安全头已是独立场景）。
func scenarioDataLeakTemplates(intent models.SecurityScenarioIntent, strength SecurityScenarioStrength) ([]models.SecurityPolicy, error) {
	waf := scenarioBasePolicy(db.SecurityScenarioPolicyNameDataLeakWAFResponse, models.PolicyTypeStage3)
	lvDL, errLvDL := scenarioLevelParamsEffective(intent, models.SecurityScenarioDataLeak)
	if errLvDL != nil {
		return nil, errLvDL
	}
	waf.Mode = scenarioEffectiveModeFor(intent, models.SecurityScenarioDataLeak)
	waf.AnomalyThreshold = lvDL["anomaly_threshold"].(int)
	waf.CRSDirection = models.CRSDirectionResponse
	waf.WAFCheckResponse = true
	waf.BlockPageID = models.BlockPageDefaultID
	bscDL, errBscDL := scenarioBlockStatusCodeParam(intent, models.SecurityScenarioDataLeak)
	if errBscDL != nil {
		return nil, errBscDL
	}
	waf.BlockStatusCode = bscDL
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioDataLeak); err != nil {
		return nil, err
	} else if set {
		waf.BlockPageID = page
	}
	hideST := false
	if v, ok := lvDL["hide_server_tokens"].(bool); ok {
		hideST = v
	}
	waf.PolicyAuxConfig = json.RawMessage(marshalPolicyAuxConfig(policyAuxConfig{HideServerTokens: hideST}))
	return []models.SecurityPolicy{waf}, nil
}

// scenarioResponseHeadersParams 响应安全头场景的参数形状：三项标准头各取一个值；HSTS 与 CSP
// 是对象，字段与策略模型一一对应（CSP 的值由前端按模板展开后传入，后端不展开模板）。
type scenarioResponseHeadersParams struct {
	XContentTypeOptions string `json:"x_content_type_options"`
	ReferrerPolicy      string `json:"referrer_policy"`
	XFrameOptions       string `json:"x_frame_options"`
	HSTS                *struct {
		Enabled           bool `json:"enabled"`
		MaxAge            int  `json:"max_age"`
		IncludeSubdomains bool `json:"include_subdomains"`
	} `json:"hsts"`
	CSP *struct {
		Mode     string `json:"mode"`
		Template string `json:"template"`
		Value    string `json:"value"`
		Config   string `json:"config"`
	} `json:"csp"`
	SiteType string `json:"site_type"`
}

// scenarioResponseHeadersSiteTypes 站点类型 → 内容安全策略模板键与该模板的默认策略串。
// 策略串与前端向导对同一模板默认配置的展开结果逐字相同（general/static/api 三套；
// custom 不在此表——用户进高级改细项后由前端向导生成并写入 csp.value）。
var scenarioResponseHeadersSiteTypes = map[string]struct {
	Template string
	Value    string
}{
	"general": {models.ResponseHeadersCSPTemplateGeneral, "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self'; connect-src 'self' wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"},
	"static":  {models.ResponseHeadersCSPTemplateStatic, "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"},
	"api":     {models.ResponseHeadersCSPTemplateAPI, "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"},
}

// scenarioResponseHeadersProfile 强度档 → HSTS 与 CSP 模式的推荐值：宽松(relaxed) =
// HSTS 关 + CSP 关；偏宽(lenient) = HSTS 7 天 + CSP 关；标准(standard) = HSTS 180 天 +
// CSP 仅报告；偏严(strict) = HSTS 1 年 + CSP 仅报告；最严(tightest) = HSTS 2 年 + CSP
// 强制。非 TLS 站点在 HSTS 开时不绑定（满足 HSTS/TLS 绑定不变量），HSTS 关时可绑定且渲染层只下发非 HSTS 头。
func scenarioResponseHeadersProfile(level string) (hstsEnabled bool, hstsMaxAge int, cspMode string) {
	switch level {
	case models.SecurityScenarioStrengthLenient:
		return true, 604800, models.SecurityHeadersOff
	case models.SecurityScenarioStrengthStandard:
		return true, 15552000, models.SecurityHeadersCSPReportOnly
	case models.SecurityScenarioStrengthStrict:
		return true, 31536000, models.SecurityHeadersCSPReportOnly
	case models.SecurityScenarioStrengthTightest:
		return true, 63072000, models.SecurityHeadersCSPEnforce
	}
	// relaxed：HSTS 关（参数保留推荐有效期 7 天供开关打开参考），CSP 关。
	return false, 604800, models.SecurityHeadersOff
}

// SecurityScenarioHeadersEffective 响应安全头在「站点类型 × 强度档」下的推荐值
// （视图「生效参数」行与模板同源产出；前端只显示不重算）。显式参数优先于推荐值，
// 所以这里给的是「无显式参数时」的值。
// ScenarioResponseHeadersEffective 响应安全头在「站点类型 × 强度档 + 显式参数覆盖」
// 下的最终生效值（模板与视图同源，共用 resolveScenarioHeadersLevel）。
type SecurityScenarioHeadersEffective struct {
	HSTSEnabled    bool
	HSTSMaxAge     int
	CSPMode        string
	CSPTemplate    string
	CSPValue       string
	FrameAncestors string
}

// scenarioHeadersLevelValues 是响应安全头的 5 个扁平档位参数生效值。
type scenarioHeadersLevelValues struct {
	HSTSEnabled           bool   `json:"hsts_enabled"`
	HSTSMaxAgeSec         int    `json:"hsts_max_age"`
	CSPMode               string `json:"csp_mode"`
	XFrameOptions         string `json:"x_frame_options"`
	XContentTypeOptions   string `json:"x_content_type_options"`
	HSTSIncludeSubdomains bool   `json:"hsts_include_subdomains"`
	ReferrerPolicy        string `json:"referrer_policy"`
}

var scenarioValidCSPModes = map[string]bool{
	models.SecurityHeadersOff: true, models.SecurityHeadersCSPReportOnly: true, models.SecurityHeadersCSPEnforce: true,
}

// resolveScenarioHeadersLevel 解析响应安全头的 5 个档位参数：先按生效档取推荐值，
// 再叠显式扁平参数（兼容旧嵌套 hsts / csp 对象）。HSTS 关闭时推荐天数仍返回推荐值，
// 使关闭状态下天数差异不参与自定义比较；策略落库的 HSTSMaxAge 在关闭时为 0。
func resolveScenarioHeadersLevel(intent models.SecurityScenarioIntent) (scenarioHeadersLevelValues, string, string, bool, string, error) {
	siteType := ""
	var rawMap map[string]json.RawMessage
	if raw, ok := intent.Params[models.SecurityScenarioResponseHeaders]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioResponseHeaders}}
		}
		var st struct {
			SiteType string `json:"site_type"`
		}
		if json.Unmarshal(raw, &st) == nil {
			siteType = st.SiteType
		}
	}
	site, okSite := scenarioResponseHeadersSiteTypes[siteType]
	if siteType == "" {
		site, okSite = scenarioResponseHeadersSiteTypes["general"], true
	}
	if !okSite {
		return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"site_type"}}
	}
	strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioResponseHeaders)
	if err != nil {
		return scenarioHeadersLevelValues{}, "", "", false, "", err
	}
	hstsOn, hstsMaxAge, cspMode := scenarioResponseHeadersProfile(strength.Level)
	maxAgeSec := hstsMaxAge
	xfo := "SAMEORIGIN"
	if strength.Level == models.SecurityScenarioStrengthStrict || strength.Level == models.SecurityScenarioStrengthTightest {
		xfo = "DENY"
	}
	vals := scenarioHeadersLevelValues{
		HSTSEnabled: hstsOn, HSTSMaxAgeSec: maxAgeSec, CSPMode: cspMode,
		XFrameOptions: xfo, XContentTypeOptions: models.SecurityHeadersNosniff,
		HSTSIncludeSubdomains: (strength.Level == models.SecurityScenarioStrengthStrict || strength.Level == models.SecurityScenarioStrengthTightest),
		ReferrerPolicy:        scenarioHeadersReferrerForLevel(strength.Level),
	}
	if rawMap != nil {
		if b, okB := rawBoolField(rawMap, "hsts_enabled"); okB {
			vals.HSTSEnabled = b
		} else if nested, okN := nestedBoolField(rawMap, "hsts", "enabled"); okN {
			vals.HSTSEnabled = nested
		}
		if rawN, hasN := rawMap["hsts_max_age"]; hasN && len(rawN) > 0 && string(rawN) != "null" {
			n, okN := rawIntField(rawMap, "hsts_max_age")
			if !okN || n < 0 || n > 63072000 {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"hsts_max_age"}}
			}
			if vals.HSTSEnabled {
				vals.HSTSMaxAgeSec = n
			}
		} else if rawA, hasA := nestedRawField(rawMap, "hsts", "max_age"); hasA && len(rawA) > 0 {
			n, okN := nestedIntField(rawMap, "hsts", "max_age")
			if !okN || n < 0 || n > 63072000 {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"hsts.max_age"}}
			}
			if vals.HSTSEnabled {
				vals.HSTSMaxAgeSec = n
			}
		}
		if _, hasCSP := rawMap["csp"]; hasCSP {
			var cspObj struct {
				Mode     string `json:"mode"`
				Template string `json:"template"`
				Value    string `json:"value"`
			}
			if errC := json.Unmarshal(rawMap["csp"], &cspObj); errC != nil {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"csp"}}
			}
			if cspObj.Mode != "" && !scenarioValidCSPModes[cspObj.Mode] {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"csp.mode"}}
			}
			if cspObj.Template != "" && cspObj.Template != models.ResponseHeadersCSPTemplateGeneral && cspObj.Template != models.ResponseHeadersCSPTemplateStatic && cspObj.Template != models.ResponseHeadersCSPTemplateAPI && cspObj.Template != models.ResponseHeadersCSPTemplateCustom {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"csp.template"}}
			}
			if cspObj.Mode != "" && cspObj.Mode != models.SecurityHeadersOff && strings.TrimSpace(cspObj.Value) == "" {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"csp.value"}}
			}
		}
		if mode, okM := rawStringField(rawMap, "csp_mode"); okM && mode != "" {
			if !scenarioValidCSPModes[mode] {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"csp_mode"}}
			}
			vals.CSPMode = mode
		} else if nestedMode, okNM := nestedStringField(rawMap, "csp", "mode"); okNM && nestedMode != "" && scenarioValidCSPModes[nestedMode] {
			vals.CSPMode = nestedMode
		}
		if v, okV := rawStringField(rawMap, "x_frame_options"); okV && v != "" {
			vals.XFrameOptions = v
		}
		if v, okV := rawStringField(rawMap, "x_content_type_options"); okV {
			vals.XContentTypeOptions = v
		}
	}
	if vals.HSTSEnabled && vals.HSTSMaxAgeSec < 0 {
		return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"hsts_max_age"}}
	}
	subdomains := vals.HSTSIncludeSubdomains
	referrer := vals.ReferrerPolicy
	if rawMap != nil {
		if v, okV := rawBoolField(rawMap, "hsts_include_subdomains"); okV {
			subdomains = v
		} else if v, okV := nestedBoolField(rawMap, "hsts", "include_subdomains"); okV {
			subdomains = v
		}
		if rawR, hasR := rawMap["referrer_policy"]; hasR && len(rawR) > 0 && string(rawR) != "null" {
			v, okV := rawStringField(rawMap, "referrer_policy")
			if !okV || !scenarioValidReferrerPolicy(v) {
				return scenarioHeadersLevelValues{}, "", "", false, "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"referrer_policy"}}
			}
			if v != "" {
				referrer = v
			}
		}
	}
	return vals, site.Template, site.Value, subdomains, referrer, nil
}

// ScenarioResponseHeadersEffective 响应安全头最终生效值（与模板同源）。
func ScenarioResponseHeadersEffective(intent models.SecurityScenarioIntent) (SecurityScenarioHeadersEffective, error) {
	vals, tpl, cspVal, _, _, err := resolveScenarioHeadersLevel(intent)
	if err != nil {
		return SecurityScenarioHeadersEffective{}, err
	}
	out := SecurityScenarioHeadersEffective{HSTSEnabled: vals.HSTSEnabled, HSTSMaxAge: vals.HSTSMaxAgeSec, CSPMode: vals.CSPMode}
	if !vals.HSTSEnabled {
		out.HSTSMaxAge = 0
	}
	if vals.CSPMode != models.SecurityHeadersOff {
		out.CSPTemplate = tpl
		out.CSPValue = cspVal
		out.FrameAncestors = "same-origin"
		if intentSiteType(intent) == "api" {
			out.FrameAncestors = "none"
		}
	}
	return out, nil
}

// scenarioResponseHeadersTemplate 响应安全头一条策略：按档位推荐 + 参数覆盖（同源
// resolveScenarioHeadersLevel）。HSTS 关闭时 MaxAge 写 0（与历史默认模板逐字一致）。
func scenarioResponseHeadersTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	vals, tpl, cspVal, subdomains, referrer, err := resolveScenarioHeadersLevel(intent)
	if err != nil {
		return nil, err
	}
	h := scenarioBasePolicy(db.SecurityScenarioPolicyNameDataLeakHeaders, models.PolicyTypeResponseHeaders)
	h.ResponseHeadersReferrerPolicy = referrer
	h.ResponseHeadersHSTSIncludeSubdomains = subdomains
	h.ResponseHeadersHSTSEnabled = vals.HSTSEnabled
	h.ResponseHeadersHSTSMaxAge = 0
	if vals.HSTSEnabled {
		h.ResponseHeadersHSTSMaxAge = vals.HSTSMaxAgeSec
	}
	h.ResponseHeadersCSPMode = vals.CSPMode
	h.ResponseHeadersCSPTemplate = models.ResponseHeadersCSPTemplateCustom
	if vals.CSPMode != models.SecurityHeadersOff {
		h.ResponseHeadersCSPTemplate = tpl
		h.ResponseHeadersCSPValue = cspVal
		h.ResponseHeadersCSPConfig = "{}"
	}
	h.ResponseHeadersXFrameOptions = vals.XFrameOptions
	h.ResponseHeadersXContentTypeOptions = vals.XContentTypeOptions
	if raw, ok := intent.Params[models.SecurityScenarioResponseHeaders]; ok && len(raw) > 0 {
		var legacy struct {
			CSP *struct {
				Mode     string `json:"mode"`
				Template string `json:"template"`
				Value    string `json:"value"`
				Config   string `json:"config"`
			} `json:"csp"`
		}
		if json.Unmarshal(raw, &legacy) == nil && legacy.CSP != nil && legacy.CSP.Mode == vals.CSPMode && legacy.CSP.Template != "" && legacy.CSP.Value != "" {
			h.ResponseHeadersCSPTemplate = legacy.CSP.Template
			h.ResponseHeadersCSPValue = legacy.CSP.Value
			if legacy.CSP.Config != "" {
				h.ResponseHeadersCSPConfig = legacy.CSP.Config
			}
		}
	}
	if verr := h.ResponseHeaderPolicyValues().Validate(); verr != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{verr.Field}}
	}
	return []models.SecurityPolicy{h}, nil
}

func rawBoolField(m map[string]json.RawMessage, key string) (bool, bool) {
	raw, ok := m[key]
	if !ok || len(raw) == 0 {
		return false, false
	}
	var b bool
	if json.Unmarshal(raw, &b) != nil {
		return false, false
	}
	return b, true
}
func rawIntField(m map[string]json.RawMessage, key string) (int, bool) {
	raw, ok := m[key]
	if !ok || len(raw) == 0 {
		return 0, false
	}
	var n int
	if json.Unmarshal(raw, &n) != nil {
		return 0, false
	}
	return n, true
}
func rawStringField(m map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := m[key]
	if !ok || len(raw) == 0 {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}
func nestedRawField(m map[string]json.RawMessage, obj, key string) (json.RawMessage, bool) {
	sub, ok := m[obj]
	if !ok || len(sub) == 0 {
		return nil, false
	}
	var sm map[string]json.RawMessage
	if json.Unmarshal(sub, &sm) != nil {
		return nil, false
	}
	r, ok := sm[key]
	return r, ok
}
func nestedBoolField(m map[string]json.RawMessage, obj, key string) (bool, bool) {
	r, ok := nestedRawField(m, obj, key)
	if !ok {
		return false, false
	}
	return rawBoolField(map[string]json.RawMessage{"v": r}, "v")
}
func nestedIntField(m map[string]json.RawMessage, obj, key string) (int, bool) {
	r, ok := nestedRawField(m, obj, key)
	if !ok {
		return 0, false
	}
	return rawIntField(map[string]json.RawMessage{"v": r}, "v")
}
func nestedStringField(m map[string]json.RawMessage, obj, key string) (string, bool) {
	r, ok := nestedRawField(m, obj, key)
	if !ok {
		return "", false
	}
	return rawStringField(map[string]json.RawMessage{"v": r}, "v")
}

// scenarioFalsePositiveCategories 误报优化类别：按用户能理解的业务含义组织，每类对应
// 一组 CRS 规则（高误报检测族；不含 949/959/980 计分出口——排除它们等于关 WAF）。
// 类别键是稳定码，文案归前端词条；规则清单只在加载时查索引确认存在。
var scenarioFalsePositiveCategories = []struct {
	Key     string
	Default bool
	Targets []string
}{
	// 请求体含非 ASCII（中文 / emoji / 二进制内容的 POST 被拦）。
	{Key: "non_ascii_body", Default: true, Targets: []string{"920273"}},
	// 请求体特殊字符计数异常（提交代码 / JSON / 标点密集文本被当 SQL 注入）。
	{Key: "sql_char_anomaly", Default: true, Targets: []string{"942431"}},
	// 请求头严格字符集（Header 带非 ASCII，如中文 User-Agent）。
	{Key: "strict_charset_headers", Targets: []string{"920274", "920275"}},
	// 参数特殊字符更严档（参数里带代码片段）。
	{Key: "char_anomaly_args_strict", Targets: []string{"942430", "942432"}},
	// Cookie 特殊字符（Cookie 里带 JSON / base64）。
	{Key: "char_anomaly_cookies", Targets: []string{"942420", "942421"}},
	// 会话固定检测（跨域跳转带 session 参数的合法流程）。
	{Key: "session_fixation", Targets: []string{"943110", "943120"}},
}

// SecurityScenarioFalsePositiveCategories 误报类别目录（类别键 + 默认勾选 + 规则数；
// 规则 ID 原样给前端做说明，前端不维护映射）。
type SecurityScenarioFalsePositiveCategory struct {
	Key     string   `json:"key"`
	Default bool     `json:"default"`
	RuleIDs []string `json:"rule_ids"`
}

func SecurityScenarioFalsePositiveCategories() []SecurityScenarioFalsePositiveCategory {
	out := make([]SecurityScenarioFalsePositiveCategory, 0, len(scenarioFalsePositiveCategories))
	for _, c := range scenarioFalsePositiveCategories {
		out = append(out, SecurityScenarioFalsePositiveCategory{Key: c.Key, Default: c.Default, RuleIDs: slices.Clone(c.Targets)})
	}
	return out
}

// scenarioFalsePositiveTargets 误报优化的排除规则 ID：params.falsePositive.categories
// 给类别清单（非法类别报错）；缺省 = 全部默认类别。
func scenarioFalsePositiveTargets(intent models.SecurityScenarioIntent) []string {
	chosen := map[string]bool{}
	for _, c := range scenarioFalsePositiveCategories {
		if c.Default {
			chosen[c.Key] = true
		}
	}
	if raw, ok := intent.Params[models.SecurityScenarioFalsePositive]; ok && len(raw) > 0 {
		var p struct {
			Categories []string `json:"categories"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil
		}
		chosen = map[string]bool{}
		for _, key := range p.Categories {
			chosen[key] = true
		}
	}
	var out []string
	for _, c := range scenarioFalsePositiveCategories {
		if chosen[c.Key] {
			out = append(out, c.Targets...)
		}
	}
	return out
}

// scenarioFalsePositiveValidate 类别清单校验（非法类别报错）；应用与预览入口共用。
func scenarioFalsePositiveValidate(intent models.SecurityScenarioIntent) error {
	raw, ok := intent.Params[models.SecurityScenarioFalsePositive]
	if !ok || len(raw) == 0 {
		return nil
	}
	var p struct {
		Categories []string `json:"categories"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioFalsePositive}}
	}
	known := map[string]bool{}
	for _, c := range scenarioFalsePositiveCategories {
		known[c.Key] = true
	}
	for _, key := range p.Categories {
		if !known[key] {
			return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"categories"}}
		}
	}
	return nil
}

// TrustedProxyConfig 受信代理场景的全局配置视图（global_config 五列中场景管理的三列；
// range_refs / headers 透传现状，场景不改它们）。
type TrustedProxyConfig struct {
	Enabled       bool
	Strict        bool
	Ranges        []string
	RangeRefsJSON string
	HeadersJSON   string
}

// GetTrustedProxyConfig 读 global_config 的受信代理五列。
func GetTrustedProxyConfig() (TrustedProxyConfig, error) {
	var enabled, strict bool
	var rangesJSON, refsJSON, headersJSON string
	err := db.DB.QueryRow(`SELECT COALESCE(trusted_proxy_enabled,0), COALESCE(trusted_proxy_strict,0), COALESCE(trusted_proxy_ranges,'[]'), COALESCE(trusted_proxy_range_refs,'[]'), COALESCE(trusted_proxy_headers,'[]') FROM global_config WHERE id=1`).
		Scan(&enabled, &strict, &rangesJSON, &refsJSON, &headersJSON)
	if err != nil {
		return TrustedProxyConfig{}, err
	}
	var ranges []string
	_ = json.Unmarshal([]byte(rangesJSON), &ranges)
	return TrustedProxyConfig{Enabled: enabled, Strict: strict, Ranges: ranges, RangeRefsJSON: refsJSON, HeadersJSON: headersJSON}, nil
}

// TrustedProxyConfigForIntent 意图 → 受信代理配置：开关 = 场景开关；严格 = params.strict；
// headers 沿用现状。网段与信任地址同形：是场景拥有的固定名单的条目（用户在弹框直接编辑），
// 执行期把名单 id 写进 range_refs。Ranges 不是生效来源，只是迁移源——存量内联
// （旧全局设置页 / 旧意图 params.ranges）由执行期一次性并入名单后置空。
func TrustedProxyConfigForIntent(intent models.SecurityScenarioIntent, current TrustedProxyConfig) TrustedProxyConfig {
	var tpHeadersOverride *[]string
	cfg := TrustedProxyConfig{Enabled: scenarioEffectiveEnabled(intent)[models.SecurityScenarioTrustedProxy],
		Strict: current.Strict, RangeRefsJSON: current.RangeRefsJSON, HeadersJSON: current.HeadersJSON, Ranges: append([]string(nil), current.Ranges...)}
	if cfg.RangeRefsJSON == "" {
		cfg.RangeRefsJSON = "[]"
	}
	if cfg.HeadersJSON == "" {
		cfg.HeadersJSON = "[]"
	}
	if raw, ok := intent.Params[models.SecurityScenarioTrustedProxy]; ok && len(raw) > 0 {
		var p struct {
			Ranges    []string  `json:"ranges"`
			Strict    *bool     `json:"strict"`
			TPHeaders *[]string `json:"tp_headers"`
		}
		if json.Unmarshal(raw, &p) == nil {
			if p.TPHeaders != nil {
				tpHeadersOverride = p.TPHeaders
			}
			if p.Strict != nil {
				cfg.Strict = *p.Strict
			}
			seen := make(map[string]struct{}, len(cfg.Ranges)+len(p.Ranges))
			for _, r := range cfg.Ranges {
				seen[r] = struct{}{}
			}
			for _, r := range p.Ranges {
				if _, dup := seen[r]; dup {
					continue
				}
				seen[r] = struct{}{}
				cfg.Ranges = append(cfg.Ranges, r)
			}
		}
	}
	if tpHeadersOverride != nil {
		if b, errM := json.Marshal(*tpHeadersOverride); errM == nil {
			cfg.HeadersJSON = string(b)
		}
	}
	return cfg
}

// ValidateTrustedProxyIntent 校验场景参数（网段必须是合法 CIDR / IP）。
func ValidateTrustedProxyIntent(intent models.SecurityScenarioIntent) error {
	cfg := TrustedProxyConfigForIntent(intent, TrustedProxyConfig{})
	for _, r := range cfg.Ranges {
		if !isValidCIDROrIP(r) {
			return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"ranges"}}
		}
	}
	if raw, ok := intent.Params[models.SecurityScenarioTrustedProxy]; ok && len(raw) > 0 {
		var p struct {
			TPHeaders *[]string `json:"tp_headers"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"tp_headers"}}
		}
		if p.TPHeaders != nil {
			if len(*p.TPHeaders) > 8 {
				return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"tp_headers"}}
			}
			for _, h := range *p.TPHeaders {
				h = strings.TrimSpace(h)
				if h == "" || len(h) > 64 {
					return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"tp_headers"}}
				}
				for _, r := range h {
					valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
					if !valid {
						return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"tp_headers"}}
					}
				}
			}
		}
	}
	return nil
}

// scenarioTrustedProxyChanged 现状 vs 目标是否不同（开关 / 严格 / 网段集合 / 透传两列的
// 健康度）。透传两列（range_refs / headers）为空串时视为「不同」——即使其余一致也要
// 重写一次把脏数据修回 []，否则渲染层持续按未启用处理。
func scenarioTrustedProxyChanged(cur, want TrustedProxyConfig) bool {
	if cur.Enabled != want.Enabled || cur.Strict != want.Strict {
		return true
	}
	if strings.TrimSpace(cur.RangeRefsJSON) == "" || strings.TrimSpace(cur.HeadersJSON) == "" {
		return true
	}
	if normalizeIPListEntriesJSONForHash(cur.HeadersJSON) != normalizeIPListEntriesJSONForHash(want.HeadersJSON) {
		return true
	}
	// 网段是名单条目（不进意图）：存量内联非空即视为「有变化」——执行期把它迁进名单。
	return len(cur.Ranges) > 0
}

// isValidCIDROrIP 网段 / 单 IP 合法性（netip）。
func isValidCIDROrIP(s string) bool {
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// scenarioServerTokensParam 信息防泄漏的「隐藏标识」参数：显式给出才返回 ok。
func scenarioServerTokensParam(intent models.SecurityScenarioIntent) (bool, bool) {
	raw, ok := intent.Params[models.SecurityScenarioDataLeak]
	if !ok || len(raw) == 0 {
		return false, false
	}
	var p struct {
		HideServerTokens *bool `json:"hide_server_tokens"`
	}
	if json.Unmarshal(raw, &p) != nil || p.HideServerTokens == nil {
		return false, false
	}
	return *p.HideServerTokens, true
}

// scenarioSensitiveFileCategory 敏感文件清单分类（命中样例供测试逐类钉）。
var scenarioSensitiveFileCategory = []struct {
	Category string
	Pattern  string
}{
	{"version_control", `(^|/)\.(?:git|svn|hg|bzr)(?:/|$)`},
	{"env", `(^|/)\.env(?:[.?]|$)`},
	{"htpasswd", `(^|/)\.htpasswd(?:\?|$)`},
	{"key_dirs", `(^|/)\.(?:ssh|aws)/`},
	{"editor", `(^|/)\.(?:idea|vscode)(?:/|$)|\.DS_Store(?:\?|$)|\.swp(?:\?|$)`},
	{"dump", `\.(?:sql|bak|old|orig|save)(?:\?|$)`},
	{"exposed_entry", `wp-config\.php(?:\?|$)|phpinfo\.php(?:\?|$)|(^|/)(?:server-status|actuator|WEB-INF|META-INF)(?:/|$)`},
}

// SecurityScenarioSensitiveFileCategories 敏感文件类别目录（类别键 + 名称键 + 命中样例），
// 前端按键取词条并渲染复选；用户不面对正则。
type SecurityScenarioSensitiveFileCategory struct {
	Key     string   `json:"key"`
	Samples []string `json:"samples"`
}

func SecurityScenarioSensitiveFileCategories() []SecurityScenarioSensitiveFileCategory {
	out := make([]SecurityScenarioSensitiveFileCategory, 0, len(scenarioSensitiveFileCategory))
	for _, c := range scenarioSensitiveFileCategory {
		out = append(out, SecurityScenarioSensitiveFileCategory{Key: c.Category, Samples: sensitiveFileCategorySamples[c.Category]})
	}
	return out
}

// sensitiveFileCategorySamples 每类一个用户能看懂的命中样例（卡片 / 弹框说明用）。
var sensitiveFileCategorySamples = map[string][]string{
	"version_control": {"/.git/config"},
	"env":             {"/.env"},
	"htpasswd":        {"/.htpasswd"},
	"key_dirs":        {"/.ssh/id_rsa"},
	"editor":          {"/.idea/, .DS_Store"},
	"dump":            {"/backup/db.sql"},
	"exposed_entry":   {"/wp-config.php, /phpinfo.php"},
}

// scenarioSensitiveFilePattern 敏感文件拦截的 URI 正则（REQUEST_URI 含查询串，
// 路径结尾锚用 (?:\?|$)；忽略大小写）。规则形状过 validateCustomRulePattern。
// 类别来自 params.sensitiveFiles.categories（缺省 = 全部；非法类别 / 空清单报错）。
func scenarioSensitiveFilePattern(intent models.SecurityScenarioIntent) (string, error) {
	chosen := map[string]bool{}
	for _, c := range scenarioSensitiveFileCategory {
		chosen[c.Category] = true
	}
	if raw, ok := intent.Params[models.SecurityScenarioSensitiveFiles]; ok && len(raw) > 0 {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioSensitiveFiles}}
		}
		if rawCats, hasCats := rawMap["categories"]; hasCats && len(rawCats) > 0 && string(rawCats) != "null" {
			var cats []string
			if err := json.Unmarshal(rawCats, &cats); err != nil || len(cats) == 0 {
				return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"categories"}}
			}
			p := struct{ Categories []string }{Categories: cats}
			chosen = map[string]bool{}
			for _, key := range p.Categories {
				chosen[key] = true
			}
		}
	}
	parts := make([]string, 0, len(scenarioSensitiveFileCategory))
	for _, item := range scenarioSensitiveFileCategory {
		if chosen[item.Category] {
			parts = append(parts, item.Pattern)
			delete(chosen, item.Category)
		}
	}
	if len(chosen) > 0 {
		return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"categories"}}
	}
	return "(?i)(?:" + strings.Join(parts, "|") + ")", nil
}

// scenarioSensitiveFilesTemplate 敏感文件防护：custom_only 策略内嵌一条拦截
// 规则；观察模式改 detection 且排除全部 CRS 组（只留自定义规则检测）。
func scenarioSensitiveFilesTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	pattern, err := scenarioSensitiveFilePattern(intent)
	if err != nil {
		return nil, err
	}
	if err := validateCustomRulePattern("regex", pattern); err != nil {
		return nil, err
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameSensitiveFiles, models.PolicyTypeStage3)
	bscSF, errBscSF := scenarioBlockStatusCodeParam(intent, models.SecurityScenarioSensitiveFiles)
	if errBscSF != nil {
		return nil, errBscSF
	}
	p.BlockStatusCode = bscSF
	p.Mode = "custom_only"
	p.BlockPageID = models.BlockPageDefaultID
	scenarioApplyObservationCustomPolicy(&p, intent, models.SecurityScenarioSensitiveFiles)
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioSensitiveFiles); err != nil {
		return nil, err
	} else if set {
		p.BlockPageID = page
	}
	rule := models.CustomRule{
		ID:      1,
		Name:    "scenario.sensitivefiles",
		Enabled: true,
		Conditions: []models.CustomRuleCondition{{
			Target:   "uri",
			Operator: "regex",
			Pattern:  pattern,
		}},
		ConditionLogic: "and",
		Action:         scenarioCustomRuleAction(intent, models.SecurityScenarioSensitiveFiles),
		Score:          5,
	}
	raw, err := json.Marshal([]models.CustomRule{rule})
	if err != nil {
		return nil, err
	}
	p.CustomRules = raw
	return []models.SecurityPolicy{p}, nil
}

// scenarioCCScaleSuffixes CC 四条策略的规模名后缀（与规模档同序）。
var scenarioCCScaleSuffixes = []string{
	db.SecurityScenarioPolicyNameCCScalePersonal,
	db.SecurityScenarioPolicyNameCCScaleBusiness,
	db.SecurityScenarioPolicyNameCCScaleHeavy,
	db.SecurityScenarioPolicyNameCCScaleAPI,
}

// scenarioCCFamilyTemplates CC 家族：四条规模档策略；非 cc 场景把各自的
// 路径规则/等待室贡献写进 CCPathRules / QueueConfig。
func scenarioCCFamilyTemplates(scenarioKey string, intent models.SecurityScenarioIntent, strength SecurityScenarioStrength) ([]models.SecurityPolicy, error) {
	triggerAction := "challenge"
	humanVerifyType := "slider"
	exemptPaths := []string{}
	blockPage := 0
	blockResponseMode := "auto"
	if scenarioKey == models.SecurityScenarioCC {
		raw, ok := intent.Params[models.SecurityScenarioCC]
		if ok && len(raw) > 0 {
			var params struct {
				TriggerAction     string   `json:"trigger_action"`
				HumanVerifyType   string   `json:"human_verify_type"`
				ExemptPaths       []string `json:"exempt_paths"`
				BlockPage         int      `json:"block_page"`
				BlockResponseMode string   `json:"block_response_mode"`
			}
			if err := json.Unmarshal(raw, &params); err != nil {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
			}
			if params.TriggerAction != "" {
				if !scenarioValidActions[params.TriggerAction] {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
				}
				triggerAction = params.TriggerAction
			}
			if params.HumanVerifyType != "" && params.HumanVerifyType != "slider" && params.HumanVerifyType != "js" {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
			}
			if params.HumanVerifyType != "" {
				humanVerifyType = params.HumanVerifyType
			}
			if len(params.ExemptPaths) > 8 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
			}
			for _, prefix := range params.ExemptPaths {
				if !strings.HasPrefix(prefix, "/") || strings.TrimSpace(prefix) == "" {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
				}
			}
			exemptPaths = params.ExemptPaths
			if params.BlockPage < 0 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
			}
			blockPage = params.BlockPage
			if params.BlockResponseMode != "" {
				if params.BlockResponseMode != "auto" && params.BlockResponseMode != "html" && params.BlockResponseMode != "json" {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCC}}
				}
				blockResponseMode = params.BlockResponseMode
			}
		}
	}
	// CC 共享策略行的拦截页只由 cc 自身决定；家族成员的路径规则拦截页经
	// 各自 scenarioPathRule.block_page_html 独立下发，不改写共享行 BlockPageID。
	family := make([]models.SecurityPolicy, 0, 4)
	ccMult := strength.CCMultiplier
	if scenarioKey == models.SecurityScenarioCC {
		lvCC, errCC := scenarioLevelParamsEffective(intent, models.SecurityScenarioCC)
		if errCC != nil {
			return nil, errCC
		}
		ccMult = lvCC["cc_multiplier"].(float64)
	}
	scaleNodes := scenarioClusterNodeCount()
	anomOverrides, errAnom := scenarioAnomalyCardParams(intent)
	if errAnom != nil {
		return nil, errAnom
	}
	scaleMode := scenarioCCScaleMode(intent)
	for i, scaleKey := range []string{
		models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness,
		models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI,
	} {
		baseline, err := SecurityScenarioScaleProfileFor(scaleKey, scaleNodes)
		if err != nil {
			return nil, err
		}
		p := scenarioBasePolicy(db.SecurityScenarioPolicyNameCC+scenarioCCScaleSuffixes[i], models.PolicyTypeStage2)
		p.BlockResponseMode = blockResponseMode
		p.HumanVerifyMode = "auto"
		p.HumanVerifyType = humanVerifyType
		p.CCDetectEnabled = true
		p.CCSessionAnomaly = baseline.SessionAnomaly
		p.CCSessionUAThreshold = baseline.UAThreshold
		p.CCRPSWindow = baseline.Window
		p.CCRPSLimit = scenarioScaledThreshold(baseline.RPSLimit, ccMult)
		p.CCMinRequests = baseline.MinRequests
		p.CC4xxRatio = baseline.Ratio4xx
		p.CC4xxCount = baseline.Count4xx
		p.CCTriggerAction = triggerAction
		if scenarioKey == models.SecurityScenarioCC {
			if scaleMode == "off" {
				p.CCRPSLimit = scaleShare(scenarioCCLevelOffRPS(strength.Level), scaleShareFloorRPS, scaleNodes)
			}
			lvCC, lvErr := scenarioLevelParamsEffective(intent, models.SecurityScenarioCC)
			if lvErr != nil {
				return nil, lvErr
			}
			p.CC4xxRatio = lvCC["cc_4xx_ratio"].(int)
			p.CCRPSWindow = lvCC["cc_window_sec"].(int)
			// 规模加成：计数/样本/UA 按所选规模档系数加成后再按节点均摊；off 规模按中型系数 1 计。
			bonusFactor := scenarioCCScaleBonusFactor(scaleKey)
			if scaleMode == "off" {
				bonusFactor = 1
			}
			if anomOverrides.count != nil {
				p.CC4xxCount = *anomOverrides.count
			} else if cntBase := int(math.Round(float64(lvCC["cc_4xx_count"].(int)) * bonusFactor)); cntBase <= 0 {
				p.CC4xxCount = 0
			} else {
				p.CC4xxCount = scaleShare(cntBase, scaleShareFloorCount4xx, scaleNodes)
			}
			if anomOverrides.session != nil {
				p.CCSessionAnomaly = *anomOverrides.session
			} else {
				p.CCSessionAnomaly = lvCC["cc_session_anomaly"].(bool)
			}
			if anomOverrides.minReq != nil {
				p.CCMinRequests = *anomOverrides.minReq
			} else {
				p.CCMinRequests = scaleShare(max(1, int(math.Round(float64(lvCC["cc_min_requests"].(int))*bonusFactor))), scaleShareFloorMinRequests, scaleNodes)
			}
			if anomOverrides.ua != nil {
				p.CCSessionUAThreshold = *anomOverrides.ua
			} else {
				p.CCSessionUAThreshold = scaleShare(max(1, int(math.Round(float64(lvCC["cc_ua_threshold"].(int))*bonusFactor))), scaleShareFloorUAThreshold, scaleNodes)
			}
			if anomOverrides.rps != nil {
				p.CCRPSLimit = *anomOverrides.rps
			}
		}
		if blockPage > 0 {
			p.BlockPageID = blockPage
		} else {
			// 缺省页与安全策略页同逻辑：challenge 要人机组件页（滑块/JS 按
			// 验证方式），queue 要排队组件页，reject 任意页取默认拦截页。
			switch triggerAction {
			case "challenge":
				if humanVerifyType == "js" {
					p.BlockPageID = models.BlockPageHumanJSID
				} else {
					p.BlockPageID = models.BlockPageHumanSliderID
				}
			case "queue":
				p.BlockPageID = models.BlockPageRatelimitQueueID
			default:
				p.BlockPageID = models.BlockPageDefaultID
			}
		}
		if len(exemptPaths) > 0 {
			raw, err := json.Marshal(exemptPaths)
			if err != nil {
				return nil, err
			}
			p.HumanExemptPaths = raw
		}
		family = append(family, p)
	}
	// 卡 1（CC 流量防护）只覆盖统计窗口与排队等待；4xx/样本/多 UA 由卡 2（异常行为限制）接管。
	ccWin, qwaitOpt, errRate := scenarioCCCardWindowAndQueue(intent)
	if errRate != nil {
		return nil, errRate
	}
	for i := range family {
		if ccWin != nil {
			family[i].CCRPSWindow = *ccWin
		} else if w, okW := scenarioLevelWindowDefault(intent, models.SecurityScenarioCC, "cc_window_sec"); okW {
			family[i].CCRPSWindow = w
		}
		if qwaitOpt != nil {
			family[i].CCQueueWaitSec = *qwaitOpt
		}
	}
	// CC 家族四条行都归 cc 场景：观察判定取 cc 的生效档（覆盖优先）。
	if scenarioObservationModeFor(intent, models.SecurityScenarioCC) {
		// CC 家族（人机验证/CC 检测/路径规则/等待室）没有只记录形态：
		// 观察模式下不下发拦截载体（人机验证关、CC 检测关、无路径规则、
		// 无等待室配置），策略行与绑定照常——由调用方给出
		// observe_mode_not_enforced 提示。
		for i := range family {
			family[i].HumanVerifyMode = "off"
			family[i].HumanVerifyType = db.DefaultHumanVerifyType
			family[i].HumanVerifyTTL = db.DefaultHumanVerifyTTL
			family[i].CCDetectEnabled = false
			family[i].BlockPageID = 0
		}
		return family, nil
	}
	switch scenarioKey {
	case models.SecurityScenarioCC:
		// 4xx 功能合并去重：统一 CC 卡只由共窗口/同动作的 CC 判据承担 4xx 检测，不再注入第二条 errorratelimit-site 路径限次规则。
		return family, nil
	case models.SecurityScenarioPathRateLimit:
		rules, err := scenarioPathRateLimitRules(intent)
		if err != nil {
			return nil, err
		}
		return injectScenarioPathRules(family, rules)
	case models.SecurityScenarioLoginProtect:
		loginStrength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioLoginProtect)
		if err != nil {
			return nil, err
		}
		rules, err := scenarioLoginProtectRules(loginStrength, intent)
		if err != nil {
			return nil, err
		}
		return injectScenarioPathRules(family, rules)
	case models.SecurityScenarioErrorRateLimit:
		rules, err := scenarioErrorRateLimitRules(intent)
		if err != nil {
			return nil, err
		}
		return injectScenarioPathRules(family, rules)
	case models.SecurityScenarioWaitingRoom:
		waitStrength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioWaitingRoom)
		if err != nil {
			return nil, err
		}
		return scenarioInjectWaitingRoom(family, waitStrength, intent)
	}
	return family, nil
}

// scenarioCCLevelThresholdMatrix 返回强度档对应的（4xx 比例 %、最小触发请求数、多 UA 阈值、关闭规模速率 RPS）基准。
// 五档强度不只改倍率：随档位同步调整异常判据水位，关闭规模时直接以该强度档的速率基准生效（不再乘倍率防双重叠加）。
func scenarioCCLevelThresholdMatrix(level string) (ratio, minReq, ua, offRPS int) {
	switch level {
	case models.SecurityScenarioStrengthRelaxed:
		return 95, 50, 12, 80
	case models.SecurityScenarioStrengthLenient:
		return 90, 35, 10, 60
	case models.SecurityScenarioStrengthStrict:
		return 70, 15, 6, 25
	case models.SecurityScenarioStrengthTightest:
		return 60, 10, 4, 15
	default: // standard 及未知安全默认
		return 80, 20, 8, 40
	}
}

func scenarioCCLevelOffRPS(level string) int {
	_, _, _, offRPS := scenarioCCLevelThresholdMatrix(level)
	return offRPS
}

// scenarioCCWindowForLevel 各强度档默认 CC 统计窗口（秒）：严格档短窗口更灵敏，宽松档长窗口更平滑。
func scenarioCCWindowForLevel(level string) int {
	switch level {
	case models.SecurityScenarioStrengthRelaxed:
		return 15
	case models.SecurityScenarioStrengthLenient:
		return 12
	case models.SecurityScenarioStrengthStrict:
		return 8
	case models.SecurityScenarioStrengthTightest:
		return 5
	default: // standard
		return 10
	}
}

func scenarioLevelWindowDefault(intent models.SecurityScenarioIntent, key, field string) (int, bool) {
	lv, err := scenarioLevelParamsEffective(intent, key)
	if err != nil {
		return 0, false
	}
	w, ok := lv[field].(int)
	return w, ok && w > 0
}

// scenarioScaledThreshold 强度倍率乘在规模基准阈值上（向上取整，下限 1；
// 上界对齐写侧 cc_rps_limit 钳制 100000）。
func scenarioScaledThreshold(base int, multiplier float64) int {
	scaled := int(math.Ceil(float64(base) * multiplier))
	if scaled < 1 {
		scaled = 1
	}
	if scaled > 100000 {
		scaled = 100000
	}
	return scaled
}

func injectScenarioPathRules(family []models.SecurityPolicy, rules []scenarioPathRule) ([]models.SecurityPolicy, error) {
	if len(rules) == 0 {
		return family, nil
	}
	raw, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	for i := range family {
		family[i].CCPathRules = raw
	}
	return family, nil
}

// scenarioValidatePathPrefixes 前缀值域（写侧唯一口径：1–8 条且以 / 开头）。
func scenarioValidatePathPrefixes(prefixes []string, scenarioKey string) error {
	if len(prefixes) < 1 || len(prefixes) > 8 {
		return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{scenarioKey}}
	}
	for _, prefix := range prefixes {
		if !strings.HasPrefix(prefix, "/") || strings.TrimSpace(prefix) == "" {
			return &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{scenarioKey}}
		}
	}
	return nil
}

// scenarioPathRateLimitRules 分路径限流：用户条目（路径+方法+窗口+次数+动作，
// 按请求数计数）；id 由模板按场景键前缀编号。
func scenarioPathRateLimitRules(intent models.SecurityScenarioIntent) ([]scenarioPathRule, error) {
	const key = models.SecurityScenarioPathRateLimit
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return nil, nil
	}
	var params struct {
		Entries []struct {
			PathPrefixes []string `json:"path_prefixes"`
			Methods      []string `json:"methods"`
			WindowSec    int      `json:"window_sec"`
			MaxRequests  int      `json:"max_requests"`
			StatusCodes  []int    `json:"status_codes"`
			Action       string   `json:"action"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	allowed := map[string]bool{}
	for _, m := range CustomRuleConditionOptions().Methods {
		allowed[m] = true
	}
	rules := make([]scenarioPathRule, 0, len(params.Entries))
	bpHTML, bpMode := "", "auto"
	if len(params.Entries) > 0 {
		var errBP error
		bpHTML, bpMode, errBP = scenarioPathRuleBlockFields(intent, key)
		if errBP != nil {
			return nil, errBP
		}
	}
	for i, entry := range params.Entries {
		if err := scenarioValidatePathPrefixes(entry.PathPrefixes, key); err != nil {
			return nil, err
		}
		for _, method := range entry.Methods {
			if !allowed[method] {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
		}
		if entry.WindowSec < 1 || entry.WindowSec > 86400 || entry.MaxRequests < 1 || entry.MaxRequests > 100000 {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		// status_codes 空数组/缺省 = 统计全部状态码（引擎原生语义）；非空仅收 400–499。
		for _, code := range entry.StatusCodes {
			if code < 400 || code > 499 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
		}
		if !scenarioValidActions[entry.Action] {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		rules = append(rules, scenarioPathRule{
			ID:                fmt.Sprintf("pathratelimit-%d", i+1),
			PathPrefixes:      append([]string{}, entry.PathPrefixes...),
			Methods:           append([]string{}, entry.Methods...),
			WindowSec:         entry.WindowSec,
			MaxRequests:       entry.MaxRequests,
			StatusCodes:       append([]int{}, entry.StatusCodes...),
			Action:            entry.Action,
			BlockPageHTML:     bpHTML,
			BlockResponseMode: bpMode,
		})
	}
	return rules, nil
}

// scenarioLoginProtectRules 登录防爆破：登录路径 + POST + 401/403 + 次数随强度
// （10 分钟窗口）；动作拒绝。
func scenarioLoginProtectRules(strength SecurityScenarioStrength, intent models.SecurityScenarioIntent) ([]scenarioPathRule, error) {
	const key = models.SecurityScenarioLoginProtect
	paths := []string{"/login"}
	raw, ok := intent.Params[key]
	if ok && len(raw) > 0 {
		var params struct {
			LoginPaths []string `json:"login_paths"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		if len(params.LoginPaths) > 0 {
			paths = params.LoginPaths
		}
	}
	if err := scenarioValidatePathPrefixes(paths, key); err != nil {
		return nil, err
	}
	lvLP, errLP := scenarioLevelParamsEffective(intent, key)
	if errLP != nil {
		return nil, errLP
	}
	maxReq := lvLP["login_failures"].(int)
	bpHTML, bpMode, errBP := scenarioPathRuleBlockFields(intent, key)
	if errBP != nil {
		return nil, errBP
	}
	return []scenarioPathRule{{
		ID:                "loginprotect-login",
		PathPrefixes:      paths,
		Methods:           []string{"POST"},
		WindowSec:         600,
		MaxRequests:       maxReq,
		StatusCodes:       []int{401, 403},
		Action:            "reject",
		BlockPageHTML:     bpHTML,
		BlockResponseMode: bpMode,
	}}, nil
}

// scenarioErrorRateLimitRules 4xx 异常限流：全站路径 + 状态码命中计数
// （窗口/次数/状态码为场景设置项）。
func scenarioErrorRateLimitRules(intent models.SecurityScenarioIntent) ([]scenarioPathRule, error) {
	const key = models.SecurityScenarioErrorRateLimit
	anom, errAnom := scenarioAnomalyCardParams(intent)
	if errAnom != nil {
		return nil, errAnom
	}
	if anom.statusRate != nil && !*anom.statusRate {
		return nil, nil
	}
	// 窗口/状态码/次数与档位推荐同一来源（scenarioLevelParamsEffective），显式参数严格校验不静默回退。
	lv, err := scenarioLevelParamsEffective(intent, key)
	if err != nil {
		return nil, err
	}
	statusCodes := slices.Clone(lv["status_codes"].([]int))
	windowSec := lv["window_sec"].(int)
	maxRequests := lv["max_requests"].(int)
	// 异常行为限制与 CC 流量防护共用同一条托管策略：不注入独立路径拦截页/响应覆盖，
	// BlockPageHTML 留空由引擎回退到该共享策略行统一的拦截页与响应方式（同一策略只有一个拦截页）。
	return []scenarioPathRule{{
		ID:           "errorratelimit-site",
		PathPrefixes: []string{"/"},
		WindowSec:    windowSec,
		MaxRequests:  maxRequests,
		StatusCodes:  statusCodes,
		Action:       "reject",
	}}, nil
}

// waitingRoomReferenceScale 等待室档位默认参数参照规模档：取意图 sites 显式规模覆盖的众数
// （按 personal/business/heavy/api 固定序破平局），无显式规模覆盖时回落 business（与 scenarioSiteScale
// 在 manual/off/未开智能预估时的默认规模档一致）。纯函数只读 intent，不查库。
func waitingRoomReferenceScale(intent models.SecurityScenarioIntent) string {
	counts := map[string]int{}
	for _, raw := range intent.Sites {
		if len(raw) == 0 {
			continue
		}
		var p struct {
			Scale string `json:"scale"`
		}
		if json.Unmarshal(raw, &p) == nil && p.Scale != "" {
			if _, ok := scenarioScaleProfiles[p.Scale]; ok {
				counts[p.Scale]++
			}
		}
	}
	best := ""
	bestN := 0
	for _, sk := range scenarioScaleOrder {
		if counts[sk] > bestN {
			best, bestN = sk, counts[sk]
		}
	}
	if best != "" {
		return best
	}
	return models.SecurityScenarioScaleBusiness
}

// scenarioInjectWaitingRoom 等待室：名额 = 规模档基准 × 强度倍率；容量/有效期
// 取基准（容量是队列上限不是灵敏度旋钮）。意图参数可整组覆盖名额与容量。
func scenarioInjectWaitingRoom(family []models.SecurityPolicy, strength SecurityScenarioStrength, intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	const key = models.SecurityScenarioWaitingRoom
	// 统一走档位/业务参数校验（max_active/capacity 1..100000、ttl_minutes 0..1440）。
	if _, err := scenarioLevelParamsEffective(intent, key); err != nil {
		return nil, err
	}
	var params struct {
		MaxActive  *int `json:"max_active"`
		Capacity   *int `json:"capacity"`
		TTLMinutes *int `json:"ttl_minutes"`
	}
	if raw, ok := intent.Params[key]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
	}
	scales := []string{
		models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness,
		models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI,
	}
	for i, scaleKey := range scales {
		baseline, err := SecurityScenarioWaitingRoomBaseline(scaleKey, strength.WaitingRoomMultiplier)
		if err != nil {
			return nil, err
		}
		cfg := scenarioQueueConfig{MaxActive: baseline.MaxActive, Capacity: baseline.QueueCapacity, TTLMinutes: baseline.QueueTTLMinutes}
		if params.MaxActive != nil {
			if *params.MaxActive < 1 || *params.MaxActive > scenarioWaitingRoomLimitMax {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
			cfg.MaxActive = *params.MaxActive
		}
		if params.Capacity != nil {
			if *params.Capacity < 1 || *params.Capacity > scenarioWaitingRoomLimitMax {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
			cfg.Capacity = *params.Capacity
		}
		if params.TTLMinutes != nil && *params.TTLMinutes > 0 {
			if *params.TTLMinutes > 1440 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
			cfg.TTLMinutes = *params.TTLMinutes
		}
		if cfg.MaxActive < 1 || cfg.MaxActive > scenarioWaitingRoomLimitMax || cfg.Capacity < 1 || cfg.Capacity > scenarioWaitingRoomLimitMax || cfg.TTLMinutes < 1 || cfg.TTLMinutes > 1440 {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		queued, err := json.Marshal(cfg)
		if err != nil {
			return nil, err
		}
		family[i].QueueConfig = queued
	}
	return family, nil
}

// scenarioThreatIntelTemplate 威胁情报拦截 = 种子形态（ACL deny + 内置威胁名单
// 引用）；观察档无只记录形态，不下发拦截开关（名单引用保留、ACL 关）。
// 拦截页设置项缺省=内置默认页，可按 block_page 覆盖。
func scenarioThreatIntelTemplate(intent models.SecurityScenarioIntent) (models.SecurityPolicy, error) {
	const key = models.SecurityScenarioThreatIntel
	refs, _, _, respMode, err := scenarioThreatIntelParams(intent)
	if err != nil {
		return models.SecurityPolicy{}, err
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameThreatIntel, models.PolicyTypeStage1)
	bscTI, errBscTI := scenarioBlockStatusCodeParam(intent, models.SecurityScenarioThreatIntel)
	if errBscTI != nil {
		return p, errBscTI
	}
	p.BlockStatusCode = bscTI
	encoded, err := json.Marshal(refs)
	if err != nil {
		return p, err
	}
	// refs 为数字名单 id 数组；缺省（[]）由应用层按计划解析成全部社区名单 id 后填入。
	p.IPACLListRefs = string(encoded)
	p.BlockResponseMode = respMode
	p.BlockPageID = models.BlockPageDefaultID
	if page, set, err := scenarioBlockPageParam(intent, key); err != nil {
		return p, err
	} else if set {
		p.BlockPageID = page
	}
	// 观察档无只记录形态：不下发拦截开关与拦截模式（名单引用与响应方式保留）。
	p.IPACLEnabled = !scenarioObservationModeFor(intent, key)
	if p.IPACLEnabled {
		p.IPACLMode = "deny"
	}
	return p, nil
}

// scenarioThreatIntelParams 解析威胁情报业务参数：list_refs（显式给定时为数字名单
// id 数组，>0 且去重）、block_response_mode（auto/html/json）。ACL 模式固定 deny
// （仅拦截名单内），aclMode 返回值恒为 deny 以兼容现有调用签名；acl_mode 键不再消费。
func scenarioThreatIntelParams(intent models.SecurityScenarioIntent) (refs []int64, explicit bool, aclMode, respMode string, err error) {
	const key = models.SecurityScenarioThreatIntel
	aclMode, respMode = "deny", "auto"
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return []int64{}, false, aclMode, respMode, nil
	}
	var params struct {
		ListRefs          []int64 `json:"list_refs"`
		BlockResponseMode string  `json:"block_response_mode"`
	}
	if e := json.Unmarshal(raw, &params); e != nil {
		return nil, false, "", "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	if params.ListRefs != nil {
		explicit = true
		seen := map[int64]bool{}
		for _, id := range params.ListRefs {
			if id <= 0 {
				return nil, false, "", "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
			if !seen[id] {
				seen[id] = true
				refs = append(refs, id)
			}
		}
		if refs == nil {
			refs = []int64{}
		}
	}
	switch params.BlockResponseMode {
	case "", "auto":
		respMode = "auto"
	case "html", "json":
		respMode = params.BlockResponseMode
	default:
		return nil, false, "", "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	return refs, explicit, aclMode, respMode, nil
}

// resolveScenarioGeoMode 解析地域模式：主键 params.mode（deny/allow）；mode 未显式给
// 时兼容存量 params.geo_mode（同样须为 deny/allow）。非法值一律报
// ValidationError{Key: security.scenarioParamInvalid, Args: ["mode"]}。
func resolveScenarioGeoMode(raw json.RawMessage) (string, error) {
	mode := "deny"
	if len(raw) > 0 {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioGeo}}
		}
		if rawM, okM := m["mode"]; okM && len(rawM) > 0 && string(rawM) != "null" {
			if err := json.Unmarshal(rawM, &mode); err != nil {
				return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"mode"}}
			}
		} else if rawG, okG := m["geo_mode"]; okG && len(rawG) > 0 && string(rawG) != "null" {
			if err := json.Unmarshal(rawG, &mode); err != nil {
				return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"mode"}}
			}
		}
	}
	switch mode {
	case "", "deny":
		return "deny", nil
	case "allow":
		return "allow", nil
	default:
		return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"mode"}}
	}
}

// scenarioGeoTemplate 地域访问：两种模式——拦截所选（deny，缺省，地区默认海外）/
// 仅允许所选（allow，名单外一律拦截）。regions 与 mode（兼容存量 geo_mode）两个设置项可覆盖。
// allow 模式下地区清单不得为空：引擎对空名单按恒拒处理，等于把站点关死，写侧拦下。
func scenarioGeoTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameGeo, models.PolicyTypeStage1)
	bscGeo, errBscGeo := scenarioBlockStatusCodeParam(intent, models.SecurityScenarioGeo)
	if errBscGeo != nil {
		return nil, errBscGeo
	}
	p.BlockStatusCode = bscGeo
	// 观察档无只记录形态（GeoIP 预检在策略引擎之外）：不下发拦截开关
	//（爬虫豁免依赖启用形态，观察档一并忽略）。
	if scenarioObservationModeFor(intent, models.SecurityScenarioGeo) {
		return []models.SecurityPolicy{p}, nil
	}
	raw, ok := intent.Params[models.SecurityScenarioGeo]
	geoMode, errMode := resolveScenarioGeoMode(raw)
	if errMode != nil {
		return nil, errMode
	}
	p.GeoIPMode = geoMode
	p.GeoIPCountries = json.RawMessage(scenarioGeoDefaultCountries)
	p.BlockPageID = models.BlockPageDefaultID
	if ok && len(raw) > 0 {
		var params struct {
			Regions        []string `json:"regions"`
			CrawlerExempt  bool     `json:"crawler_exempt"`
			CrawlerEngines []string `json:"crawler_engines"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioGeo}}
		}
		if len(params.Regions) > 0 {
			for _, region := range params.Regions {
				if strings.TrimSpace(region) == "" {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioGeo}}
				}
			}
			encoded, err := json.Marshal(params.Regions)
			if err != nil {
				return nil, err
			}
			p.GeoIPCountries = encoded
		} else if p.GeoIPMode == "allow" {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioGeo}}
		}
		// 爬虫豁免：引擎标识按内置注册表校验（空=全部引擎）；豁免依赖启用
		// 形态，写侧 validatePolicyCrawlerExemption 同口径。
		if params.CrawlerExempt {
			p.GeoIPCrawlerExempt = true
			for _, engine := range params.CrawlerEngines {
				if !geoipnames.ValidCrawlerEngineID(engine) {
					return nil, &ValidationError{Key: "security.scenarioGeoEnginesInvalid", Args: []any{engine}}
				}
			}
			encoded, err := json.Marshal(params.CrawlerEngines)
			if err != nil {
				return nil, err
			}
			p.GeoIPCrawlerEngines = encoded
		}
	}
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioGeo); err != nil {
		return nil, err
	} else if set {
		p.BlockPageID = page
	}
	return []models.SecurityPolicy{p}, nil
}

// scenarioListLinkageTemplates 名单联动两行（手动黑名单 / 自动封禁联动），
// 与默认策略种子同形；信任名单 stage0 行改由信任地址场景（trustSources）产出。
// threatObs / autobanObs = 各自场景的生效观察档：观察档不下发拦截开关
// （名单引用保留、形态不变）。
func scenarioListLinkageTemplates(threatObs, autobanObs bool) []models.SecurityPolicy {
	merged := scenarioBasePolicy(db.SecurityScenarioPolicyNameManualBlacklist, models.PolicyTypeStage1)
	merged.IPACLListRefs = "[]"
	merged.BlockPageID = models.BlockPageDefaultID
	// 合并为一条名单 stage1 行：任一来源处于拦截形态即启用拦截，两者同为观察档时仅保留名单引用不拦截。
	if !threatObs || !autobanObs {
		merged.IPACLEnabled = true
		merged.IPACLMode = "deny"
	}
	return []models.SecurityPolicy{merged}
}

// scenarioTrustSourcesTemplate 信任地址场景：阶段0信任名单一行（名单内 IP
// 直通上游）。内置信任名单（「信任名单地址列表」）恒为首引用——id 由应用层
// 解析后前置注入（模板先写用户引用，形状=数字 id 数组；字符串 refs 是已修
// 缺陷，parseIPListRefs 只认数字）。用户内联条目直接走名单 API 编辑内置名单，
// 不进意图参数。
func scenarioTrustSourcesTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	const key = models.SecurityScenarioTrustSources
	trustDet := false
	refs := []int64{}
	raw, ok := intent.Params[key]
	if ok && len(raw) > 0 {
		var params struct {
			TrustListRefs  []int64 `json:"trust_list_refs"`
			TrustDetection *bool   `json:"trust_detection"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		seen := map[int64]bool{}
		for _, id := range params.TrustListRefs {
			if id > 0 && !seen[id] {
				seen[id] = true
				refs = append(refs, id)
			}
		}
		if params.TrustDetection != nil {
			trustDet = *params.TrustDetection
		}
	}
	if rawBool, errB := scenarioBoolParamDefault(intent, key, "trust_detection", false); errB == nil {
		trustDet = rawBool
	} else {
		return nil, errB
	}
	encoded, err := json.Marshal(refs)
	if err != nil {
		return nil, err
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameTrustList, models.PolicyTypeStage0)
	p.IPWhitelistEnabled = true
	p.TrustDetection = trustDet
	p.IPWhitelistRefs = string(encoded)
	return []models.SecurityPolicy{p}, nil
}

// scenarioAdminProtectTemplates 管理后台保护 = 面板管理端口（8000）守卫：
// 允许地址之外的面板请求在应用层被拒（services.PanelGuardSnapshot + 面板
// 路由中间件），不经 Caddy/Coraza 管线——模板只校验地址形态、零策略行。
// 空地址（含全空白条目）= 未启用。旧 admin_paths 键不再消费（存量意图里的
// 残键由归一化剔除，带外值忽略）。
func scenarioAdminProtectTemplates(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	const key = models.SecurityScenarioAdminProtect
	addresses, err := scenarioStringListParam(intent, key, "allowed_addresses")
	if err != nil {
		return nil, err
	}
	trimmed := make([]string, 0, len(addresses))
	for _, addr := range addresses {
		if strings.TrimSpace(addr) == "" {
			continue
		}
		trimmed = append(trimmed, strings.TrimSpace(addr))
	}
	if len(trimmed) > 0 {
		if _, err := customRuleParseInlineIPs(strings.Join(trimmed, ",")); err != nil {
			return nil, err
		}
	}
	// 平台自身安全功能：由 panelGuard 中间件与平台认证/TLS 执行，不落地为网站安全策略行。
	return []models.SecurityPolicy{}, nil
}

// scenarioRefererExistsCondition 「Referer 存在」条件（@rx .+；空 Referer 不命中）。
func scenarioRefererExistsCondition() models.CustomRuleCondition {
	return models.CustomRuleCondition{
		Target:     "headers",
		HeaderName: "Referer",
		Operator:   "regex",
		Pattern:    ".+",
	}
}

// scenarioRefererOutsideCondition 「Referer 主机不在允许来源内」：允许来源
// 逐个元字符转义后拼锚定正则，Negate 取反（不在来源内=真）。
func scenarioRefererOutsideCondition(origins []string) (models.CustomRuleCondition, error) {
	pattern, err := scenarioRefererOriginPattern(origins)
	if err != nil {
		return models.CustomRuleCondition{}, err
	}
	return models.CustomRuleCondition{
		Target:     "headers",
		HeaderName: "Referer",
		Operator:   "regex",
		Pattern:    pattern,
		Negate:     true,
	}, nil
}

// scenarioRefererOriginPattern 来源白名单（Referer 或 Origin 共用）→ 精确边界正则：
// scheme 归一（去 http(s):// 与尾斜杠，若有路径后缀截去），支持 *.example.com 子域通配
// （不匹配裸 apex），其余主机逐字 QuoteMeta 防正则注入与 evil.com.evil.test 后缀欺骗，
// 锚定 ^https?://主机[:端口][/?#|$]。
func scenarioRefererOriginPattern(origins []string) (string, error) {
	alts := make([]string, 0, len(origins))
	for _, origin := range origins {
		host := strings.TrimSpace(origin)
		if lower := strings.ToLower(host); strings.HasPrefix(lower, "http://") {
			host = host[len("http://"):]
		} else if strings.HasPrefix(lower, "https://") {
			host = host[len("https://"):]
		}
		if slash := strings.IndexByte(host, '/'); slash >= 0 {
			host = host[:slash]
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			return "", &ValidationError{Key: "security.scenarioOriginInvalid"}
		}
		if strings.HasPrefix(host, "*.") {
			suffix := strings.TrimPrefix(host, "*.")
			if suffix == "" || strings.Contains(suffix, "*") {
				return "", &ValidationError{Key: "security.scenarioOriginInvalid"}
			}
			alts = append(alts, `(?:[a-z0-9-]+\.)+`+regexp.QuoteMeta(suffix))
			continue
		}
		if strings.Contains(host, "*") {
			return "", &ValidationError{Key: "security.scenarioOriginInvalid"}
		}
		alts = append(alts, regexp.QuoteMeta(host))
	}
	if len(alts) == 0 {
		return "", &ValidationError{Key: "security.scenarioOriginInvalid"}
	}
	pattern := "(?i)^https?://(?:" + strings.Join(alts, "|") + ")(?::\\d{1,5})?(?:[/?#]|$)"
	if err := validateCustomRulePattern("regex", pattern); err != nil {
		return "", err
	}
	return pattern, nil
}

// scenarioHotlinkExtensionPattern 保护扩展名 → URI 正则（REQUEST_URI 含查询串）。
func scenarioHotlinkExtensionPattern(extensions []string) (string, error) {
	cleaned := make([]string, 0, len(extensions))
	for _, ext := range extensions {
		ext = strings.ToLower(strings.TrimSpace(ext))
		if ext == "" || strings.ContainsAny(ext, ".?*+()[]{}|^$\\") {
			return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioHotlink}}
		}
		cleaned = append(cleaned, regexp.QuoteMeta(ext))
	}
	if len(cleaned) == 0 {
		return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioHotlink}}
	}
	pattern := "(?i)\\.(?:" + strings.Join(cleaned, "|") + ")(?:\\?|$)"
	if err := validateCustomRulePattern("regex", pattern); err != nil {
		return "", err
	}
	return pattern, nil
}

// scenarioStringListParam 读场景参数里的字符串数组（缺键返回 nil）。
func scenarioStringListParam(intent models.SecurityScenarioIntent, key, field string) ([]string, error) {
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return nil, nil
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	fieldRaw, okField := params[field]
	if !okField || len(fieldRaw) == 0 {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(fieldRaw, &out); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	return out, nil
}

// SecurityScenarioSiteRuleTemplate 每站点「站点规则」（防盗链 + CSRF 合并成
// 同一条策略）：防盗链规则（保护扩展名的 GET/HEAD + Referer 存在 + Referer
// 主机不在允许来源 → 拒绝；不带 Referer 放行）与 CSRF 规则（校验方法 + 同
// Referer 判定）按意图开关各出一条内嵌规则。两个子场景都未启用返回错误。
// scenarioHotlinkTemplate 跨站共用的防盗链全局策略模板（全系统 1 行策略 + 1 条共用规则）：
// 以通用字段引用比较「Referer 主机 != 当前请求 Host」，替代按站拼域名白名单正则。
func scenarioHotlinkTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameHotlink, models.PolicyTypeStage3)
	p.Mode = "custom_only"
	p.BlockPageID = models.BlockPageDefaultID
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioHotlink); err != nil {
		return nil, err
	} else if set {
		if err := scenarioBlockPageExists(page); err != nil {
			return nil, err
		}
		p.BlockPageID = page
	}
	if bsc, setBsc, errBsc := scenarioBlockStatusCodeOptional(intent, models.SecurityScenarioHotlink); errBsc != nil {
		return nil, errBsc
	} else if setBsc {
		p.BlockStatusCode = bsc
	}
	scenarioApplyObservationCustomPolicy(&p, intent, models.SecurityScenarioHotlink)
	if rm, _ := scenarioBlockResponseModeFor(intent, models.SecurityScenarioHotlink); rm != "auto" {
		p.BlockResponseMode = rm
	}

	extensions, err := scenarioStringListParam(intent, models.SecurityScenarioHotlink, "protected_extensions")
	if err != nil {
		return nil, err
	}
	if len(extensions) == 0 {
		var defaults struct {
			ProtectedExtensions []string `json:"protected_extensions"`
		}
		raw, _ := SecurityScenarioDefaultParams(models.SecurityScenarioHotlink)
		if err := json.Unmarshal(raw, &defaults); err != nil {
			return nil, err
		}
		extensions = defaults.ProtectedExtensions
	}
	extPattern, err := scenarioHotlinkExtensionPattern(extensions)
	if err != nil {
		return nil, err
	}
	conds := []models.CustomRuleCondition{
		{Target: "method", Operator: "in", Pattern: "GET,HEAD"},
		{Target: "uri", Operator: "regex", Pattern: extPattern},
		scenarioRefererExistsCondition(),
	}
	extraCond, hasExtra, err := scenarioExtraOriginsOutsideCondition(intent, models.SecurityScenarioHotlink)
	if err != nil {
		return nil, err
	}
	if hasExtra {
		conds = append(conds, extraCond)
	}
	conds = append(conds, scenarioSameOriginHostRefCondition())
	rules := []models.CustomRule{{
		ID: 1, Name: scenarioRuleNameHotlink, Enabled: true, Conditions: conds,
		ConditionLogic: "and", Action: scenarioCustomRuleAction(intent, models.SecurityScenarioHotlink), Score: 5,
	}}
	raw, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	p.CustomRules = raw
	return []models.SecurityPolicy{p}, nil
}

// scenarioCSRFProtectionTemplate 跨站共用的 CSRF 全局策略模板（全系统 1 行策略 + 1 条共用规则）。
func scenarioCSRFProtectionTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameCSRF, models.PolicyTypeStage3)
	p.Mode = "custom_only"
	p.BlockPageID = models.BlockPageDefaultID
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioCSRF); err != nil {
		return nil, err
	} else if set {
		if err := scenarioBlockPageExists(page); err != nil {
			return nil, err
		}
		p.BlockPageID = page
	}
	if bsc, setBsc, errBsc := scenarioBlockStatusCodeOptional(intent, models.SecurityScenarioCSRF); errBsc != nil {
		return nil, errBsc
	} else if setBsc {
		p.BlockStatusCode = bsc
	}
	scenarioApplyObservationCustomPolicy(&p, intent, models.SecurityScenarioCSRF)
	if rm, _ := scenarioBlockResponseModeFor(intent, models.SecurityScenarioCSRF); rm != "auto" {
		p.BlockResponseMode = rm
	}

	methods, err := scenarioStringListParam(intent, models.SecurityScenarioCSRF, "methods")
	if err != nil {
		return nil, err
	}
	if len(methods) == 0 {
		methods = []string{"POST", "PUT", "PATCH", "DELETE"}
	}
	joined := strings.ToUpper(strings.Join(methods, ","))
	if _, err := customRuleParseMethods(joined); err != nil {
		return nil, err
	}
	strictness := "session_cookie"
	exemptPaths := []string{}
	if raw, ok := intent.Params[models.SecurityScenarioCSRF]; ok && len(raw) > 0 {
		var params struct {
			Strictness  string   `json:"strictness"`
			ExemptPaths []string `json:"exempt_paths"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCSRF}}
		}
		if params.Strictness != "" {
			if params.Strictness != "session_cookie" && params.Strictness != "all_requests" {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCSRF}}
			}
			strictness = params.Strictness
		}
		if len(params.ExemptPaths) > 8 {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCSRF}}
		}
		for _, prefix := range params.ExemptPaths {
			t := strings.TrimSpace(prefix)
			if !ValidCRSExclusionPath(t) {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioCSRF}}
			}
			exemptPaths = append(exemptPaths, t)
		}
	}
	// 单条扁平 AND 德摩根拦截条件：受保护方法 ∧ [Cookie 非空（session_cookie 档）]
	// ∧ Origin 主机 ≠ 请求 Host ∧（若配白名单则 Origin 不在白名单）∧（若配豁免路径则 URI 不在前缀内）。
	// Origin 缺失时主机为空串同样不等于 Host 且不匹配白名单 → 空 Origin 受保护请求一并拦截（防 no-referrer 绕过）。
	conds := []models.CustomRuleCondition{
		{Target: "method", Operator: "in", Pattern: joined},
	}
	if strictness != "all_requests" {
		conds = append(conds, models.CustomRuleCondition{Target: "headers", HeaderName: "Cookie", Operator: "regex", Pattern: ".+"})
	}
	conds = append(conds, models.CustomRuleCondition{
		Target: "headers", HeaderName: "Origin", Operator: "equals", RefTarget: "request_host", RefHostOnly: true, Negate: true, TreatMissingAsEmpty: true,
	})
	if origins, errO := scenarioStringListParam(intent, models.SecurityScenarioCSRF, "allowed_origins"); errO != nil {
		return nil, errO
	} else if len(origins) > 0 {
		pattern, errP := scenarioRefererOriginPattern(origins)
		if errP != nil {
			return nil, errP
		}
		conds = append(conds, models.CustomRuleCondition{
			Target: "headers", HeaderName: "Origin", Operator: "regex", Pattern: pattern, Negate: true, TreatMissingAsEmpty: true,
		})
	}
	if len(exemptPaths) > 0 {
		quoted := make([]string, 0, len(exemptPaths))
		for _, prefix := range exemptPaths {
			quoted = append(quoted, regexp.QuoteMeta(prefix))
		}
		pat := "^(?:" + strings.Join(quoted, "|") + ")"
		if errV := validateCustomRulePattern("regex", pat); errV != nil {
			return nil, errV
		}
		conds = append(conds, models.CustomRuleCondition{Target: "uri", Operator: "regex", Pattern: pat, Negate: true})
	}
	rules := []models.CustomRule{{
		ID: 1, Name: scenarioRuleNameCSRF, Enabled: true, Conditions: conds,
		ConditionLogic: "and", Action: scenarioCustomRuleAction(intent, models.SecurityScenarioCSRF), Score: 5,
	}}
	raw, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	p.CustomRules = raw
	return []models.SecurityPolicy{p}, nil
}

// scenarioExtraOriginsOutsideCondition 场景额外信任来源（allowed_origins）非空时返回「不在额外来源内」条件。
func scenarioExtraOriginsOutsideCondition(intent models.SecurityScenarioIntent, key string) (models.CustomRuleCondition, bool, error) {
	extra, err := scenarioStringListParam(intent, key, "allowed_origins")
	if err != nil {
		return models.CustomRuleCondition{}, false, err
	}
	var cleaned []string
	for _, o := range extra {
		if t := strings.TrimSpace(o); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return models.CustomRuleCondition{}, false, nil
	}
	pattern, err := scenarioRefererOriginPattern(cleaned)
	if err != nil {
		return models.CustomRuleCondition{}, false, err
	}
	return models.CustomRuleCondition{
		Target: "headers", HeaderName: "Referer", Operator: "regex", Pattern: pattern, Negate: true,
	}, true, nil
}

func scenarioSameOriginHostRefCondition() models.CustomRuleCondition {
	return models.CustomRuleCondition{
		Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "request_host", RefHostOnly: true, Negate: true,
	}
}

func SecurityScenarioSiteRuleTemplate(site SecurityScenarioSiteFacts, intent models.SecurityScenarioIntent) (*models.SecurityPolicy, error) {
	intent = intent.Normalized()
	if strings.TrimSpace(site.Domain) == "" {
		return nil, &ValidationError{Key: "security.scenarioSiteInvalid", Args: []any{site.SiteID}}
	}
	hotlinkOn := intent.Enabled[models.SecurityScenarioHotlink]
	csrfOn := intent.Enabled[models.SecurityScenarioCSRF]
	if !hotlinkOn && !csrfOn {
		return nil, &ValidationError{Key: "security.scenarioSiteRuleDisabled"}
	}
	p := scenarioBasePolicy(fmt.Sprintf("%s %s", db.SecurityScenarioPolicyNameSiteRulePrefix, strings.TrimSpace(site.Domain)), models.PolicyTypeStage3)
	p.Mode = "custom_only"
	// 拦截页：各自 params.block_page（>0 须存在于库中）；合并行两者显式给了不同非零页时
	// 取 hotlink 显式值优先，其次 CSRF 显式值，缺省/0 用内置默认页。
	hp, hSet, errHP := scenarioBlockPageParam(intent, models.SecurityScenarioHotlink)
	if errHP != nil {
		return nil, errHP
	}
	cp, cSet, errCP := scenarioBlockPageParam(intent, models.SecurityScenarioCSRF)
	if errCP != nil {
		return nil, errCP
	}
	bpID := models.BlockPageDefaultID
	if hSet {
		bpID = hp
	} else if cSet {
		bpID = cp
	}
	if hSet || cSet {
		if err := scenarioBlockPageExists(bpID); err != nil {
			return nil, err
		}
	}
	p.BlockPageID = bpID
	hpS, _, errHBS := scenarioIntParamFromKey(intent, models.SecurityScenarioHotlink, "block_status_code")
	_ = hpS
	_ = errHBS
	if bscHL, setHL, errHL := scenarioBlockStatusCodeOptional(intent, models.SecurityScenarioHotlink); errHL != nil {
		return nil, errHL
	} else if setHL {
		p.BlockStatusCode = bscHL
	}
	if bscCS, setCS, errCS := scenarioBlockStatusCodeOptional(intent, models.SecurityScenarioCSRF); errCS != nil {
		return nil, errCS
	} else if setCS {
		p.BlockStatusCode = bscCS
	}
	// 合并行观察形态取主场景（防盗链优先，关则 CSRF）；两规则的动作各按
	// 自己场景的生效档（逐规则 log/block 可以不同）。
	primary := models.SecurityScenarioHotlink
	if !hotlinkOn {
		primary = models.SecurityScenarioCSRF
	}
	scenarioApplyObservationCustomPolicy(&p, intent, primary)

	rules := make([]models.CustomRule, 0, 2)
	if hotlinkOn {
		extensions, err := scenarioStringListParam(intent, models.SecurityScenarioHotlink, "protected_extensions")
		if err != nil {
			return nil, err
		}
		if len(extensions) == 0 {
			var defaults struct {
				ProtectedExtensions []string `json:"protected_extensions"`
			}
			raw, _ := SecurityScenarioDefaultParams(models.SecurityScenarioHotlink)
			if err := json.Unmarshal(raw, &defaults); err != nil {
				return nil, err
			}
			extensions = defaults.ProtectedExtensions
		}
		extPattern, err := scenarioHotlinkExtensionPattern(extensions)
		if err != nil {
			return nil, err
		}
		origins, err := scenarioSiteAllowedOrigins(site, intent, models.SecurityScenarioHotlink)
		if err != nil {
			return nil, err
		}
		outside, err := scenarioRefererOutsideCondition(origins)
		if err != nil {
			return nil, err
		}
		rules = append(rules, models.CustomRule{
			ID:      1,
			Name:    "scenario.hotlink",
			Enabled: true,
			Conditions: []models.CustomRuleCondition{
				{Target: "method", Operator: "in", Pattern: "GET,HEAD"},
				{Target: "uri", Operator: "regex", Pattern: extPattern},
				scenarioRefererExistsCondition(),
				outside,
			},
			ConditionLogic: "and",
			Action:         scenarioCustomRuleAction(intent, models.SecurityScenarioHotlink),
			Score:          5,
		})
	}
	if csrfOn {
		methods, err := scenarioStringListParam(intent, models.SecurityScenarioCSRF, "methods")
		if err != nil {
			return nil, err
		}
		if len(methods) == 0 {
			methods = []string{"POST", "PUT", "PATCH", "DELETE"}
		}
		joined := strings.ToUpper(strings.Join(methods, ","))
		if _, err := customRuleParseMethods(joined); err != nil {
			return nil, err
		}
		origins, err := scenarioSiteAllowedOrigins(site, intent, models.SecurityScenarioCSRF)
		if err != nil {
			return nil, err
		}
		outside, err := scenarioRefererOutsideCondition(origins)
		if err != nil {
			return nil, err
		}
		rules = append(rules, models.CustomRule{
			ID:      2,
			Name:    "scenario.csrf",
			Enabled: true,
			Conditions: []models.CustomRuleCondition{
				{Target: "method", Operator: "in", Pattern: joined},
				scenarioRefererExistsCondition(),
				outside,
			},
			ConditionLogic: "and",
			Action:         scenarioCustomRuleAction(intent, models.SecurityScenarioCSRF),
			Score:          5,
		})
	}
	encoded, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	p.CustomRules = encoded
	// 合并行拦截响应：防盗链显式非 auto 优先，其次 CSRF 非 auto。
	rmH, errH := scenarioBlockResponseModeFor(intent, models.SecurityScenarioHotlink)
	if errH != nil {
		return nil, errH
	}
	rmC, errC := scenarioBlockResponseModeFor(intent, models.SecurityScenarioCSRF)
	if errC != nil {
		return nil, errC
	}
	if rmH != "auto" {
		p.BlockResponseMode = rmH
	} else if rmC != "auto" {
		p.BlockResponseMode = rmC
	}
	return &p, nil
}

// scenarioSiteAllowedOrigins 站点自己的全部域名 ∪ 场景参数的允许来源。
func scenarioSiteAllowedOrigins(site SecurityScenarioSiteFacts, intent models.SecurityScenarioIntent, scenarioKey string) ([]string, error) {
	origins := []string{strings.TrimSpace(site.Domain)}
	for _, alt := range site.AltDomains {
		if trimmed := strings.TrimSpace(alt); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}
	extra, err := scenarioStringListParam(intent, scenarioKey, "allowed_origins")
	if err != nil {
		return nil, err
	}
	for _, origin := range extra {
		if trimmed := strings.TrimSpace(origin); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}
	return origins, nil
}

// ---- 托管哈希 ----

// scenarioHashRawMessage RawMessage 规范化：nil → null，其余紧凑化（空白不参与哈希）。
func scenarioHashRawMessage(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return json.RawMessage("null"), nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return json.RawMessage(buf.Bytes()), nil
}

// scenarioManagedHashFields 托管哈希的字段集：全部模板写入字段（读侧 JSON 键名）。
// 排除：id、name_key、description、enabled、updated_by/created_at/updated_at、
// scenario_key、managed_hash、内部缓存（json:"-"）——启用/备注/审计字段不参与
// 「已自定义」判定。RawMessage 形态字段取紧凑化值。
func scenarioManagedHashFields(p models.SecurityPolicy, store caddyConfigStore) (map[string]any, error) {
	raw := func(r json.RawMessage) any {
		v, err := scenarioHashRawMessage(r)
		if err != nil {
			return string(r)
		}
		return v
	}
	rawString := func(s string) any {
		if strings.TrimSpace(s) == "" {
			return json.RawMessage("null")
		}
		v, err := scenarioHashRawMessage(json.RawMessage(s))
		if err != nil {
			return s
		}
		return v
	}
	return map[string]any{
		"name": p.Name, "mode": p.Mode, "policy_type": p.PolicyType,
		"anomaly_threshold": p.AnomalyThreshold,
		"block_page_id":     p.BlockPageID, "block_status_code": p.BlockStatusCode,
		"block_response_mode": p.BlockResponseMode,
		"ip_acl_mode":         p.IPACLMode, "ip_acl_enabled": p.IPACLEnabled,
		"ip_acl_list": rawString(p.IPACLList), "ip_acl_list_refs": rawString(p.IPACLListRefs),
		"ip_whitelist_enabled": p.IPWhitelistEnabled,
		"ip_whitelist":         raw(p.IPWhitelist), "ip_whitelist_refs": rawString(p.IPWhitelistRefs),
		"ip_blacklist":    raw(p.IPBlacklist),
		"geoip_countries": raw(p.GeoIPCountries), "geoip_mode": p.GeoIPMode,
		"geoip_crawler_exempt": p.GeoIPCrawlerExempt, "geoip_crawler_engines": raw(p.GeoIPCrawlerEngines),
		"waf_check_response": p.WAFCheckResponse, "log_request_body": p.LogRequestBody,
		"crs_rule_groups": raw(p.CRSRuleGroups), "crs_excluded_rules": raw(p.CRSExcludedRules),
		"crs_direction": p.CRSDirection, "custom_rules": scenarioCustomRulesHashPayloadWithStore(p.CustomRules, store),
		"rule_pack_refs":    rawString(p.RulePackRefs),
		"human_verify_mode": p.HumanVerifyMode, "human_verify_type": p.HumanVerifyType,
		"human_verify_ttl": p.HumanVerifyTTL, "human_exempt_paths": raw(p.HumanExemptPaths),
		"cc_detect_enabled": p.CCDetectEnabled,
		"cc_rps_limit":      p.CCRPSLimit, "cc_rps_window": p.CCRPSWindow,
		"cc_4xx_ratio": p.CC4xxRatio, "cc_min_requests": p.CCMinRequests, "cc_4xx_count": p.CC4xxCount,
		"cc_session_anomaly": p.CCSessionAnomaly, "cc_session_ua_threshold": p.CCSessionUAThreshold,
		"cc_trigger_action": p.CCTriggerAction, "cc_queue_wait_sec": p.CCQueueWaitSec,
		"cc_path_rules": raw(p.CCPathRules), "queue_config": raw(p.QueueConfig),
		"trust_detection":                          p.TrustDetection,
		"response_headers_x_content_type_options":  p.ResponseHeadersXContentTypeOptions,
		"response_headers_referrer_policy":         p.ResponseHeadersReferrerPolicy,
		"response_headers_x_frame_options":         p.ResponseHeadersXFrameOptions,
		"response_headers_hsts_enabled":            p.ResponseHeadersHSTSEnabled,
		"response_headers_hsts_max_age":            p.ResponseHeadersHSTSMaxAge,
		"response_headers_hsts_include_subdomains": p.ResponseHeadersHSTSIncludeSubdomains,
		"response_headers_csp_mode":                p.ResponseHeadersCSPMode,
		"response_headers_csp_value":               p.ResponseHeadersCSPValue,
		"response_headers_csp_template":            p.ResponseHeadersCSPTemplate,
		"response_headers_csp_config":              rawString(p.ResponseHeadersCSPConfig),
		"policy_aux_config": func() any {
			t := strings.TrimSpace(string(p.PolicyAuxConfig))
			if t == "" || t == "{}" || t == "null" {
				return nil
			}
			return raw(p.PolicyAuxConfig)
		}(),
	}, nil
}

// SecurityScenarioManagedHash 场景托管哈希：模板字段的规范化 JSON 的 SHA-256
// （场景键入载荷，跨场景隔离）。应用层写入行时保存本值；「已自定义」=
// 当前行模板字段重算哈希与 ManagedHash 不同。
// scenarioCustomRulesHashPayload 把 custom_rules（模板内嵌对象或落库后的库表 ID 数组）
// 归一为「按 Name 排序、ID 清零」的规则内容数组参与托管哈希——保证存储形状差异不影响幂等与自定义判定。
func scenarioCustomRulesHashPayload(raw json.RawMessage) any {
	return scenarioCustomRulesHashPayloadWithStore(raw, nil)
}

func scenarioCustomRulesHashPayloadWithStore(raw json.RawMessage, store caddyConfigStore) any {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" {
		return json.RawMessage("[]")
	}
	var rules []models.CustomRule
	if strings.HasPrefix(trimmed, "[{") {
		rules = scenarioCustomRulesOf(&models.SecurityPolicy{CustomRules: raw})
	} else {
		rules = resolvePolicyCustomRules(raw, store)
	}
	if len(rules) == 0 {
		if v, err := scenarioHashRawMessage(raw); err == nil {
			return v
		}
		return string(raw)
	}
	for i := range rules {
		rules[i].ID = 0
		rules[i].Embedded = false
	}
	// 插入排序按稳定规则名升序（场景规则个位数条，零额外 import）。
	for i := 1; i < len(rules); i++ {
		for j := i; j > 0 && rules[j].Name < rules[j-1].Name; j-- {
			rules[j], rules[j-1] = rules[j-1], rules[j]
		}
	}
	return rules
}

func SecurityScenarioManagedHash(scenarioKey string, p models.SecurityPolicy) string {
	return securityScenarioManagedHashWithStore(scenarioKey, p, nil)
}

func securityScenarioManagedHashWithStore(scenarioKey string, p models.SecurityPolicy, store caddyConfigStore) string {
	fields, err := scenarioManagedHashFields(p, store)
	if err != nil {
		fields = map[string]any{"hash_error": true}
	}
	payload, err := json.Marshal(map[string]any{"scenario": scenarioKey, "fields": fields})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("%x", sum)
}

// SecurityScenarioIsCustomized 「已自定义」判定：”=尚未被场景应用写过（未
// 自定义，见 models.SecurityPolicy.ManagedHash 注释）；否则当前行模板字段
// 重算哈希与 ManagedHash 不同即为已自定义。
func SecurityScenarioIsCustomized(scenarioKey string, current models.SecurityPolicy) bool {
	if current.ManagedHash == "" {
		return false
	}
	return SecurityScenarioManagedHash(scenarioKey, current) != current.ManagedHash
}

// scenarioCCMultiplierFor 读取 cc 的 cc_multiplier 参数覆盖（>0 生效，上限 10 与倍率校验同域）。
func scenarioCCMultiplierFor(intent models.SecurityScenarioIntent, base float64) float64 {
	m := map[string]json.RawMessage{}
	if raw, ok := intent.Params[models.SecurityScenarioCC]; ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	raw, ok := m["cc_multiplier"]
	if !ok || len(raw) == 0 {
		return base
	}
	var v float64
	if json.Unmarshal(raw, &v) != nil || v <= 0 || v > 10 {
		return base
	}
	return v
}

// scenarioLevelParamsEffective 返回场景档位参数（level_param_keys 键）的最终生效值
// map：模板、视图 level_defaults_by_level、参数规范化与自定义判定共用同一函数。
func scenarioLevelParamsEffective(intent models.SecurityScenarioIntent, key string) (map[string]any, error) {
	out := map[string]any{}
	var m map[string]json.RawMessage
	if raw, ok := intent.Params[key]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
	}
	switch key {
	case models.SecurityScenarioWebAttack, models.SecurityScenarioDataLeak:
		strength, err := SecurityScenarioStrengthFor(intent, key)
		if err != nil {
			return nil, err
		}
		v := strength.WAFAnomalyThreshold
		if rawN, okN := m["anomaly_threshold"]; okN && len(rawN) > 0 && string(rawN) != "null" {
			n, okInt := rawIntField(m, "anomaly_threshold")
			if !okInt || !scenarioValidAnomalyThresholds[n] {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"anomaly_threshold"}}
			}
			v = n
		}
		out["anomaly_threshold"] = v
		if key == models.SecurityScenarioWebAttack {
			codes := scenarioRecommendedAttackTypesForLevel(strength.Level)
			if rawA, hasA := m["attack_types"]; hasA && len(rawA) > 0 && string(rawA) != "null" {
				var list []string
				if json.Unmarshal(rawA, &list) != nil {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"attack_types"}}
				}
				// 显式空数组按契约 = 全部启用；非空数组去重并校验分类码合法。
				if len(list) == 0 {
					codes = scenarioAllAttackTypeCodes()
				} else {
					seen := map[string]bool{}
					codes = codes[:0]
					for _, c := range list {
						if _, known := scenarioAttackTypeGroups[c]; !known {
							return nil, &ValidationError{Key: "security.scenarioAttackTypeInvalid", Args: []any{c}}
						}
						if !seen[c] {
							seen[c] = true
							codes = append(codes, c)
						}
					}
				}
			}
			out["attack_types"] = codes
			excludedCats := scenarioRecommendedExtraExcludedCategories(strength.Level)
			if rawE, hasE := m["excluded_categories"]; hasE && len(rawE) > 0 && string(rawE) != "null" {
				var list []string
				if json.Unmarshal(rawE, &list) != nil {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"excluded_categories"}}
				}
				excludedCats = []string{}
				seenC := map[string]bool{}
				for _, c := range list {
					c = strings.TrimSpace(c)
					if c == "" || seenC[c] {
						continue
					}
					seenC[c] = true
					excludedCats = append(excludedCats, c)
				}
			}
			out["excluded_categories"] = excludedCats
		}
		if key == models.SecurityScenarioDataLeak {
			hide := strength.Level != models.SecurityScenarioStrengthRelaxed && strength.Level != models.SecurityScenarioStrengthLenient
			if rawH, hasH := m["hide_server_tokens"]; hasH && len(rawH) > 0 && string(rawH) != "null" {
				var b bool
				if json.Unmarshal(rawH, &b) != nil {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"hide_server_tokens"}}
				}
				hide = b
			}
			out["hide_server_tokens"] = hide
		}
	case models.SecurityScenarioResponseHeaders:
		vals, _, _, _, _, err := resolveScenarioHeadersLevel(intent)
		if err != nil {
			return nil, err
		}
		out["hsts_enabled"] = vals.HSTSEnabled
		out["hsts_max_age"] = vals.HSTSMaxAgeSec
		out["csp_mode"] = vals.CSPMode
		out["x_frame_options"] = vals.XFrameOptions
		out["x_content_type_options"] = vals.XContentTypeOptions
		out["hsts_include_subdomains"] = vals.HSTSIncludeSubdomains
		out["referrer_policy"] = vals.ReferrerPolicy
	case models.SecurityScenarioCC:
		strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
		if err != nil {
			return nil, err
		}
		mult := strength.CCMultiplier
		if rawM, hasM := m["cc_multiplier"]; hasM && len(rawM) > 0 && string(rawM) != "null" {
			var v float64
			if json.Unmarshal(rawM, &v) != nil || v <= 0 || v > 10 {
				return nil, &ValidationError{Key: "security.scenarioOverrideInvalid", Args: []any{"cc_multiplier", v}}
			}
			mult = v
		}
		out["cc_multiplier"] = mult
		ratioBase, minBase, uaBase, _ := scenarioCCLevelThresholdMatrix(strength.Level)
		ratioOpt, errR := parseOptionalScenarioInt(m, "cc_4xx_ratio", 0, 100)
		if errR != nil {
			return nil, errR
		}
		if ratioOpt != nil {
			ratioBase = *ratioOpt
		}
		minOpt, errM := parseOptionalScenarioInt(m, "cc_min_requests", 5, 500)
		if errM != nil {
			return nil, errM
		}
		if minOpt != nil {
			minBase = *minOpt
		}
		uaOpt, errU := parseOptionalScenarioInt(m, "cc_ua_threshold", 1, 1000)
		if errU != nil {
			return nil, errU
		}
		if uaOpt != nil {
			uaBase = *uaOpt
		}
		out["cc_4xx_ratio"] = ratioBase
		out["cc_min_requests"] = minBase
		out["cc_ua_threshold"] = uaBase
		winBase := scenarioCCWindowForLevel(strength.Level)
		if wOpt, errW := parseOptionalScenarioInt(m, "cc_window_sec", 1, 300); errW != nil {
			return nil, errW
		} else if wOpt != nil {
			winBase = *wOpt
		}
		out["cc_window_sec"] = winBase
		countBase, sessionBase := scenarioCCLevelCountAndSession(strength.Level)
		anomParams, anomErr := scenarioAnomalyCardParams(intent)
		if anomErr != nil {
			return nil, anomErr
		}
		if anomParams.count != nil {
			countBase = *anomParams.count
		}
		if anomParams.session != nil {
			sessionBase = *anomParams.session
		}
		out["cc_4xx_count"] = countBase
		out["cc_session_anomaly"] = sessionBase
		codes := slices.Clone(strength.ErrorRateCodes)
		if len(codes) == 0 {
			codes = []int{401, 403, 404, 429}
		}
		win := scenarioErrorRateWindowFor(strength.Level)
		maxReq := strength.ErrorRateCount
		if maxReq < 1 {
			maxReq = 60
		}
		if arrRaw, hasC := m["status_codes"]; hasC && len(arrRaw) > 0 && string(arrRaw) != "null" {
			var arr []int
			if json.Unmarshal(arrRaw, &arr) != nil || len(arr) == 0 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"status_codes"}}
			}
			for _, code := range arr {
				if code < 400 || code > 499 {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"status_codes"}}
				}
			}
			codes = arr
		}
		if wRaw, hasW := m["window_sec"]; hasW && len(wRaw) > 0 && string(wRaw) != "null" {
			n, okN := rawIntField(m, "window_sec")
			if !okN || n < 1 || n > 86400 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"window_sec"}}
			}
			win = n
		}
		if rRaw, hasR := m["max_requests"]; hasR && len(rRaw) > 0 && string(rRaw) != "null" {
			n, okN := rawIntField(m, "max_requests")
			if !okN || n < 1 || n > 100000 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"max_requests"}}
			}
			maxReq = n
		}
		out["status_codes"] = codes
		out["window_sec"] = win
		out["max_requests"] = maxReq
	case models.SecurityScenarioLoginProtect:
		strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioLoginProtect)
		if err != nil {
			return nil, err
		}
		v := strength.LoginFailures
		if rawN, hasN := m["login_failures"]; hasN && len(rawN) > 0 && string(rawN) != "null" {
			n, okN := rawIntField(m, "login_failures")
			if !okN || n < 1 || n > scenarioLoginFailuresMax {
				return nil, &ValidationError{Key: "security.scenarioOverrideInvalid", Args: []any{"login_failures", n}}
			}
			v = n
		}
		out["login_failures"] = v
	case models.SecurityScenarioErrorRateLimit:
		// 已并入统一 CC 卡：状态码限次的覆盖参数读取 cc 卡参数，强度跟随统一 CC 卡档位。
		m, err := scenarioParamsObject(intent, models.SecurityScenarioCC)
		if err != nil {
			return nil, err
		}
		strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
		if err != nil {
			return nil, err
		}
		codes := slices.Clone(strength.ErrorRateCodes)
		if len(codes) == 0 {
			codes = []int{401, 403, 404, 429}
		}
		win := scenarioErrorRateWindowFor(strength.Level)
		maxReq := strength.ErrorRateCount
		if maxReq < 1 {
			maxReq = 60
		}
		if m != nil {
			if arrRaw, hasC := m["status_codes"]; hasC && len(arrRaw) > 0 && string(arrRaw) != "null" {
				var arr []int
				if json.Unmarshal(arrRaw, &arr) != nil || len(arr) == 0 {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"status_codes"}}
				}
				for _, code := range arr {
					if code < 400 || code > 499 {
						return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"status_codes"}}
					}
				}
				codes = arr
			}
			if wRaw, hasW := m["window_sec"]; hasW && len(wRaw) > 0 && string(wRaw) != "null" {
				n, okN := rawIntField(m, "window_sec")
				if !okN || n < 1 || n > 86400 {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"window_sec"}}
				}
				win = n
			}
			if rRaw, hasR := m["max_requests"]; hasR && len(rRaw) > 0 && string(rRaw) != "null" {
				n, okN := rawIntField(m, "max_requests")
				if !okN || n < 1 || n > 100000 {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"max_requests"}}
				}
				maxReq = n
			}
		}
		out["status_codes"] = codes
		out["window_sec"] = win
		out["max_requests"] = maxReq
	case models.SecurityScenarioWaitingRoom:
		strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioWaitingRoom)
		if err != nil {
			return nil, err
		}
		base := scenarioScaleProfiles[waitingRoomReferenceScale(intent)]
		maxActive := int(math.Ceil(float64(base.MaxActive) * strength.WaitingRoomMultiplier))
		capacity := base.QueueCapacity
		if rawM, hasM := m["max_active"]; hasM && len(rawM) > 0 && string(rawM) != "null" {
			n, okN := rawIntField(m, "max_active")
			if !okN || n < 1 || n > scenarioWaitingRoomLimitMax {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"max_active"}}
			}
			maxActive = n
		}
		if rawC, hasC := m["capacity"]; hasC && len(rawC) > 0 && string(rawC) != "null" {
			n, okN := rawIntField(m, "capacity")
			if !okN || n < 1 || n > scenarioWaitingRoomLimitMax {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"capacity"}}
			}
			capacity = n
		}
		// ttl_minutes 是业务键（Settings 提交，不在 level_param_keys）：0=跟随规模档基准，1..1440 覆盖。
		if rawT, hasT := m["ttl_minutes"]; hasT && len(rawT) > 0 && string(rawT) != "null" {
			n, okN := rawIntField(m, "ttl_minutes")
			if !okN || n < 0 || n > 1440 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"ttl_minutes"}}
			}
		}
		out["max_active"] = maxActive
		out["capacity"] = capacity
	case models.SecurityScenarioAutoban:
		strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioAutoban)
		if err != nil {
			return nil, err
		}
		// 五档独立推荐（任意两档不共用同一组值）：阈值 / 封禁分钟（白名单映射）/ 窗口分钟 / 升级策略。
		specs := map[string][4]any{
			models.SecurityScenarioStrengthRelaxed:  {400, 10, 10, "off"},
			models.SecurityScenarioStrengthLenient:  {300, 30, 10, "off"},
			models.SecurityScenarioStrengthStandard: {150, 60, 10, "off"},
			models.SecurityScenarioStrengthStrict:   {100, 360, 10, "standard"},
			models.SecurityScenarioStrengthTightest: {50, 1440, 10, "aggressive"},
		}
		sp := specs[strength.Level]
		threshold, durMin, winMin := sp[0].(int), sp[1].(int), sp[2].(int)
		escalation := sp[3].(string)
		if rawT, hasT := m["autoban_threshold"]; hasT && len(rawT) > 0 && string(rawT) != "null" {
			n, okN := rawIntField(m, "autoban_threshold")
			if !okN || n < 1 || n > 10000 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"autoban_threshold"}}
			}
			threshold = n
		}
		if rawD, hasD := m["autoban_duration_minutes"]; hasD && len(rawD) > 0 && string(rawD) != "null" {
			n, okN := rawIntField(m, "autoban_duration_minutes")
			if !okN {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"autoban_duration_minutes"}}
			}
			if _, okS := autobanDurationMinutesToString(n); !okS {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"autoban_duration_minutes"}}
			}
			durMin = n
		} else if rawS, hasS := m["autoban_duration"]; hasS && len(rawS) > 0 && string(rawS) != "null" {
			var ds string
			if json.Unmarshal(rawS, &ds) == nil && ds != "" {
				mins, okM := autobanDurationStringToMinutes(ds)
				if !okM {
					return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"autoban_duration"}}
				}
				durMin = mins
			}
		}
		if rawW, hasW := m["autoban_window_minutes"]; hasW && len(rawW) > 0 && string(rawW) != "null" {
			n, okN := rawIntField(m, "autoban_window_minutes")
			if !okN || n < 1 || n > 60 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"autoban_window_minutes"}}
			}
			winMin = n
		}
		if rawE, hasE := m["autoban_escalation"]; hasE && len(rawE) > 0 && string(rawE) != "null" {
			var es string
			if json.Unmarshal(rawE, &es) != nil || !ValidAutobanEscalation(es) {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"autoban_escalation"}}
			}
			escalation = es
		}
		durStr, _ := autobanDurationMinutesToString(durMin)
		out["autoban_threshold"] = threshold
		out["autoban_duration_minutes"] = durMin
		out["autoban_duration"] = durStr
		out["autoban_window_minutes"] = winMin
		out["autoban_escalation"] = escalation
	}
	return out, nil
}

func autobanDurationMinutesToString(mins int) (string, bool) {
	switch mins {
	case 0:
		return "permanent", true
	case 10:
		return "10m", true
	case 30:
		return "30m", true
	case 60:
		return "1h", true
	case 360:
		return "6h", true
	case 720:
		return "12h", true
	case 1440:
		return "24h", true
	}
	return "", false
}

func autobanDurationStringToMinutes(s string) (int, bool) {
	switch s {
	case "10m":
		return 10, true
	case "30m":
		return 30, true
	case "1h":
		return 60, true
	case "6h":
		return 360, true
	case "12h":
		return 720, true
	case "24h":
		return 1440, true
	case "permanent":
		return 0, true
	}
	return 0, false
}

func scenarioAllAttackTypeCodes() []string {
	out := make([]string, 0, len(scenarioRequestGroupsAllCodes))
	for _, g := range scenarioRequestGroupsAllCodes {
		out = append(out, scenarioRequestGroupCategory(g))
	}
	return out
}

func scenarioRecommendedAttackTypesForLevel(level string) []string {
	tier := "all"
	switch level {
	case models.SecurityScenarioStrengthRelaxed:
		tier = "injection_and_rce"
	case models.SecurityScenarioStrengthLenient:
		tier = "plus_protocol"
	}
	ex := scenarioRequestGroupExclusions(tier)
	exSet := map[string]bool{}
	for _, e := range ex {
		exSet[e.Target] = true
	}
	out := []string{}
	for _, g := range scenarioRequestGroupsAllCodes {
		if !exSet[g] {
			out = append(out, scenarioRequestGroupCategory(g))
		}
	}
	return out
}

// scenarioLevelRequestGroupExclusions 档位规则组排除：显式给出 attack_types 数组时以用户选择为准，
// 未给出时按强度档 RequestGroups 推荐组集排除。
func scenarioLevelRequestGroupExclusions(intent models.SecurityScenarioIntent, strength SecurityScenarioStrength) []CRSExcludedEntry {
	if raw, ok := intent.Params[models.SecurityScenarioWebAttack]; ok && len(raw) > 0 {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) == nil {
			if arr, has := m["attack_types"]; has && len(arr) > 0 && string(arr) != "null" {
				return nil
			}
		}
	}
	return scenarioRequestGroupExclusions(strength.RequestGroups)
}

func scenarioErrorRateWindowFor(level string) int {
	switch level {
	case models.SecurityScenarioStrengthRelaxed:
		return 120
	case models.SecurityScenarioStrengthLenient:
		return 90
	case models.SecurityScenarioStrengthStandard:
		return 60
	case models.SecurityScenarioStrengthStrict:
		return 45
	case models.SecurityScenarioStrengthTightest:
		return 30
	}
	return 60
}

func scenarioBlockResponseModeFor(intent models.SecurityScenarioIntent, key string) (string, error) {
	raw, ok := intent.Params[key]
	if !ok || len(raw) == 0 {
		return "auto", nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	b, has := m["block_response_mode"]
	if !has || len(b) == 0 || string(b) == "null" {
		return "auto", nil
	}
	var mode string
	if json.Unmarshal(b, &mode) != nil {
		return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"block_response_mode"}}
	}
	switch mode {
	case "", "auto":
		return "auto", nil
	case "html", "json":
		return mode, nil
	}
	return "", &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"block_response_mode"}}
}

func parseOptionalScenarioInt(m map[string]json.RawMessage, key string, lo, hi int) (*int, error) {
	b, has := m[key]
	if !has || len(b) == 0 || string(b) == "null" {
		return nil, nil
	}
	var n int
	if json.Unmarshal(b, &n) != nil || n < lo || n > hi {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	return &n, nil
}

func parseOptionalScenarioBool(m map[string]json.RawMessage, key string) (*bool, error) {
	b, has := m[key]
	if !has || len(b) == 0 || string(b) == "null" {
		return nil, nil
	}
	var v bool
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	return &v, nil
}

func scenarioParamsObject(intent models.SecurityScenarioIntent, scenarioKey string) (map[string]json.RawMessage, error) {
	raw, ok := intent.Params[scenarioKey]
	if !ok || len(raw) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{scenarioKey}}
	}
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	return m, nil
}

// scenarioCCCardWindowAndQueue 卡 1（CC 流量防护）窗口与排队等待覆盖（未给/null 跟随基准）。
func scenarioCCCardWindowAndQueue(intent models.SecurityScenarioIntent) (win *int, qwait *int, err error) {
	m, err := scenarioParamsObject(intent, models.SecurityScenarioCC)
	if err != nil {
		return nil, nil, err
	}
	win, err = parseOptionalScenarioInt(m, "cc_window_sec", 1, 300)
	if err != nil {
		return nil, nil, err
	}
	qwait, err = parseOptionalScenarioInt(m, "cc_queue_wait_sec", 0, 300)
	if err != nil {
		return nil, nil, err
	}
	return win, qwait, nil
}

type scenarioAnomalyOverrides struct {
	rps        *int
	ratio      *int
	count      *int
	minReq     *int
	ua         *int
	session    *bool
	statusRate *bool
}

// scenarioAnomalyCardParams 卡 2（异常行为限制，errorRateLimit）异常判据与状态码限次子开关覆盖。
func scenarioAnomalyCardParams(intent models.SecurityScenarioIntent) (scenarioAnomalyOverrides, error) {
	var out scenarioAnomalyOverrides
	m, err := scenarioParamsObject(intent, models.SecurityScenarioCC)
	if err != nil {
		return out, err
	}
	if out.rps, err = parseOptionalScenarioInt(m, "cc_rps_limit", 1, 100000); err != nil {
		return out, err
	}
	if out.ratio, err = parseOptionalScenarioInt(m, "cc_4xx_ratio", 0, 100); err != nil {
		return out, err
	}
	// cc_4xx_count 合法域：0（关）或 5..500（1..4 会被引擎抬到 5，拒收避免假预览）。
	if rawC, hasC := m["cc_4xx_count"]; hasC && len(rawC) > 0 && string(rawC) != "null" {
		var n int
		if json.Unmarshal(rawC, &n) != nil || n < 0 || (n > 0 && n < 5) || n > 500 {
			return out, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"cc_4xx_count"}}
		}
		out.count = &n
	}
	if out.minReq, err = parseOptionalScenarioInt(m, "cc_min_requests", 5, 500); err != nil {
		return out, err
	}
	if out.ua, err = parseOptionalScenarioInt(m, "cc_ua_threshold", 1, 1000); err != nil {
		return out, err
	}
	if out.session, err = parseOptionalScenarioBool(m, "cc_session_anomaly"); err != nil {
		return out, err
	}
	if out.statusRate, err = parseOptionalScenarioBool(m, "status_rate_limit_enabled"); err != nil {
		return out, err
	}
	// 存量兼容：旧「指定状态码限次」开启且未显式给绝对次数时，落在统一 4xx 次数合法域内的 max_requests 原值并入 cc_4xx_count。
	if out.statusRate != nil && *out.statusRate && out.count == nil {
		if rawM, hasM := m["max_requests"]; hasM && len(rawM) > 0 && string(rawM) != "null" {
			var maxR int
			if json.Unmarshal(rawM, &maxR) == nil && maxR >= 5 && maxR <= 500 {
				out.count = &maxR
			}
		}
	}
	return out, nil
}

// scenarioCCParamsValidate 纯参数校验（不依赖场景是否启用）：意图写入入口统一调用，
// 保证关闭状态下的卡 1 与卡 2 参数也不会以引擎不支持的值写入存储。
func scenarioCCParamsValidate(intent models.SecurityScenarioIntent) error {
	if _, _, err := scenarioCCCardWindowAndQueue(intent); err != nil {
		return err
	}
	if _, err := scenarioAnomalyCardParams(intent); err != nil {
		return err
	}
	return nil
}

func scenarioLevelParamsCanonical(v map[string]any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func copyIntentParamsMap(raw map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(raw))
	for k, v := range raw {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out
}

// normalizeScenarioLevelParamOverrides 把 params[key] 的档位参数规范化为：
//   - 与当前档推荐值一致 → 删除全部档位参数键（保留非档位业务键）；
//   - 偏离推荐值 → 统一写成 scenarioLevelParamsEffective 的扁平生效值（删除旧嵌套写法），保证幂等。
func normalizeScenarioLevelParamOverrides(intent *models.SecurityScenarioIntent) {
	if intent == nil {
		return
	}
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	for _, catEntry := range securityScenarioCatalog {
		key := catEntry.Key
		lKeys := catEntry.LevelParamKeys
		if len(lKeys) == 0 {
			continue
		}
		raw, hasRaw := intent.Params[key]
		var m map[string]json.RawMessage
		if hasRaw && len(raw) > 0 {
			_ = json.Unmarshal(raw, &m)
		}
		if m == nil {
			m = map[string]json.RawMessage{}
		}
		lSet := map[string]bool{}
		for _, lk := range lKeys {
			lSet[lk] = true
		}
		for _, lk := range scenarioLevelParamLegacyKeys(key) {
			lSet[lk] = true
		}
		baseParams := map[string]json.RawMessage{}
		for k, v := range m {
			if !lSet[k] {
				baseParams[k] = v
			}
		}
		baseIntent := *intent
		baseIntent.Params = copyIntentParamsMap(intent.Params)
		if len(baseParams) > 0 {
			b, _ := json.Marshal(baseParams)
			baseIntent.Params[key] = b
		} else {
			delete(baseIntent.Params, key)
		}
		effNow, errNow := scenarioLevelParamsEffective(*intent, key)
		effBase, errBase := scenarioLevelParamsEffective(baseIntent, key)
		if errNow != nil || errBase != nil {
			continue // 非法参数原样保留，交由模板校验报错，绝不静默删键吞错
		}
		if scenarioLevelParamsCanonical(effNow) == scenarioLevelParamsCanonical(effBase) {
			// 与当前档推荐一致：删全部档位参数键（保留非档位业务键）。
			if len(baseParams) == 0 {
				delete(intent.Params, key)
			} else {
				b, _ := json.Marshal(baseParams)
				intent.Params[key] = b
			}
		}
		// 偏离：原样保留 params[key]（不抹掉 csp.value / include_subdomains 等旧嵌套细节）。
	}
}

func scenarioLevelParamLegacyKeys(key string) []string {
	switch key {
	case models.SecurityScenarioResponseHeaders:
		return []string{"hsts", "csp"}
	case models.SecurityScenarioAutoban:
		return []string{"autoban_duration"}
	}
	return nil
}

// scenarioWaitingRoomLimitMax 等待室名额/容量硬上界（对齐引擎 lbhuman queueLimitMax）。
const scenarioWaitingRoomLimitMax = 100000

// scenarioRecommendedExtraExcludedCategories 额外分类（固定 15 组之外的 CRS 分类）五档推荐排除集：
// 标准/偏严/最严 = 空（全启用）；偏宽 = IIS/Ruby 专属泄露等辅助分类；宽松在偏宽基础上再排除
// 通用信息泄露与 Java/PHP 泄露。保留 Webshell 后门与 SQL 泄露等核心检测，绝不选 901/949/959
// 计分与初始化基础设施分类（其规则本就不可被排除）。排除集随档位单调收窄（宽松 ⊇ 偏宽 ⊇ 标准）。
func scenarioRecommendedExtraExcludedCategories(level string) []string {
	lenient := []string{CRSCategoryResponseIISDisclosure, CRSCategoryResponseRubyDisclosure}
	switch level {
	case models.SecurityScenarioStrengthRelaxed:
		return append(slices.Clone(lenient),
			CRSCategoryResponseInfoDisclosure, CRSCategoryResponseJavaDisclosure, CRSCategoryResponsePHPDisclosure)
	case models.SecurityScenarioStrengthLenient:
		return lenient
	default:
		return []string{}
	}
}

// scenarioExtraCategoryExclusions 按最终生效的 excluded_categories（显式参数优先，
// 未给键取当前档推荐）把额外分类下的全部规则 ID 转为规则排除。
func scenarioExtraCategoryExclusions(intent models.SecurityScenarioIntent) []CRSExcludedEntry {
	lv, err := scenarioLevelParamsEffective(intent, models.SecurityScenarioWebAttack)
	if err != nil {
		return nil
	}
	cats, _ := lv["excluded_categories"].([]string)
	if len(cats) == 0 {
		return nil
	}
	index := GetCRSRuleIndex()
	if index == nil {
		return nil
	}
	wanted := map[string]bool{}
	for _, code := range cats {
		code = strings.TrimSpace(code)
		if code == "" {
			continue
		}
		if _, isFixed := scenarioAttackTypeGroups[code]; isFixed {
			continue
		}
		wanted[code] = true
	}
	if len(wanted) == 0 {
		return nil
	}
	out := []CRSExcludedEntry{}
	seen := map[string]bool{}
	for _, r := range index.Rules {
		if !wanted[r.Category] || seen[r.ID] || CRSExclusionTargetRemovesInfra(r.ID) {
			continue
		}
		seen[r.ID] = true
		out = append(out, CRSExcludedEntry{Target: r.ID, Scope: "all", ListRefs: []int64{}})
	}
	return out
}

func intentSiteType(intent models.SecurityScenarioIntent) string {
	raw, ok := intent.Params[models.SecurityScenarioResponseHeaders]
	if !ok || len(raw) == 0 {
		return ""
	}
	var p struct {
		SiteType string `json:"site_type"`
	}
	_ = json.Unmarshal(raw, &p)
	return p.SiteType
}

func scenarioValidReferrerPolicy(v string) bool {
	switch v {
	case "", "off", "strict-origin-when-cross-origin", "no-referrer":
		return true
	default:
		return false
	}
}

func scenarioHeadersReferrerForLevel(level string) string {
	switch level {
	case models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient:
		return "off"
	case models.SecurityScenarioStrengthStrict:
		return "strict-origin-when-cross-origin"
	case models.SecurityScenarioStrengthTightest:
		return "no-referrer"
	default:
		return "strict-origin-when-cross-origin"
	}
}

func scenarioBoolParamDefault(intent models.SecurityScenarioIntent, scenarioKey, paramKey string, fallback bool) (bool, error) {
	raw, ok := intent.Params[scenarioKey]
	if !ok || len(raw) == 0 {
		return fallback, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{scenarioKey}}
	}
	b, has := m[paramKey]
	if !has || len(b) == 0 || string(b) == "null" {
		return fallback, nil
	}
	var v bool
	if err := json.Unmarshal(b, &v); err != nil {
		return false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{paramKey}}
	}
	return v, nil
}

func scenarioIntParamFromKey(intent models.SecurityScenarioIntent, scenarioKey, paramKey string) (int, bool, error) {
	raw, ok := intent.Params[scenarioKey]
	if !ok || len(raw) == 0 {
		return 0, false, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0, false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{scenarioKey}}
	}
	b, has := m[paramKey]
	if !has || len(b) == 0 || string(b) == "null" {
		return 0, false, nil
	}
	n, okN := rawIntField(m, paramKey)
	if !okN {
		return 0, false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{paramKey}}
	}
	return n, true, nil
}

func scenarioBlockStatusCodeOptional(intent models.SecurityScenarioIntent, scenarioKey string) (int, bool, error) {
	n, set, err := scenarioIntParamFromKey(intent, scenarioKey, "block_status_code")
	if err != nil {
		return 0, false, err
	}
	if !set {
		return 0, false, nil
	}
	if !ValidBlockStatusCode(n) {
		return 0, false, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"block_status_code"}}
	}
	return n, true, nil
}

func scenarioBlockStatusCodeParam(intent models.SecurityScenarioIntent, scenarioKey string) (int, error) {
	n, _, err := scenarioBlockStatusCodeOptional(intent, scenarioKey)
	return n, err
}
