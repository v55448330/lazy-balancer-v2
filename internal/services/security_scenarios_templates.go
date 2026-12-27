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
	"encoding/json"
	"fmt"
	"math"
	"regexp"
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
	ID           string   `json:"id"`
	PathPrefixes []string `json:"path_prefixes"`
	Methods      []string `json:"methods"`
	WindowSec    int      `json:"window_sec"`
	MaxRequests  int      `json:"max_requests"`
	StatusCodes  []int    `json:"status_codes"`
	Action       string   `json:"action"`
}

// scenarioQueueConfig queue_config 对象（与写侧 ccQueueConfigPayload 同形状）。
type scenarioQueueConfig struct {
	MaxActive  int `json:"max_active"`
	Capacity   int `json:"capacity"`
	TTLMinutes int `json:"ttl_minutes"`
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
	switch scenarioKey {
	case models.SecurityScenarioWebAttack:
		return scenarioWebAttackTemplate(intent, scenarioStrength)
	case models.SecurityScenarioDataLeak:
		return scenarioDataLeakTemplates(intent, scenarioStrength)
	case models.SecurityScenarioSensitiveFiles:
		return scenarioSensitiveFilesTemplate(intent)
	case models.SecurityScenarioTrustSources:
		return scenarioTrustSourcesTemplate(intent)
	case models.SecurityScenarioCC, models.SecurityScenarioPathRateLimit,
		models.SecurityScenarioLoginProtect, models.SecurityScenarioErrorRateLimit,
		models.SecurityScenarioWaitingRoom:
		return scenarioCCFamilyTemplates(scenarioKey, intent, scenarioStrength)
	case models.SecurityScenarioThreatIntel:
		policy, err := scenarioThreatIntelTemplate(intent)
		if err != nil {
			return nil, err
		}
		return []models.SecurityPolicy{policy}, nil
	case models.SecurityScenarioGeo:
		return scenarioGeoTemplate(intent)
	case models.SecurityScenarioAdminProtect:
		// 后台保护改为面板管理端口守卫（非策略行，先例=autoban）：地址校验
		// 留在模板层（构建即报错），不再产出任何策略行。
		return scenarioAdminProtectTemplates(intent)
	case models.SecurityScenarioListLinkage:
		return scenarioListLinkageTemplates(
			scenarioObservationModeFor(intent, models.SecurityScenarioThreatIntel),
			scenarioObservationModeFor(intent, models.SecurityScenarioAutoban)), nil
	case models.SecurityScenarioAutoban, models.SecurityScenarioFalsePositive:
		// 自动封禁是全局配置（SecurityScenarioAutobanTemplate）；误报优化
		// 写进 webAttack 策略的规则排除——两者都无独立策略行。
		return []models.SecurityPolicy{}, nil
	case models.SecurityScenarioVirtualPatch:
		return scenarioVirtualPackTemplate(intent, entitlement.RulePackCatalog())
	case models.SecurityScenarioResponseHeaders:
		return scenarioResponseHeadersTemplate(intent)
	}
	return nil, &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{scenarioKey}}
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
		sel := entitlement.RulePackSelection{PackID: pack.PackID}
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

// mergeScenarioGroupExclusions 合并多路组排除：组号条目去重后按请求方向组序
// 规范输出，非组号条目（规则 ID 作用域条目等）保留原相对顺序排在组条目之后
// ——排除清单参与托管哈希，顺序必须稳定。
func mergeScenarioGroupExclusions(lists ...[]CRSExcludedEntry) []CRSExcludedEntry {
	groups := map[string]bool{}
	var others []CRSExcludedEntry
	for _, list := range lists {
		for _, e := range list {
			if scenarioRequestGroupSet[e.Target] {
				groups[e.Target] = true
				continue
			}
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
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameWebAttack, models.PolicyTypeStage3)
	p.Mode = scenarioEffectiveModeFor(intent, models.SecurityScenarioWebAttack)
	p.AnomalyThreshold = strength.WAFAnomalyThreshold
	p.CRSDirection = models.CRSDirectionRequest
	p.BlockPageID = models.BlockPageDefaultID
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioWebAttack); err != nil {
		return nil, err
	} else if set {
		p.BlockPageID = page
	}
	attackExcluded, err := scenarioDisabledAttackTypeGroups(intent)
	if err != nil {
		return nil, err
	}
	excludedRuleIDs, err := scenarioExcludedRuleIDs(intent)
	if err != nil {
		return nil, err
	}
	exclusions := mergeScenarioGroupExclusions(
		scenarioRequestGroupExclusions(strength.RequestGroups),
		attackGroupExclusions(attackExcluded),
		scenarioRuleIDExclusions(excludedRuleIDs),
	)
	if intent.Enabled[models.SecurityScenarioFalsePositive] {
		exclusions = append(exclusions,
			CRSExcludedEntry{Target: "920273", Scope: "all", ListRefs: []int64{}},
			CRSExcludedEntry{Target: "942431", Scope: "all", ListRefs: []int64{}},
		)
	}
	if len(exclusions) > 0 {
		raw, err := json.Marshal(exclusions)
		if err != nil {
			return nil, err
		}
		p.CRSExcludedRules = raw
	}
	return []models.SecurityPolicy{p}, nil
}

// scenarioDataLeakTemplates 信息防泄漏一条：WAF 响应方向全集（响应安全头已是独立场景）。
func scenarioDataLeakTemplates(intent models.SecurityScenarioIntent, strength SecurityScenarioStrength) ([]models.SecurityPolicy, error) {
	waf := scenarioBasePolicy(db.SecurityScenarioPolicyNameDataLeakWAFResponse, models.PolicyTypeStage3)
	waf.Mode = scenarioEffectiveModeFor(intent, models.SecurityScenarioDataLeak)
	waf.AnomalyThreshold = strength.WAFAnomalyThreshold
	waf.CRSDirection = models.CRSDirectionResponse
	waf.WAFCheckResponse = true
	waf.BlockPageID = models.BlockPageDefaultID
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioDataLeak); err != nil {
		return nil, err
	} else if set {
		waf.BlockPageID = page
	}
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
}

// scenarioResponseHeadersTemplate 响应安全头一条策略。默认只开零风险三项；HSTS 与 CSP 默认
// 关闭，只按用户显式给出的参数生效。合法性全部交给策略模型的校验单源，这里不另写一套。
func scenarioResponseHeadersTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	h := scenarioBasePolicy(db.SecurityScenarioPolicyNameDataLeakHeaders, models.PolicyTypeResponseHeaders)
	// 各档位默认模板（与前端设置弹框同源）：宽松/偏宽/标准 = 零风险三项；
	// 偏严加 HSTS（180 天）；严格再加长 HSTS（一年）与 frame=DENY。CSP 各档
	// 都不自动开启（enforce 有断站风险，由用户显式配置）。
	headerLevel, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioResponseHeaders)
	if err != nil {
		return nil, err
	}
	h.ResponseHeadersXContentTypeOptions = models.SecurityHeadersNosniff
	h.ResponseHeadersReferrerPolicy = "strict-origin-when-cross-origin"
	h.ResponseHeadersXFrameOptions = "SAMEORIGIN"
	h.ResponseHeadersCSPMode = models.SecurityHeadersOff
	h.ResponseHeadersCSPTemplate = models.ResponseHeadersCSPTemplateCustom
	switch headerLevel.Level {
	case models.SecurityScenarioStrengthStrict:
		h.ResponseHeadersHSTSEnabled = true
		h.ResponseHeadersHSTSMaxAge = 15552000
	case models.SecurityScenarioStrengthTightest:
		h.ResponseHeadersHSTSEnabled = true
		h.ResponseHeadersHSTSMaxAge = 31536000
		h.ResponseHeadersXFrameOptions = "DENY"
	}
	if raw, ok := intent.Params[models.SecurityScenarioResponseHeaders]; ok && len(raw) > 0 {
		var p scenarioResponseHeadersParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioResponseHeaders}}
		}
		if p.XContentTypeOptions != "" {
			h.ResponseHeadersXContentTypeOptions = p.XContentTypeOptions
		}
		if p.ReferrerPolicy != "" {
			h.ResponseHeadersReferrerPolicy = p.ReferrerPolicy
		}
		if p.XFrameOptions != "" {
			h.ResponseHeadersXFrameOptions = p.XFrameOptions
		}
		if p.HSTS != nil {
			h.ResponseHeadersHSTSEnabled = p.HSTS.Enabled
			h.ResponseHeadersHSTSMaxAge = p.HSTS.MaxAge
			h.ResponseHeadersHSTSIncludeSubdomains = p.HSTS.IncludeSubdomains
		}
		if p.CSP != nil {
			h.ResponseHeadersCSPMode = p.CSP.Mode
			h.ResponseHeadersCSPTemplate = p.CSP.Template
			h.ResponseHeadersCSPValue = p.CSP.Value
			h.ResponseHeadersCSPConfig = p.CSP.Config
		}
		if verr := h.ResponseHeaderPolicyValues().Validate(); verr != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{verr.Field}}
		}
	}
	return []models.SecurityPolicy{h}, nil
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

// scenarioSensitiveFilePattern 敏感文件拦截的 URI 正则（REQUEST_URI 含查询串，
// 路径结尾锚用 (?:\?|$)；忽略大小写）。规则形状过 validateCustomRulePattern。
func scenarioSensitiveFilePattern() string {
	parts := make([]string, 0, len(scenarioSensitiveFileCategory))
	for _, item := range scenarioSensitiveFileCategory {
		parts = append(parts, item.Pattern)
	}
	return "(?i)(?:" + strings.Join(parts, "|") + ")"
}

// scenarioSensitiveFilesTemplate 敏感文件防护：custom_only 策略内嵌一条拦截
// 规则；观察模式改 detection 且排除全部 CRS 组（只留自定义规则检测）。
func scenarioSensitiveFilesTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	pattern := scenarioSensitiveFilePattern()
	if err := validateCustomRulePattern("regex", pattern); err != nil {
		return nil, err
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameSensitiveFiles, models.PolicyTypeStage3)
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
	if scenarioKey == models.SecurityScenarioCC {
		raw, ok := intent.Params[models.SecurityScenarioCC]
		if ok && len(raw) > 0 {
			var params struct {
				TriggerAction   string   `json:"trigger_action"`
				HumanVerifyType string   `json:"human_verify_type"`
				ExemptPaths     []string `json:"exempt_paths"`
				BlockPage       int      `json:"block_page"`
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
		}
	}
	// 分路径限流与 CC 共用家族策略行（基行恒由 CC 生成）：CC 未显式选页且
	// 分路径限流启用时，取分路径限流的拦截页（其条目的拒绝动作渲染同一条
	// 策略的拦截页）。
	if blockPage == 0 && scenarioEnabledWithDefaults(intent.Enabled)[models.SecurityScenarioPathRateLimit] {
		if rawPR, okPR := intent.Params[models.SecurityScenarioPathRateLimit]; okPR && len(rawPR) > 0 {
			var prParams struct {
				BlockPage int `json:"block_page"`
			}
			if err := json.Unmarshal(rawPR, &prParams); err != nil || prParams.BlockPage < 0 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioPathRateLimit}}
			}
			blockPage = prParams.BlockPage
		}
	}
	family := make([]models.SecurityPolicy, 0, 4)
	for i, scaleKey := range []string{
		models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness,
		models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI,
	} {
		baseline, err := SecurityScenarioScaleProfileFor(scaleKey, 1)
		if err != nil {
			return nil, err
		}
		p := scenarioBasePolicy(db.SecurityScenarioPolicyNameCC+scenarioCCScaleSuffixes[i], models.PolicyTypeStage2)
		p.HumanVerifyMode = "auto"
		p.HumanVerifyType = humanVerifyType
		p.CCDetectEnabled = true
		p.CCSessionAnomaly = baseline.SessionAnomaly
		p.CCSessionUAThreshold = baseline.UAThreshold
		p.CCRPSWindow = baseline.Window
		p.CCRPSLimit = scenarioScaledThreshold(baseline.RPSLimit, strength.CCMultiplier)
		p.CC4xxRatio = baseline.Ratio4xx
		p.CC4xxCount = baseline.Count4xx
		p.CCTriggerAction = triggerAction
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
		if !scenarioValidActions[entry.Action] {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		rules = append(rules, scenarioPathRule{
			ID:           fmt.Sprintf("pathratelimit-%d", i+1),
			PathPrefixes: append([]string{}, entry.PathPrefixes...),
			Methods:      append([]string{}, entry.Methods...),
			WindowSec:    entry.WindowSec,
			MaxRequests:  entry.MaxRequests,
			Action:       entry.Action,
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
	return []scenarioPathRule{{
		ID:           "loginprotect-login",
		PathPrefixes: paths,
		Methods:      []string{"POST"},
		WindowSec:    600,
		MaxRequests:  strength.LoginFailures,
		StatusCodes:  []int{401, 403},
		Action:       "reject",
	}}, nil
}

// scenarioErrorRateLimitRules 4xx 异常限流：全站路径 + 状态码命中计数
// （窗口/次数/状态码为场景设置项）。
func scenarioErrorRateLimitRules(intent models.SecurityScenarioIntent) ([]scenarioPathRule, error) {
	const key = models.SecurityScenarioErrorRateLimit
	statusCodes := []int{401, 403, 404, 429}
	windowSec, maxRequests := 60, 60
	raw, ok := intent.Params[key]
	if ok && len(raw) > 0 {
		var params struct {
			StatusCodes []int `json:"status_codes"`
			WindowSec   int   `json:"window_sec"`
			MaxRequests int   `json:"max_requests"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		if len(params.StatusCodes) > 0 {
			statusCodes = params.StatusCodes
		}
		if params.WindowSec > 0 {
			windowSec = params.WindowSec
		}
		if params.MaxRequests > 0 {
			maxRequests = params.MaxRequests
		}
	}
	if windowSec < 1 || windowSec > 86400 || maxRequests < 1 || maxRequests > 100000 {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	for _, code := range statusCodes {
		if code < 400 || code > 499 {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
	}
	return []scenarioPathRule{{
		ID:           "errorratelimit-site",
		PathPrefixes: []string{"/"},
		WindowSec:    windowSec,
		MaxRequests:  maxRequests,
		StatusCodes:  statusCodes,
		Action:       "reject",
	}}, nil
}

// scenarioInjectWaitingRoom 等待室：名额 = 规模档基准 × 强度倍率；容量/有效期
// 取基准（容量是队列上限不是灵敏度旋钮）。意图参数可整组覆盖名额与容量。
func scenarioInjectWaitingRoom(family []models.SecurityPolicy, strength SecurityScenarioStrength, intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	const key = models.SecurityScenarioWaitingRoom
	var overrides *scenarioQueueConfig
	raw, ok := intent.Params[key]
	if ok && len(raw) > 0 && string(raw) != "{}" {
		var params scenarioQueueConfig
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
		}
		overrides = &params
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
		if overrides != nil {
			if overrides.MaxActive < 0 || overrides.MaxActive > 1000000 || overrides.Capacity < 0 || overrides.Capacity > 1000000 {
				return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
			}
			if overrides.MaxActive > 0 {
				cfg.MaxActive = overrides.MaxActive
			}
			if overrides.Capacity > 0 {
				cfg.Capacity = overrides.Capacity
			}
		}
		if cfg.MaxActive > 0 && (cfg.Capacity < 1 || cfg.TTLMinutes < 1 || cfg.TTLMinutes > 1440) {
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
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameThreatIntel, models.PolicyTypeStage1)
	if scenarioObservationModeFor(intent, models.SecurityScenarioThreatIntel) {
		refs, _ := json.Marshal(db.ThreatSystemListRefKeys())
		p.IPACLListRefs = string(refs)
		return p, nil
	}
	p.IPACLEnabled = true
	p.IPACLMode = "deny"
	// sys: 引用取内置威胁名单单源（threatlists.go），禁止第二份字面量。
	refs, _ := json.Marshal(db.ThreatSystemListRefKeys())
	p.IPACLListRefs = string(refs)
	p.BlockPageID = models.BlockPageDefaultID
	if page, set, err := scenarioBlockPageParam(intent, models.SecurityScenarioThreatIntel); err != nil {
		return p, err
	} else if set {
		p.BlockPageID = page
	}
	return p, nil
}

// scenarioGeoTemplate 地域访问：两种模式——拦截所选（deny，缺省，地区默认海外）/
// 仅允许所选（allow，名单外一律拦截）。regions 与 mode 两个设置项可覆盖。
// allow 模式下地区清单不得为空：引擎对空名单按恒拒处理，等于把站点关死，写侧拦下。
func scenarioGeoTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameGeo, models.PolicyTypeStage1)
	// 观察档无只记录形态（GeoIP 预检在策略引擎之外）：不下发拦截开关
	//（爬虫豁免依赖启用形态，观察档一并忽略）。
	if scenarioObservationModeFor(intent, models.SecurityScenarioGeo) {
		return []models.SecurityPolicy{p}, nil
	}
	p.GeoIPMode = "deny"
	p.GeoIPCountries = json.RawMessage(scenarioGeoDefaultCountries)
	p.BlockPageID = models.BlockPageDefaultID
	raw, ok := intent.Params[models.SecurityScenarioGeo]
	if ok && len(raw) > 0 {
		var params struct {
			Regions        []string `json:"regions"`
			Mode           string   `json:"mode"`
			CrawlerExempt  bool     `json:"crawler_exempt"`
			CrawlerEngines []string `json:"crawler_engines"`
		}
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioGeo}}
		}
		switch params.Mode {
		case "", "deny":
			p.GeoIPMode = "deny"
		case "allow":
			p.GeoIPMode = "allow"
		default:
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
	blacklist := scenarioBasePolicy(db.SecurityScenarioPolicyNameManualBlacklist, models.PolicyTypeStage1)
	if !threatObs {
		blacklist.IPACLEnabled = true
		blacklist.IPACLMode = "deny"
		blacklist.IPACLListRefs = `["manual_blacklist"]`
		blacklist.BlockPageID = models.BlockPageDefaultID
	}
	autoban := scenarioBasePolicy(db.SecurityScenarioPolicyNameAutobanLinkage, models.PolicyTypeStage1)
	if !autobanObs {
		autoban.IPACLEnabled = true
		autoban.IPACLMode = "deny"
		refs, _ := json.Marshal([]string{db.SystemListRefKey(db.AutobanPresetListName)})
		autoban.IPACLListRefs = string(refs)
		autoban.BlockPageID = models.BlockPageDefaultID
	}
	return []models.SecurityPolicy{blacklist, autoban}
}

// scenarioTrustSourcesTemplate 信任地址场景：阶段0信任名单一行（名单内 IP
// 直通上游）。内置信任名单（「信任名单地址列表」）恒为首引用——id 由应用层
// 解析后前置注入（模板先写用户引用，形状=数字 id 数组；字符串 refs 是已修
// 缺陷，parseIPListRefs 只认数字）。用户内联条目直接走名单 API 编辑内置名单，
// 不进意图参数。
func scenarioTrustSourcesTemplate(intent models.SecurityScenarioIntent) ([]models.SecurityPolicy, error) {
	const key = models.SecurityScenarioTrustSources
	refs := []int64{}
	raw, ok := intent.Params[key]
	if ok && len(raw) > 0 {
		var params struct {
			TrustListRefs []int64 `json:"trust_list_refs"`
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
	}
	encoded, err := json.Marshal(refs)
	if err != nil {
		return nil, err
	}
	p := scenarioBasePolicy(db.SecurityScenarioPolicyNameTrustList, models.PolicyTypeStage0)
	p.IPWhitelistEnabled = true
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
	if len(trimmed) == 0 {
		return []models.SecurityPolicy{}, nil
	}
	if _, err := customRuleParseInlineIPs(strings.Join(trimmed, ",")); err != nil {
		return nil, err
	}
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

// scenarioRefererOriginPattern 允许来源 → 正则：scheme 归一（去 http(s):// 与
// 尾斜杠），主机逐个 QuoteMeta（来源含正则元字符不得改变匹配范围），锚定
// ^https?://主机[:端口][/?#|$]。形状过 validateCustomRulePattern（宏/控制字符/
// 畸形引号在此拒绝）。
func scenarioRefererOriginPattern(origins []string) (string, error) {
	alts := make([]string, 0, len(origins))
	for _, origin := range origins {
		host := strings.TrimSpace(origin)
		if lower := strings.ToLower(host); strings.HasPrefix(lower, "http://") {
			host = host[len("http://"):]
		} else if strings.HasPrefix(lower, "https://") {
			host = host[len("https://"):]
		}
		host = strings.TrimSuffix(host, "/")
		if strings.TrimSpace(host) == "" {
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
	var params map[string][]string
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{key}}
	}
	return params[field], nil
}

// SecurityScenarioSiteRuleTemplate 每站点「站点规则」（防盗链 + CSRF 合并成
// 同一条策略）：防盗链规则（保护扩展名的 GET/HEAD + Referer 存在 + Referer
// 主机不在允许来源 → 拒绝；不带 Referer 放行）与 CSRF 规则（校验方法 + 同
// Referer 判定）按意图开关各出一条内嵌规则。两个子场景都未启用返回错误。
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
	p.BlockPageID = models.BlockPageDefaultID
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
func scenarioManagedHashFields(p models.SecurityPolicy) (map[string]any, error) {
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
		"crs_direction": p.CRSDirection, "custom_rules": raw(p.CustomRules),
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
	}, nil
}

// SecurityScenarioManagedHash 场景托管哈希：模板字段的规范化 JSON 的 SHA-256
// （场景键入载荷，跨场景隔离）。应用层写入行时保存本值；「已自定义」=
// 当前行模板字段重算哈希与 ManagedHash 不同。
func SecurityScenarioManagedHash(scenarioKey string, p models.SecurityPolicy) string {
	fields, err := scenarioManagedHashFields(p)
	if err != nil {
		// RawMessage 畸形（带外行）：退化按原文参与哈希——仍可判定「改动」，
		// 不因哈希失败阻塞读路径。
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
