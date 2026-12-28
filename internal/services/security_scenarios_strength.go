package services

// 场景防护强度（计划第 7 节）：五档参数表与意图解析。纯函数，无 I/O。
//
// 分组依据（request_groups 三档）：面板现有的规则组分类是 CategorizeCRSFile
// 的稳定码（internal/services/crs_rule_index.go:176，文件名组号 → 码），
// 前端标签见 web/src/locales/zh/common.ts crsCategory。现有分类区分不出的
// 按已确认口径：
//   - 注入与命令执行类 = 远程命令执行(rce 932)、SQL 注入(sqli 942)、
//     跨站脚本(xss 941)、通用注入(genericAttacks 934)；
//   - 协议类 = 协议强制(protocolAnomalies 920，CRS 原名 PROTOCOL-ENFORCEMENT)、
//     协议攻击(protocolAttacks 921)、方法强制(methodRestrictions 911)、
//     扫描器检测(crawlerDetection 913)。
// 三档一律用「规则排除」表达（crs_rule_groups 恒留空 = 方向全集，见计划 1a）。

import (
	"encoding/json"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// request_groups 三档稳定值。
const (
	SecurityScenarioRequestGroupsInjectionRCE = "injection_and_rce" // 宽松：注入与命令执行类
	SecurityScenarioRequestGroupsPlusProtocol = "plus_protocol"     // 偏宽：再加协议类
	SecurityScenarioRequestGroupsAll          = "all"               // 标准/偏严/严格：全部规则组
)

// 自动封禁档位稳定值（计划第 7 节：宽松不自动开；偏宽/标准/偏严/严格 →
// 保守/标准/严格/增强）。
const (
	SecurityScenarioAutobanProfileConservative = "conservative"
	SecurityScenarioAutobanProfileStandard     = "standard"
	SecurityScenarioAutobanProfileStrict       = "strict"
	SecurityScenarioAutobanProfileEnhanced     = "enhanced"
)

// 可数值化的强度覆盖键（StrengthOverrides 白名单；越界或未知键报错）。
const (
	SecurityScenarioOverrideWAFAnomalyThreshold   = "waf_anomaly_threshold"
	SecurityScenarioOverrideCCMultiplier          = "cc_multiplier"
	SecurityScenarioOverrideLoginFailures         = "login_failures"
	SecurityScenarioOverrideWaitingRoomMultiplier = "waiting_room_multiplier"
)

// 覆盖值域：
//   - waf_anomaly_threshold 取写侧枚举（handlers validateSecurityPolicyEnums：
//     1/3/5/10/15/20）；cc/waiting 倍率 (0,10]；login_failures [1,100000]
//     （镜像 cc_path_rules 的 max_requests 上界，写侧同域）。
const (
	scenarioCCOrWaitMultiplierMax = 10
	scenarioLoginFailuresMax      = 100000
)

// scenarioRequestGroupsAllCodes 是请求方向的全部规则组（默认策略种子的 15 组，
// internal/db/db.go「WAF 请求防护」种子；基础设施组 49/59 由渲染强制包含/剥离，
// 不在排除之列）。
var scenarioRequestGroupsAllCodes = []string{
	"05", "11", "13", "20", "21", "22", "30", "31", "32", "33", "34", "41", "42", "43", "44",
}

// scenarioInjectionRCEGroups 注入与命令执行类（组号，见文件头分组依据）。
var scenarioInjectionRCEGroups = map[string]bool{"32": true, "42": true, "41": true, "34": true}

// scenarioProtocolGroups 协议类。
var scenarioProtocolGroups = map[string]bool{"20": true, "21": true, "11": true, "13": true}

// SecurityScenarioStrength 解析后的五档参数（模板层按它取值）。
type SecurityScenarioStrength struct {
	// Level 规范档键（models.SecurityScenarioStrength*；覆盖后仍为基准档）。
	Level string
	// WAFAnomalyThreshold WAF 异常分阈值（写侧枚举 1/3/5/10/15/20）。
	WAFAnomalyThreshold int
	// RequestGroups 请求方向规则组三档（SecurityScenarioRequestGroups*）。
	RequestGroups string
	// AutobanEnabled 自动封禁是否随场景启用（宽松档不启用）。
	AutobanEnabled bool
	// AutobanProfile 自动封禁档位（SecurityScenarioAutobanProfile*；宽松档空串）。
	AutobanProfile string
	// CCMultiplier 乘在规模基准 CC 阈值（cc_rps_limit）上的倍率。
	CCMultiplier float64
	// LoginFailures 登录防爆破：10 分钟窗口内的失败次数。
	LoginFailures int
	// WaitingRoomMultiplier 乘在规模基准等待室名额上的倍率。
	WaitingRoomMultiplier float64
	// ErrorRateCodes 4xx 异常限流按档位监控的状态码集合（宽松只看 404 探测，严格扩展
	// 到更多 4xx）；ErrorRateCount 10 秒窗口内的次数阈值。
	ErrorRateCodes []int
	ErrorRateCount int
}

// scenarioStrengthLevels 五档参数表（计划第 7 节初值）。
var scenarioStrengthLevels = map[string]SecurityScenarioStrength{
	models.SecurityScenarioStrengthRelaxed: {
		Level: models.SecurityScenarioStrengthRelaxed, WAFAnomalyThreshold: 15,
		RequestGroups: SecurityScenarioRequestGroupsInjectionRCE,
		CCMultiplier:  2, LoginFailures: 20, WaitingRoomMultiplier: 2,
		ErrorRateCodes: []int{404}, ErrorRateCount: 120,
	},
	models.SecurityScenarioStrengthLenient: {
		Level: models.SecurityScenarioStrengthLenient, WAFAnomalyThreshold: 10,
		RequestGroups:  SecurityScenarioRequestGroupsPlusProtocol,
		AutobanEnabled: true, AutobanProfile: SecurityScenarioAutobanProfileConservative,
		CCMultiplier: 1.5, LoginFailures: 15, WaitingRoomMultiplier: 1.5,
		ErrorRateCodes: []int{403, 404}, ErrorRateCount: 90,
	},
	models.SecurityScenarioStrengthStandard: {
		Level: models.SecurityScenarioStrengthStandard, WAFAnomalyThreshold: 5,
		RequestGroups:  SecurityScenarioRequestGroupsAll,
		AutobanEnabled: true, AutobanProfile: SecurityScenarioAutobanProfileStandard,
		CCMultiplier: 1, LoginFailures: 10, WaitingRoomMultiplier: 1,
		ErrorRateCodes: []int{401, 403, 404, 429}, ErrorRateCount: 60,
	},
	models.SecurityScenarioStrengthStrict: {
		Level: models.SecurityScenarioStrengthStrict, WAFAnomalyThreshold: 3,
		RequestGroups:  SecurityScenarioRequestGroupsAll,
		AutobanEnabled: true, AutobanProfile: SecurityScenarioAutobanProfileStrict,
		CCMultiplier: 0.75, LoginFailures: 8, WaitingRoomMultiplier: 0.75,
		ErrorRateCodes: []int{400, 401, 403, 404, 405, 429}, ErrorRateCount: 45,
	},
	models.SecurityScenarioStrengthTightest: {
		Level: models.SecurityScenarioStrengthTightest, WAFAnomalyThreshold: 1,
		RequestGroups:  SecurityScenarioRequestGroupsAll,
		AutobanEnabled: true, AutobanProfile: SecurityScenarioAutobanProfileEnhanced,
		CCMultiplier: 0.5, LoginFailures: 5, WaitingRoomMultiplier: 0.5,
		ErrorRateCodes: []int{400, 401, 403, 404, 405, 406, 410, 415, 422, 429}, ErrorRateCount: 30,
	},
}

// scenarioValidAnomalyThresholds 与写侧枚举同域（handlers
// validateSecurityPolicyEnums；此处不引用 handlers，保持依赖方向）。
var scenarioValidAnomalyThresholds = map[int]bool{1: true, 3: true, 5: true, 10: true, 15: true, 20: true}

// SecurityScenarioResolveStrength 把意图解析为五档参数：空强度回落标准档
// （Normalized），覆盖键逐项生效（越界/未知键返回错误，错误形态=带稳定键的
// ValidationError）。宽松档自动封禁被显式启用时仍取保守档。
func SecurityScenarioResolveStrength(intent models.SecurityScenarioIntent) (SecurityScenarioStrength, error) {
	return SecurityScenarioStrengthFor(intent, "")
}

// SecurityScenarioStrengthFor 按场景把意图解析为五档参数：场景档位覆盖
// （LevelOverrides[scenarioKey]）优先，缺键继承全局 Strength（scenarioKey
// 为空 = 全局档）；再叠全局数值微调（StrengthOverrides）。
func SecurityScenarioStrengthFor(intent models.SecurityScenarioIntent, scenarioKey string) (SecurityScenarioStrength, error) {
	intent = intent.Normalized()
	level := intent.Strength
	if scenarioKey != "" {
		if v, ok := intent.LevelOverrides[scenarioKey]; ok && v != "" {
			level = v
		}
	}
	base, ok := scenarioStrengthLevels[level]
	if !ok {
		return SecurityScenarioStrength{}, &ValidationError{Key: "security.scenarioStrengthUnknown", Args: []any{level}}
	}
	for key, value := range intent.StrengthOverrides {
		switch key {
		case SecurityScenarioOverrideWAFAnomalyThreshold:
			if !scenarioValidAnomalyThresholds[int(value)] || float64(int(value)) != value {
				return SecurityScenarioStrength{}, &ValidationError{Key: "security.scenarioOverrideInvalid", Args: []any{key, value}}
			}
			base.WAFAnomalyThreshold = int(value)
		case SecurityScenarioOverrideCCMultiplier:
			if err := validateScenarioMultiplier(key, value); err != nil {
				return SecurityScenarioStrength{}, err
			}
			base.CCMultiplier = value
		case SecurityScenarioOverrideLoginFailures:
			if value < 1 || value > scenarioLoginFailuresMax || float64(int(value)) != value {
				return SecurityScenarioStrength{}, &ValidationError{Key: "security.scenarioOverrideInvalid", Args: []any{key, value}}
			}
			base.LoginFailures = int(value)
		case SecurityScenarioOverrideWaitingRoomMultiplier:
			if err := validateScenarioMultiplier(key, value); err != nil {
				return SecurityScenarioStrength{}, err
			}
			base.WaitingRoomMultiplier = value
		default:
			return SecurityScenarioStrength{}, &ValidationError{Key: "security.scenarioOverrideUnknown", Args: []any{key}}
		}
	}
	return base, nil
}

func validateScenarioMultiplier(key string, value float64) error {
	if value <= 0 || value > scenarioCCOrWaitMultiplierMax {
		return &ValidationError{Key: "security.scenarioOverrideInvalid", Args: []any{key, value}}
	}
	return nil
}

// scenarioAutobanProfiles 自动封禁四档在现有十列配置上的映射。映射依据：
// 现有配置能表达的「档位差」只有触发难度（阈值/窗口/口径）、执法强度（时长/
// 升级）与计数口径（classic/evidence），四档沿这三轴展开，其余列取治理默认：
//   - conservative（偏宽）：阈值 300（治理默认 150 的 2 倍，最难触发）、
//     最短固定时长 30m、升级 off、classic——最少封禁；
//   - standard（标准）：与治理默认逐列一致（阈值 150/窗口 10/1h/off/classic）；
//   - strict（偏严）：阈值 100、时长 6h、升级 standard（二次 24h、三次永久）；
//   - enhanced（严格）：阈值 50、时长 24h、升级 aggressive（二次即永久）、
//     evidence 分层计数（确证/嫌疑双累加器，倍率与打底取治理默认 4 / 0.4）。
//
// 口径（scope）四档均沿用治理默认全集；DryRun 恒 false（场景启用是明确
// 执法意图，演练态由意图的观察模式在应用层另覆）。
type scenarioAutobanProfileSpec struct {
	threshold  int
	window     int
	duration   string
	escalation string
	counting   string
	multiplier int
	floorRatio string
}

var scenarioAutobanProfiles = map[string]scenarioAutobanProfileSpec{
	SecurityScenarioAutobanProfileConservative: {threshold: 300, window: 10, duration: "30m", escalation: "off", counting: "classic", multiplier: 4, floorRatio: "0.4"},
	SecurityScenarioAutobanProfileStandard:     {threshold: db.DefaultAutobanThreshold, window: db.DefaultAutobanWindowMinutes, duration: db.DefaultAutobanDuration, escalation: "off", counting: "classic", multiplier: db.DefaultAutobanSuspicionMultiplier, floorRatio: db.DefaultAutobanConfirmFloorRatio},
	SecurityScenarioAutobanProfileStrict:       {threshold: 100, window: 10, duration: "6h", escalation: "standard", counting: "classic", multiplier: 4, floorRatio: "0.4"},
	SecurityScenarioAutobanProfileEnhanced:     {threshold: 50, window: 10, duration: "24h", escalation: "aggressive", counting: "evidence", multiplier: 4, floorRatio: "0.4"},
}

// SecurityScenarioAutobanTemplate 把强度档映射为全局自动封禁配置
// （services.AutobanConfig 十列）。宽松档（未启用）同样返回保守档参数，
// Enabled=false 由调用方判；返回值保证通过 ValidateAutobanConfig。
func SecurityScenarioAutobanTemplate(strength SecurityScenarioStrength) AutobanConfig {
	profile := strength.AutobanProfile
	if _, ok := scenarioAutobanProfiles[profile]; !ok {
		profile = SecurityScenarioAutobanProfileConservative
	}
	spec := scenarioAutobanProfiles[profile]
	return AutobanConfig{
		Enabled:             strength.AutobanEnabled,
		Threshold:           spec.threshold,
		WindowMinutes:       spec.window,
		Duration:            spec.duration,
		Scope:               db.DefaultAutobanScope,
		DryRun:              false,
		Escalation:          spec.escalation,
		CountingMode:        spec.counting,
		SuspicionMultiplier: spec.multiplier,
		ConfirmFloorRatio:   spec.floorRatio,
	}
}

// scenarioAutobanParams 自动封禁场景的可覆盖参数：只开放「触发阈值」与
// 「封禁时长」两项（最常需要按业务调的）；升级策略与计数方式跟档位走、
// 不单独开放——两者组合错误会产生漏封。0 / 空串=未覆盖，取档位值。
type scenarioAutobanParams struct {
	Threshold *int    `json:"autoban_threshold"`
	Duration  *string `json:"autoban_duration"`
}

// SecurityScenarioAutobanConfigForIntent 自动封禁配置解析单源：随自动封禁
// 场景的强度档（LevelOverrides[autoban] ?? 全局档，五档→四档执法映射），
// 再叠场景参数里的阈值 / 时长覆盖。Enabled 跟随场景开关（不取档位表）；
// DryRun 由调用方按观察档覆。
func SecurityScenarioAutobanConfigForIntent(intent models.SecurityScenarioIntent) (AutobanConfig, error) {
	strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioAutoban)
	if err != nil {
		return AutobanConfig{}, err
	}
	cfg := SecurityScenarioAutobanTemplate(strength)
	// 启用 = 执法意图，跟随场景开关：档位表的 AutobanEnabled（宽松档为 false）
	// 只描述「该档默认推不推荐开」，不得把用户已打开的场景翻成关闭——否则
	// 打开开关 → 应用 → 开关自己关回去且无提示。
	cfg.Enabled = scenarioEffectiveEnabled(intent)[models.SecurityScenarioAutoban]
	if raw, ok := intent.Params[models.SecurityScenarioAutoban]; ok && len(raw) > 0 {
		var params scenarioAutobanParams
		if err := json.Unmarshal(raw, &params); err != nil {
			return AutobanConfig{}, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioAutoban}}
		}
		if params.Threshold != nil && *params.Threshold > 0 {
			cfg.Threshold = *params.Threshold
		}
		if params.Duration != nil && *params.Duration != "" {
			cfg.Duration = *params.Duration
		}
	}
	if err := ValidateAutobanConfig(cfg); err != nil {
		return AutobanConfig{}, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{models.SecurityScenarioAutoban}}
	}
	return cfg, nil
}

// scenarioRequestGroupExclusions 把 request_groups 三档表达为「规则排除」条目
// （crs_rule_groups 恒留空=方向全集）：宽松/偏宽档排除未纳入分组的组号，
// 标准及以上无排除。返回 CRSExcludedEntry{Target:组号, Scope:"all"}。
func scenarioRequestGroupExclusions(tier string) []CRSExcludedEntry {
	kept := map[string]bool{}
	switch tier {
	case SecurityScenarioRequestGroupsInjectionRCE:
		kept = scenarioInjectionRCEGroups
	case SecurityScenarioRequestGroupsPlusProtocol:
		for code := range scenarioInjectionRCEGroups {
			kept[code] = true
		}
		for code := range scenarioProtocolGroups {
			kept[code] = true
		}
	case SecurityScenarioRequestGroupsAll:
		return nil
	}
	var out []CRSExcludedEntry
	for _, code := range scenarioRequestGroupsAllCodes {
		if !kept[code] {
			out = append(out, CRSExcludedEntry{Target: code, Scope: "all", ListRefs: []int64{}})
		}
	}
	return out
}
