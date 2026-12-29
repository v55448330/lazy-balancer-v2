package models

// 场景防护意图（计划第 2 节）：security_scenario_state 单行表的 JSON 形状
// 与零值语义。「已启用」不存意图——从站点绑定事实推导；本表只存用户想要什么。

import "encoding/json"

// 场景标识（计划第 1 节目录的稳定键）：本文件只登记存储/迁移链（回填映射、
// 场景应用）消费的子集，完整目录由场景目录层持有。
const (
	SecurityScenarioWebAttack   = "webAttack"
	SecurityScenarioDataLeak    = "dataLeak"
	SecurityScenarioThreatIntel = "threatIntel"
	SecurityScenarioGeo         = "geo"
	SecurityScenarioCC          = "cc"
	SecurityScenarioListLinkage = "listLinkage"
)

// 站点规则合并行（防盗链 + CSRF 共用同一条每站点策略）的场景键：站点规则
// 策略行的 scenario_key 与托管哈希载荷键。「已启用」按行内内嵌规则名推导
// （scenario.hotlink / scenario.csrf，模板单源），不读意图。
const SecurityScenarioSiteRule = "siteRule"

// 场景标识补全：目录 16 键的其余十个（完整目录与默认开/产出等事实由
// 场景目录层持有，本文件只登记稳定键）。
const (
	SecurityScenarioSensitiveFiles  = "sensitiveFiles"
	SecurityScenarioHotlink         = "hotlink"
	SecurityScenarioCSRF            = "csrf"
	SecurityScenarioFalsePositive   = "falsePositive"
	SecurityScenarioPathRateLimit   = "pathRateLimit"
	SecurityScenarioLoginProtect    = "loginProtect"
	SecurityScenarioErrorRateLimit  = "errorRateLimit"
	SecurityScenarioWaitingRoom     = "waitingRoom"
	SecurityScenarioAutoban         = "autoban"
	SecurityScenarioAdminProtect    = "adminProtect"
	SecurityScenarioVirtualPatch    = "virtualPatch"
	SecurityScenarioResponseHeaders = "responseHeaders"
	SecurityScenarioTrustSources    = "trustSources"
	SecurityScenarioTrustedProxy    = "trustedProxy"
)

// 页签键（目录卡片分组；名单联动无卡片、页签空）。
const (
	SecurityScenarioTabProtect = "protect" // 网站防护
	SecurityScenarioTabTraffic = "traffic" // 流量与封禁
	SecurityScenarioTabAccess  = "access"  // 访问控制
)

// 强度规范档五档 JSON 键（计划第 7 节）：relaxed=宽松、lenient=偏宽、
// standard=标准、strict=偏严、tightest=严格；零值意图回落标准档。
const (
	SecurityScenarioStrengthRelaxed  = "relaxed"
	SecurityScenarioStrengthLenient  = "lenient"
	SecurityScenarioStrengthStandard = "standard"
	SecurityScenarioStrengthStrict   = "strict"
	SecurityScenarioStrengthTightest = "tightest"
)

// 规模分档键（web/src/utils/ccRecommend.ts 的 CCSiteProfile 同名同序；
// 自动估计只在 personal/business/heavy 三档里选，api 只能由意图的 sites
// 手动指定）。
const (
	SecurityScenarioScalePersonal = "personal"
	SecurityScenarioScaleBusiness = "business"
	SecurityScenarioScaleHeavy    = "heavy"
	SecurityScenarioScaleAPI      = "api"
)

// 场景级处置模式（取值沿用现有 WAF 策略 mode 枚举）：零值意图回落拦截。
const SecurityScenarioModeBlocking = "blocking"

// SecurityScenarioScope 场景生效范围：All=true 全站生效（Excluded=排除的
// 站点标识）；站点标识与绑定表所用字段一致。意图字段用指针承载：JSON 缺键
// （nil）=缺省语义（全站范围），显式 {"all":false} 原样保留——裸布尔无法
// 区分「没填」与「填了 false」。
type SecurityScenarioScope struct {
	All      bool     `json:"all"`
	Excluded []string `json:"excluded"`
}

// SecurityScenarioIntent 场景防护用户意图（单行持久化）。Params/Sites 按场景
// 键携带自由 JSON（场景参数与站点规模的手动指定），形状归目录/应用层，
// 本层原样存取不解释。
type SecurityScenarioIntent struct {
	Strength          string             `json:"strength"`
	StrengthOverrides map[string]float64 `json:"strength_overrides"`
	Mode              string             `json:"mode"`
	// ModeOverrides 每场景处置模式覆盖（场景键 → blocking|detection）：缺键
	// 继承全局 Mode。卡片级档位（拦截/仅观察）的存储形态；空 map=全部继承。
	ModeOverrides map[string]string `json:"mode_overrides"`
	// LevelOverrides 每场景强度档覆盖（场景键 → 五档键）：缺键继承全局
	// Strength。设置弹框档位选择的存储形态；空 map=全部继承。
	LevelOverrides   map[string]string          `json:"level_overrides"`
	Scope            *SecurityScenarioScope     `json:"scope"`
	Enabled          map[string]bool            `json:"enabled"`
	CustomizeAllowed map[string]bool            `json:"customize_allowed"`
	Params           map[string]json.RawMessage `json:"params"`
	Sites            map[string]json.RawMessage `json:"sites"`
	// IntentVersion 意图结构版本：0/1=旧版（4xx 与多 UA 归 CC 卡），2=双卡拆分版
	// （4xx 比例/次数/样本/多 UA 归异常行为限制卡 errorRateLimit）。
	IntentVersion int `json:"intent_version,omitempty"`
}

// DefaultSecurityScenarioIntent 零值语义：标准强度、拦截模式、全站范围；
// 其余集合为空（缺省=未设置，由目录/应用层按推荐承接）。
func DefaultSecurityScenarioIntent() SecurityScenarioIntent {
	return SecurityScenarioIntent{
		Strength:          SecurityScenarioStrengthStandard,
		StrengthOverrides: map[string]float64{},
		Mode:              SecurityScenarioModeBlocking,
		ModeOverrides:     map[string]string{},
		LevelOverrides:    map[string]string{},
		Scope:             &SecurityScenarioScope{All: true, Excluded: []string{}},
		Enabled:           map[string]bool{},
		CustomizeAllowed:  map[string]bool{},
		Params:            map[string]json.RawMessage{},
		Sites:             map[string]json.RawMessage{},
	}
}

// Normalized 补零值默认（读写两路共用的归一单源）：空强度回落标准档、空
// 模式回落拦截、nil 集合补空容器（JSON 往返与非 nil 语义稳定）。
func (intent SecurityScenarioIntent) Normalized() SecurityScenarioIntent {
	if intent.Strength == "" {
		intent.Strength = SecurityScenarioStrengthStandard
	}
	if intent.Mode == "" {
		intent.Mode = SecurityScenarioModeBlocking
	}
	if intent.StrengthOverrides == nil {
		intent.StrengthOverrides = map[string]float64{}
	}
	if intent.ModeOverrides == nil {
		intent.ModeOverrides = map[string]string{}
	}
	if intent.LevelOverrides == nil {
		intent.LevelOverrides = map[string]string{}
	}
	if intent.Scope == nil {
		intent.Scope = &SecurityScenarioScope{All: true, Excluded: []string{}}
	} else if intent.Scope.Excluded == nil {
		intent.Scope.Excluded = []string{}
	}
	if intent.Enabled == nil {
		intent.Enabled = map[string]bool{}
	}
	if intent.CustomizeAllowed == nil {
		intent.CustomizeAllowed = map[string]bool{}
	}
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	if intent.Sites == nil {
		intent.Sites = map[string]json.RawMessage{}
	}
	return intent
}
