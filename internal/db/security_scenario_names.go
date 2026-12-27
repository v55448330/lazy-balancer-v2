package db

// 场景防护托管策略的中文名称常量（场景目录/模板层的策略行命名单源）。
//
// 与既有默认策略种子（db.go defaultPolicySeeds）对应的场景沿用种子原名：
// 迁移按 scenario_key 对号入座、原地更新，不改名可避免同名歧义与用户可见
// 名称漂移。新场景（敏感文件防护、管理后台保护、站点规则）用新名。展示
// 词条归前端（按场景键/策略行名），本文件只作策略行 Name 的库存母本。
const (
	SecurityScenarioPolicyNameWebAttack           = "WAF 请求防护"
	SecurityScenarioPolicyNameVirtualPatch        = "规则库防护"
	SecurityScenarioPolicyNameDataLeakWAFResponse = "WAF 响应防护"
	SecurityScenarioPolicyNameDataLeakHeaders     = "基础响应安全头"
	SecurityScenarioPolicyNameSensitiveFiles      = "敏感文件防护"
	SecurityScenarioPolicyNameThreatIntel         = "威胁情报拦截"
	SecurityScenarioPolicyNameGeo                 = "地域拦截"
	SecurityScenarioPolicyNameAdminProtect        = "管理后台保护"
	SecurityScenarioPolicyNameTrustList           = "信任名单"
	SecurityScenarioPolicyNameManualBlacklist     = "手动黑名单"
	SecurityScenarioPolicyNameAutobanLinkage      = "自动封禁联动"

	// SecurityScenarioPolicyNameCC 是 CC 家族四条策略的基础名；四条按规模
	// 追加后缀区分（同一场景共用一条 CC 策略、按规模分四档）。
	SecurityScenarioPolicyNameCC              = "基础 CC 防护"
	SecurityScenarioPolicyNameCCScalePersonal = "（小型）"
	SecurityScenarioPolicyNameCCScaleBusiness = "（企业）"
	SecurityScenarioPolicyNameCCScaleHeavy    = "（大型）"
	SecurityScenarioPolicyNameCCScaleAPI      = "（API）"

	// SecurityScenarioPolicyNameSiteRulePrefix 是每站点「站点规则」的名称
	// 前缀（防盗链与 CSRF 合并成同一条；模板按「前缀 + 空格 + 主域名」命名）。
	SecurityScenarioPolicyNameSiteRulePrefix = "站点防护规则"
)
