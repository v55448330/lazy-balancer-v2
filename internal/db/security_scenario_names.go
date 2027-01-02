package db

import (
	"log"

	"lazy-balancer-v2/internal/models"
)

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
	SecurityScenarioPolicyNameAutoban             = "自动封禁"
	SecurityScenarioPolicyNameTrustedProxy        = "受信代理配置"
	SecurityScenarioPolicyNameTrustList           = "信任名单"
	// DefaultTrustListSeedName 内置信任地址名单（默认目录种子同名；apply 只保证
	// 存在、条目归用户编辑）。
	DefaultTrustListSeedName = "信任名单地址列表"
	// DefaultTrustedProxyListSeedName 内置受信代理名单（与信任地址同形：场景拥有、
	// 禁删；用户在场景弹框直接编辑条目，apply 只保证存在并把 id 写进引用）。
	DefaultTrustedProxyListSeedName = "受信代理地址列表"
	// DefaultManualBlacklistListSeedName 手动黑名单名单（用户可维护条目；场景应用保证存在并写数字 id 引用）。
	DefaultManualBlacklistListSeedName = "手动黑名单地址列表"
	// DefaultThreatExtraListSeedName 威胁情报场景的额外地址名单（场景拥有、禁删，条目在场景弹框直接编辑）。
	DefaultThreatExtraListSeedName            = "威胁情报额外地址列表"
	SecurityScenarioPolicyNameManualBlacklist = "手动黑名单"
	SecurityScenarioPolicyNameAutobanLinkage  = "自动封禁联动"

	// SecurityScenarioPolicyNameCC 是 CC 家族四条策略的基础名；四条按规模
	// 追加后缀区分（同一场景共用一条 CC 策略、按规模分四档）。
	SecurityScenarioPolicyNameCC              = "基础 CC 防护"
	SecurityScenarioPolicyNameCCScalePersonal = "（小型）"
	SecurityScenarioPolicyNameCCScaleBusiness = "（中型）"
	SecurityScenarioPolicyNameCCScaleHeavy    = "（大型）"
	SecurityScenarioPolicyNameCCScaleAPI      = "（API）"

	// SecurityScenarioPolicyNameSiteRulePrefix 是每站点「站点规则」的名称
	// 前缀（防盗链与 CSRF 合并成同一条；模板按「前缀 + 空格 + 主域名」命名）。
	SecurityScenarioPolicyNameSiteRulePrefix = "站点防护规则"

	// SecurityScenarioPolicyNameHotlink / CSRF 跨站共用的全局托管策略名（各 1 行、各 1 条共用规则，按开启站点绑定）。
	SecurityScenarioPolicyNameHotlink = "防盗链"
	SecurityScenarioPolicyNameCSRF    = "CSRF 防护"
)

// migrateTrustSourcesOwnership 信任地址场景拆分的存量归属迁移（幂等，
// 命中才写）：信任名单 stage0 行的 scenario_key 由 listLinkage 改归
// trustSources。绑定与字段原样保留；托管哈希由应用层 moveLegacyTrustRow
// 在下一次场景应用时按未自定义重算。
func migrateTrustSourcesOwnership() error {
	result, err := DB.Exec(`UPDATE security_policies SET scenario_key=? WHERE scenario_key=? AND name=? AND policy_type=?`,
		models.SecurityScenarioTrustSources, models.SecurityScenarioListLinkage,
		SecurityScenarioPolicyNameTrustList, "stage0")
	if err != nil {
		return err
	}
	if moved, _ := result.RowsAffected(); moved > 0 {
		log.Printf("启动迁移：信任名单行归属迁移 %d 行（listLinkage→trustSources）", moved)
	}
	// 历史预置信任名单行（早期版本播种、带 [默认规则] 预置描述前缀、未写
	// scenario_key）回填归属（禁删门的依据）；场景 Apply 新建行本就显式写
	// scenario_key，不依赖此处回填。绝不认领 description 为空或非预置描述的
	// scenario_key='' 行：那些是管理员自建同名普通名单，认领后会被永久禁删。
	listResult, err := DB.Exec(`UPDATE security_ip_lists SET scenario_key=? WHERE name=? AND COALESCE(scenario_key,'')='' AND COALESCE(system,0)=0 AND category=? AND description LIKE '[默认规则]%'`,
		models.SecurityScenarioTrustSources, DefaultTrustListSeedName, "内网")
	if err != nil {
		return err
	}
	if owned, _ := listResult.RowsAffected(); owned > 0 {
		log.Printf("启动迁移：内置信任名单归属回填 %d 行", owned)
	}
	return nil
}

// migrateThreatSharedBlacklistOwnership 威胁情报场景的黑名单与手动黑名单共用内置
// 「手动黑名单地址列表」：回填场景归属使其与信任名单一致受场景禁删保护，并在 IP 快捷
// 弹框黑名单候选显示「场景」标签。已合并清空的旧额外地址名单解除场景归属与分类，
// 不再出现在快捷黑名单候选；尚有未合并条目的行不动。幂等，可重复执行。
func migrateThreatSharedBlacklistOwnership() error {
	// 只认领显式存量场景归属（listLinkage）或带 [默认规则] 预置描述前缀的历史
	// 播种行；空描述/自定义描述的 scenario_key='' 行可能是管理员在场景 Apply
	// 播种前自建的同名普通名单，必须保留用户归属（不被禁删门误锁）。
	if _, err := DB.Exec(`UPDATE security_ip_lists SET scenario_key=? WHERE name=? AND (COALESCE(scenario_key,'')='listLinkage' OR (COALESCE(scenario_key,'')='' AND COALESCE(system,0)=0 AND category=? AND description LIKE '[默认规则]%'))`,
		models.SecurityScenarioThreatIntel, DefaultManualBlacklistListSeedName, "黑名单"); err != nil {
		return err
	}
	_, err := DB.Exec(`UPDATE security_ip_lists SET scenario_key='', category='' WHERE name=? AND COALESCE(entries,'') IN ('', '[]')`,
		DefaultThreatExtraListSeedName)
	return err
}
