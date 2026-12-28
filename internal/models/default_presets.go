package models

// 产品预置内容的身份单源：默认策略目录（「默认策略」预览弹框）的预置条目 +
// 规则库内置源的展示名（规则库更新弹框）。
//
// 这些名称是播种/匹配用的库存中文名（列表按 name+system=0、策略按
// name+is_default_policy=1 认行），属于产品预置内容而不是用户数据：库内中文名
// 不得改动（审计母本、自愈/导入身份判据、策略 refs 的 sys: 键都按名字匹配），
// 界面文案由前端按 NameKey 查词条渲染（2026-11-25 多语言架构约定）。

// 预置条目的类别（决定前端需要哪些字段词条：列表=name/desc，策略=name/desc/content）。
const (
	DefaultCatalogPresetKindList       = "list"
	DefaultCatalogPresetKindPolicy     = "policy"
	DefaultCatalogPresetKindSystemList = "system_list"
	// DefaultCatalogPresetKindCrawlerList 内置爬虫地址库名单（services 的
	// CrawlerSystemListNames 播种，system=1）：名字由引擎注册表产出，
	// 与该注册表的双向一致性由 services 侧守卫钉住（db 包不依赖 services）。
	DefaultCatalogPresetKindCrawlerList = "crawler_list"
	// DefaultCatalogPresetKindThreatSource 威胁情报库内置源的展示名
	// （security_threat_sources.display_name，种子见 db.threatSourceSeeds）。
	// 该表只允许改 update_enabled，展示名是产品内容；与 IP 名单名是两组
	// 不同串（名单名带「名单/综合黑名单/失陷主机名单」后缀）。
	DefaultCatalogPresetKindThreatSource = "threat_source"
	// DefaultCatalogPresetKindCloudList 云端集中纳管下发的名单（system=1，首次云端同步时
	// 才创建）：名字由 services 的常量产出，与该常量组的双向一致性由 services 侧守卫钉住。
	DefaultCatalogPresetKindCloudList = "cloud_list"
)

// DefaultCatalogPresetKeyPrefix 显示键前缀：`default_preset.<后缀>`。
// 前端词条路径 = app.security.policies.defaults.presets.<后缀>.{name,desc[,content]}。
const DefaultCatalogPresetKeyPrefix = "default_preset."

// DefaultCatalogPresetIdentity 一条预置内容的身份：中文库存名（身份判据）+ 类别 + 显示键。
type DefaultCatalogPresetIdentity struct {
	Name    string
	Kind    string
	NameKey string
}

// DefaultCatalogPresetIdentities 是预置内容身份的唯一清单。
//
// 覆盖三类：默认地址列表（defaultIPListSeeds）、阶段策略（defaultPolicySeeds）、
// 内置系统名单（威胁情报库三源 + 自动封禁预置名单，作为策略 refs 展示）。
// 清单与各播种源的双向一致性由 internal/db 的守卫测试钉住。
var DefaultCatalogPresetIdentities = []DefaultCatalogPresetIdentity{
	// 默认地址列表（security_ip_lists，apply 创建，system=0）
	{"信任名单地址列表", DefaultCatalogPresetKindList, "default_preset.trustList"},
	{"手动黑名单地址列表", DefaultCatalogPresetKindList, "default_preset.manualBlacklistList"},
	{"受信代理地址列表", DefaultCatalogPresetKindList, "default_preset.trustedProxyList"},
	{"威胁情报额外地址列表", DefaultCatalogPresetKindList, "default_preset.threatExtraList"},
	// 阶段策略（security_policies，is_default_policy=1）
	{"信任名单", DefaultCatalogPresetKindPolicy, "default_preset.trust"},
	{"威胁情报拦截", DefaultCatalogPresetKindPolicy, "default_preset.threatIntel"},
	{"手动黑名单", DefaultCatalogPresetKindPolicy, "default_preset.manualBlacklist"},
	{"自动封禁联动", DefaultCatalogPresetKindPolicy, "default_preset.autobanLink"},
	{"地域拦截", DefaultCatalogPresetKindPolicy, "default_preset.geoBlock"},
	{"基础 CC 防护", DefaultCatalogPresetKindPolicy, "default_preset.basicCC"},
	{"WAF 请求防护", DefaultCatalogPresetKindPolicy, "default_preset.wafRequest"},
	{"WAF 响应防护", DefaultCatalogPresetKindPolicy, "default_preset.wafResponse"},
	{"基础响应安全头", DefaultCatalogPresetKindPolicy, "default_preset.responseHeaders"},
	// 内置系统名单（security_ip_lists，system=1；策略 refs 按数字 id 引用）
	{"中科大恶意 IP 名单（USTC）", DefaultCatalogPresetKindSystemList, "default_preset.systemUstc"},
	{"FireHOL Level 1 综合黑名单", DefaultCatalogPresetKindSystemList, "default_preset.systemFirehol"},
	{"Emerging Threats 失陷主机名单", DefaultCatalogPresetKindSystemList, "default_preset.systemEt"},
	{"NetAPI Attackers 失陷主机名单", DefaultCatalogPresetKindSystemList, "default_preset.systemNetapi"},
	{"自动封禁名单", DefaultCatalogPresetKindSystemList, "default_preset.systemAutoban"},
	// Lazy 地址库（商业 IP 情报库的两个分级，云端签名下发；security_ip_lists，
	// system=1；名单行在首次成功同步时创建；名字=商业名单种子产出）
	{"Lazy 地址库（一级）", DefaultCatalogPresetKindSystemList, "default_preset.lazyAddressTier1"},
	{"Lazy 地址库（二级）", DefaultCatalogPresetKindSystemList, "default_preset.lazyAddressTier2"},
	// 云端集中纳管下发的名单（security_ip_lists，system=1；策略 refs 按数字 id 引用）
	{"云端下发黑名单", DefaultCatalogPresetKindCloudList, "default_preset.cloudBlacklist"},
	{"云端下发白名单", DefaultCatalogPresetKindCloudList, "default_preset.cloudWhitelist"},
	// 内置爬虫地址库名单（v2.3.8，system=1；名字=引擎注册表产出）
	{"Google 官方爬虫 IP（common-crawlers）", DefaultCatalogPresetKindCrawlerList, "default_preset.crawlerGoogle"},
	{"OpenAI 官方爬虫 IP（GPTBot）", DefaultCatalogPresetKindCrawlerList, "default_preset.crawlerOpenai"},
	{"Bing 官方爬虫 IP（Bingbot）", DefaultCatalogPresetKindCrawlerList, "default_preset.crawlerBing"},
	{"360 官方爬虫 IP（360Spider）", DefaultCatalogPresetKindCrawlerList, "default_preset.crawler360"},
	// 威胁情报库内置源的展示名（security_threat_sources；规则库更新弹框）。
	// 爬虫地址库源的展示名与上组爬虫名单名逐字同串，复用同一显示键。
	{"中科大恶意 IP（USTC）", DefaultCatalogPresetKindThreatSource, "default_preset.sourceUstc"},
	{"FireHOL Level 1", DefaultCatalogPresetKindThreatSource, "default_preset.sourceFirehol"},
	{"Emerging Threats Compromised", DefaultCatalogPresetKindThreatSource, "default_preset.sourceEt"},
	{"NetAPI Attackers", DefaultCatalogPresetKindThreatSource, "default_preset.sourceNetapi"},
}

// DefaultCatalogPresetKey 按库存名取显示键；未登记的（用户自建/未来新增未登记）
// 返回空串，前端按原文渲染——不静默猜测键。
func DefaultCatalogPresetKey(name string) string {
	for _, identity := range DefaultCatalogPresetIdentities {
		if identity.Name == name {
			return identity.NameKey
		}
	}
	return ""
}
