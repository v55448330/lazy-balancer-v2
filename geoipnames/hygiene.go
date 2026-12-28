package geoipnames

// canonicalProvinces34 全国 34 个省级行政区规范名白名单：地域一级省列表只允许这些值
// （加「海外」哨兵）。地址库 IPv6 段曾把市名写入省列，靠白名单在归一层统一拦截。
var canonicalProvinces34 = map[string]bool{
	"北京市": true, "天津市": true, "河北省": true, "山西省": true, "内蒙古自治区": true,
	"辽宁省": true, "吉林省": true, "黑龙江省": true, "上海市": true, "江苏省": true,
	"浙江省": true, "安徽省": true, "福建省": true, "江西省": true, "山东省": true,
	"河南省": true, "湖北省": true, "湖南省": true, "广东省": true, "海南省": true,
	"广西壮族自治区": true, "重庆市": true, "四川省": true, "贵州省": true, "云南省": true,
	"西藏自治区": true, "陕西省": true, "甘肃省": true, "青海省": true, "宁夏回族自治区": true,
	"新疆维吾尔自治区": true, "台湾省": true, "香港特别行政区": true, "澳门特别行政区": true,
}

// provinceSeatCityToProvince 地址库省列误写为市名的已知映射（两侧共用：选项树与发射 Loc 必须同值）。
var provinceSeatCityToProvince = map[string]string{
	"广州": "广东省", "广州市": "广东省",
	"武汉": "湖北省", "武汉市": "湖北省",
}

// countryENAliases 英文异名/短名 → CountryNamesCN 规范英文键（只指向规范键，避免反向折叠歧义）。
var countryENAliases = map[string]string{
	"Antigua & Barbuda":               "Antigua and Barbuda",
	"Bosnia & Herzegovina":            "Bosnia and Herzegovina",
	"Brunei":                          "Brunei Darussalam",
	"Cape Verde":                      "Cabo Verde",
	"Chagos Archipelago":              "British Indian Ocean Territory",
	"Cocos (Keeling) Islands":         "Cocos Islands",
	"Congo - Brazzaville":             "Congo",
	"Congo - Kinshasa":                "DR Congo",
	"Côte d’Ivoire":                   "Côte d'Ivoire",
	"Heard & McDonald Islands":        "Heard Island and McDonald Islands",
	"Myanmar (Burma)":                 "Myanmar",
	"Palestinian Territories":         "Palestine",
	"Pitcairn Islands":                "Pitcairn",
	"So. Georgia & So. Sandwich Isl.": "South Georgia and the South Sandwich Islands",
	"St. Barthélemy":                  "Saint Barthélemy",
	"St. Helena":                      "Saint Helena",
	"St. Kitts & Nevis":               "Saint Kitts and Nevis",
	"St. Lucia":                       "Saint Lucia",
	"St. Vincent & Grenadines":        "Saint Vincent and the Grenadines",
	"Svalbard & Jan Mayen":            "Svalbard and Jan Mayen",
	"São Tomé & Príncipe":             "Sao Tome and Principe",
	"Trinidad & Tobago":               "Trinidad and Tobago",
	"Turks & Caicos Islands":          "Turks and Caicos Islands",
	"U.S. Outlying Islands":           "US Minor Outlying Islands",
	"U.S. Virgin Islands":             "United States Virgin Islands",
	"Vatican City":                    "Holy See",
	"Vietnam":                         "Viet Nam",
	"Wallis & Futuna":                 "Wallis and Futuna",
	"Åland Islands":                   "Åland",
}

// IsCanonicalProvince 报告名称是否为 34 个省级行政区规范名（用于一级省列表与缓存白名单门）。
func IsCanonicalProvince(name string) bool {
	return canonicalProvinces34[name]
}

// CanonicalProvinceWhitelist 返回 34 个省级行政区规范名集合副本（key 集合）。
func CanonicalProvinceWhitelist() map[string]bool {
	out := make(map[string]bool, len(canonicalProvinces34))
	for k, v := range canonicalProvinces34 {
		out[k] = v
	}
	return out
}

// IsRegionTreeClean 校验地域树的省列表与国家列表是否满足现行归一契约：
// 省（除「海外」哨兵）全部在 34 省白名单内；国家名已是规范英文键且在 CountryNamesCN 中有中文标签。
func IsRegionTreeClean(provinces []string, countries []string) bool {
	for _, p := range provinces {
		if p == "海外" {
			continue
		}
		if !canonicalProvinces34[p] {
			return false
		}
	}
	for _, c := range countries {
		if NormalizeCountry(c) != c {
			return false
		}
		zh, ok := CountryNamesCN[c]
		if !ok || zh == "" {
			return false
		}
	}
	return true
}
