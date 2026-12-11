package geoipnames

import "testing"

// xdb region 行的发射侧投影：国家列 TrimSpace + 异体归一（「中国」保留），省 / 市按发射侧
// 口径规范化（台湾城市误置省列归为台湾省；省列为空时城市一并置空），地域规则匹配键
// 国内为 省 或 省/市、海外为归一国名、国家列不可解析为「海外」哨兵。
func TestParseRegion_followsEmissionRules(t *testing.T) {
	cases := []struct {
		region            string
		country           string
		province, city    string
		loc               string
		checkProvinceCity bool
	}{
		{"中国|浙江省|杭州市|电信|CN", "中国", "浙江省", "杭州市", "浙江省/杭州市", true},
		{"中国|浙江省|0|阿里云|CN", "中国", "浙江省", "", "浙江省", true},
		{"中国|广东省|深圳市|0|ISP", "中国", "广东省", "深圳市", "广东省/深圳市", true},
		{" 中国 |广东省|0|0|ISP", "中国", "广东省", "", "广东省", true},
		{"中国|台中市|0|0|CN", "中国", "台湾省", "台中市", "台湾省/台中市", true},
		// 省列无效：城市随省一起置空，匹配键为空串（省 / 城市规则都不命中）
		{"中国|0|0|阿里|CN", "中国", "", "", "", true},
		{"中国|0|杭州市|阿里|CN", "中国", "", "", "", true},
		{"中国||深圳市|0|CN", "中国", "", "", "", true},
		{"美国|0|0|0|0", "United States", "", "", "United States", true},
		{" 美国|0|0|0|ISP", "United States", "", "", "United States", true},
		{"Reserved|Reserved|Reserved|0|0", "", "", "", "海外", false},
		{"0|0|0|内网IP|内网IP", "", "", "", "海外", false},
	}
	for _, c := range cases {
		got, ok := ParseRegion(c.region)
		if !ok {
			t.Fatalf("ParseRegion(%q) 拒绝了 5 列的行", c.region)
		}
		if got.Country != c.country || got.Loc != c.loc {
			t.Errorf("ParseRegion(%q) = {country:%q loc:%q}，应为 {country:%q loc:%q}", c.region, got.Country, got.Loc, c.country, c.loc)
		}
		if c.checkProvinceCity && (got.Province != c.province || got.City != c.city) {
			t.Errorf("ParseRegion(%q) = {province:%q city:%q}，应为 {province:%q city:%q}", c.region, got.Province, got.City, c.province, c.city)
		}
		if len(got.Loc) > 0 && got.Loc[0] == '/' {
			t.Errorf("ParseRegion(%q).Loc=%q 不得以 / 开头（策略树里表达不了）", c.region, got.Loc)
		}
	}
	// 不足 5 列的截断行与空串：拒绝
	for _, region := range []string{"", "中国|0", "中国|广东省|深圳市"} {
		if _, ok := ParseRegion(region); ok {
			t.Errorf("ParseRegion(%q) 应拒绝不足 5 列的行", region)
		}
	}
}

// LocFor 只消费已归一的国家列（本用例先按发射侧归一）：国内取省或省/市，海外取国名，
// 国家列为空落「海外」哨兵。
func TestLocFor_threeStates(t *testing.T) {
	cases := []struct{ country, province, city, want string }{
		{"中国", "广东省", "深圳市", "广东省/深圳市"},
		{"中国", "广东省", "", "广东省"},
		{"中国", "", "", ""},
		{"United States", "", "", "United States"},
		{"Reserved", "", "", "海外"},
		{"", "广东省", "", "海外"},
	}
	for _, c := range cases {
		if got := LocFor(CountryForEmit(c.country), c.province, c.city); got != c.want {
			t.Errorf("LocFor(%q,%q,%q)=%q，应为 %q", c.country, c.province, c.city, got, c.want)
		}
	}
}

// CountryForEmit：TrimSpace；「中国」保留；中文异体折叠为规范名；空 / 0 / Reserved 归空串。
func TestCountryForEmit_normalizesVariants(t *testing.T) {
	cases := map[string]string{
		"中国": "中国", " 中国": "中国", "\t中国 ": "中国",
		"美国": "United States", " 美国": "United States", "United States": "United States",
		"Reserved": "", "0": "", "": "",
	}
	for raw, want := range cases {
		if got := CountryForEmit(raw); got != want {
			t.Errorf("CountryForEmit(%q)=%q，应为 %q", raw, got, want)
		}
	}
}
