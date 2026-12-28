package geoipnames

import (
	"strings"
	"testing"
)

func hasHan(s string) bool {
	for _, r := range s {
		if r >= 0x4e00 && r <= 0x9fff {
			return true
		}
	}
	return false
}

func TestGeoRegionHygiene_TerritoryAndAliasTranslation(t *testing.T) {
	territories := []string{
		"Christmas Island",
		"Cocos Islands",
		"French Southern Territories",
		"South Georgia and the South Sandwich Islands",
		"US Minor Outlying Islands",
		"Western Sahara",
	}
	for _, raw := range territories {
		norm := NormalizeCountry(raw)
		if norm == "" {
			t.Fatalf("NormalizeCountry(%q) = empty, want canonical non-empty key", raw)
		}
		zh := CountryChinese(norm)
		if !hasHan(zh) {
			t.Fatalf("territory %q normalized to %q has non-Chinese label %q", raw, norm, zh)
		}
		if got := NormalizeCountry(norm); got != norm {
			t.Fatalf("NormalizeCountry not idempotent for %q: got %q", norm, got)
		}
	}
	if a, b := NormalizeCountry("Cocos (Keeling) Islands"), NormalizeCountry("Cocos Islands"); a != b {
		t.Fatalf("Cocos alias mismatch: %q vs %q", a, b)
	}
	if a, b := NormalizeCountry("So. Georgia & So. Sandwich Isl."), NormalizeCountry("South Georgia and the South Sandwich Islands"); a != b {
		t.Fatalf("South Georgia alias mismatch: %q vs %q", a, b)
	}
	if a, b := NormalizeCountry("U.S. Outlying Islands"), NormalizeCountry("US Minor Outlying Islands"); a != b {
		t.Fatalf("US Minor Outlying alias mismatch: %q vs %q", a, b)
	}
	if got := NormalizeCountry("印度"); got != "India" {
		t.Fatalf("NormalizeCountry(印度) = %q, want India", got)
	}
	if got := NormalizeCountry("Bosnia & Herzegovina"); got != "Bosnia and Herzegovina" {
		t.Fatalf("Bosnia & Herzegovina alias = %q, want Bosnia and Herzegovina", got)
	}
	if zh := CountryChinese("Cocos (Keeling) Islands"); !hasHan(zh) {
		t.Fatalf("CountryChinese(alias Cocos (Keeling) Islands) = %q, want Chinese", zh)
	}
	seenZh := map[string]string{}
	for en, zh := range CountryNamesCN {
		if prev, dup := seenZh[zh]; dup {
			t.Fatalf("duplicate zh label %q for keys %q and %q", zh, prev, en)
		}
		seenZh[zh] = en
		if got := NormalizeCountry(zh); got != en {
			t.Fatalf("NormalizeCountry(%q) = %q, want key %q", zh, got, en)
		}
	}
}

func TestGeoRegionHygiene_ProvinceWhitelistAndSeatCityRemap(t *testing.T) {
	for _, pair := range [][2]string{
		{"广州", "广东省"},
		{"广州市", "广东省"},
		{"武汉", "湖北省"},
		{"武汉市", "湖北省"},
	} {
		if got := ProvinceForTree(pair[0]); got != pair[1] {
			t.Fatalf("ProvinceForTree(%q) = %q, want %q", pair[0], got, pair[1])
		}
		if got := ProvinceForEmit(pair[0]); got != pair[1] {
			t.Fatalf("ProvinceForEmit(%q) = %q, want %q", pair[0], got, pair[1])
		}
	}
	f, ok := ParseRegion("中国|广州|0|电信|CN")
	if !ok {
		t.Fatal("ParseRegion returned ok=false")
	}
	if f.Province != "广东省" || !strings.HasPrefix(f.Loc, "广东省") {
		t.Fatalf("ParseRegion 中国|广州|0 -> province=%q loc=%q, want province 广东省 and Loc prefixed by 广东省", f.Province, f.Loc)
	}
	for _, dirty := range []string{"测试市", "某非省地名", "", "广州", "广东"} {
		if IsCanonicalProvince(dirty) {
			t.Fatalf("IsCanonicalProvince(%q) = true, want false for non-canonical value", dirty)
		}
	}
	if IsCanonicalProvince("广东省") != true {
		t.Fatal("IsCanonicalProvince(广东省) must be true")
	}
	for _, p := range []string{"北京市", "广东省", "广西壮族自治区", "台湾省", "香港特别行政区", "澳门特别行政区", "新疆维吾尔自治区"} {
		if ProvinceForTree(p) != p {
			t.Fatalf("standard province %q failed ProvinceForTree", p)
		}
	}
	if got := ProvinceForTree("广西"); got != "广西壮族自治区" {
		t.Fatalf("ProvinceForTree(广西) = %q", got)
	}
	if got := ProvinceForTree("台北市"); got != "" {
		t.Fatalf("Taiwan city in province column must stay empty for special branch, got %q", got)
	}
}

func TestGeoRegionHygiene_WhitelistAndCleanHelpersExist(t *testing.T) {
	wl := CanonicalProvinceWhitelist()
	if len(wl) != 34 {
		t.Fatalf("CanonicalProvinceWhitelist size = %d, want 34", len(wl))
	}
	for p := range wl {
		if ProvinceForTree(p) != p {
			t.Fatalf("whitelist province %q failed ProvinceForTree", p)
		}
	}
	goodProv := make([]string, 0, 35)
	for p := range wl {
		goodProv = append(goodProv, p)
	}
	goodProv = append(goodProv, "海外")
	if !IsRegionTreeClean(goodProv, []string{"India", "Christmas Island", "Cocos Islands"}) {
		t.Fatal("clean tree rejected")
	}
	badProv := append(append([]string{}, goodProv...), "广州")
	if IsRegionTreeClean(badProv, []string{"India"}) {
		t.Fatal("tree containing city-as-province 广州 judged clean")
	}
	if IsRegionTreeClean(goodProv, []string{"印度"}) {
		t.Fatal("tree containing unfolded country 印度 judged clean")
	}
	if IsRegionTreeClean(goodProv, []string{"Unknown Unmapped Place XYZ"}) {
		t.Fatal("tree containing unmapped English country judged clean")
	}
}
