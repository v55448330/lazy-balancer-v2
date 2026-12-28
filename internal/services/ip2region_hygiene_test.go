package services

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/geoipnames"
)

func TestIP2RegionTreeCache_staleOnDirtyProvincesOrUnmappedCountries(t *testing.T) {
	dir := t.TempDir()
	writeTree := func(name string, tree IP2RegionRegionTree) string {
		p := filepath.Join(dir, name)
		b, err := json.Marshal(tree)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	baseProv := []string{"北京市", "广东省", "海外"}
	baseCities := map[string][]string{"北京市": {"北京市"}, "广东省": {"广州市"}}

	good := writeTree("good.json", IP2RegionRegionTree{Revision: treeCacheRevision, Provinces: baseProv, Cities: baseCities, Countries: []string{"India", "Christmas Island"}})
	if staleRegionTreeCache(good) {
		t.Fatal("clean cache with translated territory Christmas Island must not be stale")
	}
	dirtyProv := writeTree("dirty-prov.json", IP2RegionRegionTree{Revision: treeCacheRevision, Provinces: []string{"北京市", "广州", "海外"}, Cities: baseCities, Countries: []string{"India"}})
	if !staleRegionTreeCache(dirtyProv) {
		t.Fatal("cache containing city-as-province 广州 must be judged stale")
	}
	unfoldedZh := writeTree("unfolded-zh.json", IP2RegionRegionTree{Revision: treeCacheRevision, Provinces: baseProv, Cities: baseCities, Countries: []string{"印度"}})
	if !staleRegionTreeCache(unfoldedZh) {
		t.Fatal("cache containing unfolded Chinese country name 印度 must be judged stale")
	}
	unmappedEn := writeTree("unmapped-en.json", IP2RegionRegionTree{Revision: treeCacheRevision, Provinces: baseProv, Cities: baseCities, Countries: []string{"Unknown Unmapped Place XYZ"}})
	if !staleRegionTreeCache(unmappedEn) {
		t.Fatal("cache containing unmapped English country must be judged stale")
	}
	oldRev := writeTree("old-rev.json", IP2RegionRegionTree{Revision: "r27", Provinces: baseProv, Cities: baseCities, Countries: []string{"India"}})
	if !staleRegionTreeCache(oldRev) {
		t.Fatal("r27 cache must be judged stale after treeCacheRevision bump")
	}
}

func TestGeoIPCountryNormalization_singleSourceAcrossXDBVariants(t *testing.T) {
	// 架构契约：国名归一在 Loc 发射与选项树边界经同一 NormalizeCountry 折叠为英文规范键，
	// 地址库升级产生新异体写法时发射值不变，策略中的规范键恒命中；算子本身只做规范字面匹配。
	for _, raw := range []string{"India", "印度"} {
		if got := geoipnames.NormalizeCountry(raw); got != "India" {
			t.Fatalf("NormalizeCountry(%q) = %q, want India", raw, got)
		}
	}
	op := geoipLocOperator([]string{"India"}, false, map[string]bool{"India": true})
	if strings.Contains(op, "印度") || !strings.Contains(op, "India") {
		t.Fatalf("operator must match canonical key only, got %q", op)
	}
}
