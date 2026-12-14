package db

import "testing"

// 商业威胁情报库的两个名单走与威胁库相同的「源名 → 名单名」映射：渲染层按
// 名单名反查源名再定位 threat-<源名>.iplist，映射缺失时引用它的策略会被
// 整体跳过（fail-closed 的拒绝服务）。
func TestThreatListNameBySource_coversCommercialLists(t *testing.T) {
	for _, sl := range CommercialSystemLists() {
		if got := ThreatListNameBySource(sl.Source); got != sl.Name {
			t.Errorf("ThreatListNameBySource(%q)=%q, want %q", sl.Source, got, sl.Name)
		}
		if !IsCommercialThreatSource(sl.Source) {
			t.Errorf("IsCommercialThreatSource(%q) 应为 true", sl.Source)
		}
	}
	if IsCommercialThreatSource("ustc") || ThreatListNameBySource("lazysoft_unknown") != "" {
		t.Error("未登记的源名不得被当成商业名单或映射到名单名")
	}
}

// 商业名单不进威胁源注册表：威胁源注册表驱动源表播种、威胁库排程与威胁库
// 页面——混进去会让没有下载地址的商业名单出现在源列表里并被排程。
func TestCommercialSystemLists_stayOutOfThreatSourceRegistries(t *testing.T) {
	if len(CommercialSystemLists()) != 2 {
		t.Fatalf("商业名单应恰为一级/二级两个，实际 %d", len(CommercialSystemLists()))
	}
	for _, sl := range ThreatSystemLists() {
		if IsCommercialThreatSource(sl.Source) {
			t.Fatalf("威胁源注册表混入商业名单 %q", sl.Source)
		}
	}
	for _, sl := range CommercialSystemLists() {
		if _, ok := CanonicalThreatSource(sl.Source); ok {
			t.Fatalf("商业名单 %q 不得登记为可下载的威胁源", sl.Source)
		}
		if sl.Name == "" || sl.Description == "" {
			t.Fatalf("商业名单 %q 缺少名单名或描述", sl.Source)
		}
	}
}

func TestCommercialSystemLists_returnsACopy(t *testing.T) {
	lists := CommercialSystemLists()
	lists[0].Name = "tampered"
	if CommercialSystemLists()[0].Name == "tampered" {
		t.Fatal("调用方篡改副本不得污染全局注册表")
	}
}
