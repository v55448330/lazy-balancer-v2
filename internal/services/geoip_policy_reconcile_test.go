package services

// 地址库更新后的策略对账：用户已配置的地域规则必须在库更新后照常生效。库更新
// 可能改名或剔除某个国家 / 省份 / 城市——策略里仍引用它的话，请求期匹配恒不命中
//（「仅允许」模式下更危险：本来放行的地域更新后被拦）。更新成功后对账一次，
// 把「策略引用了、但新库里已不存在」的条目写进更新日志，让失效可见而不是静默。

import (
	"os"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func geoKnownSetForTest() map[string]bool {
	known := map[string]bool{"海外": true}
	// Japan 故意不在集合里：模拟新库已改名 / 剔除该国家。
	for _, c := range []string{"India", "United States"} {
		known[c] = true
	}
	for _, p := range []string{"广东省", "台湾省"} {
		known[p] = true
	}
	return known
}

// Given 新库仍含策略引用的全部条目
// When 对账
// Then 无失效条目。
func TestReconcileGeoIPEntries_allStillPresent(t *testing.T) {
	refs := map[string][]string{
		"lb_a": {"India", "广东省"},
		"lb_b": {"海外", "United States"},
	}
	if got := reconcileGeoIPEntries(refs, geoKnownSetForTest()); len(got) != 0 {
		t.Fatalf("全部仍存在时报出失效条目: %+v", got)
	}
}

// Given 两个策略都引用了 Japan，而新库已不再有它（改名 / 剔除）
// When 对账
// Then 报出 Japan 一条，列出引用它的两个策略——同一失效条目合并成一行，不逐策略刷屏。
func TestReconcileGeoIPEntries_missingEntryListsAllPolicies(t *testing.T) {
	refs := map[string][]string{
		"lb_a": {"Japan", "India"},
		"lb_b": {"Japan"},
	}
	got := reconcileGeoIPEntries(refs, geoKnownSetForTest())
	if len(got) != 1 {
		t.Fatalf("失效条目数=%d, want 1: %+v", len(got), got)
	}
	if got[0].Entry != "Japan" {
		t.Fatalf("失效条目=%q, want Japan", got[0].Entry)
	}
	if strings.Join(got[0].Policies, ",") != "lb_a,lb_b" {
		t.Fatalf("引用失效条目的策略=%v, want [lb_a lb_b]（按策略 ID 升序稳定）", got[0].Policies)
	}
}

// Given 策略里重复引用同一已失效条目、且条目带空白
// When 对账
// Then 去重、按空白裁剪后对账（与保存校验同口径），每条只报一次。
func TestReconcileGeoIPEntries_dedupesAndTrims(t *testing.T) {
	refs := map[string][]string{
		"lb_a": {" Japan", "Japan ", "Japan"},
	}
	got := reconcileGeoIPEntries(refs, geoKnownSetForTest())
	if len(got) != 1 || got[0].Entry != "Japan" || len(got[0].Policies) != 1 {
		t.Fatalf("去重/裁剪后应为一条 Japan、一个策略: %+v", got)
	}
}

// Given 省市两级条目（「省/市」）与城市集
// When 对账
// Then 市必须仍在该省的城市集里——省市条目同样按新库核对。
func TestReconcileGeoIPEntries_cityEntriesCheckedAgainstCitySets(t *testing.T) {
	cities := map[string]map[string]bool{"广东省": {"深圳市": true}}
	refs := map[string][]string{"lb_a": {"广东省/深圳市", "广东省/珠海市", "台湾省/台北市"}}
	got := reconcileGeoIPEntriesWithCities(refs, geoKnownSetForTest(), cities)
	missing := map[string]bool{}
	for _, e := range got {
		missing[e.Entry] = true
	}
	if len(got) != 2 || !missing["广东省/珠海市"] || !missing["台湾省/台北市"] || missing["广东省/深圳市"] {
		t.Fatalf("省市对账结果不符: %+v", got)
	}
}

// Given 没有任何策略引用地域
// When 对账
// Then 空结果（无策略时不产生噪音行）。
func TestReconcileGeoIPEntries_noReferences(t *testing.T) {
	if got := reconcileGeoIPEntries(map[string][]string{}, geoKnownSetForTest()); len(got) != 0 {
		t.Fatalf("无引用时应为空: %+v", got)
	}
	if got := reconcileGeoIPEntries(nil, nil); len(got) != 0 {
		t.Fatalf("nil 输入应为空: %+v", got)
	}
}

// Given 地址树已就绪，一个启用的策略引用了树里已不存在的国家，另一个引用的条目仍在
// When 地址库更新成功后对账
// Then 更新日志出现一行 WARN，点名失效条目与策略；仍存在的条目不产生日志行。
func TestLogStaleGeoIPEntriesAfterUpdate_logsMissingEntriesOnly(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	tree := &IP2RegionRegionTree{Provinces: []string{"广东省"}, Countries: []string{"India"}}
	seedGeoPolicy(t, "仅允许印度与旧国", "allow", `["India","Oldland"]`)
	// 策略里存的是规范英文名（用户在界面选「印度」，保存的是 India）。
	seedGeoPolicy(t, "全部仍存在", "deny", `["India","广东省"]`)

	LogStaleGeoIPEntriesAfterUpdate(tree)

	data, err := os.ReadFile(taskengine.TaskLogPath("ip2region"))
	if err != nil {
		t.Fatalf("read update log: %v", err)
	}
	log := string(data)
	if !strings.Contains(log, "Oldland") || !strings.Contains(log, "仅允许印度与旧国") {
		t.Fatalf("缺失效条目对账行，log:\n%s", log)
	}
	if strings.Contains(log, "全部仍存在") || strings.Contains(log, "India（策略") {
		t.Fatalf("仍存在的条目/策略不应出现在对账行，log:\n%s", log)
	}
}

// Given 所有策略引用的条目都仍在树里
// When 对账
// Then 更新日志不新增任何行——健康更新零噪音。
func TestLogStaleGeoIPEntriesAfterUpdate_silentWhenNothingIsStale(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	seedGeoPolicy(t, "健康", "deny", `["India"]`)

	LogStaleGeoIPEntriesAfterUpdate(&IP2RegionRegionTree{Countries: []string{"India"}})

	if data, err := os.ReadFile(taskengine.TaskLogPath("ip2region")); err == nil && len(data) > 0 {
		t.Fatalf("无失效条目时不应写对账行，log:\n%s", data)
	}
}

// Given 一个策略关闭了地域控制（geoip_mode=off）但仍留着旧条目，另一个策略停用
// When 对账
// Then 两者都不上报——关闭 / 停用的策略不生效，引用了失效条目也不构成「规则失效」；
// 只看启用的地域控制，避免噪音把真正失效的条目淹没。
func TestLogStaleGeoIPEntriesAfterUpdate_ignoresDisabledAndOff(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	seedGeoPolicy(t, "地域控制已关闭", "off", `["Oldland"]`)
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, enabled, geoip_mode, geoip_countries, policy_type) VALUES ('策略已停用', 0, 'deny', '["Oldland"]', '')`); err != nil {
		t.Fatal(err)
	}

	LogStaleGeoIPEntriesAfterUpdate(&IP2RegionRegionTree{Countries: []string{"India"}})

	if data, err := os.ReadFile(taskengine.TaskLogPath("ip2region")); err == nil && len(data) > 0 {
		t.Fatalf("关闭 / 停用的策略不应触发对账行，log:\n%s", data)
	}
}

// 接线守卫：地址库更新成功的两个收口点都必须调用对账——写了函数忘了接线，更新后
// 策略失效仍是静默的（启动期种子同步与崩溃恢复不调用：库没变，重复报同一批条目是噪音）。
func TestIP2RegionUpdate_successPathsCallGeoReconcile(t *testing.T) {
	src, err := os.ReadFile("ip2regionupdate.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "reconcileGeoAfterIP2RegionUpdate()"); n != 2 {
		t.Fatalf("ip2regionupdate.go 调用对账 %d 处, want 2（成功与 fail-open 成功两个收口点）", n)
	}
	startup, err := os.ReadFile("ip2region.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(startup), "reconcileGeoAfterIP2RegionUpdate()") {
		t.Fatal("启动期种子同步不得调用对账（库未变化，重复上报是噪音）")
	}
}

func seedGeoPolicy(t *testing.T, name, mode, countries string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, enabled, geoip_mode, geoip_countries, policy_type) VALUES (?, 1, ?, ?, '')`, name, mode, countries); err != nil {
		t.Fatalf("seed policy %s: %v", name, err)
	}
}
