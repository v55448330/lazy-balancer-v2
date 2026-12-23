package services

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// lazySoftFeatureEntitlement 让两个托管内容能力按给定集合放行，其余能力关闭。
type lazySoftFeatureEntitlement struct{ features map[string]bool }

func (f lazySoftFeatureEntitlement) Status() entitlement.Status {
	return entitlement.Status{Edition: "pro", Active: true, Features: []string{}, MaxSlaveNodes: 0}
}
func (f lazySoftFeatureEntitlement) FeatureEnabled(feature string) bool {
	return f.features[feature]
}
func (f lazySoftFeatureEntitlement) SlaveNodeLimit() int { return 0 }
func (f lazySoftFeatureEntitlement) Fingerprint() string { return "" }
func (f lazySoftFeatureEntitlement) Activate(json.RawMessage) (entitlement.Status, error) {
	return entitlement.Status{}, entitlement.ErrNotSupported
}
func (f lazySoftFeatureEntitlement) ImportOffline(json.RawMessage) (entitlement.OfflineSummary, error) {
	return entitlement.OfflineSummary{}, entitlement.ErrNotSupported
}
func (f lazySoftFeatureEntitlement) Deactivate() error { return entitlement.ErrNotSupported }
func (f lazySoftFeatureEntitlement) AgentToken() string {
	return ""
}
func (f lazySoftFeatureEntitlement) InstallRulePack([]byte) (entitlement.RulePackInfo, error) {
	return entitlement.RulePackInfo{}, entitlement.ErrNotSupported
}
func (f lazySoftFeatureEntitlement) RulePackCatalog() []entitlement.RulePackInfo { return nil }
func (f lazySoftFeatureEntitlement) RulePackIncludes(entitlement.RulePackSelection) ([]string, error) {
	return nil, nil
}

func useLazySoftFeatureEntitlement(t *testing.T, features ...string) {
	t.Helper()
	enabled := map[string]bool{}
	for _, feature := range features {
		enabled[feature] = true
	}
	entitlement.SetProvider(lazySoftFeatureEntitlement{features: enabled})
	t.Cleanup(func() { entitlement.SetProvider(nil) })
}

// Given 威胁库与爬虫库已有各自的排程
// When 保存 Lazy 威胁库自己的星期集与时间
// Then Lazy 排程生效，另外两个库的排程互不受影响
func TestLazySoftSchedule_independentFromOtherLibraries(t *testing.T) {
	newClusterTestService(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET threat_schedule_days='1', threat_schedule_time='03:00', crawler_schedule_days='3', crawler_schedule_time='05:00' WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	if err := SetLazySoftSchedule([]int{2, 4}, "06:30"); err != nil {
		t.Fatalf("save Lazy schedule: %v", err)
	}

	days, hhmm := LazySoftSchedule()
	if !reflect.DeepEqual(days, []int{2, 4}) || hhmm != "06:30" {
		t.Fatalf("LazySoftSchedule=%v %s", days, hhmm)
	}
	threatDays, threatTime := ThreatSchedule()
	if !reflect.DeepEqual(threatDays, []int{1}) || threatTime != "03:00" {
		t.Fatalf("威胁排程被 Lazy 保存污染: %v %s", threatDays, threatTime)
	}
	crawlerDays, crawlerTime := CrawlerSchedule()
	if !reflect.DeepEqual(crawlerDays, []int{3}) || crawlerTime != "05:00" {
		t.Fatalf("爬虫排程被 Lazy 保存污染: %v %s", crawlerDays, crawlerTime)
	}
}

// Given 从未保存过排程（全新库）
// Then 读到默认槽：每天 04:00
func TestLazySoftSchedule_defaultsOnFreshDatabase(t *testing.T) {
	newClusterTestService(t)

	days, hhmm := LazySoftSchedule()
	if !reflect.DeepEqual(days, []int{1, 2, 3, 4, 5, 6, 7}) || hhmm != "04:00" {
		t.Fatalf("fresh defaults=%v %s, want every day 04:00", days, hhmm)
	}
}

// Given 两个逐源自动更新开关都关闭
// When 引擎询问调度门
// Then 不调度（自动更新关闭时任务不得空转），下一槽为零值
func TestLazySoftSchedule_disabledWhenNoSourceAutoUpdate(t *testing.T) {
	newClusterTestService(t)
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialWAF, entitlement.FeatureCommercialIP)
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}

	if rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("两个自动更新开关都关闭时不应调度")
	}
	if !lazySoftNextUpdateSlot().IsZero() {
		t.Fatalf("调度关闭时下一槽应为零值，实际 %v", lazySoftNextUpdateSlot())
	}
}

// Given 仅地址库自动更新开启
// When 引擎询问调度门与下一槽
// Then 调度开启，下一槽等于按星期集与时间算出的槽
func TestLazySoftSchedule_enabledByAnySourceAndFollowsSchedule(t *testing.T) {
	newClusterTestService(t)
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialWAF, entitlement.FeatureCommercialIP)
	if err := SetManagedDefenseAutoUpdate("rule_packs", false); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatal(err)
	}
	if err := SetLazySoftSchedule([]int{2, 4}, "06:30"); err != nil {
		t.Fatal(err)
	}

	if !rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("任一自动更新开关开启即应调度")
	}
	want := NextScheduledSlot(time.Now().UTC(), []int{2, 4}, "06:30", CurrentLocation())
	got := lazySoftNextUpdateSlot()
	if got.IsZero() || !got.Equal(want) {
		t.Fatalf("下一槽=%v, want %v", got, want)
	}

	// When 改排程。Then 下一槽随即跟随新排程。
	if err := SetLazySoftSchedule([]int{1, 3, 5}, "07:15"); err != nil {
		t.Fatal(err)
	}
	want = NextScheduledSlot(time.Now().UTC(), []int{1, 3, 5}, "07:15", CurrentLocation())
	got = lazySoftNextUpdateSlot()
	if got.IsZero() || !got.Equal(want) {
		t.Fatalf("改排程后下一槽=%v, want %v", got, want)
	}
}

// Given 开关开启但对应能力未获授权（例如只有地址库授权，规则库开关开着）
// When 引擎询问调度门
// Then 只按「已授权且开关开启」的源判定——没有任何这样的源就不调度
func TestLazySoftSchedule_requiresEntitledSource(t *testing.T) {
	newClusterTestService(t)
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialIP)
	if err := SetManagedDefenseAutoUpdate("rule_packs", true); err != nil {
		t.Fatal(err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}
	if rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("开关开启的源未获授权、已授权的源开关关闭：不应调度")
	}

	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatal(err)
	}
	if !rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("已授权的地址库开关开启：应调度")
	}
}

// Given 社区版（未激活）
// When 引擎询问调度门
// Then 不调度——与逐源开关的取值无关
func TestLazySoftSchedule_disabledWithoutEntitlement(t *testing.T) {
	newClusterTestService(t)
	if rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("未激活时不应调度")
	}
}

// Given 开关表不可读
// When 引擎询问调度门
// Then fail-closed：不调度，下一槽为零值
func TestLazySoftSchedule_failClosedWhenFlagsUnreadable(t *testing.T) {
	newClusterTestService(t)
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialWAF, entitlement.FeatureCommercialIP)
	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatal(err)
	}
	// 开关已迁 global_config 同步列：同手法把两列一起移除制造「开关不可读」
	//（原先 DROP TABLE lazysoft_ip_feed 的等价破坏，仅换目标）。
	if _, err := db.DB.Exec(`ALTER TABLE global_config DROP COLUMN lazysoft_rule_packs_auto_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`ALTER TABLE global_config DROP COLUMN lazysoft_ip_feed_auto_update`); err != nil {
		t.Fatal(err)
	}

	if rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("开关表不可读时应 fail-closed")
	}
	if !lazySoftNextUpdateSlot().IsZero() {
		t.Fatalf("开关不可读时下一槽应为零值，实际 %v", lazySoftNextUpdateSlot())
	}
}

// Given 用户已显式开启托管防护更新的调度，且节点有授权
// When 授权失效
// Then 调度被停止（失权不得继续更新受保护内容）
// When 授权恢复
// Then 按用户偏好恢复调度
// When 用户显式停止后再次对账
// Then 不得复活用户显式停止
func TestLazySoftSchedule_entitlementLifecycleStopsAndRestoresScheduling(t *testing.T) {
	te := newWireTestEngine(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	// 仅激活/安装不得自动开启。
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialIP)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(RulePackUpdateTaskID); meta.LoopOn {
		t.Fatal("仅激活不得自动开启托管防护更新")
	}

	// 用户显式开启调度（偏好 = enabled）。
	if err := RecordTaskLoopPref(RulePackUpdateTaskID, true); err != nil {
		t.Fatal(err)
	}
	te.StartLoop(RulePackUpdateTaskID)

	// 失权：必须停止。
	entitlement.SetProvider(nil)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(RulePackUpdateTaskID); meta.LoopOn {
		t.Fatal("失权必须停止用户已开启的托管防护更新")
	}

	// 复权：按用户偏好恢复。
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialIP)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(RulePackUpdateTaskID); !meta.LoopOn {
		t.Fatal("复权应恢复用户显式开启的调度")
	}

	// 用户显式停止：授权对账不得复活，也不得改写偏好。
	if err := RecordTaskLoopPref(RulePackUpdateTaskID, false); err != nil {
		t.Fatal(err)
	}
	te.StopLoop(RulePackUpdateTaskID)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(RulePackUpdateTaskID); meta.LoopOn {
		t.Fatal("授权对账不得复活用户显式停止")
	}
	if prefs := loadTaskLoopPrefs(); prefs[RulePackUpdateTaskID] {
		t.Fatal("授权自动对账不得改写用户偏好")
	}
}

// rulePackUpdateMeta 取 rule-pack-update 当前的任务元数据。
func rulePackUpdateMeta(t *testing.T, te *taskengine.Engine) taskengine.TaskMeta {
	t.Helper()
	for _, meta := range te.DescribeAll() {
		if meta.ID == RulePackUpdateTaskID {
			return meta
		}
	}
	t.Fatalf("%s 未注册", RulePackUpdateTaskID)
	return taskengine.TaskMeta{}
}

// Given 已注册的任务引擎；节点已获地址库授权且该源自动更新开启
// Then rule-pack-update 是「定时」任务，与其它库更新任务同一调度形态：
// 不带固定间隔；调度未开启时不展示下一槽（引擎既定契约），开启后给出
// 可解析的下一槽
func TestTaskEngineWire_rulePackUpdateIsScheduledLikeOtherLibraries(t *testing.T) {
	useLazySoftFeatureEntitlement(t, entitlement.FeatureCommercialIP)
	te := newWireTestEngine(t)
	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatal(err)
	}
	got := rulePackUpdateMeta(t, te)
	if got.Kind != taskengine.KindScheduled {
		t.Fatalf("%s Kind=%s, want Scheduled（与威胁库/爬虫库更新同一调度形态）", RulePackUpdateTaskID, got.Kind)
	}
	if got.IntervalSec != 0 {
		t.Fatalf("%s IntervalSec=%d, Scheduled 任务不得再带固定间隔", RulePackUpdateTaskID, got.IntervalSec)
	}
	if got.LoopOn {
		t.Fatalf("%s 仅安装/激活不应自动开启调度", RulePackUpdateTaskID)
	}

	// When 用户开启调度。Then 给出可解析的下一槽。
	te.StartLoop(RulePackUpdateTaskID)
	got = rulePackUpdateMeta(t, te)
	if !got.LoopOn {
		t.Fatalf("%s 开启后调度应处于开启态", RulePackUpdateTaskID)
	}
	if got.NextSlot == "" {
		t.Fatalf("%s 调度开启后未给出下一槽", RulePackUpdateTaskID)
	}
	if _, err := time.ParseInLocation("2006-01-02 15:04:05", got.NextSlot, CurrentLocation()); err != nil {
		t.Fatalf("%s NextSlot=%q 不可解析: %v", RulePackUpdateTaskID, got.NextSlot, err)
	}

	// When 地址库自动更新关闭（调度门为假）。Then 调度开关仍是开启态，
	// 但不再展示永不执行的下一槽。槽缓存有展示新鲜期，等它过期后再读。
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatal(err)
	}
	prevFloor := taskengine.SchedSlotEvalFloorForTest(time.Nanosecond)
	t.Cleanup(func() { taskengine.SchedSlotEvalFloorForTest(prevFloor) })
	got = rulePackUpdateMeta(t, te)
	if !got.LoopOn {
		t.Fatalf("关闭自动更新不应改动调度开关，LoopOn=%v", got.LoopOn)
	}
	if got.NextSlot != "" {
		t.Fatalf("调度门关闭时仍展示下一槽 %q（将永不执行）", got.NextSlot)
	}
}
