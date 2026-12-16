package services

import (
	"testing"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// 授权驱动的周期任务必须把不可用状态体现在真实调度开关上；用户显式停止
// 是节点本地偏好，授权失效/恢复与进程重启都不得把它复活。
func TestEntitlementTaskDrivers_followAuthorizationAndPreserveUserStop(t *testing.T) {
	te := newWireTestEngine(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	// Given：社区版的商业情报任务初始可能沿默认清单开启。
	// When：按当前授权对账。Then：真实调度必须关闭，而不是 loop_on=true 空跑。
	SyncEntitlementTaskDrivers()
	if meta, ok := te.Lookup(CommercialIPFeedTaskID); !ok || meta.LoopOn {
		t.Fatalf("社区版商业情报任务必须真实停调: ok=%v meta=%+v", ok, meta)
	}

	// 有效授权自动开启；失效再次自动关闭。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(CommercialIPFeedTaskID); !meta.LoopOn {
		t.Fatal("有效 commercial_ip 授权必须自动开启调度")
	}
	entitlement.SetProvider(nil)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(CommercialIPFeedTaskID); meta.LoopOn {
		t.Fatal("授权失效必须自动停止调度")
	}

	// Given：用户明确停止一次。When：授权反复恢复并模拟重启默认装配。
	// Then：自动对账不改偏好，也绝不越过显式停止。
	if err := RecordTaskLoopPref(CommercialIPFeedTaskID, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		SyncEntitlementTaskDrivers()
		if meta, _ := te.Lookup(CommercialIPFeedTaskID); meta.LoopOn {
			t.Fatal("授权恢复不得复活用户显式停止")
		}
		entitlement.SetProvider(nil)
		SyncEntitlementTaskDrivers()
	}
	te.StartLoop(CommercialIPFeedTaskID) // 模拟重启时的默认启动清单。
	applyTaskLoopPrefs(te, loadTaskLoopPrefs())
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(CommercialIPFeedTaskID); meta.LoopOn {
		t.Fatal("重启后授权对账仍须保留用户停止")
	}
	if prefs := loadTaskLoopPrefs(); prefs[CommercialIPFeedTaskID] {
		t.Fatal("授权自动对账不得改写用户偏好")
	}

	// 业务驱动的云备份/众包仍只看自己的业务开关，不能因 Pro 激活自动开启。
	for _, id := range []string{CloudBackupTaskID, CrowdTelemetryTaskID} {
		if meta, _ := te.Lookup(id); meta.LoopOn {
			t.Fatalf("业务驱动任务 %s 不得被授权对账自动开启", id)
		}
	}
}

// Pro 周期任务的资格由可见调度态表达；描述符不得再藏一个授权 EnabledFn
// 让 loop_on=true 却永远零执行。release-check 的签名配置检查与云备份业务门
// 不属于这份授权任务清单。
func TestLazySoftPeriodicTasks_haveNoHiddenEntitlementGate(t *testing.T) {
	te := newWireTestEngine(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: ""}) // 离线 Pro 也保留本地能力与可见调度。
	SyncEntitlementTaskDrivers()
	for _, id := range []string{CommercialIPFeedTaskID, RulePackUpdateTaskID, RuleStatsReportTaskID, LicenseExpiryCheckTaskID} {
		meta, ok := te.Lookup(id)
		if !ok || meta.Kind != taskengine.KindPeriodic || !meta.LoopOn {
			t.Errorf("%s 必须是已开启的 Periodic 任务: ok=%v meta=%+v", id, ok, meta)
		}
	}
}
