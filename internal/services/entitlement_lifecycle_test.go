package services

import (
	"testing"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// 托管防护更新是显式选择：安装、激活、刷新和集群授权应用都只开放准入，
// 不得因此开启周期调度；用户手动开启后，失权停止、复权恢复且保留显式停止。
func TestEntitlementTaskDrivers_managedDefenseRequiresExplicitScheduling(t *testing.T) {
	te := newWireTestEngine(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	for range 2 {
		SyncEntitlementTaskDrivers()
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		SyncEntitlementTaskDrivers()
		if meta, ok := te.Lookup(RulePackUpdateTaskID); !ok || meta.LoopOn {
			t.Fatalf("仅安装或激活不得自动开启托管防护更新: ok=%v meta=%+v", ok, meta)
		}
		entitlement.SetProvider(nil)
		SyncEntitlementTaskDrivers()
	}

	if err := RecordTaskLoopPref(RulePackUpdateTaskID, true); err != nil {
		t.Fatal(err)
	}
	te.StartLoop(RulePackUpdateTaskID)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	entitlement.SetProvider(nil)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(RulePackUpdateTaskID); meta.LoopOn {
		t.Fatal("失权必须停止用户已开启的托管防护更新")
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(RulePackUpdateTaskID); !meta.LoopOn {
		t.Fatal("复权应恢复用户显式开启的调度")
	}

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
	for _, id := range []string{RuleStatsReportTaskID, LicenseExpiryCheckTaskID} {
		meta, ok := te.Lookup(id)
		if !ok || meta.Kind != taskengine.KindPeriodic || !meta.LoopOn {
			t.Errorf("%s 必须是已开启的 Periodic 任务: ok=%v meta=%+v", id, ok, meta)
		}
	}
	// 托管防护更新是定时任务（星期 + 时间排程，与其它规则库同构）；离线专业版
	// 不得自动开启其调度。
	if meta, ok := te.Lookup(RulePackUpdateTaskID); !ok || meta.Kind != taskengine.KindScheduled || meta.LoopOn {
		t.Errorf("离线专业版不得自动开启托管防护更新: ok=%v meta=%+v", ok, meta)
	}
}
