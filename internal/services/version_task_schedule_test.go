package services

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// 四个规则 / 情报库合并为一个排程任务后，「关闭即零槽、零调度」的口径是：
//   - 只关 crs / ip2region 其中一个、其余库还开着 → 合并任务仍有槽、调度仍开
//     （关掉的那个库不再参与：它的槽不得成为合并任务的槽）；
//   - 四个库全关 → 合并任务零槽、调度停止。
func TestVersionTasks_autoUpdateDisabledHasNoSlotAndLoopOff(t *testing.T) {
	te := newWireTestEngine(t)
	// 威胁库 / 爬虫库槽更早：若合并任务仍取到它们的槽，说明关闭的库参与了排程。
	for _, tc := range []struct{ id, table string }{
		{id: "crs", table: "security_crs_version"},
		{id: "ip2region", table: "security_ip2region_version"},
	} {
		if _, err := db.DB.Exec(`UPDATE ` + tc.table + ` SET auto_update=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		SyncBusinessTaskDrivers()
		meta, ok := te.Lookup(SecurityLibraryUpdateTaskID)
		if !ok {
			t.Fatalf("%s 未注册", SecurityLibraryUpdateTaskID)
		}
		if !meta.LoopOn || meta.NextSlot == "" {
			t.Errorf("%s 关闭后其余库仍开启，合并任务应仍有槽且调度开启: NextSlot=%q LoopOn=%v", tc.id, meta.NextSlot, meta.LoopOn)
		}
	}
	// 四个库全关 → 零槽、零调度。
	closeOtherLibraries(t, "")
	SyncBusinessTaskDrivers()
	meta, _ := te.Lookup(SecurityLibraryUpdateTaskID)
	if meta.NextSlot != "" || meta.LoopOn {
		t.Errorf("四个库 auto_update 全为 0 时 NextSlot=%q LoopOn=%v，want 空/false", meta.NextSlot, meta.LoopOn)
	}
}

func TestVersionTasks_expiredSlotTriggersManager(t *testing.T) {
	for _, kind := range []string{"crs", "ip2region"} {
		t.Run(kind, func(t *testing.T) {
			stubUpdateRetrySleep(t)
			te := newWireTestEngine(t)
			var calls atomic.Int32
			table := "security_crs_version"
			if kind == "crs" {
				ResetCRSUpdateManagerForTest()
				InitCRSUpdateManager(nil)
				t.Cleanup(ResetCRSUpdateManagerForTest)
				m := GetCRSUpdateManager()
				m.fetchLatestTag = func(context.Context) (string, error) {
					calls.Add(1)
					return "", errors.New("stop after trigger")
				}
			} else {
				table = "security_ip2region_version"
				ResetIP2RegionUpdateManagerForTest()
				InitIP2RegionUpdateManager(nil)
				t.Cleanup(ResetIP2RegionUpdateManagerForTest)
				m := GetIP2RegionUpdateManager()
				m.fetchLatestTag = func(context.Context) (string, error) {
					calls.Add(1)
					return "", errors.New("stop after trigger")
				}
			}
			past := time.Now().UTC().Add(-time.Hour).Format(crsTimeLayout)
			if _, err := db.DB.Exec(`UPDATE `+table+` SET auto_update=1,next_update=? WHERE id=1`, past); err != nil {
				t.Fatal(err)
			}
			te.SetRole(true)
			te.StartLoop(kind)
			waitForCond(t, 3*time.Second, func() bool {
				return calls.Load() > 0 && versionTableNextUpdate(table) != past
			})
			if calls.Load() == 0 {
				t.Fatal("过期槽未触发管理器")
			}
			if got := versionTableNextUpdate(table); got == past {
				t.Fatal("失败落定未推进排程槽")
			}
		})
	}
}

func TestVersionTasks_slaveRoleRejectsManualTrigger(t *testing.T) {
	te := newWireTestEngine(t)
	for _, tc := range []struct{ id, table string }{
		{id: "crs", table: "security_crs_version"},
		{id: "ip2region", table: "security_ip2region_version"},
	} {
		past := time.Now().UTC().Add(-time.Hour).Format(crsTimeLayout)
		if _, err := db.DB.Exec(`UPDATE `+tc.table+` SET auto_update=1,next_update=? WHERE id=1`, past); err != nil {
			t.Fatal(err)
		}
		// 从节点态必须同时体现在 DB（单源角色）：角色对账会按 DB
		// 修正引擎角色，仅 SetRole(false) 而 DB 仍为主节点会在下一 tick 被翻回。
		if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		te.SetRole(false)
		if err := te.Trigger(tc.id, "manual", ""); err == nil {
			t.Errorf("%s 从节点手动触发未被角色门拒绝", tc.id)
		}
	}
}

func TestVersionTasks_slaveRoleSuppressesTick(t *testing.T) {
	for _, kind := range []string{"crs", "ip2region"} {
		t.Run(kind, func(t *testing.T) {
			stubUpdateRetrySleep(t)
			te := newWireTestEngine(t)
			var calls atomic.Int32
			table := "security_crs_version"
			if kind == "crs" {
				ResetCRSUpdateManagerForTest()
				InitCRSUpdateManager(nil)
				t.Cleanup(ResetCRSUpdateManagerForTest)
				GetCRSUpdateManager().fetchLatestTag = func(context.Context) (string, error) {
					calls.Add(1)
					return "", errors.New("unexpected tick")
				}
			} else {
				table = "security_ip2region_version"
				ResetIP2RegionUpdateManagerForTest()
				InitIP2RegionUpdateManager(nil)
				t.Cleanup(ResetIP2RegionUpdateManagerForTest)
				GetIP2RegionUpdateManager().fetchLatestTag = func(context.Context) (string, error) {
					calls.Add(1)
					return "", errors.New("unexpected tick")
				}
			}
			past := time.Now().UTC().Add(-time.Hour).Format(crsTimeLayout)
			if _, err := db.DB.Exec(`UPDATE `+table+` SET auto_update=1,next_update=? WHERE id=1`, past); err != nil {
				t.Fatal(err)
			}
			// 从节点态必须同时体现在 DB（单源角色）：60s 角色对账
			// 会按 DB 修正引擎角色——仅 SetRole(false) 而 DB 仍为主节点时，
			// 对账会把引擎翻回主角色，本用例的从角色前提随之失效。
			if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
				t.Fatal(err)
			}
			te.SetRole(false)
			te.StartLoop(kind)
			// 负断言必须覆盖两个以上 1s tick，且连续稳定零调用。
			before := versionTableNextUpdate(table)
			waitForStableCond(t, 3*time.Second, 250, func() bool { return calls.Load() == 0 })
			if got := calls.Load(); got != 0 {
				t.Fatalf("从节点到期槽仍触发 %d 次", got)
			}
			if after := versionTableNextUpdate(table); after != before {
				t.Fatalf("从节点不得推进排程槽: before=%q after=%q", before, after)
			}
			// 正向控制：同一 tick 循环在主角态必须真的调用 fetch（否则上面的
			// 负断言可能只是循环根本没跑）。DB 与引擎角色同时翻转，避免 60s
			// 角色对账把引擎翻回从角色。
			if _, err := db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
				t.Fatal(err)
			}
			te.SetRole(true)
			waitForCond(t, 5*time.Second, func() bool { return calls.Load() > 0 })
		})
	}
}

func TestVersionTasks_concurrentStartDoesNotAdvanceSlot(t *testing.T) {
	for _, kind := range []string{"crs", "ip2region"} {
		t.Run(kind, func(t *testing.T) {
			stubUpdateRetrySleep(t)
			entered := make(chan struct{}, 1)
			release := make(chan struct{})
			const slot = "2026-12-01 04:00:00"
			if kind == "crs" {
				m := newTestCRSManager(t)
				seedCRSVersionRow(t, "v4.14.0", true)
				if _, err := db.DB.Exec(`UPDATE security_crs_version SET next_update=? WHERE id=1`, slot); err != nil {
					t.Fatal(err)
				}
				m.fetchLatestTag = func(context.Context) (string, error) {
					select {
					case entered <- struct{}{}:
					default:
					}
					<-release
					return "", errors.New("stop")
				}
				done, err := m.StartUpdate("auto", nil)
				if err != nil {
					t.Fatal(err)
				}
				<-entered
				if _, err := m.StartUpdate("auto", nil); !errors.Is(err, ErrCRSUpdateRunning) {
					t.Fatalf("并发 StartUpdate err=%v, want ErrCRSUpdateRunning", err)
				}
				if got := versionTableNextUpdate("security_crs_version"); got != slot {
					t.Fatalf("并发未启动时 next_update=%q, want 原槽 %q", got, slot)
				}
				close(release)
				<-done
			} else {
				m := newTestIP2RegionManager(t)
				seedIP2RegionVersionRow(t, "v3.0.0", true)
				if _, err := db.DB.Exec(`UPDATE security_ip2region_version SET next_update=? WHERE id=1`, slot); err != nil {
					t.Fatal(err)
				}
				m.fetchLatestTag = func(context.Context) (string, error) {
					select {
					case entered <- struct{}{}:
					default:
					}
					<-release
					return "", errors.New("stop")
				}
				done, err := m.StartUpdate("auto", nil)
				if err != nil {
					t.Fatal(err)
				}
				<-entered
				if _, err := m.StartUpdate("auto", nil); !errors.Is(err, ErrIP2RegionUpdateRunning) {
					t.Fatalf("并发 StartUpdate err=%v, want ErrIP2RegionUpdateRunning", err)
				}
				if got := versionTableNextUpdate("security_ip2region_version"); got != slot {
					t.Fatalf("并发未启动时 next_update=%q, want 原槽 %q", got, slot)
				}
				close(release)
				<-done
			}
		})
	}
}

func TestVersionTasks_firstSlotUsesConfiguredSchedule(t *testing.T) {
	newWireTestEngine(t)
	if err := SetCRSSchedule([]int{2}, "04:30"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_crs_version SET next_update='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// 期望值由独立测试过的排程原语（NextScheduledSlot 的日历/时区矩阵）直接
	// 计算：调用生产 versionTableNextSlot 作期望是自证（排程读取/格式化错位时
	// 两侧同错仍绿）。
	want := NextScheduledSlot(time.Now().UTC(), []int{2}, "04:30", CurrentLocation()).UTC().Format(crsTimeLayout)
	armSecurityLibraryFirstSlots()
	if got := versionTableNextUpdate("security_crs_version"); got != want {
		t.Fatalf("首槽=%q, want 配置化排程槽 %q", got, want)
	}
}

func TestPromote_realignsBusinessTaskLoops(t *testing.T) {
	// Given：库内全部启用，但六个业务驱动任务均被停止。
	te := newWireTestEngine(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET threat_auto_update=1,crawler_auto_update=1,auto_backup_enabled=1,autoban_enabled=1,is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"security_crs_version", "security_ip2region_version"} {
		if _, err := db.DB.Exec(`UPDATE ` + table + ` SET auto_update=1 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
	}
	// 四个规则 / 情报库合并为一个排程任务：业务驱动任务去重后是三个。
	businessIDs := []string{SecurityLibraryUpdateTaskID, "auto-backup", "autoban"}
	for _, id := range businessIDs {
		te.StopLoop(id)
	}
	service := NewClusterService(db.DB, "")

	// When：升主。
	if err := service.Promote(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Then：业务驱动任务统一按库实态恢复调度，而非只恢复 autoban。
	for _, id := range businessIDs {
		meta, ok := te.Lookup(id)
		if !ok || !meta.LoopOn {
			t.Errorf("%s Promote 后 LoopOn=false，业务与调度失配", id)
		}
	}
}
