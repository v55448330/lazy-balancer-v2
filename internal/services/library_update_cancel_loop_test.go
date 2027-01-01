package services

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func TestLibraryUpdateMergedLoop_StopsStartingLibrariesAfterCancel(t *testing.T) {
	ensureSecurityLibraryFamilies()
	origFams := securityLibraryFamilies
	takeManualLibraryTarget()
	t.Cleanup(func() {
		registerSecurityLibraryFamilies(origFams)
		takeManualLibraryTarget()
	})

	// Given 合并轮串行执行 crs → threat → ip2region，第一个库执行期间收到取消（ctx 被取消）。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var called []string
	fams := []securityLibraryFamily{}
	for _, id := range []string{"crs", "threat", "ip2region"} {
		fid := id
		fams = append(fams, securityLibraryFamily{
			id: fid, enabled: func() bool { return true }, nextSlot: func() time.Time { return time.Now().Add(-time.Hour) },
			run: func(taskengine.RunContext) error {
				called = append(called, fid)
				if fid == "crs" {
					cancel()
					return context.Canceled
				}
				return nil
			},
		})
	}
	registerSecurityLibraryFamilies(fams)

	// When 执行合并任务 Run。
	err := runSecurityLibraryUpdateTask(taskengine.RunContext{Ctx: ctx, Trigger: "manual"})

	// Then 当前库取消后立即停止拉起后续库，并保留非 nil 返回以映射 cancelled 终态。
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled merged run returned err=%v, want context.Canceled (or wrapped)", err)
	}
	if len(called) != 1 || called[0] != "crs" {
		t.Errorf("after ctx cancelled during crs, loop still dispatched remaining libraries: called=%v, want [crs] only", called)
	}

	// 进入循环前 ctx 已取消（导入排空/停机先于本轮派发）时同样一个库都不拉起。
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	called = nil
	_ = runSecurityLibraryUpdateTask(taskengine.RunContext{Ctx: preCtx, Trigger: "manual"})
	if len(called) != 0 {
		t.Errorf("already-cancelled ctx still started libraries: called=%v, want []", called)
	}
}

func TestLibraryUpdateMergedLoop_CancelledRunDoesNotMarkUnstartedLibrary(t *testing.T) {
	for _, mode := range []string{"user_cancel_with_hook", "drain_inflight_runs"} {
		t.Run(mode, func(t *testing.T) {
			// Given 两个库都到期开启；IP2Region 版本行原本处于 success 稳态且从未开跑。
			database := setupIsolatedDB(t)
			if db.AuditDB == nil {
				t.Fatal("AuditDB nil")
			}
			oldLogDir := taskengine.LogDir()
			taskengine.SetLogDir(t.TempDir())
			t.Cleanup(func() { taskengine.SetLogDir(oldLogDir) })
			ensureSecurityLibraryFamilies()
			origFams := securityLibraryFamilies
			takeManualLibraryTarget()
			t.Cleanup(func() {
				registerSecurityLibraryFamilies(origFams)
				takeManualLibraryTarget()
			})

			for _, tbl := range []string{"security_crs_version", "security_ip2region_version"} {
				if _, err := database.Exec(fmt.Sprintf(`INSERT INTO %s (id, version, auto_update, update_status, message, started_at)
					VALUES (1, 'v-keep-prior', 1, 'success', 'prior-good-state', '2026-01-01 00:00:00')
					ON CONFLICT(id) DO UPDATE SET version='v-keep-prior', update_status='success', message='prior-good-state', started_at='2026-01-01 00:00:00'`, tbl)); err != nil {
					t.Fatalf("seed %s: %v", tbl, err)
				}
			}
			if _, err := db.AuditDB.Exec(`DELETE FROM audit_log`); err != nil {
				t.Fatal(err)
			}

			oldCRS, oldIP := crsUpdateManager, ip2RegionUpdateManager
			crsMgr := newCRSUpdateManager(nil)
			ipMgr := newIP2RegionUpdateManager(nil)
			crsUpdateManager = crsMgr
			ip2RegionUpdateManager = ipMgr
			t.Cleanup(func() { crsUpdateManager, ip2RegionUpdateManager = oldCRS, oldIP })

			var crsFetchCalls, ipFetchCalls atomic.Int32
			crsMgr.fetchLatestTag = func(ctx context.Context) (string, error) {
				crsFetchCalls.Add(1)
				<-ctx.Done()
				return "", ctx.Err()
			}
			ipMgr.fetchLatestTag = func(ctx context.Context) (string, error) {
				ipFetchCalls.Add(1)
				<-ctx.Done()
				return "", ctx.Err()
			}

			registerSecurityLibraryFamilies([]securityLibraryFamily{
				{id: "crs", enabled: func() bool { return true }, nextSlot: func() time.Time { return time.Now().Add(-time.Hour) },
					cancel: crsMgr.CancelRunning, status: crsUpdateRunningStatus, run: runCRSUpdateFamily},
				{id: "ip2region", enabled: func() bool { return true }, nextSlot: func() time.Time { return time.Now().Add(-time.Hour) },
					cancel: ipMgr.CancelRunning, status: ip2RegionUpdateRunningStatus, run: runIP2RegionUpdateFamily},
			})

			te := taskengine.NewEngine(taskengine.Options{TickInterval: time.Hour})
			t.Cleanup(te.Stop)
			if err := te.Register(taskengine.Descriptor{
				ID: SecurityLibraryUpdateTaskID, Family: "security", Name: "规则与情报库更新",
				Kind: taskengine.KindScheduled, RunsOn: taskengine.RoleMasterOnly, Cancelable: true,
				NextSlotFn: securityLibraryNextSlot, EnabledFn: securityLibraryAnyEnabled,
				CancelHook: securityLibraryCancelAll, Run: runSecurityLibraryUpdateTask,
			}); err != nil {
				t.Fatal(err)
			}

			// When 第一轮 CRS 正在更新时发生用户取消或导入排空取消在途运行。
			done := make(chan error, 1)
			if err := te.RunAsyncResult(SecurityLibraryUpdateTaskID, "manual", "admin-op", func(runErr error) { done <- runErr }); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for crsFetchCalls.Load() == 0 && time.Now().Before(deadline) {
				time.Sleep(2 * time.Millisecond)
			}
			if crsFetchCalls.Load() == 0 {
				t.Fatal("CRS update never started")
			}
			var cancelOK bool
			if mode == "user_cancel_with_hook" {
				cancelOK = te.Cancel(SecurityLibraryUpdateTaskID)
			} else {
				cancelOK = te.CancelInFlightRuns() > 0
			}
			if !cancelOK {
				t.Fatal("cancel signal did not take effect")
			}
			var runErr error
			select {
			case runErr = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("merged run did not finish within 10s after cancel")
			}

			var ipStatus, ipMsg, ipStarted string
			if err := database.QueryRow(`SELECT COALESCE(update_status,''),COALESCE(message,''),COALESCE(started_at,'') FROM security_ip2region_version WHERE id=1`).Scan(&ipStatus, &ipMsg, &ipStarted); err != nil {
				t.Fatal(err)
			}
			var ipCancelRows int
			if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='取消' AND resource LIKE '%IP%'`).Scan(&ipCancelRows); err != nil {
				t.Fatal(err)
			}
			t.Logf("mode=%s runErr=%v ipFetchCalls=%d ipRow=(%s, %s, %s) ipCancelRows=%d",
				mode, runErr, ipFetchCalls.Load(), ipStatus, ipMsg, ipStarted, ipCancelRows)

			// Then 从未开跑的 IP2Region 不发外部下载、不被覆写成 cancelled/context canceled、不写取消操作审计。
			if ipFetchCalls.Load() != 0 {
				t.Errorf("unstarted library made fetch calls: %d, want 0", ipFetchCalls.Load())
			}
			if ipStatus != "success" || ipMsg != "prior-good-state" || ipStarted != "2026-01-01 00:00:00" {
				t.Errorf("never-started library version row overwritten: got (%q, %q, %q), want prior ('success', 'prior-good-state', '2026-01-01 00:00:00')",
					ipStatus, ipMsg, ipStarted)
			}
			if ipCancelRows != 0 {
				t.Errorf("never-started library has %d cancellation audit rows, want 0 (rows=%s)",
					ipCancelRows, fmt.Sprint(strings.Join([]string{ipStatus, ipMsg}, "/")))
			}
		})
	}
}
