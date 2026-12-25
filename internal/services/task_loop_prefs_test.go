package services

// 调度开关持久化（节点本地）——用户显式停止的任务在
// 进程重启后不得被默认启动清单复活；业务驱动任务以业务字段为唯一事实源，
// 不写偏好。内部自动唤醒可以临时恢复运行，但不得改写用户偏好。

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func taskRunCountForTest(t *testing.T, taskID string) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id=?`, taskID).Scan(&n); err != nil {
		t.Fatalf("count task_runs(%s): %v", taskID, err)
	}
	return n
}

func reinitTaskEngineForTest(t *testing.T) *taskengine.Engine {
	t.Helper()
	StopTaskEngine()
	return InitTaskEngine("", t.TempDir()+"/app.log")
}

// Given 用户停止 maintenance-retention 并落偏好；When 重新初始化引擎；
// Then 仍为停止态，且不产生首轮执行。
func TestTaskLoopPrefs_stoppedTaskSurvivesReinitWithoutFirstRun(t *testing.T) {
	te := newWireTestEngine(t)
	te.StopLoop("maintenance-retention")
	if err := RecordTaskLoopPref("maintenance-retention", false); err != nil {
		t.Fatalf("record pref: %v", err)
	}
	before := taskRunCountForTest(t, "maintenance-retention")

	te2 := reinitTaskEngineForTest(t)
	if te2.IsRunning("maintenance-retention") {
		t.Fatal("重启后 maintenance-retention 应为停止态（用户显式停止不得被默认启动清单复活）")
	}
	if after := taskRunCountForTest(t, "maintenance-retention"); after != before {
		t.Fatalf("停止态任务不得首轮执行：task_runs %d -> %d", before, after)
	}
}

// Given 用户主动开启默认关闭的 cert-waiting-ca；When 升级到泵子步骤形态并
// 重新初始化两次；Then 「显式开启」折算为 cert-issuance 偏好行 enabled=1 落库，
// 泵在两次重启后都保持运行（折算结果持久化、可重复套用）。
func TestTaskLoopPrefs_userEnabledNonDefaultTaskStartsAfterReinit(t *testing.T) {
	newWireTestEngine(t)
	if err := RecordTaskLoopPref("cert-waiting-ca", true); err != nil {
		t.Fatalf("record pref: %v", err)
	}
	te2 := reinitTaskEngineForTest(t)
	if !te2.IsRunning("cert-issuance") {
		t.Fatal("显式开启的补扫随签发泵应保持运行")
	}
	var ones int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='cert-issuance' AND enabled=1`).Scan(&ones); err != nil || ones != 1 {
		t.Fatalf("折算结果未落 cert-issuance 偏好行: ones=%d err=%v", ones, err)
	}
	te3 := reinitTaskEngineForTest(t)
	if !te3.IsRunning("cert-issuance") {
		t.Fatal("折算行再次装配后泵应保持运行")
	}
}

// Given 直接写入业务驱动任务（threat）的偏好行；When 套用偏好；
// Then 不改动业务驱动任务的调度（业务字段是唯一事实源）。
func TestTaskLoopPrefs_businessDrivenTaskIgnoresPreference(t *testing.T) {
	te := newWireTestEngine(t)
	if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id, enabled) VALUES ('threat', 0)
		ON CONFLICT(task_id) DO UPDATE SET enabled=excluded.enabled`); err != nil {
		t.Fatal(err)
	}
	was := te.IsRunning("threat")
	applyTaskLoopPrefs(te, loadTaskLoopPrefs(), nil)
	if got := te.IsRunning("threat"); got != was {
		t.Fatalf("业务驱动任务 threat 的调度被偏好改写：%v -> %v", was, got)
	}
}

// Given 用户显式停止 cert-issuance（含并入的补扫子步骤）并落偏好；
// When 入队成功路径唤醒（WakeCertWaitingCAForEnqueuedJob——补扫标记为待执行）；
// Then 偏好仍为停止、调度不被复活；重新初始化后仍为停止（自动提示不得改写
// 用户偏好，也不得隐式打开用户手动停止的调度——标准 §0.3）。
func TestTaskLoopPrefs_internalWakeDoesNotRewritePreference(t *testing.T) {
	te := newWireTestEngine(t)
	te.StopLoop("cert-issuance")
	waitForCond(t, 2*time.Second, func() bool { return !te.IsRunning("cert-issuance") })
	if err := RecordTaskLoopPref("cert-issuance", false); err != nil {
		t.Fatalf("record pref: %v", err)
	}
	ResetCertIssuanceRescanStateForTest()
	t.Cleanup(ResetCertIssuanceRescanStateForTest)
	WakeCertWaitingCAForEnqueuedJob()
	if !CertWaitingCARescanRequestedForTest() {
		t.Fatal("有活唤醒应把补扫标记为待执行（泵下次启动消费）")
	}
	if te.IsRunning("cert-issuance") {
		t.Fatal("内部唤醒不得复活用户显式停止的签发泵调度")
	}
	if enabled, ok := loadTaskLoopPrefs()["cert-issuance"]; !ok || enabled {
		t.Fatalf("内部唤醒不得改写用户偏好：enabled=%v found=%v", enabled, ok)
	}
	te2 := reinitTaskEngineForTest(t)
	if te2.IsRunning("cert-issuance") {
		t.Fatal("重新初始化后应回到用户停止态")
	}
}

// —— 合并任务的停止偏好继承（notification-delivery-retention →
// maintenance-retention）——投递记录保留清理并入保留期清理后，升级前显式
// 停止「通知投递保留清理」的用户（以保留历史投递记录）不得随合并任务复活：
// 合并任务按默认清单恢复调度后，下一轮保留清理会真实删除过期投递记录。

// Given 升级前用户显式停止 notification-delivery-retention。
// When 升级到合并形态后重新装配引擎（同一库——真实升级路径）。
// Then 合并任务保持停止（LoopOn=false 且无运行态）；折算结果持久化到合并
// 任务自己的偏好行，旧行迁移后按残留清理。
func TestTaskLoopPrefs_deliveryRetentionStopPrefInheritsIntoMaintenanceRetention(t *testing.T) {
	// Given：升级前形态（旧任务 ID 上的显式停止偏好）。
	StopTaskEngine()
	newWireTestEngine(t)
	if err := RecordTaskLoopPref("notification-delivery-retention", false); err != nil {
		t.Fatalf("seed pref: %v", err)
	}

	// When：升级后重新装配（库不变）。
	StopTaskEngine()
	te := InitTaskEngine("", t.TempDir()+"/app.log")

	// Then：合并任务保持用户停止态——调度关、无运行态。
	meta, ok := te.Lookup(maintenanceRetentionTaskID)
	if !ok {
		t.Fatalf("%s 未注册", maintenanceRetentionTaskID)
	}
	if meta.LoopOn {
		t.Fatal("升级前显式停止的投递保留清理随合并任务复活（下一轮保留清理会删除过期投递记录）")
	}
	if te.IsRunning(maintenanceRetentionTaskID) {
		t.Fatal("合并任务不得以运行态复活")
	}

	// And：折算结果落到合并任务行；旧行迁移后清理。
	var mergedEnabled int
	if err := db.DB.QueryRow(`SELECT enabled FROM task_loop_prefs WHERE task_id=?`, maintenanceRetentionTaskID).Scan(&mergedEnabled); err != nil {
		t.Fatalf("合并任务偏好行未落库: %v", err)
	}
	if mergedEnabled != 0 {
		t.Fatalf("合并任务行 enabled=%d, want 0", mergedEnabled)
	}
	var oldRows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='notification-delivery-retention'`).Scan(&oldRows); err != nil {
		t.Fatal(err)
	}
	if oldRows != 0 {
		t.Fatalf("旧任务偏好行迁移后未清理: %d", oldRows)
	}
}

// —— 迁移写失败必须保住旧行（残留清理不得抢跑）——

// Given 旧任务（notification-delivery-retention）显式停止、合并任务（保留期清理）
// 偏好行的 upsert 被真实写失败（SQLite 触发器注入约束失败——瞬时存储故障形态）。
// When 升级后首轮装配。
// Then ①本轮内存态仍按旧选择保持停止；②旧偏好行必须保留（迁移未落盘就删
// 旧行=下次启动该选择永久丢失）；③写恢复后再次装配：迁移补齐、合并任务保持
// 停止，旧行此时才清理。
func TestTaskLoopPrefs_migrationWriteFailureKeepsOldRowUntilRetry(t *testing.T) {
	StopTaskEngine()
	newWireTestEngine(t)
	if err := RecordTaskLoopPref("notification-delivery-retention", false); err != nil {
		t.Fatalf("seed pref: %v", err)
	}
	if _, err := db.DB.Exec(`CREATE TRIGGER pref_migration_inject_fail
		BEFORE INSERT ON task_loop_prefs
		WHEN NEW.task_id='maintenance-retention'
		BEGIN SELECT RAISE(ABORT, 'injected upsert failure'); END`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS pref_migration_inject_fail`)
	})

	// When：写故障窗口内升级重启。
	StopTaskEngine()
	te := InitTaskEngine("", t.TempDir()+"/app.log")

	// Then ①：本轮按旧选择保持停止（宁可少刷新，不可把用户停掉的东西复活）。
	if meta, ok := te.Lookup(maintenanceRetentionTaskID); !ok || meta.LoopOn {
		t.Fatalf("迁移写失败轮合并任务 LoopOn=%v ok=%v（应按旧选择保持停止）", meta.LoopOn, ok)
	}

	// Then ②：旧行必须保留——它现在仍是该选择的唯一持久化载体。
	var oldRows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='notification-delivery-retention'`).Scan(&oldRows); err != nil {
		t.Fatal(err)
	}
	if oldRows != 1 {
		t.Fatal("迁移写失败后旧行被当残留清理——下次启动用户显式停止的选择将永久丢失")
	}

	// When ③：写恢复后再次装配（同一库重装——迁移重试入口）。
	if _, err := db.DB.Exec(`DROP TRIGGER pref_migration_inject_fail`); err != nil {
		t.Fatal(err)
	}
	StopTaskEngine()
	te2 := InitTaskEngine("", t.TempDir()+"/app.log")

	// Then ③：迁移补齐且终态一致。
	if meta, ok := te2.Lookup(maintenanceRetentionTaskID); !ok || meta.LoopOn {
		t.Fatalf("迁移重试后合并任务 LoopOn=%v ok=%v, want 停止", meta.LoopOn, ok)
	}
	var mergedEnabled int
	if err := db.DB.QueryRow(`SELECT enabled FROM task_loop_prefs WHERE task_id='maintenance-retention'`).Scan(&mergedEnabled); err != nil {
		t.Fatalf("迁移重试未落合并任务行: %v", err)
	}
	if mergedEnabled != 0 {
		t.Fatalf("合并任务行 enabled=%d, want 0", mergedEnabled)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='notification-delivery-retention'`).Scan(&oldRows); err != nil {
		t.Fatal(err)
	}
	if oldRows != 0 {
		t.Fatalf("迁移成功后旧行未清理: %d", oldRows)
	}
}

// Given 旧任务（runtime-log-threshold）显式停止、强制安全任务（运行态巡检）偏好行的
// upsert 被真实写失败。
// When 升级后首轮装配。
// Then ①合并任务照常运行（强制安全任务不折算停止）；②旧偏好行同样必须保留——迁移
// 未落盘就删旧行，写恢复后的重试就丢了用户的原始选择；③写恢复后再次装配：迁移补齐、
// 旧行清理，合并任务仍运行。
func TestTaskLoopPrefs_migrationWriteFailureOnMandatoryTaskKeepsOldRowUntilRetry(t *testing.T) {
	StopTaskEngine()
	newWireTestEngine(t)
	if err := RecordTaskLoopPref("runtime-log-threshold", false); err != nil {
		t.Fatalf("seed pref: %v", err)
	}
	if _, err := db.DB.Exec(`CREATE TRIGGER pref_migration_inject_fail
		BEFORE INSERT ON task_loop_prefs
		WHEN NEW.task_id='runtime-config-refresh'
		BEGIN SELECT RAISE(ABORT, 'injected upsert failure'); END`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS pref_migration_inject_fail`)
	})

	// When：写故障窗口内升级重启。
	StopTaskEngine()
	te := InitTaskEngine("", t.TempDir()+"/app.log")

	// Then ①：强制安全任务照常运行。
	if meta, ok := te.Lookup("runtime-config-refresh"); !ok || !meta.LoopOn {
		t.Fatalf("迁移写失败轮强制安全任务 LoopOn=%v ok=%v（应照常运行）", meta.LoopOn, ok)
	}

	// Then ②：旧行必须保留。
	var oldRows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='runtime-log-threshold'`).Scan(&oldRows); err != nil {
		t.Fatal(err)
	}
	if oldRows != 1 {
		t.Fatal("迁移写失败后旧行被当残留清理——用户显式停止的原始选择在重试前丢失")
	}

	// When ③：写恢复后再次装配。
	if _, err := db.DB.Exec(`DROP TRIGGER pref_migration_inject_fail`); err != nil {
		t.Fatal(err)
	}
	StopTaskEngine()
	te2 := InitTaskEngine("", t.TempDir()+"/app.log")

	// Then ③：迁移补齐、旧行清理，合并任务仍运行。
	if meta, ok := te2.Lookup("runtime-config-refresh"); !ok || !meta.LoopOn {
		t.Fatalf("迁移重试后强制安全任务 LoopOn=%v ok=%v, want 运行", meta.LoopOn, ok)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='runtime-log-threshold'`).Scan(&oldRows); err != nil {
		t.Fatal(err)
	}
	if oldRows != 0 {
		t.Fatalf("迁移成功后旧行未清理: %d", oldRows)
	}
}

// —— CA 等待补扫并入 cert-issuance 泵后的偏好折算 ——

// Given 升级前 cert-waiting-ca 的偏好行（自停回写的 enabled=0 或用户显式开启
// 的 enabled=1）。
// When 升级到泵子步骤形态后重新装配引擎。
// Then 旧行迁移后清理；折算只传播「显式开启」——该旧任务默认关闭，enabled=0
// 行是自停回写产物而非用户显式停止，不得把默认开启的签发泵整体停掉（否则
// 证书续期静默停摆）；合并任务自己已有偏好行时以它为准。
func TestTaskLoopPrefs_waitingCARowMigratesWithoutStoppingIssuancePump(t *testing.T) {
	cases := []struct {
		name           string
		oldEnabled     bool
		wantMergedRow  bool
		wantMergedOnes int
	}{
		{name: "自停回写行（enabled=0）不停泵且不落合并任务行", oldEnabled: false, wantMergedRow: false},
		{name: "用户显式开启行折算为开启", oldEnabled: true, wantMergedRow: true, wantMergedOnes: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			StopTaskEngine()
			newWireTestEngine(t)
			if err := RecordTaskLoopPref("cert-waiting-ca", tc.oldEnabled); err != nil {
				t.Fatalf("seed pref: %v", err)
			}
			StopTaskEngine()
			te := InitTaskEngine("", t.TempDir()+"/app.log")

			meta, ok := te.Lookup("cert-issuance")
			if !ok || !meta.LoopOn {
				t.Fatalf("签发泵 LoopOn=%v ok=%v（旧补扫偏好不得把默认开启的泵停掉）", meta.LoopOn, ok)
			}
			var oldRows int
			if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='cert-waiting-ca'`).Scan(&oldRows); err != nil {
				t.Fatal(err)
			}
			if oldRows != 0 {
				t.Fatalf("旧任务偏好行迁移后未清理: %d", oldRows)
			}
			var ones int
			err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='cert-issuance' AND enabled=1`).Scan(&ones)
			if tc.wantMergedRow {
				if err != nil {
					t.Fatalf("显式开启行折算未落合并任务行: %v", err)
				}
				if ones != tc.wantMergedOnes {
					t.Fatalf("合并任务行 enabled=1 计数=%d, want %d", ones, tc.wantMergedOnes)
				}
			} else if err == nil && ones != 0 {
				t.Fatalf("自停回写行不得落合并任务偏好行（enabled=1 计数=%d）", ones)
			}
		})
	}

	// 合并任务自己的偏好行优先：用户显式停止过 cert-issuance 时，旧补扫开启
	// 行不得把泵拉回。
	t.Run("合并任务自己的停止偏好优先", func(t *testing.T) {
		StopTaskEngine()
		newWireTestEngine(t)
		if err := RecordTaskLoopPref("cert-issuance", false); err != nil {
			t.Fatal(err)
		}
		if err := RecordTaskLoopPref("cert-waiting-ca", true); err != nil {
			t.Fatal(err)
		}
		StopTaskEngine()
		te := InitTaskEngine("", t.TempDir()+"/app.log")
		if meta, ok := te.Lookup("cert-issuance"); !ok || meta.LoopOn {
			t.Fatalf("用户显式停止的签发泵被旧补扫开启行复活: LoopOn=%v ok=%v", meta.LoopOn, ok)
		}
	})
}

// —— nil 句柄 fail-closed（回归形状）——

// Given 数据库句柄已置 nil（关停窗口）。
// When 调用偏好读/写/回滚公共入口。
// Then 返回已知错误而非 panic（Gin recovery 之外不得把管理请求打成崩溃）。
func TestTaskLoopPrefs_nilHandleFailsClosedWithoutPanic(t *testing.T) {
	StopTaskEngine()
	setupIsolatedDB(t)
	handle := db.DB
	if handle == nil {
		t.Fatal("前置态：DB 未初始化")
	}
	db.SetDB(nil)
	db.DB = nil
	t.Cleanup(func() {
		db.SetDB(handle)
		db.DB = handle
	})
	autobanRequireNoPanic(t, func() {
		if err := RecordTaskLoopPref(maintenanceRetentionTaskID, true); err == nil {
			t.Error("nil 句柄写入必须报错（不得静默成功）")
		}
		if _, _, err := TaskLoopPreference(maintenanceRetentionTaskID); err == nil {
			t.Error("nil 句柄读取必须报错（不得静默成功）")
		}
		if err := RestoreTaskLoopPref(maintenanceRetentionTaskID, true, false); err == nil {
			t.Error("nil 句柄回滚必须报错（不得静默成功）")
		}
	})
}

// —— 句柄单次快照守卫（AST 钉测）——

// 偏好公共入口的句柄读取必须单次快照到底：判空与解引用之间二次读包级
// db.DB，关停窗口（SetDB(nil)+DB=nil）会把两次读取撕开——第二次命中 nil
// 即对 nil *sql.DB 解引用 panic。守卫按 AST 钉住三个入口内 db.DB/db.GetDB
// 恰好出现一次（0=守卫失效，>1=二次读包级句柄）。
func TestGuard_TaskLoopPrefsSingleHandleReadPerEntry(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "task_loop_prefs.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]int{
		"RecordTaskLoopPref":  0,
		"TaskLoopPreference":  0,
		"RestoreTaskLoopPref": 0,
	}
	ast.Inspect(parsed, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			return true
		}
		if _, want := entries[fn.Name.Name]; !want {
			return true
		}
		ast.Inspect(fn.Body, func(m ast.Node) bool {
			if sel, ok := m.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "db" && (sel.Sel.Name == "DB" || sel.Sel.Name == "GetDB") {
					entries[fn.Name.Name]++
				}
			}
			return true
		})
		return false
	})
	for name, reads := range entries {
		if reads == 0 {
			t.Errorf("%s 没有句柄读取——入口被改走其他取句柄形态时须同步本守卫", name)
		}
		if reads > 1 {
			t.Errorf("%s 内 db.DB/db.GetDB 出现 %d 次——判空与解引用之间二次读包级句柄，关停窗口可 nil panic（应单次快照到底）", name, reads)
		}
	}
}

// Given 并发写入同一任务偏好；When 重复套用与重复初始化；
// Then 表中仅一行、状态幂等且无错误。
func TestTaskLoopPrefs_concurrentWriteAndRepeatedInitIdempotent(t *testing.T) {
	te := newWireTestEngine(t)
	const id = "maintenance-retention"
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- RecordTaskLoopPref(id, false)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent record: %v", err)
		}
	}
	for range 3 {
		applyTaskLoopPrefs(te, loadTaskLoopPrefs(), nil)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("task_loop_prefs 行数=%d, want 1", n)
	}
	te2 := reinitTaskEngineForTest(t)
	if te2.IsRunning(id) {
		t.Fatal("重复初始化后用户停止态应保持")
	}
	te3 := reinitTaskEngineForTest(t)
	if te3.IsRunning(id) {
		t.Fatal("再次初始化后用户停止态应保持（幂等）")
	}
}

func TestTaskLoopPrefs_stoppedDaemonDoesNotStartOnReinit(t *testing.T) {
	te := newWireTestEngine(t)
	te.StopLoop("cluster-sync")
	if err := RecordTaskLoopPref("cluster-sync", false); err != nil {
		t.Fatalf("record pref: %v", err)
	}
	before := taskRunCountForTest(t, "cluster-sync")

	te2 := reinitTaskEngineForTest(t)
	if te2.IsRunning("cluster-sync") {
		t.Fatal("显式停止的 daemon 不得在重启时被默认启动清单复活")
	}
	if after := taskRunCountForTest(t, "cluster-sync"); after != before {
		t.Fatalf("停止态 daemon 不得产生启动记录：task_runs %d -> %d", before, after)
	}
}

// Given 偏好表里有注册表外的残留行（升级删任务/改名遗留）。
// When 启动期套用偏好。
// Then 残留行被清理（此前静默跳过且每次启动加载，属域外状态）；已注册任务
// 的偏好不受影响。同时 updated_at 走配置时区墙钟（非 SQLite UTC datetime）。
func TestTaskLoopPrefs_staleRowPurgedAndTimestampUsesConfigWallClock(t *testing.T) {
	te := newWireTestEngine(t)
	if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id, enabled, updated_at) VALUES ('removed-task-from-old-version', 1, '2000-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	// 三处并入宿主子步骤的任务（2026-12-23 用户裁定任务聚合）不留迁移登记：
	// 显式停止旧任务（enabled=0）不得折算成停止宿主 daemon（cloud-agent /
	// security-events-ingestion / cluster-sync）——旧行按注册表外残留清理，
	// 且每个 ID 各留一条清理日志（审计可见，一次性）。
	mergedOldIDs := []string{"rule-stats-report", "threat-rollup-warmer", "notification-node-stats-report"}
	for _, id := range mergedOldIDs {
		if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id, enabled, updated_at) VALUES (?, 0, '2000-01-01 00:00:00')`, id); err != nil {
			t.Fatal(err)
		}
	}
	// cloud-agent 的调度由 SyncCloudAgentTaskDriver 按资格收敛（测试夹具无
	// 授权/opt-in/agent 注入 → 真实 StopLoop），只断言「仍注册」；摄取与集群
	// 同步在默认清单恒运行。
	for _, id := range []string{securityEventsIngestionTaskID, "cluster-sync"} {
		if meta, ok := te.Lookup(id); !ok || !meta.LoopOn {
			t.Fatalf("前置态：宿主 daemon %s 应在默认清单运行（loop_on=true）", id)
		}
	}
	for _, id := range []string{CloudAgentTaskID} {
		if _, ok := te.Lookup(id); !ok {
			t.Fatalf("前置态：宿主 daemon %s 应已注册", id)
		}
	}
	mergedHosts := []string{securityEventsIngestionTaskID, "cluster-sync"}
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	applyTaskLoopPrefs(te, loadTaskLoopPrefs(), nil)
	var stale int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id='removed-task-from-old-version'`).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != 0 {
		t.Fatalf("注册表外残留行未被清理: %d", stale)
	}
	for _, id := range mergedOldIDs {
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id=?`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("已并入子步骤的任务 %s 的旧偏好行未被清理", id)
		}
		if got := strings.Count(logBuf.String(), "已清理未注册任务的调度偏好残留（"+id+"）"); got != 1 {
			t.Fatalf("任务 %s 的残留清理日志=%d 条, want 1（一次性留痕）", id, got)
		}
	}
	for _, id := range mergedHosts {
		if meta, _ := te.Lookup(id); !meta.LoopOn {
			t.Fatalf("旧任务停止偏好不得折算成停止宿主 daemon：%s loop_on=false", id)
		}
	}
	if _, ok := te.Lookup(CloudAgentTaskID); !ok {
		t.Fatal("旧任务停止偏好不得注销宿主 daemon：cloud-agent 应仍在注册表")
	}

	// 时间列与同域口径同源：写入值必须接近当前配置时区墙钟（±1 分钟），
	// 而不是 UTC datetime('now')（在非 UTC 时区下相差整小时）。
	if err := RecordTaskLoopPref("maintenance-retention", false); err != nil {
		t.Fatalf("record pref: %v", err)
	}
	var updatedAt string
	if err := db.DB.QueryRow(`SELECT updated_at FROM task_loop_prefs WHERE task_id='maintenance-retention'`).Scan(&updatedAt); err != nil {
		t.Fatal(err)
	}
	got, err := time.ParseInLocation("2006-01-02 15:04:05", updatedAt, CurrentLocation())
	if err != nil {
		t.Fatalf("updated_at=%q 不可按配置时区解析: %v", updatedAt, err)
	}
	if delta := time.Since(got); delta > time.Minute || delta < -time.Minute {
		t.Fatalf("updated_at=%q 与配置时区墙钟相差 %v（应为墙钟，非 UTC datetime('now')）", updatedAt, delta)
	}
}

// Given 用户显式停止 runtime 生命周期 daemon（metrics-collector）并落偏好；When 经完整
// InitTaskEngine 装配路径重启引擎；Then ①偏好行仍在（装配期不得把已注册任务的停止偏好
// 当注册表外残行删除）②任务保持停止态（loop_on=false、无新执行行）。
// 运行态巡检带同表停止偏好行重启时相反：它是强制安全任务（用户不可停止），照常运行
// ——授权到期检查与配置漂移修复不得因旧版本 / 带外写入的 enabled=0 在重启后停摆。
func TestInitTaskEngine_runtimeDaemonStopPrefSurvivesReinit(t *testing.T) {
	const stoppable, mandatory = "metrics-collector", "runtime-config-refresh"
	te := newWireTestEngine(t)
	for _, id := range []string{stoppable, mandatory} {
		if !te.IsRunning(id) {
			t.Fatalf("前置态：%s 应在默认启动清单内运行", id)
		}
	}
	te.StopLoop(stoppable)
	if err := RecordTaskLoopPref(stoppable, false); err != nil {
		t.Fatalf("record pref(%s): %v", stoppable, err)
	}
	// 强制安全任务的停止偏好只能来自旧版本或带外写入（接口拒绝对它落停止态）——直写模拟。
	if err := RecordTaskLoopPref(mandatory, false); err != nil {
		t.Fatalf("record pref(%s): %v", mandatory, err)
	}

	// 基线在上一代引擎完全停机、执行行全部落定之后捕获：daemon 取消完成时
	// 的落行是异步的，停机前快照会把 te1 自己的收尾行误记为复活执行。
	StopTaskEngine()
	before := taskRunCountForTest(t, stoppable)

	te2 := InitTaskEngine("", t.TempDir()+"/app.log")

	// ① 偏好行仍在：装配期不得把已注册任务的停止偏好当注册表外残行删除。
	if enabled, ok := loadTaskLoopPrefs()[stoppable]; !ok || enabled {
		t.Fatalf("偏好行 %s 应为停止（enabled=0），实际 found=%v enabled=%v", stoppable, ok, enabled)
	}

	// ② 停止态保持：默认启动清单与注册期拉起都不得复活显式停止的 daemon。
	meta, ok := te2.Lookup(stoppable)
	if !ok {
		t.Fatalf("任务 %s 未注册", stoppable)
	}
	if meta.LoopOn || te2.IsRunning(stoppable) {
		t.Fatalf("显式停止的 %s 重启后被复活（loop_on=%v running=%v）", stoppable, meta.LoopOn, te2.IsRunning(stoppable))
	}
	if after := taskRunCountForTest(t, stoppable); after != before {
		t.Fatalf("停止态 %s 不得产生新执行行：task_runs %d -> %d", stoppable, before, after)
	}

	// ③ 强制安全任务带停止偏好行重启后照常运行（装配期一律 StartLoop）。
	if meta, ok := te2.Lookup(mandatory); !ok || !meta.LoopOn || !te2.IsRunning(mandatory) {
		t.Fatalf("运行态巡检是强制安全任务，带停止偏好行重启后仍应运行：found=%v loop_on=%v running=%v", ok, meta.LoopOn, te2.IsRunning(mandatory))
	}
}
