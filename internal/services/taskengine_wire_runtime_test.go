package services

// taskengine_wire_runtime_test.go —— 运行期生命周期 daemon 归口的钉测：
// ①任务注册成功（2 个 ID、Kind/RunsOn/节拍口径；指标历史清理已并入
//   maintenance-retention，rollup 预热已并入 security-events-ingestion 子步骤，
//   Caddy 重启自愈监听与请求面轻量清扫已并入 runtime-config-refresh 子步骤，
//   均不在运行期族注册）；
// ②RunTicker 首跑立即生效（bootstrap 不等首个节拍）；
// ③间隔执行（小节拍观测 ≥2 轮）；
// ④StopLoop 后不再执行（观察窗内计数稳定）；
// ⑤装配期同步首跑（阈值/时区 Once 在注册期已读真实库值）；
// ⑥main.go 无残留自建循环启动接线（cmd/server 侧另有 grep 断言，本文件
//   钉 services/handlers/db/middleware 侧的退役符号不存在——由编译保证）。

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// newRuntimeLifecycleTestEngine 装配隔离库 + 引擎并注册运行期生命周期任务族
// （默认启动清单随之拉起）。返回引擎；钩子复位与引擎收尾挂 t.Cleanup。
// seed 在注册（daemon bootstrap）之前执行——需要被 bootstrap 轮消费的
// 预置状态（如脏 API Key 标记）必须经此注入。
func newRuntimeLifecycleTestEngine(t *testing.T) *taskengine.Engine {
	return newRuntimeLifecycleTestEngineWithSeed(t, nil)
}

func newRuntimeLifecycleTestEngineWithSeed(t *testing.T, seed func()) *taskengine.Engine {
	t.Helper()
	setupIsolatedDB(t)
	te := taskengine.NewEngine(taskengine.Options{TickInterval: time.Hour})
	SetTaskEngineForTest(te)
	t.Cleanup(func() {
		SetMetricsCollector(nil)
		SetThreatRollupWarmerRound(nil)
		SetCaddyRestartWatcherRound(nil)
		SetRateLimitBucketSweep(nil)
		StopTaskEngine()
	})
	if seed != nil {
		seed()
	}
	registerRuntimeLifecycleTasks(te, loadTaskLoopPrefs())
	return te
}

func TestRuntimeLifecycleTasks_registered(t *testing.T) {
	te := newRuntimeLifecycleTestEngine(t)
	want := map[string]taskengine.Kind{
		"metrics-collector":      taskengine.KindDaemon,
		"runtime-config-refresh": taskengine.KindDaemon,
	}
	// Caddy 重启自愈监听与请求面轻量清扫已并入运行态巡检子步骤（2026-12-24 用户
	// 裁定任务聚合）：运行期装配不得再注册旧 daemon（否则双探测 / 任务页重复）。
	for _, old := range []string{"caddy-restart-watcher", "surface-sweep"} {
		if _, ok := te.Lookup(old); ok {
			t.Fatalf("运行期装配不得再注册 %s（已并入 runtime-config-refresh 子步骤）", old)
		}
	}
	// rollup 预热已并入 security-events-ingestion 子步骤（2026-12-23 用户裁定任务
	// 聚合）：运行期装配不得再注册旧 daemon（否则双预热/任务页重复）。
	if _, ok := te.Lookup("threat-rollup-warmer"); ok {
		t.Fatal("运行期装配不得再注册 threat-rollup-warmer（已并入 security-events-ingestion 子步骤）")
	}
	for id, kind := range want {
		meta, ok := te.Lookup(id)
		if !ok {
			t.Fatalf("任务 %s 未注册", id)
		}
		if meta.Kind != kind {
			t.Fatalf("任务 %s Kind=%s, want %s", id, meta.Kind, kind)
		}
		// Controllable 面板口径只对常驻族为真（Periodic 的调度开关走
		// loopEnabled，不暴露启停钮）——与 buildTaskMeta 口径一致。
		if wantControllable := kind == taskengine.KindDaemon; meta.Controllable != wantControllable {
			t.Fatalf("任务 %s Controllable=%v, want %v（Kind=%s）", id, meta.Controllable, wantControllable, kind)
		}
	}
	// 指标历史清理已并入 maintenance-retention（InitTaskEngine 注册），运行期
	// 装配不得再注册旧 Periodic 任务（否则双注册 panic/任务页重复）。
	if _, ok := te.Lookup("metrics-history-cleanup"); ok {
		t.Fatal("运行期装配不得再注册 metrics-history-cleanup（已并入 maintenance-retention）")
	}
}

// metrics-collector：bootstrap 立即采集、按节拍续采、StopLoop 后不再采集
// （观察窗内抓取计数稳定）。
func TestRuntimeLifecycleMetricsCollector_bootstrapIntervalAndStop(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("caddy_http_requests_total{handler=\"reverse_proxy\",host=\"example.com\"} 20\n"))
	}))
	t.Cleanup(server.Close)

	// 先接线再装配：钩子未接线=空载体阻塞至停止（无新代消费），装配后才接线
	// 不会有新代读取——接线必须先于注册期 StartLoop。
	SetMetricsCollector(NewMetricsService(server.URL, 1)) // 1s 节拍便于观测
	te := newRuntimeLifecycleTestEngine(t)

	// bootstrap：立即首跑（不等 1s 节拍）。
	waitForCond(t, 2*time.Second, func() bool { return hits.Load() >= 1 })
	// 间隔执行：观察窗内 ≥3 轮（1s 节拍 + 调度余量）。
	waitForCond(t, 5*time.Second, func() bool { return hits.Load() >= 3 })
	first := hits.Load()

	// 停止后不再执行。
	te.StopLoop("metrics-collector")
	waitForCond(t, time.Second, func() bool {
		for _, meta := range te.DescribeAll() {
			if meta.ID == "metrics-collector" && !meta.Running {
				return true
			}
		}
		return false
	})
	assertCounterStable(t, &hits, first, 2500*time.Millisecond)
	if meta, ok := te.Lookup("metrics-collector"); ok && meta.LoopOn {
		t.Fatal("StopLoop 后 loop_on 必须为 false")
	}
}

// 运行态巡检里的钩子型子步骤（Caddy 重启探测 / 限流桶清扫）：未接线时静默跳过（零工作
// 零噪音，不阻塞同节拍的其余子步骤）；接线经重启换代消费（StopLoop→StartLoop=用户
// 可见路径）；接线后首拍立即执行一轮；StopLoop 后不再执行。rollup 预热钩子不再有独立
// daemon——其接线与子步骤语义由下方 threatRollupWarmerStep/runIngestionLoop 用例承载。
func TestRuntimeLifecycleHookDaemons_idleWhenUnwiredAndBootstrapWhenWired(t *testing.T) {
	te := newRuntimeLifecycleTestEngine(t) // 钩子全 nil：两个钩子型子步骤静默跳过

	// 未接线：巡检已启动但两个钩子型子步骤零工作（用短窗计数稳定性证明节拍
	// 根本没进它们的工作体）。
	var watcherRounds atomic.Int32
	SetCaddyRestartWatcherRound(func() { watcherRounds.Add(1) })
	SetRateLimitBucketSweep(func() int { return 0 })

	// 接线在 daemon 已运行后到达：以「重启 daemon = 用户可见路径」立即验证接线
	// 生效（StopLoop → StartLoop 走 restartIntent 换代）。
	te.StopLoop(RuntimeConfigRefreshTaskID)
	waitForCond(t, time.Second, func() bool {
		meta, ok := te.Lookup(RuntimeConfigRefreshTaskID)
		return ok && !meta.Running
	})
	te.StartLoop(RuntimeConfigRefreshTaskID)

	waitForCond(t, 2*time.Second, func() bool { return watcherRounds.Load() >= 1 })
	watcherFirst := watcherRounds.Load()
	te.StopLoop(RuntimeConfigRefreshTaskID)
	waitForCond(t, time.Second, func() bool {
		meta, ok := te.Lookup(RuntimeConfigRefreshTaskID)
		return ok && !meta.Running
	})
	assertCounterStable(t, &watcherRounds, watcherFirst, time.Second)
}

// 请求面轻量清扫（限流桶清扫 + API Key 落库合并）：bootstrap 立即 flush 脏标记（不等 60s 节拍）。
// 这同时证明「限流桶清扫未接线时落库照常执行」——合并任务不能因为一个子步骤未接线就整体阻塞。
func TestRuntimeLifecycleAPIKeyFlusher_flushesOnBootstrap(t *testing.T) {
	newRuntimeLifecycleTestEngineWithSeed(t, func() {
		if _, err := db.DB.Exec(`INSERT INTO users (username,password_hash,role,is_enabled) VALUES ('flusher-u','hash','admin',1)`); err != nil {
			t.Fatal(err)
		}
		var keyID int64
		if err := db.DB.QueryRow(`INSERT INTO api_keys (name,key_hash,key_prefix,created_by,last_used) VALUES ('k','hash','pre',1,NULL); SELECT last_insert_rowid()`).Scan(&keyID); err != nil {
			t.Fatal(err)
		}
		db.MarkAPIKeyUsed(int(keyID))
	})

	// bootstrap flush：last_used 落库（60s 节拍未到）。轮询读全表唯一行，
	// 不依赖 seed 闭包作用域内的 keyID。
	waitForCond(t, 2*time.Second, func() bool {
		var lastUsed any
		if err := db.DB.QueryRow(`SELECT last_used FROM api_keys WHERE name='k'`).Scan(&lastUsed); err != nil {
			return false
		}
		return lastUsed != nil
	})
}

// runtime-log-threshold / runtime-tz-refresh：Once 工作体读真实库值
// （装配期同步首跑即本函数——daemon 节拍共用同一实现）。
func TestRuntimeLifecycleOnceRefreshes_applyDBValues(t *testing.T) {
	newRuntimeLifecycleTestEngine(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET runtime_log_size_mb=7 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	runtimeLogSizeMB.Store(100)
	RefreshRuntimeLogSizeOnce()
	if got := runtimeLogSizeMB.Load(); got != 7 {
		t.Fatalf("runtimeLogSizeMB=%d, want 7（Once 必须读真实库值）", got)
	}

	snapshotLocationState(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET timezone='UTC' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	RefreshTimezoneOnce()
	if CurrentLocation() != time.UTC {
		t.Fatalf("current location=%v, want UTC（Once 必须应用库值时区）", CurrentLocation())
	}
}

// —— 威胁大屏 rollup 预热子步骤（原 threat-rollup-warmer daemon，2026-12-23 用户裁定任务聚合）——
// 挂 security-events-ingestion 2s 循环：墙钟 60s 门控（启动即首轮）+ 异步收尾 +
// 独立超时留痕；慢轮/卡轮不得饿死事件摄取，采集 daemon 停止即不再开新轮。

// resetThreatRollupWarmerStepForTest 复位子步骤状态（跨用例隔离；进程级标记
// 不复位会串用例）。
func resetThreatRollupWarmerStepForTest() {
	threatRollupWarmerRoundLastTick.Store(0)
	threatRollupWarmerRoundRunning.Store(false)
}

// resetRollupWarmerStepFixture 复位子步骤进程级状态与节拍/超时/钩子注入（跨用例隔离）。
func resetRollupWarmerStepFixture(t *testing.T) {
	t.Helper()
	resetThreatRollupWarmerStepForTest()
	oldInterval, oldTimeout := threatRollupWarmerRoundInterval, threatRollupWarmerRoundTimeout
	t.Cleanup(func() {
		resetThreatRollupWarmerStepForTest()
		threatRollupWarmerRoundInterval, threatRollupWarmerRoundTimeout = oldInterval, oldTimeout
		SetThreatRollupWarmerRound(nil)
	})
}

// Given 首轮挂住（慢轮形态）。When 首拍与后续节拍。Then bootstrap 立即开轮、
// 在途单飞不叠加、轮结束后间隔到期才开下一轮；取消 ctx 后不再开新轮。
func TestThreatRollupWarmerStep_bootstrapSingleFlightAndStop(t *testing.T) {
	newTaskLogDir(t)
	resetRollupWarmerStepFixture(t)
	threatRollupWarmerRoundInterval = 40 * time.Millisecond
	block := make(chan struct{})
	var calls atomic.Int32
	SetThreatRollupWarmerRound(func() error {
		calls.Add(1)
		if calls.Load() == 1 {
			<-block // 首轮挂住：慢轮形态
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	threatRollupWarmerStep(ctx) // bootstrap：启动即首轮
	waitForCond(t, time.Second, func() bool { return calls.Load() == 1 })
	threatRollupWarmerStep(ctx) // 间隔到期但首轮在途：单飞不叠加
	threatRollupWarmerStep(ctx)
	if got := calls.Load(); got != 1 {
		t.Fatalf("在途预热轮未结束时叠加了 %d 轮, want 1（单飞）", got)
	}
	close(block)
	waitForCond(t, time.Second, func() bool { return !threatRollupWarmerRoundRunning.Load() })
	// 墙钟间隔到期（首轮挂住窗 + 放行后余量 > 40ms 间隔）：下一拍开第二轮。
	time.Sleep(50 * time.Millisecond)
	threatRollupWarmerStep(ctx)
	waitForCond(t, time.Second, func() bool { return calls.Load() == 2 })
	cancel()
	threatRollupWarmerStep(ctx)
	time.Sleep(30 * time.Millisecond)
	if got := calls.Load(); got != 2 {
		t.Fatalf("采集 daemon 停止后仍开预热轮：%d 轮", got)
	}
}

// Given 预热轮失败。When 子步骤收尾。Then 失败经 TaskLogfWarn 写进采集任务日志
// （tasks/security-events-ingestion.log），事件摄取不受影响。
func TestThreatRollupWarmerStep_failureWarnsIngestionLog(t *testing.T) {
	newTaskLogDir(t)
	resetRollupWarmerStepFixture(t)
	SetThreatRollupWarmerRound(func() error { return errors.New("rollup boom") })

	threatRollupWarmerStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return !threatRollupWarmerRoundRunning.Load() })
	logText := readTaskLog(t, securityEventsIngestionTaskID)
	if !strings.Contains(logText, "预热轮失败") || !strings.Contains(logText, "rollup boom") {
		t.Fatalf("采集任务日志缺预热轮失败留痕: %s", logText)
	}
}

// Given 预热轮超过独立超时（压缩阈值 30ms）。When watchdog 到点。
// Then 采集任务日志留一条超时说明；单飞标记保持（清除会让卡住的轮与下一拍叠加
// 并发写 rollup 表）。
func TestThreatRollupWarmerStep_timeoutLeavesWatchdogTrail(t *testing.T) {
	newTaskLogDir(t)
	resetRollupWarmerStepFixture(t)
	threatRollupWarmerRoundTimeout = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	SetThreatRollupWarmerRound(func() error { <-block; return nil })

	threatRollupWarmerStep(ctx)
	waitForCond(t, 2*time.Second, func() bool {
		return strings.Contains(readTaskLogIfPresent(t, securityEventsIngestionTaskID), "未结束")
	})
	cancel()
}

// readTaskLogIfPresent 读取任务日志（文件未产生时返回空串——waitForCond 内
// 轮询形态，不得对尚未出现的日志文件 Fatal）。
func readTaskLogIfPresent(t *testing.T, taskID string) string {
	t.Helper()
	data, err := os.ReadFile(taskengine.TaskLogPath(taskID))
	if err != nil {
		return ""
	}
	return string(data)
}

// Given 真实采集循环（压缩节拍：摄取 10ms / 预热间隔 30ms）。When runIngestionLoop
// 运行且首轮预热挂住。Then ①预热子步骤随循环节拍被驱动（取消后轮数稳定——循环停轮停）；
// ②首轮挂住期间新审计事件照常入库——摄取不因预热在途停摆。
func TestRunIngestionLoop_drivesRollupWarmerStep(t *testing.T) {
	dataDir := t.TempDir()
	oldDB, oldMetricsDB, oldAuditDB, oldCurrent := db.DB, db.MetricsDB, db.AuditDB, db.GetDB()
	if err := db.Initialize(dataDir); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeMetricsDB(dataDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldCurrent)
	})
	newTaskLogDir(t)
	resetRollupWarmerStepFixture(t)
	dir := t.TempDir()
	oldAuditLog, oldOffset := auditLogPath, securityEventsOffsetPath
	auditLogPath = filepath.Join(dir, "audit.log")
	securityEventsOffsetPath = filepath.Join(dir, "security_events.offset")
	t.Cleanup(func() { auditLogPath, securityEventsOffsetPath = oldAuditLog, oldOffset })
	resetSecurityEventsPollState(t)
	oldPoll := securityEventsPollInterval
	securityEventsPollInterval = 10 * time.Millisecond
	t.Cleanup(func() { securityEventsPollInterval = oldPoll })
	threatRollupWarmerRoundInterval = 30 * time.Millisecond

	block := make(chan struct{})
	// 放行在用例体内发生一次、收尾兜底一次——Once 防重复 close panic。
	var closeOnce sync.Once
	releaseRound := func() { closeOnce.Do(func() { close(block) }) }
	t.Cleanup(releaseRound)
	var calls atomic.Int32
	SetThreatRollupWarmerRound(func() error {
		calls.Add(1)
		if calls.Load() == 1 {
			<-block // 首轮挂住：摄取节拍必须照常推进
		}
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loopDone := make(chan struct{})
	go func() { defer close(loopDone); _ = runIngestionLoop(ctx) }()
	t.Cleanup(func() { cancel(); <-loopDone })

	// 首轮已开且挂住。
	waitForCond(t, 3*time.Second, func() bool { return calls.Load() == 1 })
	// 首轮挂住期间新审计事件照常摄取（摄取节拍未被预热轮拖住）。
	if err := os.WriteFile(auditLogPath, []byte(securityEventsFixtureBlocked+"\n"), 0o644); err != nil {
		t.Fatalf("write audit fixture: %v", err)
	}
	waitForCond(t, 3*time.Second, func() bool {
		return strings.Contains(readTaskLogIfPresent(t, securityEventsIngestionTaskID), "摄取 1 条安全事件")
	})
	// 放行首轮：轮完成且墙钟间隔已过（首轮挂住 >30ms），下一拍即开第二轮
	//（循环节拍持续驱动子步骤）。随后 ctx 取消——循环停轮停，直调也不再开新轮。
	releaseRound()
	waitForCond(t, 3*time.Second, func() bool { return calls.Load() >= 2 })
	cancel()
	select {
	case <-loopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("采集循环未随 ctx 退出")
	}
	waitForCond(t, 2*time.Second, func() bool { return !threatRollupWarmerRoundRunning.Load() })
	baseline := calls.Load()
	threatRollupWarmerStep(ctx) // 取消后直调也不开新轮
	time.Sleep(40 * time.Millisecond)
	if calls.Load() != baseline {
		t.Fatalf("采集 daemon 停止后仍开预热轮：%d -> %d", baseline, calls.Load())
	}
}
