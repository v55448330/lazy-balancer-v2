package services

// CA 等待补扫并入 cert-issuance 派发泵（2026-12-22 用户裁定任务聚合）后的
// 泵节拍补扫子步骤钉测：原 cert-waiting-ca（Periodic 30s，默认关闭+唤醒/自停）
// 退役——补扫作为泵节拍体内的子步骤按原 30s 间隔执行（墙钟计时，不随派发
// 唤醒节拍加速），入队/失败写窗的唤醒把补扫标记为待执行（泵下一拍即补扫），
// 无活跃证书任务时零扫描零动作（原任务的无活门控保留，「全部终态自停」随
// 独立任务退役——泵常驻，门控即空闲）。裁定附加约束：补扫子步骤带独立超时，
// 一次卡住的补扫不得饿死同节拍/后续节拍的派发工作。

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// stubCertJobsActiveSequence 按序返回脚本化判定结果（用尽后保持最后一个值）。
func stubCertJobsActiveFn(t *testing.T, seq ...bool) {
	t.Helper()
	old := certJobsActiveFn
	var mu sync.Mutex
	certJobsActiveFn = func() bool {
		mu.Lock()
		defer mu.Unlock()
		if len(seq) > 1 {
			v := seq[0]
			seq = seq[1:]
			return v
		}
		return seq[0]
	}
	t.Cleanup(func() { certJobsActiveFn = old })
}

func stubCertIssuanceRescan(t *testing.T, fn func(context.Context) error) {
	t.Helper()
	old := certIssuanceRescan
	certIssuanceRescan = fn
	t.Cleanup(func() { certIssuanceRescan = old })
}

// Given 合并后的引擎注册表。
// When DescribeAll。
// Then cert-waiting-ca 不再独立注册；cert-issuance 以常驻形态承载派发与补扫。
func TestCertIssuanceRescan_waitingCADescriptorRetired(t *testing.T) {
	te := newWireTestEngine(t)
	if _, exists := te.Lookup("cert-waiting-ca"); exists {
		t.Fatal("cert-waiting-ca 已并入 cert-issuance，不应再独立注册")
	}
	meta, ok := te.Lookup("cert-issuance")
	if !ok {
		t.Fatal("cert-issuance 未注册")
	}
	if meta.Kind != taskengine.KindDaemon {
		t.Fatalf("cert-issuance Kind=%s, want Daemon", meta.Kind)
	}
}

// Given 无活跃证书任务。
// When 泵节拍的补扫子步骤到点执行。
// Then 零扫描零动作（原任务的无活门控保留）；有活跃任务时补扫异步执行
// （节拍不等补扫——见 stuckScanDoesNotBlockPumpTicks）。
func TestCertIssuanceRescan_gateSkipsWhenNoActiveJobs(t *testing.T) {
	ResetCertIssuanceRescanStateForTest()
	var scans atomic.Int64
	stubCertIssuanceRescan(t, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	stubCertJobsActiveFn(t, false)
	certIssuanceRescanStep(context.Background())
	if scans.Load() != 0 {
		t.Fatalf("无活跃证书任务时补扫执行 %d 次, want 0（零扫描零动作）", scans.Load())
	}
	// 第二步经唤醒标记越过间隔（上一拍已记节拍，30s 未到）。
	stubCertJobsActiveFn(t, true)
	markCertWaitingCARescanRequested()
	certIssuanceRescanStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return scans.Load() == 1 })
	if scans.Load() != 1 {
		t.Fatalf("有活跃证书任务时补扫执行 %d 次, want 1", scans.Load())
	}
}

// Given 补扫间隔未到（上一拍刚扫过）。
// When 入队成功路径唤醒（WakeCertWaitingCAForEnqueuedJob）。
// Then 下一拍立即补扫（原 RearmLoop(hasWork=true) 的「立即补跑」语义保留，
// 不等原 30s 间隔）。
func TestCertIssuanceRescan_enqueueWakeRunsPromptly(t *testing.T) {
	ResetCertIssuanceRescanStateForTest()
	var scans atomic.Int64
	stubCertIssuanceRescan(t, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	stubCertJobsActiveFn(t, true)
	certIssuanceRescanLastTick.Store(time.Now().UnixNano())

	certIssuanceRescanStep(context.Background())
	if scans.Load() != 0 {
		t.Fatalf("间隔未到时补扫执行 %d 次, want 0", scans.Load())
	}
	WakeCertWaitingCAForEnqueuedJob()
	certIssuanceRescanStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return scans.Load() == 1 })
	if scans.Load() != 1 {
		t.Fatalf("入队唤醒后补扫执行 %d 次, want 1（下一拍立即补扫）", scans.Load())
	}
}

// Given 入队唤醒后泵尚未跑到下一拍。
// When 读取补扫待执行标记。
// Then 标记已置位（handlers 入队成功路径断言依赖该形状——并入泵后没有独立
// 任务的 IsRunning 可断言）。
func TestCertIssuanceRescan_wakeMarksRescanRequested(t *testing.T) {
	ResetCertIssuanceRescanStateForTest()
	t.Cleanup(ResetCertIssuanceRescanStateForTest)
	WakeCertWaitingCAForEnqueuedJob()
	if !CertWaitingCARescanRequestedForTest() {
		t.Fatal("入队唤醒应把补扫标记为待执行（泵下一拍即补扫）")
	}
}

// Given 补扫子步骤卡住（写阶段长阻塞形态：工作体阻塞直到用例释放，独立上限
// 拉长到 2s 以放大同步等待形态的代价）。
// When 泵节拍执行补扫子步骤、随后连续多个节拍。
// Then 节拍不等补扫——本节拍与后续节拍立即返回（RunTicker 单线程：同步等待
// 会让卡住的补扫阻塞后续 DispatchOnce 最长一个超时窗）；单飞期间不叠加并发
// 补扫；超过独立上限后 watchdog 留痕一行；收尾后补扫恢复。
func TestCertIssuanceRescan_stuckScanDoesNotBlockPumpTicks(t *testing.T) {
	newTaskLogDir(t)
	ResetCertIssuanceRescanStateForTest()
	release := make(chan struct{})
	var closeRelease sync.Once
	entered := atomic.Int64{}
	stubCertIssuanceRescan(t, func(context.Context) error {
		entered.Add(1)
		<-release
		return nil
	})
	t.Cleanup(func() { closeRelease.Do(func() { close(release) }) })
	oldTimeout := certIssuanceRescanTimeout
	certIssuanceRescanTimeout = 2 * time.Second
	t.Cleanup(func() { certIssuanceRescanTimeout = oldTimeout })
	stubCertJobsActiveFn(t, true)

	// 本节拍：起在途补扫后立即返回（不等补扫收尾）。
	start := time.Now()
	markCertWaitingCARescanRequested()
	certIssuanceRescanStep(context.Background())
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("本节拍被卡住的补扫阻塞 %v——节拍必须不等补扫立即返回（否则后续派发停摆一个超时窗）", elapsed)
	}
	// goroutine 已被启动（单飞标记同步置位）；进入计数异步达成。
	waitForCond(t, 2*time.Second, func() bool { return entered.Load() == 1 })
	if entered.Load() != 1 {
		t.Fatalf("补扫进入次数=%d, want 1", entered.Load())
	}

	// 后续节拍：单飞期间不叠加、也不阻塞。
	for range 3 {
		tickStart := time.Now()
		certIssuanceRescanStep(context.Background())
		if elapsed := time.Since(tickStart); elapsed > 100*time.Millisecond {
			t.Fatalf("后续节拍被在途补扫阻塞 %v", elapsed)
		}
	}
	if entered.Load() != 1 {
		t.Fatalf("在途补扫未收尾时叠加了新补扫（进入次数=%d, want 1）", entered.Load())
	}

	// watchdog 留痕：超过独立上限后一行（补扫停摆可见；不清单飞标记）。
	// TaskLogfWarn 写任务日志（非 Logf 应用日志）——轮询 cert-issuance 日志文件。
	watchdogSeen := false
	waitForCond(t, 3*time.Second, func() bool {
		if data, err := os.ReadFile(taskengine.TaskLogPath("cert-issuance")); err == nil && strings.Contains(string(data), "CA 补扫子步骤超过") {
			watchdogSeen = true
		}
		return watchdogSeen
	})
	if !watchdogSeen {
		t.Fatalf("watchdog 超时未留痕（cert-issuance 日志缺「CA 补扫子步骤超过」行）")
	}

	// 收尾后恢复：唤醒标记 → 下一拍照常补扫。
	closeRelease.Do(func() { close(release) })
	waitForCond(t, 2*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
	markCertWaitingCARescanRequested()
	certIssuanceRescanStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return entered.Load() == 2 })
	if entered.Load() != 2 {
		t.Fatalf("补扫收尾后未恢复（进入次数=%d, want 2）", entered.Load())
	}
}

// —— 配置导入屏障与排空 ——

// Given 配置导入屏障持有（BeginConfigImportHold——导入 begin 后到提交前的
// 粘性窗口）。
// When 泵节拍的补扫子步骤到点执行。
// Then 补扫不启动（导入事务期间零写入——与其它写门同口径；requeueWaitingCAJobs
// 的孤儿 disabled 分支等写点不得落在导入事务之后）；屏障解除后恢复。
func TestCertIssuanceRescan_skippedWhileConfigImportHold(t *testing.T) {
	ResetCertIssuanceRescanStateForTest()
	BeginConfigImportHold()
	t.Cleanup(EndConfigImportHold)
	var scans atomic.Int64
	stubCertIssuanceRescan(t, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	stubCertJobsActiveFn(t, true)

	certIssuanceRescanStep(context.Background())
	if scans.Load() != 0 {
		t.Fatalf("导入屏障持有期间补扫执行 %d 次, want 0（导入事务期间零写入）", scans.Load())
	}
	if certIssuanceRescanRunning.Load() {
		t.Fatal("屏障持有期间不得置单飞标记（补扫根本不应启动）")
	}
	// 屏障解除后恢复：唤醒 → 下一拍照常执行。
	EndConfigImportHold()
	markCertWaitingCARescanRequested()
	certIssuanceRescanStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return scans.Load() == 1 })
	if scans.Load() != 1 {
		t.Fatalf("屏障解除后补扫执行 %d 次, want 1", scans.Load())
	}
}

// Given 在途补扫卡在写阶段（测试缝阻塞），泵节拍已返回（异步形态）。
// When 导入 begin 的排空等待（WaitCertIssuanceRescanIdle——补扫不是引擎在途
// Run，WaitInFlightRuns 覆盖不到）。
// Then 阻塞到补扫落定才返回 true；超时路径返回 false 并留痕（导入继续，
// 粘性屏障拦住后续补扫写入）。
func TestWaitCertIssuanceRescanIdle_waitsForInFlightRescan(t *testing.T) {
	newTaskLogDir(t)
	buf := captureServiceLog(t)
	ResetCertIssuanceRescanStateForTest()
	release := make(chan struct{})
	var closeRelease sync.Once
	stubCertIssuanceRescan(t, func(context.Context) error {
		<-release
		return nil
	})
	t.Cleanup(func() { closeRelease.Do(func() { close(release) }) })
	stubCertJobsActiveFn(t, true)

	go func() {
		markCertWaitingCARescanRequested()
		certIssuanceRescanStep(context.Background())
	}()
	waitForCond(t, 2*time.Second, func() bool { return certIssuanceRescanRunning.Load() })

	// 超时路径：补扫未落定 → false + 留痕（有界等待，不无限等）。
	start := time.Now()
	if WaitCertIssuanceRescanIdle(30 * time.Millisecond) {
		t.Fatal("在途补扫未落定时排空等待不得返回 true（其写点会落在导入事务之后）")
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("排空等待提前返回（%v）——没有等在途补扫", elapsed)
	}
	if !strings.Contains(buf.String(), "在途 CA 补扫未在") {
		t.Fatalf("超时未留痕:\n%s", buf.String())
	}

	// 落定路径：补扫收尾 → true。
	closeRelease.Do(func() { close(release) })
	if !WaitCertIssuanceRescanIdle(2 * time.Second) {
		t.Fatal("补扫落定后排空等待应返回 true")
	}
}

// Given 补扫工作体 panic（带外改库/依赖缺失等不可预期形态，经既有测试缝注入）。
// When 泵节拍执行补扫子步骤。
// Then panic 被隔离：泵节拍（调用方）正常返回不倒、单飞标记已清（后续补扫
// 不被永久跳过）、cert-issuance 日志留一行 panic 留痕（值+栈）——证书补扫
// 停摆不得无信号（与超时放行同口径）；收尾后补扫可恢复。
func TestCertIssuanceRescan_panicIsContainedAndLogged(t *testing.T) {
	newTaskLogDir(t) // 任务日志目录（panic 留痕行断言读取 cert-issuance 日志）
	ResetCertIssuanceRescanStateForTest()
	stubCertIssuanceRescan(t, func(context.Context) error {
		panic("injected rescan panic")
	})
	stubCertJobsActiveFn(t, true)

	// When：不得让 panic 逃逸出子步骤（泵节拍不倒）。
	certIssuanceRescanStep(context.Background())

	// Then 1：单飞标记已清（异步收尾——等待补扫 goroutine 退出）。
	waitForCond(t, 2*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
	if certIssuanceRescanRunning.Load() {
		t.Fatal("panic 后单飞标记未清——后续补扫会被永久跳过（补扫停摆无信号）")
	}
	// Then 2：cert-issuance 日志有 panic 留痕行（值 + 栈）。
	logText := readTaskLog(t, "cert-issuance")
	if !strings.Contains(logText, "CA 补扫子步骤 panic") || !strings.Contains(logText, "injected rescan panic") {
		t.Fatalf("cert-issuance 日志缺少补扫 panic 留痕行:\n%s", logText)
	}
	// Then 3：收尾后补扫可恢复（唤醒 → 下一拍照常执行）。
	var scans atomic.Int64
	stubCertIssuanceRescan(t, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	markCertWaitingCARescanRequested()
	certIssuanceRescanStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return scans.Load() == 1 })
	if scans.Load() != 1 {
		t.Fatalf("panic 收尾后补扫未恢复（执行 %d 次, want 1）", scans.Load())
	}
}

// Given 泵正常节拍。
// When 补扫间隔未到/到点。
// Then 按 30s 墙钟间隔保持原补扫节奏（不随节拍数加速），每个周期至多一次。
func TestCertIssuanceRescan_intervalPreservesOriginalCadence(t *testing.T) {
	ResetCertIssuanceRescanStateForTest()
	var scans atomic.Int64
	stubCertIssuanceRescan(t, func(context.Context) error {
		scans.Add(1)
		return nil
	})
	stubCertJobsActiveFn(t, true)
	oldInterval := certIssuanceRescanInterval
	certIssuanceRescanInterval = 30 * time.Millisecond
	t.Cleanup(func() { certIssuanceRescanInterval = oldInterval })

	// 首拍对齐一次（原任务启动即首轮的语义；异步收尾——等补扫完成再钉后续形状）。
	certIssuanceRescanStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return scans.Load() == 1 })
	if scans.Load() != 1 {
		t.Fatalf("首拍补扫执行 %d 次, want 1", scans.Load())
	}
	waitForCond(t, 2*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
	// 间隔未到：后续节拍零补扫。
	certIssuanceRescanStep(context.Background())
	certIssuanceRescanStep(context.Background())
	if scans.Load() != 1 {
		t.Fatalf("间隔未到的节拍补扫执行 %d 次, want 1（按墙钟间隔保持原节奏）", scans.Load())
	}
	waitForCond(t, 2*time.Second, func() bool {
		certIssuanceRescanStep(context.Background())
		return scans.Load() >= 2
	})
	if scans.Load() != 2 {
		t.Fatalf("到点后补扫执行 %d 次, want 2", scans.Load())
	}
}
