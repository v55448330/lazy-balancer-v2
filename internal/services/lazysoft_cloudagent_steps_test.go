package services

// cloud-agent 常驻循环的众包情报上报子步骤（原 crowd-telemetry-report 任务，2026-12-24 用户
// 裁定任务聚合，代码级合并）：挂循环顶部与连接期资格复核节拍两个调用点（与每日规则命中
// 汇总子步骤同形）——墙钟 10min 门控 + 独立超时 + 单飞。资格门与原任务体同源：仅主节点、
// 用户已自愿开启、云服务可用且授权含该特性、节点有云端凭据。撤回同意会中止在途轮（原任务
// StopLoop 取消在途 Run 的等价形态）；重新开启时下一拍即到期并唤醒 cloud-agent（原任务
// 「开启即首轮」）。失败只向 tasks/cloud-agent.log 留 WARN，永不致命到连接循环。

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// crowdTelemetryResetForTest 复位子步骤状态（跨用例隔离；进程级标记不复位会串用例）。
func crowdTelemetryResetForTest() {
	crowdTelemetryNextDue.Store(0)
	crowdTelemetryRunning.Store(false)
	crowdTelemetrySetCancel(nil)
}

// crowdTelemetryResetDueForTest 只复位到期标记（让下一拍立即到期）。
func crowdTelemetryResetDueForTest() { crowdTelemetryNextDue.Store(0) }

// resetCrowdStepFixture 复位子步骤进程级状态，并保存节拍/超时/资格门/工作体注入。
func resetCrowdStepFixture(t *testing.T) {
	t.Helper()
	crowdTelemetryResetForTest()
	oldInterval, oldTimeout := crowdTelemetryInterval, crowdTelemetryTimeout
	oldGate, oldReport := crowdTelemetryAdmitted, crowdTelemetryReport
	t.Cleanup(func() {
		crowdTelemetryResetForTest()
		crowdTelemetryInterval, crowdTelemetryTimeout = oldInterval, oldTimeout
		crowdTelemetryAdmitted, crowdTelemetryReport = oldGate, oldReport
	})
}

// admitCrowdStep 让资格门恒为 admitted，并把工作体换成计数桩。
func admitCrowdStep(t *testing.T, admitted bool) *atomic.Int32 {
	t.Helper()
	calls := &atomic.Int32{}
	crowdTelemetryAdmitted = func() bool { return admitted }
	crowdTelemetryReport = func(context.Context) error { calls.Add(1); return nil }
	return calls
}

// drainCloudAgentWake 非阻塞取走一个待处理的 cloud-agent 唤醒信号（无则 false）。
func drainCloudAgentWake() bool {
	select {
	case <-cloudAgentWake:
		return true
	default:
		return false
	}
}

// 旧任务随注册表退役：不再注册、不再是业务驱动任务、不在云依赖任务清单——它的资格门与
// 出站约束由 cloud-agent 子步骤承载。
func TestCrowdTelemetryReport_oldTaskRetiredIntoCloudAgent(t *testing.T) {
	te := newWireTestEngine(t)
	for _, merged := range []string{"crowd-telemetry-report"} {
		if _, ok := te.Lookup(merged); ok {
			t.Errorf("已并入 cloud-agent 子步骤的任务 %s 不应仍注册于引擎", merged)
		}
	}
	if IsBusinessDrivenTask("crowd-telemetry-report") {
		t.Error("众包上报已并入 cloud-agent 子步骤，不应仍是业务驱动任务")
	}
	if cloudDependentTask("crowd-telemetry-report") {
		t.Error("众包上报已并入 cloud-agent 子步骤，不应仍在云依赖任务清单（宿主 cloud-agent 在册）")
	}
	if !cloudDependentTask(CloudAgentTaskID) {
		t.Error("cloud-agent 必须仍在云依赖任务清单")
	}
}

// Given 节点不具备资格（未开启共享 / 非主节点 / 云服务关闭）。When 调用子步骤。
// Then 上报工作体零调用，到期标记不推进（资格恢复后的下一拍即到期）。
func TestCloudAgentCrowdTelemetryStep_skipsWhenNotAdmitted(t *testing.T) {
	resetCrowdStepFixture(t)
	calls := admitCrowdStep(t, false)

	cloudAgentCrowdTelemetryStep(context.Background())
	time.Sleep(30 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("不具备资格时不应执行上报工作体（调用 %d 次）", got)
	}
	if due := crowdTelemetryNextDue.Load(); due != 0 {
		t.Fatalf("不具备资格时不得推进到期标记: %d", due)
	}
}

// Given 节点具备资格。When 首拍、间隔内的后续节拍、间隔到期。Then 首拍即上报一轮（原任务
// 「开启即首轮」），10min 间隔内不重复，到期后再报。
func TestCloudAgentCrowdTelemetryStep_firstTickThenInterval(t *testing.T) {
	resetCrowdStepFixture(t)
	crowdTelemetryInterval = 40 * time.Millisecond
	calls := admitCrowdStep(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cloudAgentCrowdTelemetryStep(ctx)
	waitForCond(t, time.Second, func() bool { return calls.Load() == 1 })
	cloudAgentCrowdTelemetryStep(ctx) // 间隔内：不重复
	cloudAgentCrowdTelemetryStep(ctx)
	if got := calls.Load(); got != 1 {
		t.Fatalf("墙钟间隔内重复上报：%d 轮, want 1", got)
	}
	time.Sleep(60 * time.Millisecond)
	cloudAgentCrowdTelemetryStep(ctx)
	waitForCond(t, time.Second, func() bool { return calls.Load() == 2 })
}

// Given 首轮在途 / ctx 已取消。When 再次调用。Then 在途单飞不叠加；取消后不再开新轮。
func TestCloudAgentCrowdTelemetryStep_singleFlightAndCancelGates(t *testing.T) {
	resetCrowdStepFixture(t)
	crowdTelemetryAdmitted = func() bool { return true }
	release := make(chan struct{})
	var calls atomic.Int32
	crowdTelemetryReport = func(context.Context) error { calls.Add(1); <-release; return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cloudAgentCrowdTelemetryStep(ctx)
	waitForCond(t, time.Second, func() bool { return calls.Load() == 1 })
	cloudAgentCrowdTelemetryStep(ctx)
	cloudAgentCrowdTelemetryStep(ctx)
	if got := calls.Load(); got != 1 {
		t.Fatalf("在途上报未结束时叠加了 %d 轮, want 1（单飞）", got)
	}
	close(release)
	waitForCond(t, time.Second, func() bool { return !crowdTelemetryRunning.Load() })
	cancel()
	crowdTelemetryResetDueForTest()
	cloudAgentCrowdTelemetryStep(ctx) // ctx 取消：不再开新轮
	time.Sleep(30 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("连接循环停止后仍开上报轮：%d 轮", got)
	}
}

// Given 一轮上报在途。When 用户撤回同意（关闭威胁数据共享）。Then 在途轮被中止——撤回后
// 不得再把观测外发（原任务由 StopLoop 取消在途 Run）。
func TestCloudAgentCrowdTelemetryStep_optOutCancelsInFlightReport(t *testing.T) {
	resetCrowdStepFixture(t)
	crowdTelemetryAdmitted = func() bool { return true }
	started := make(chan struct{})
	var reportCtx context.Context
	crowdTelemetryReport = func(ctx context.Context) error {
		reportCtx = ctx
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}

	cloudAgentCrowdTelemetryStep(context.Background())
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("上报轮未启动")
	}
	crowdTelemetryOptInChanged(false)
	select {
	case <-reportCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("撤回同意后在途上报未被中止")
	}
	// 撤回时没有在途轮也不得 panic（幂等）。
	crowdTelemetryOptInChanged(false)
}

// Given 上报处于间隔等待。When 用户开启威胁数据共享。Then 下一次节拍即到期（不等上一个
// 10min 周期）并唤醒 cloud-agent 立即评估。
func TestCloudAgentCrowdTelemetryStep_optInResetsDueAndWakesAgent(t *testing.T) {
	resetCrowdStepFixture(t)
	crowdTelemetryInterval = time.Hour
	calls := admitCrowdStep(t, true)

	cloudAgentCrowdTelemetryStep(context.Background())
	waitForCond(t, time.Second, func() bool { return !crowdTelemetryRunning.Load() })
	if due := crowdTelemetryNextDue.Load(); due == 0 {
		t.Fatal("前置：首轮后应进入间隔等待")
	}
	for drainCloudAgentWake() {
	} // 清掉其它用例遗留的唤醒信号

	crowdTelemetryOptInChanged(true)
	if due := crowdTelemetryNextDue.Load(); due != 0 {
		t.Fatalf("开启共享后下一次节拍应立即到期，实际到期标记=%d", due)
	}
	if !drainCloudAgentWake() {
		t.Fatal("开启共享后未唤醒 cloud-agent")
	}
	cloudAgentCrowdTelemetryStep(context.Background())
	waitForCond(t, time.Second, func() bool { return calls.Load() == 2 })
}

// Given 上报工作体失败（云端不可达形态）。When 子步骤收尾。Then tasks/cloud-agent.log 留
// WARN（含原因），错误不外抛（宿主连接循环零感知）；ErrTaskSkipped（本轮无可上报）不留痕。
func TestCloudAgentCrowdTelemetryStep_failureWarnsCloudAgentLog(t *testing.T) {
	setupIsolatedDB(t)
	newTaskLogDir(t)
	resetCrowdStepFixture(t)
	crowdTelemetryAdmitted = func() bool { return true }
	crowdTelemetryReport = func(context.Context) error { return errors.New("上报众包情报失败: connection refused") }

	cloudAgentCrowdTelemetryStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return !crowdTelemetryRunning.Load() })
	logText := readTaskLog(t, CloudAgentTaskID)
	if !strings.Contains(logText, "众包情报上报未完成") || !strings.Contains(logText, "connection refused") {
		t.Fatalf("cloud-agent 任务日志缺上报失败留痕: %s", logText)
	}

	crowdTelemetryReport = func(context.Context) error { return taskengine.ErrTaskSkipped }
	before := len(readTaskLog(t, CloudAgentTaskID))
	crowdTelemetryResetDueForTest()
	cloudAgentCrowdTelemetryStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return !crowdTelemetryRunning.Load() })
	if after := len(readTaskLog(t, CloudAgentTaskID)); after != before {
		t.Fatalf("本轮无可上报（ErrTaskSkipped）不得留失败行:\n%s", readTaskLog(t, CloudAgentTaskID)[before:])
	}
}

// Given 上报超过独立超时（压缩阈值 30ms）。When watchdog 到点。Then cloud-agent 任务日志留一条
// 超时说明；单飞标记待工作体自行落定后清除。
func TestCloudAgentCrowdTelemetryStep_timeoutLeavesWatchdogTrail(t *testing.T) {
	setupIsolatedDB(t)
	newTaskLogDir(t)
	resetCrowdStepFixture(t)
	crowdTelemetryAdmitted = func() bool { return true }
	crowdTelemetryTimeout = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	crowdTelemetryReport = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

	cloudAgentCrowdTelemetryStep(ctx)
	waitForCond(t, 2*time.Second, func() bool {
		return strings.Contains(readTaskLogIfPresent(t, CloudAgentTaskID), "未结束")
	})
	crowdTelemetryOptInChanged(false)
	waitForCond(t, 2*time.Second, func() bool { return !crowdTelemetryRunning.Load() })
}

// Given 节点具备资格且运行体未注入（cloud-agent 空闲等待）。When 常驻循环运行。
// Then 子步骤随循环顶部被驱动（上报工作体至少一轮）——不是只挂在无人调用的函数里。
func TestRunCloudAgentLoop_drivesCrowdTelemetryStep(t *testing.T) {
	shortenAgentTicks(t)
	resetCrowdStepFixture(t)
	calls := admitCrowdStep(t, true)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	cancel, done := startAgentLoop()
	defer func() { cancel(); awaitLoopExit(t, done) }()
	waitForCond(t, 2*time.Second, func() bool { return calls.Load() >= 1 })
}
