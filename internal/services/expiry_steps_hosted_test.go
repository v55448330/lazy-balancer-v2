package services

// 到期检查子步骤归位（约定：任务列表不再出现「到期检查」任务）。四个到期
// 类检查不再是独立任务，而是挂到各自业务宿主的节拍上按墙钟执行：
//   - 证书续期扫描与对账、手动证书到期巡检 → 证书签发（仅主节点，泵节拍内子步骤）；
//   - API 密钥临期预警（主节点、每日至多一次）、授权到期检查（任意角色）→
//     运行态巡检（每小时）。
// 运行态巡检同时成为强制安全任务（调度开关不可关）——授权到期检查不能被用户停掉。
// 本文件钉：注册表形状、宿主节拍对子步骤的驱动与节奏、手动唤醒、强制安全归属。

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// expiryStepHosts 四个子步骤归位后的宿主任务。
var expiryStepHosts = map[string]string{
	"证书续期扫描与对账":  "cert-issuance",
	"手动证书到期巡检":   "cert-issuance",
	"API 密钥临期预警": RuntimeConfigRefreshTaskID,
	"授权到期检查":     RuntimeConfigRefreshTaskID,
}

// Given 注册全集
// When 查到期检查任务
// Then 它不在注册表——到期类检查全部是宿主任务的子步骤，没有独立任务行。
func TestExpirySteps_noStandaloneTask(t *testing.T) {
	te := newWireTestEngine(t)
	for _, id := range append([]string{"expiry-check"}, legacyExpiryTaskIDs...) {
		if _, ok := te.Lookup(id); ok {
			t.Errorf("任务 %s 仍在注册表（到期检查不再作为独立任务存在）", id)
		}
	}
	for _, host := range []string{"cert-issuance", RuntimeConfigRefreshTaskID} {
		if _, ok := te.Lookup(host); !ok {
			t.Errorf("宿主任务 %s 未注册", host)
		}
	}
}

// Given 任意节点
// When 查强制安全任务
// Then 是运行态巡检而不是到期检查——授权到期检查随它一起不可被用户停掉。
func TestExpirySteps_mandatorySafetyIsRuntimePatrol(t *testing.T) {
	if !IsMandatorySafetyTask(RuntimeConfigRefreshTaskID) {
		t.Errorf("运行态巡检必须是强制安全任务（调度开关不可关）")
	}
	if IsMandatorySafetyTask("expiry-check") || IsMandatorySafetyTask("cert-issuance") {
		t.Errorf("强制安全任务只能是运行态巡检")
	}
}

// Given 运行态巡检的两个小时级子步骤换成计数桩、墙钟冻结
// When 逐拍推进墙钟
// Then 授权到期检查每小时执行一次；API 密钥临期预警主节点每日至多一次——子步骤
// 只由巡检节拍驱动，不存在巡检之外的第二个驱动源。
func TestRuntimePatrol_drivesHourlyExpirySteps(t *testing.T) {
	clock := freezeRuntimePatrolClock(t)
	stubRuntimePatrolSteps(t)

	var licenseRuns, apiKeyRuns atomic.Int32
	oldLicense, oldAPIKey := runtimePatrolLicenseStep, runtimePatrolAPIKeyStep
	runtimePatrolLicenseStep = func(ctx context.Context) { licenseRuns.Add(1) }
	runtimePatrolAPIKeyStep = func(ctx context.Context) { apiKeyRuns.Add(1) }
	t.Cleanup(func() { runtimePatrolLicenseStep, runtimePatrolAPIKeyStep = oldLicense, oldAPIKey })
	runtimePatrolRearm()

	ctx := context.Background()
	for range 5 {
		clock.Advance(runtimePatrolTickInterval)
		if err := runtimePatrolTick(ctx); err != nil {
			t.Fatalf("tick: %v", err)
		}
	}
	if got := licenseRuns.Load(); got != 0 {
		t.Fatalf("启动后 %v 内授权检查已执行 %d 次, want 0（节奏=每小时）", 5*runtimePatrolTickInterval, got)
	}
	for range 3 {
		clock.Advance(time.Hour)
		if err := runtimePatrolTick(ctx); err != nil {
			t.Fatalf("hour tick: %v", err)
		}
	}
	if got := licenseRuns.Load(); got != 3 {
		t.Errorf("三小时授权检查执行=%d 次, want 3", got)
	}
	if got := apiKeyRuns.Load(); got != 3 {
		t.Errorf("三小时 API 密钥预警步执行=%d 次, want 3（步每轮都到，每日门在步内）", got)
	}
}

// tickCertExpirySteps 推进一拍并等在途的证书步骤落定（步骤异步收尾，计数在它
// 返回后才稳定）。
func tickCertExpirySteps(t *testing.T, now time.Time) {
	t.Helper()
	certExpiryStepsTick(context.Background(), now)
	waitForCond(t, 5*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
}

// Given 证书签发泵在途
// When 手动唤醒到期检查（证书上传 / TLS 上传 / 规则保存 / 配置还原后）
// Then 证书子步骤立即到期，下一拍执行——新证书不必等到整点；运行态巡检的授权
// 检查不受这次唤醒影响（放证书与授权状态无关）。
func TestWakeExpiryCheck_runsCertStepsOnNextTick(t *testing.T) {
	patrolClock := freezeRuntimePatrolClock(t)
	stubRuntimePatrolSteps(t)
	runtimePatrolRearm()
	var licenseRuns atomic.Int32
	oldLicense := runtimePatrolLicenseStep
	runtimePatrolLicenseStep = func(context.Context) { licenseRuns.Add(1) }
	t.Cleanup(func() { runtimePatrolLicenseStep = oldLicense })

	var scanRuns atomic.Int32
	oldScan, oldManual := certExpiryScanStep, certExpiryManualStep
	certExpiryScanStep = func(context.Context) error { scanRuns.Add(1); return nil }
	certExpiryManualStep = func(context.Context) error { return nil }
	t.Cleanup(func() { certExpiryScanStep, certExpiryManualStep = oldScan, oldManual })
	// 冻结证书步骤的墙钟：唤醒在内部再取一次时钟写「下次到期」，不冻结时它比
	// 这里的 now 晚若干纳秒，按 now 判定的下一拍就未到期（真实时钟必然前进）。
	now := time.Now()
	oldStepsClock := certExpiryStepsClock
	certExpiryStepsClock = func() time.Time { return now }
	t.Cleanup(func() { certExpiryStepsClock = oldStepsClock })
	certExpiryStepsRearm(now)

	WakeExpiryCheck()
	tickCertExpirySteps(t, now)
	if got := scanRuns.Load(); got != 1 {
		t.Errorf("唤醒后下一拍续期扫描执行=%d 次, want 1", got)
	}
	// 唤醒是一次性的：没有再唤醒时，下一拍不得重复执行。
	tickCertExpirySteps(t, now)
	if got := scanRuns.Load(); got != 1 {
		t.Errorf("未再唤醒却重复执行：续期扫描=%d 次, want 1", got)
	}
	// 授权检查不受证书唤醒影响。
	patrolClock.Advance(runtimePatrolTickInterval)
	if err := runtimePatrolTick(context.Background()); err != nil {
		t.Fatalf("patrol tick: %v", err)
	}
	if got := licenseRuns.Load(); got != 0 {
		t.Errorf("证书唤醒触发了授权检查：执行 %d 次, want 0", got)
	}
}

// Given 证书签发泵节拍（启动即首轮）
// When 按墙钟推进
// Then 两轮之间间隔一小时（沿用原到期检查的节奏）：启动后半小时内不再执行，满一小时
// 才执行第二轮。
func TestCertIssuancePump_drivesCertExpirySteps(t *testing.T) {
	var scanRuns, manualRuns atomic.Int32
	oldScan, oldManual := certExpiryScanStep, certExpiryManualStep
	certExpiryScanStep = func(context.Context) error { scanRuns.Add(1); return nil }
	certExpiryManualStep = func(context.Context) error { manualRuns.Add(1); return nil }
	t.Cleanup(func() { certExpiryScanStep, certExpiryManualStep = oldScan, oldManual })
	start := time.Now()
	certExpiryStepsRearm(start)

	// 启动即首轮（原周期任务「启动后不久跑一次」的口径：重启后不必等到整点）。
	tickCertExpirySteps(t, start)
	if scanRuns.Load() != 1 || manualRuns.Load() != 1 {
		t.Fatalf("启动首轮：scan=%d manual=%d, want 1/1", scanRuns.Load(), manualRuns.Load())
	}
	// 首轮后半小时：不到期，不执行。
	tickCertExpirySteps(t, start.Add(30*time.Minute))
	if scanRuns.Load() != 1 || manualRuns.Load() != 1 {
		t.Fatalf("首轮后半小时即执行：scan=%d manual=%d, want 1/1（节奏=每小时）", scanRuns.Load(), manualRuns.Load())
	}
	// 满一小时：第二轮。
	tickCertExpirySteps(t, start.Add(time.Hour))
	if scanRuns.Load() != 2 || manualRuns.Load() != 2 {
		t.Errorf("满一小时：scan=%d manual=%d, want 2/2", scanRuns.Load(), manualRuns.Load())
	}
}

// Given 证书步骤到期，但导入屏障正持有（装配期 / 配置导入窗口）
// When 节拍到来、随后屏障退出
// Then 被挡的那一轮不丢：屏障退出后的下一拍立即执行。若到期时先推进「下次
// 到期」再查门，启动期首轮与导入窗口内到期的那一轮会被白白吞掉——下一次检查要
// 再等一小时。
func TestCertExpirySteps_gatedRoundIsNotSwallowed(t *testing.T) {
	var scans atomic.Int32
	oldScan, oldManual := certExpiryScanStep, certExpiryManualStep
	certExpiryScanStep = func(context.Context) error { scans.Add(1); return nil }
	certExpiryManualStep = func(context.Context) error { return nil }
	t.Cleanup(func() { certExpiryScanStep, certExpiryManualStep = oldScan, oldManual })

	now := time.Now()
	certExpiryStepsRearm(now) // 到期=现在
	BeginConfigImportHold()
	t.Cleanup(EndConfigImportHold)
	// 屏障持有：这一拍被挡，且「下次到期」必须原地不动。
	certExpiryStepsTick(context.Background(), now)
	if got := CertExpiryStepsNextDueForTest(); got != now.UnixNano() {
		t.Fatalf("被屏障挡住的一轮推进了下次到期（%d → %d）——这一轮被吞掉", now.UnixNano(), got)
	}
	// 同理：上一轮慢写子步骤在途时也不得推进。
	certIssuanceRescanRunning.Store(true)
	certExpiryStepsTick(context.Background(), now)
	if got := CertExpiryStepsNextDueForTest(); got != now.UnixNano() {
		t.Fatalf("被在途单飞挡住的一轮推进了下次到期（%d → %d）", now.UnixNano(), got)
	}
	certIssuanceRescanRunning.Store(false)

	// 屏障退出：下一拍立即执行，不等一小时。
	EndConfigImportHold()
	tickCertExpirySteps(t, now.Add(time.Second))
	if got := scans.Load(); got != 1 {
		t.Fatalf("屏障退出后未在下一拍执行：scan=%d, want 1", got)
	}
}

// Given 真实注册表里已在运行的证书签发任务（不是直接调内部函数）
// When 唤醒证书到期类步骤
// Then 步骤由泵的真实节拍执行——步骤必须真的接在泵的 Run 体里。直接调
// certExpiryStepsTick 的用例发现不了「写了子步骤却忘了接线」。
func TestCertIssuanceTask_actuallyDrivesCertExpirySteps(t *testing.T) {
	var scans atomic.Int32
	oldScan, oldManual := certExpiryScanStep, certExpiryManualStep
	certExpiryScanStep = func(context.Context) error { scans.Add(1); return nil }
	certExpiryManualStep = func(context.Context) error { return nil }
	t.Cleanup(func() { certExpiryScanStep, certExpiryManualStep = oldScan, oldManual })

	// 装好桩再建引擎：默认启动清单会启动证书签发并跑首轮，首轮也应驱动步骤。
	newTaskLogDir(t)
	newWireTestEngine(t)
	waitForCond(t, 5*time.Second, func() bool { return scans.Load() >= 1 })
	if got := scans.Load(); got != 1 {
		t.Fatalf("证书签发启动首轮驱动续期扫描 %d 次, want 1", got)
	}
	if CertExpiryStepsNextDueForTest() == 0 {
		t.Fatal("泵启动未对齐证书步骤的下次到期（certExpiryStepsRearm 未接线）")
	}

	// 唤醒后由真实节拍（≤100ms 一拍）再执行一轮。
	before := scans.Load()
	WakeExpiryCheck()
	waitForCond(t, 5*time.Second, func() bool { return scans.Load() > before })
	if got := scans.Load(); got != before+1 {
		t.Fatalf("唤醒后真实节拍执行=%d 轮, want 1", got-before)
	}
}

// Given 引擎装配段
// When 节点未获云端授权
// Then 装配段不向任何任务的日志文件写业务行——「为什么没启动」的原因由授权对账
// 任务写进它自己的日志；装配段直接写别的任务日志，会让开关关闭的任务出现新日志。
func TestTaskAssembly_doesNotWriteBusinessLinesIntoTaskLogs(t *testing.T) {
	raw, err := os.ReadFile("taskengine_wire_lazysoft.go")
	if err != nil {
		t.Fatalf("读装配源码: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "func registerLazySoftTasks(")
	if start < 0 {
		t.Fatalf("未找到 registerLazySoftTasks")
	}
	body := src[start:]
	if idx := strings.Index(body[10:], "\nfunc "); idx >= 0 {
		body = body[:10+idx]
	}
	// 允许的只有注册表外的说明；任何 TaskLogf 调用都属越权直写。
	for _, line := range strings.Split(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.Contains(trimmed, "TaskLogf") {
			t.Errorf("装配段直接写任务日志（应改由授权对账任务在自己的运行内写）: %s", trimmed)
		}
	}
}
