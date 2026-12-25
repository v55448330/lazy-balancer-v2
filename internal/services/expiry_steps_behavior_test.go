package services

// 到期类检查子步骤的行为契约（归位后）。到期检查不再是独立任务——四个检查
// 挂在两个宿主的节拍上（见 expiry_steps_hosted_test.go 钉驱动与节奏）。本文件钉
// 各子步骤自身的业务契约：角色门、失败不阻断后续步骤、API 密钥预警每日至多
// 一次、旧调度偏好行清理、授权域业务摘要随子步骤挂到运行态巡检行。

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/taskengine"
)

// legacyExpiryTaskIDs 到期检查先后用过的任务 ID：归位后必须全部离开注册表，
// 旧调度偏好行按注册表外残留清理。
var legacyExpiryTaskIDs = []string{
	"cert-scan", "cert-manual-poll", "notification-apikey-expiry", "license-expiry-check",
	"expiry-check",
}

// seedExpiringAPIKey 写入一把 3 天后到期的启用密钥（临期窗口 ≤7 天）。
func seedExpiringAPIKey(t *testing.T, name string) {
	t.Helper()
	expires := time.Now().UTC().Add(3 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	if _, err := db.DB.Exec(`INSERT INTO api_keys (name,key_hash,key_prefix,created_by,is_enabled,expires_at)
		VALUES (?, 'test-hash', 'lb_test', 1, 1, ?)`, name, expires); err != nil {
		t.Fatalf("seed expiring api key: %v", err)
	}
}

// setupExpiryStepsTest 归位子步骤用例的公共夹具：隔离引擎 + 任务日志目录 + 证书
// 服务复位，主节点角色。
func setupExpiryStepsTest(t *testing.T) {
	t.Helper()
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	resetCertificateServiceForTest(t)
	SetActiveCertificateService(nil)
	t.Cleanup(func() { SetActiveCertificateService(nil) })
}

// Given 从节点（引擎与 DB 角色一致）且授权有效
// When 运行态巡检的两个到期子步骤到期
// Then 授权到期检查真实执行（任意角色）；API 密钥临期预警被角色门跳过——即使有
// 临期密钥也不发布。
func TestHostedExpirySteps_slaveRunsLicenseStepOnly(t *testing.T) {
	setupExpiryStepsTest(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	TaskEngine().SetRole(false)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	seedExpiringAPIKey(t, "slave-should-not-warn")
	licenseCheckLogState.Store(licenseCheckStateUnlogged)

	publishedBefore := notify.DroppedCount()
	ctx := context.Background()
	runtimePatrolLicenseStep(ctx)
	runtimePatrolAPIKeyStep(ctx)

	if got := notify.DroppedCount() - publishedBefore; got != 0 {
		t.Fatalf("从节点发布了 %d 条通知（API 密钥预警只允许主节点执行）", got)
	}
	// 授权子步骤真实执行：运行态巡检日志含授权状态行。
	if log := readTaskLog(t, RuntimeConfigRefreshTaskID); !strings.Contains(log, "授权状态正常") {
		t.Fatalf("从节点缺授权子步骤日志: %q", log)
	}
}

// Given 主节点、授权有效
// When 授权子步骤失败之后的 API 密钥预警步到期
// Then 两者互不阻断；并且「授权状态正常」只在首个正常轮留痕，之后不重复
// （每小时一轮，重复行是纯噪音）。
func TestHostedExpirySteps_licenseLogsOnlyOnStateChange(t *testing.T) {
	setupExpiryStepsTest(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	licenseCheckLogState.Store(licenseCheckStateUnlogged)
	ctx := context.Background()

	runtimePatrolLicenseStep(ctx)
	runtimePatrolLicenseStep(ctx)
	runtimePatrolLicenseStep(ctx)
	if got := strings.Count(readTaskLog(t, RuntimeConfigRefreshTaskID), "授权状态正常"); got != 1 {
		t.Errorf("连续三个正常轮的「授权状态正常」行数=%d, want 1（状态不变不重复留痕）", got)
	}
	// 状态离开正常（如失权）后再回到正常：再留一行。
	licenseCheckLogState.Store(licenseCheckStateInactive)
	runtimePatrolLicenseStep(ctx)
	if got := strings.Count(readTaskLog(t, RuntimeConfigRefreshTaskID), "授权状态正常"); got != 2 {
		t.Errorf("状态变化后回到正常应再留痕：行数=%d, want 2", got)
	}
}

// Given 主节点、两把临期密钥
// When API 密钥预警步在同一天多次到期
// Then 只在第一次发布（每日至多一次；发布侧无自去重，日门是唯一防刷屏层）。
func TestHostedExpirySteps_apiKeyWarnsOncePerCalendarDay(t *testing.T) {
	setupExpiryStepsTest(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	seedExpiringAPIKey(t, "daily-once-a")
	seedExpiringAPIKey(t, "daily-once-b")
	apiKeyExpiryWarnGate.reset()
	ctx := context.Background()

	published := notify.DroppedCount()
	runtimePatrolAPIKeyStep(ctx)
	if got := notify.DroppedCount() - published; got != 2 {
		t.Fatalf("首轮应逐键发布 2 条临期预警，实际 %d", got)
	}
	runtimePatrolAPIKeyStep(ctx)
	if got := notify.DroppedCount() - published; got != 2 {
		t.Fatalf("同日第二轮不得重复发布，累计 %d, want 2", got)
	}
	// 门标记为「昨日」后今日重新到期（跨零点的精确翻转由日历日边界用例钉住）。
	loc := CurrentLocation()
	apiKeyExpiryWarnGate.mark(time.Now().In(loc).Add(-24*time.Hour), loc)
	if !apiKeyExpiryWarnGate.due(time.Now(), loc) {
		t.Fatal("标记昨日后今日应重新到期（日门按日历日判定）")
	}
}

func TestAPIKeyExpiryWarnGate_calendarDayBoundary(t *testing.T) {
	apiKeyExpiryWarnGate.reset()
	loc := time.FixedZone("expiry-gate-tz", 8*3600)
	late := time.Date(2026, 12, 24, 23, 59, 0, 0, loc)
	if !apiKeyExpiryWarnGate.due(late, loc) {
		t.Fatal("未标记时应报告到期")
	}
	apiKeyExpiryWarnGate.mark(late, loc)
	if apiKeyExpiryWarnGate.due(late, loc) {
		t.Fatal("同日历日应被日门压住")
	}
	nextDay := late.Add(2 * time.Minute) // 跨零点 → 次日 00:01
	if !apiKeyExpiryWarnGate.due(nextDay, loc) {
		t.Fatal("日历日翻转后应重新到期（配置时区零点为界）")
	}
}

// Given 主节点、手动证书巡检步会失败（lb_rules 整表移除）
// When 证书到期类子步骤一轮到期
// Then 手动巡检的失败留 WARN，但本轮不 panic、单飞标记释放——下一小时照常再试
// （失败不阻断泵，也不永久占住单飞锁）。
func TestHostedCertExpirySteps_failedStepReleasesSlotAndContinues(t *testing.T) {
	setupExpiryStepsTest(t)
	newTaskLogDir(t)
	if _, err := db.DB.Exec(`DROP TABLE lb_rules`); err != nil {
		t.Fatalf("drop lb_rules: %v", err)
	}
	var manualRuns atomic.Int32
	oldManual := certExpiryManualStep
	certExpiryManualStep = func(ctx context.Context) error { manualRuns.Add(1); return CertManualCheckOnce(ctx) }
	t.Cleanup(func() { certExpiryManualStep = oldManual })

	now := time.Now()
	certExpiryStepsRearm(now)
	// 连续两轮：第一轮失败后单飞标记必须释放，第二轮才能进入。
	for i := range 2 {
		certExpiryStepsNextDue.Store(now.UnixNano())
		certExpiryStepsTick(context.Background(), now)
		waitForCond(t, 5*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
		now = now.Add(time.Hour)
		_ = i
	}
	if got := manualRuns.Load(); got != 2 {
		t.Errorf("手动巡检步执行=%d 次, want 2（失败不得占住单飞锁）", got)
	}
	if log := readTaskLog(t, "cert-issuance"); !strings.Contains(log, "手动证书到期巡检未完成") {
		t.Errorf("失败步应在证书签发日志留 WARN: %q", log)
	}
}

// Given 旧版本留下的到期类任务调度偏好行（enabled=0）
// When 引擎装配并套用偏好
// Then 全部按注册表外残留清理；运行态巡检作为强制安全任务默认运行，不被旧停止
// 态折算为停止。
func TestTaskLoopPrefs_legacyExpiryRowsPurgedNotMigrated(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	setupIsolatedDB(t)
	newTaskLogDir(t)
	for _, oldID := range legacyExpiryTaskIDs {
		if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id,enabled) VALUES (?,0)`, oldID); err != nil {
			t.Fatalf("seed legacy pref %s: %v", oldID, err)
		}
	}
	// 用户在旧版本里显式停过运行态巡检：授权到期检查随它执行后，巡检不得再被停掉。
	if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id,enabled) VALUES (?,0)`, RuntimeConfigRefreshTaskID); err != nil {
		t.Fatal(err)
	}
	SetConfigLoadRerun(func(string) error { return nil })
	t.Cleanup(func() { SetConfigLoadRerun(nil) })
	t.Cleanup(func() { StopTaskEngine() })

	te := InitTaskEngine("", t.TempDir()+"/runtime.log")

	for _, oldID := range legacyExpiryTaskIDs {
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id=?`, oldID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("旧任务 %s 的调度偏好行未被清理（残留 %d 行）", oldID, n)
		}
	}
	if meta, _ := te.Lookup(RuntimeConfigRefreshTaskID); !meta.LoopOn {
		t.Fatal("运行态巡检是强制安全任务，必须默认运行（旧停止态不得让它停着）")
	}
}

// TestCertManualCheckOnce_slaveRoleSkips 角色门内嵌巡检入口：从节点直调生产
// 入口同样跳过（不依赖宿主任务的角色门——从节点上证书签发泵根本不启动，
// 这里的门是工作体自身的纵深）。
func TestCertManualCheckOnce_slaveRoleSkips(t *testing.T) {
	te := newWireTestEngine(t)
	newTaskLogDir(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	te.SetRole(false)

	err := CertManualCheckOnce(context.Background())
	if !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatalf("从节点直调巡检 err=%v, want ErrTaskSkipped（角色门内嵌）", err)
	}
}

// Given 有效授权
// When 聚合任务监控视图
// Then 授权域业务摘要挂在运行态巡检行（随授权到期检查子步骤归位），到期检查行
// 不再存在。
func TestHostedExpirySteps_licenseBusinessDetailOnRuntimePatrolRow(t *testing.T) {
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	detail := proTaskBusinessDetail(RuntimeConfigRefreshTaskID)
	if detail == nil {
		t.Fatal("运行态巡检行应携带授权域业务摘要（随授权到期检查子步骤归位）")
	}
	switch detail.Key {
	case "business.licensePerpetual", "business.licenseExpiresAt", "business.licenseUpdateServiceUntil", "business.licenseUpdateExpired":
	default:
		t.Fatalf("运行态巡检业务摘要键=%q, want 授权域业务键", detail.Key)
	}
	if d := proTaskBusinessDetail(expiryCheckTaskID); d != nil {
		t.Fatalf("到期检查已不是任务，不应再有业务摘要: %+v", d)
	}
}
