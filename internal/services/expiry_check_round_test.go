package services

// 到期检查合并任务回归钉：证书续期扫描与对账、手动证书到期巡检、API 密钥临期
// 预警、授权到期检查四项合并为单一周期任务 expiry-check（1h / RoleAny / 强制
// 安全任务）。断言注册表形状、逐角色子步骤门、单步失败不阻断、API 密钥预警
// 每日至多一次（手动触发越过日门）、旧偏好行清理。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/taskengine"
)

// legacyExpiryTaskIDs 合并前的四个到期检查任务 ID：合并后必须彻底离开注册表
// （双注册会让同一检查跑两遍，兼容别名会让页面/偏好行在新旧两套 ID 间分裂）。
var legacyExpiryTaskIDs = []string{
	"cert-scan", "cert-manual-poll", "notification-apikey-expiry", "license-expiry-check",
}

func TestExpiryCheckTask_registryWithoutLegacyIDs(t *testing.T) {
	te := newWireTestEngine(t)

	metas := te.DescribeAll()
	// 注册全集的精确计数由 TestGuard_DescribeAllMatchesStandardSection2 与标准文档 §2 对表；
	// 这里只钉「四个旧任务彻底离开注册表」——它们被 expiry-check 取代。
	if got := len(metas); got != 19 {
		t.Fatalf("注册全集=%d, want 19（四个到期检查任务合并为一个 expiry-check；总数以标准文档 §2 为准）", got)
	}
	for _, oldID := range legacyExpiryTaskIDs {
		if _, ok := te.Lookup(oldID); ok {
			t.Errorf("旧任务 ID %s 仍在注册表（合并后不得留双注册/兼容别名）", oldID)
		}
	}
}

func TestExpiryCheckTask_descriptorShape(t *testing.T) {
	te := newWireTestEngine(t)

	meta, ok := te.Lookup(expiryCheckTaskID)
	if !ok {
		t.Fatalf("合并任务 %s 未注册", expiryCheckTaskID)
	}
	if meta.Kind != taskengine.KindPeriodic {
		t.Errorf("%s Kind=%s, want periodic", expiryCheckTaskID, meta.Kind)
	}
	if meta.IntervalSec != 3600 {
		t.Errorf("%s IntervalSec=%d, want 3600（每小时一轮）", expiryCheckTaskID, meta.IntervalSec)
	}
	if !meta.LoopOn {
		t.Errorf("%s 必须在默认启动清单（强制安全任务默认运行）", expiryCheckTaskID)
	}
	if meta.Category != "证书" {
		t.Errorf("%s Category=%q, want 证书", expiryCheckTaskID, meta.Category)
	}
	if meta.Name != "到期检查" {
		t.Errorf("%s Name=%q, want 到期检查", expiryCheckTaskID, meta.Name)
	}
	// RunsOn=RoleAny：两角色都适用（从节点也要跑授权子步骤）。
	te.SetRole(true)
	if m, _ := te.Lookup(expiryCheckTaskID); !m.RoleApplicable {
		t.Errorf("%s 主节点 RoleApplicable=false, want true", expiryCheckTaskID)
	}
	te.SetRole(false)
	if m, _ := te.Lookup(expiryCheckTaskID); !m.RoleApplicable {
		t.Errorf("%s 从节点 RoleApplicable=false, want true（RoleAny）", expiryCheckTaskID)
	}
	// 显示稳定码单源登记；四个旧键随任务退役（死条目）。
	if got := taskDisplayKeys[expiryCheckTaskID]; got != "task.expiryCheck" {
		t.Errorf("display key=%q, want task.expiryCheck", got)
	}
	for _, oldID := range legacyExpiryTaskIDs {
		if key, ok := taskDisplayKeys[oldID]; ok {
			t.Errorf("旧任务 %s 的显示键 %q 仍登记（死条目）", oldID, key)
		}
	}
}

func TestExpiryCheckTask_mandatorySafetyFlag(t *testing.T) {
	if !IsMandatorySafetyTask(expiryCheckTaskID) {
		t.Fatal("合并任务必须是强制安全任务（IsMandatorySafetyTask 唯一 true）")
	}
	for _, oldID := range legacyExpiryTaskIDs {
		if IsMandatorySafetyTask(oldID) {
			t.Errorf("已退役任务 %s 仍被报告为强制安全任务", oldID)
		}
	}
	// 准入边界：合并任务不进授权驱动与云依赖清单——社区节点照常运行证书与
	// API 密钥子步骤，授权子步骤自行按授权态跳过。
	if err := CheckTaskEntitlement(expiryCheckTaskID); err != nil {
		t.Fatalf("合并任务不得依赖云服务/授权准入（社区节点可触发）: %v", err)
	}
	if IsBusinessDrivenTask(expiryCheckTaskID) {
		t.Fatal("合并任务不得是业务驱动任务（强制安全任务由偏好套用与默认清单承担启停）")
	}
}

func TestExpiryCheckTask_businessDetailIsLicenseDetail(t *testing.T) {
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	detail := proTaskBusinessDetail(expiryCheckTaskID)
	if detail == nil {
		t.Fatal("合并任务应携带原授权到期检查的业务摘要（年授权无到期时刻形态由 lazysoft 域用例覆盖）")
	}
	switch detail.Key {
	case "business.licensePerpetual", "business.licenseExpiresAt", "business.licenseUpdateServiceUntil", "business.licenseUpdateExpired":
	default:
		t.Fatalf("合并任务业务摘要键=%q, want 授权域业务键（原授权任务行摘要迁移）", detail.Key)
	}
}

// expiryCheckTestRoundRun 组装轮次上下文（trigger=auto）。
func expiryCheckTestRoundRun() taskengine.RunContext {
	return taskengine.RunContext{Ctx: context.Background(), Trigger: "auto"}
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

// seedExpiredManualCertRule 写入一条挂已过期手动证书的启用规则。
func seedExpiredManualCertRule(t *testing.T, caddyID string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source,tls_cert)
		VALUES (?, '到期钉测', 'expired.test', 'http', 18460, 1, 1, 'manual', ?)`, caddyID, expiredSelfSignedCertPEMForExpiryRound()); err != nil {
		t.Fatalf("seed expired manual cert rule: %v", err)
	}
}

// expiredSelfSignedCertPEMForExpiryRound 现场自签一张已过期证书（确定性夹具，
// 进程内生成一次；巡检只读 NotAfter）。
var (
	expiredRoundFixtureOnce sync.Once
	expiredRoundFixturePEM  string
	expiredRoundFixtureErr  error
)

func expiredSelfSignedCertPEMForExpiryRound() string {
	expiredRoundFixtureOnce.Do(func() {
		expiredRoundFixturePEM, expiredRoundFixtureErr = generateExpiredSelfSignedCertPEM()
	})
	if expiredRoundFixtureErr != nil {
		panic(expiredRoundFixtureErr)
	}
	return expiredRoundFixturePEM
}

func generateExpiredSelfSignedCertPEM() (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	now := time.Now().Add(-48 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "expired.test"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func TestExpiryCheckRound_slaveRunsOnlyLicenseStep(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	resetCertificateServiceForTest(t)
	SetActiveCertificateService(nil)
	t.Cleanup(func() { SetActiveCertificateService(nil) })
	// 从节点角色（引擎 + DB 单源一致，与角色对账同形）。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	TaskEngine().SetRole(false)
	// 有效授权：授权子步骤在从节点真实运行（RoleAny 的存在意义）。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	seedExpiringAPIKey(t, "slave-should-not-warn")
	seedExpiredManualCertRule(t, "lb_slave_expiry")

	publishedBefore := notify.DroppedCount()
	logs := captureStandardLog(t)
	if err := runExpiryCheckRound(expiryCheckTestRoundRun()); err != nil {
		t.Fatalf("从节点轮（仅授权子步骤执行）不应失败: %v", err)
	}

	// 仅主节点子步骤零业务效果：无临期密钥预警发布。
	if got := notify.DroppedCount() - publishedBefore; got != 0 {
		t.Fatalf("从节点轮发布了 %d 条通知（API 密钥/证书预警只允许主节点执行）", got)
	}
	// 无手动证书告警（主节点才会扫描并 Logf 到期告警）。
	if strings.Contains(logs.String(), "TLS certificate expired") {
		t.Fatal("从节点轮执行了手动证书巡检（应被角色门跳过）")
	}
	// 授权子步骤真实执行：任务日志含授权状态行。
	log := readTaskLog(t, expiryCheckTaskID)
	if !strings.Contains(log, "授权状态正常") {
		t.Fatalf("从节点轮缺授权子步骤日志: %q", log)
	}
}

func TestExpiryCheckRound_failedStepContinuesLaterSteps(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	resetCertificateServiceForTest(t)
	SetActiveCertificateService(nil)
	t.Cleanup(func() { SetActiveCertificateService(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	seedExpiringAPIKey(t, "warn-after-manual-step-fails")
	// 手动证书巡检步读故障：lb_rules 整表移除（仅主节点门后的第一个扫描面）。
	if _, err := db.DB.Exec(`DROP TABLE lb_rules`); err != nil {
		t.Fatalf("drop lb_rules: %v", err)
	}

	err := runExpiryCheckRound(expiryCheckTestRoundRun())
	if err == nil {
		t.Fatal("单步失败必须汇总为 error（task_runs 落 failed 可定位）")
	}
	msg := err.Error()
	if !strings.Contains(msg, "到期检查部分失败") {
		t.Fatalf("汇总错误缺合并任务归因: %v", err)
	}
	if !strings.Contains(msg, "手动证书到期巡检") {
		t.Fatalf("汇总错误未点名失败步骤: %v", err)
	}
	for _, other := range []string{"API 密钥临期预警", "授权到期检查"} {
		if strings.Contains(msg, other+": ") {
			t.Fatalf("其余步骤不应失败，但汇总点名了 %s: %v", other, err)
		}
	}
	// 失败步之后的子步骤照常执行：API 密钥预警照常发布。
	if got := notify.DroppedCount(); got == 0 {
		t.Fatal("手动证书步失败后 API 密钥临期预警未发布（单步失败不得阻断后续步骤）")
	}
	if !strings.Contains(readTaskLog(t, expiryCheckTaskID), "授权状态正常") {
		t.Fatal("手动证书步失败后授权子步骤未执行")
	}
}

func TestExpiryCheckRound_apiKeyWarnsOncePerCalendarDay(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	resetCertificateServiceForTest(t)
	SetActiveCertificateService(nil)
	t.Cleanup(func() { SetActiveCertificateService(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	seedExpiringAPIKey(t, "daily-once-a")
	seedExpiringAPIKey(t, "daily-once-b")
	apiKeyExpiryWarnGate.reset()

	published := notify.DroppedCount()
	if err := runExpiryCheckRound(expiryCheckTestRoundRun()); err != nil {
		t.Fatalf("首轮不应失败: %v", err)
	}
	if got := notify.DroppedCount() - published; got != 2 {
		t.Fatalf("首轮应逐键发布 2 条临期预警，实际 %d", got)
	}

	// 同日第二轮：日门压住，零发布（发布侧无自去重，门是唯一防刷屏层）。
	if err := runExpiryCheckRound(expiryCheckTestRoundRun()); err != nil {
		t.Fatalf("同日第二轮不应失败: %v", err)
	}
	if got := notify.DroppedCount() - published; got != 2 {
		t.Fatalf("同日第二轮不得重复发布，累计 %d, want 2", got)
	}

	// 门标记为「昨日」后今日重新到期：日门按配置时区日历日判定（跨零点的
	// 精确翻转边界由 TestAPIKeyExpiryWarnGate_calendarDayBoundary 钉住）。
	loc := CurrentLocation()
	yesterday := time.Now().In(loc).Add(-24 * time.Hour)
	apiKeyExpiryWarnGate.mark(yesterday, loc)
	if !apiKeyExpiryWarnGate.due(time.Now(), loc) {
		t.Fatal("标记昨日后今日应重新到期（日门按日历日判定）")
	}
}

func TestExpiryCheckRound_manualTriggerBypassesDailyGate(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	resetCertificateServiceForTest(t)
	SetActiveCertificateService(nil)
	t.Cleanup(func() { SetActiveCertificateService(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	seedExpiringAPIKey(t, "manual-bypass")
	apiKeyExpiryWarnGate.reset()

	if err := runExpiryCheckRound(expiryCheckTestRoundRun()); err != nil {
		t.Fatalf("首轮不应失败: %v", err)
	}
	published := notify.DroppedCount()

	// 手动触发越过日门：同日再次真实扫描并发布。
	manual := taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}
	if err := runExpiryCheckRound(manual); err != nil {
		t.Fatalf("手动轮不应失败: %v", err)
	}
	if got := notify.DroppedCount() - published; got != 1 {
		t.Fatalf("手动触发应越过日门真实扫描并发布 1 条，实际 %d", got)
	}

	// 手动轮同样记日：其后同日自动轮不再发布（否则每小时自动轮重复刷屏）。
	if err := runExpiryCheckRound(expiryCheckTestRoundRun()); err != nil {
		t.Fatalf("手动后的自动轮不应失败: %v", err)
	}
	if got := notify.DroppedCount() - published; got != 1 {
		t.Fatalf("手动轮必须记日（其后同日自动轮不得再发布），累计 %d, want 1", got)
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

func TestTaskLoopPrefs_legacyExpiryRowsPurgedNotMigrated(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	setupIsolatedDB(t)
	newTaskLogDir(t)
	for _, oldID := range legacyExpiryTaskIDs {
		if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id,enabled) VALUES (?,0)`, oldID); err != nil {
			t.Fatalf("seed legacy pref %s: %v", oldID, err)
		}
	}
	SetConfigLoadRerun(func(string) error { return nil })
	t.Cleanup(func() { SetConfigLoadRerun(nil) })
	t.Cleanup(func() { StopTaskEngine() })

	te := InitTaskEngine("", t.TempDir()+"/runtime.log")

	// 旧行按注册表外残留清理（合并任务是强制安全任务，不折算停止态）。
	for _, oldID := range legacyExpiryTaskIDs {
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id=?`, oldID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("旧任务 %s 的调度偏好行未被清理（残留 %d 行）", oldID, n)
		}
	}
	// 不迁移：合并任务没有折算出的 enabled=0 偏好行。
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_loop_prefs WHERE task_id=?`, expiryCheckTaskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("合并任务不应有折算偏好行（强制安全任务不可停止），实际 %d 行", n)
	}
	if meta, _ := te.Lookup(expiryCheckTaskID); !meta.LoopOn {
		t.Fatal("合并任务必须默认运行（旧停止态不得折算为停止）")
	}
}

// TestCertManualCheckOnce_slaveRoleSkips 角色门内嵌巡检入口：从节点直调生产
// 入口同样跳过（不依赖描述符角色门——合并轮以子步骤形态从 RoleAny 轮内到达）。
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

// TestExpiryCheckRound_subStepNamesStable 子步骤名单源（轮末失败汇总与测试共用）。
func TestExpiryCheckRound_subStepNamesStable(t *testing.T) {
	if len(expiryCheckSubStepNames) != 4 {
		t.Fatalf("子步骤数=%d, want 4", len(expiryCheckSubStepNames))
	}
	for _, name := range expiryCheckSubStepNames {
		if strings.TrimSpace(name) == "" {
			t.Fatal("子步骤名不得为空（失败汇总按名点名）")
		}
	}
}
