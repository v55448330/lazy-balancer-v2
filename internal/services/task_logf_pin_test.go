package services

// 历史 用户反馈批次钉（SPEC §6.5 业务摘要行）：每个真实执行轮在
// tasks/{id}.log 留业务结论——「无临期证书/清理 N 条/摄取 N 条/配置一致」。
// 收敛（2026-10-03 裁定）：一致轮不再逐轮记录，收敛为小时级心跳；
// 漂移/异常轮照旧逐轮留痕。

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

func newTaskLogDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// 保存并恢复旧目录（原实现只在旧目录为空时置空——上一用例的
	// 临时目录被删后残留指针，跨用例读日志失败/假绿）。
	old := taskengine.LogDir()
	taskengine.SetLogDir(filepath.Join(dir, "tasks"))
	t.Cleanup(func() { taskengine.SetLogDir(old) })
	return filepath.Join(dir, "tasks")
}

func readTaskLog(t *testing.T, taskID string) string {
	t.Helper()
	data, err := os.ReadFile(taskengine.TaskLogPath(taskID))
	if err != nil {
		t.Fatalf("read task log: %v", err)
	}
	return string(data)
}

// Given 空库（无临期证书、无过期审计、配置一致无从判定——cert 域最简可测形）。
// When 证书扫描任务体写入摘要行。
// Then tasks/cert-scan.log 含「无临期证书」业务结论行。
func TestTaskLogf_CertRenewalScanNoExpiringSummary(t *testing.T) {
	newTaskLogDir(t)
	setupIsolatedDB(t)
	// 空库：is_master 默认 1，CheckExpiration 无临期 → 摘要行必达（qm 仅在
	// 有 jobs 的循环内消费——空路径不依赖队列）
	s := &CertificateService{}
	s.renewExpiringCertificates(context.Background())
	log := readTaskLog(t, "cert-scan")
	if !strings.Contains(log, "无临期证书") {
		t.Fatalf("cert-scan 摘要行缺失: %q", log)
	}
}

// Given 保留期清理任务已在引擎注册（真实 Run 体：CleanupAuditLogs→
// PurgeTaskRuns→TaskLogf），库中含过期审计行。
// When 经引擎 Trigger 执行真实 Run 体（接线钉——曾由测试自调
// CleanupAuditLogs+自写 TaskLogf，删 Run 体内 TaskLogf 调用不会红）。
// Then tasks/maintenance-retention.log 含 Run 体写出的带删除条数的结论行。
// （其余四步在未初始化 metrics 库的测试形态下可失败——本用例只钉审计步
// 的摘要行存在，故不要求整轮成功。）
func TestTaskLogf_AuditRetentionCleanupSummary(t *testing.T) {
	newTaskLogDir(t)
	te := newWireTestEngine(t)
	// seed 全局配置行（retention 读取）与过期审计行（audit 库）
	if _, err := db.DB.Exec(`INSERT OR IGNORE INTO global_config (id) VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuditDB.Exec(`INSERT INTO audit_log (username, action, resource, detail, ip_address, created_at) VALUES ('u','登录','认证','','','2020-01-01 00:00:00')`); err != nil {
		t.Fatal(err)
	}
	_ = te.Trigger("maintenance-retention", "manual", "")
	log := readTaskLog(t, "maintenance-retention")
	if !strings.Contains(log, "清理完成：审计日志 1 条") {
		t.Fatalf("maintenance-retention Run 体审计摘要行缺失（接线断）: %q", log)
	}
}

// Given config-watchdog 已在引擎注册（真实 Run 体：WatchdogCheckOnce——自此
// 一致轮零逐轮行，每 60 轮一条心跳；漂移轮逐轮行不变）。
// When 经引擎 Trigger 连打 60 轮真实 Run 体（接线钉——假 Caddy 提供
// 空运行配置、空规则库 → 每轮真实完成且一致；自此跳过轮不计入干净轮，
// 心跳必须由真实检查轮驱动）。
// Then tasks/config-watchdog.log 恰含一条「配置一致（心跳…）」结论行。
func TestTaskLogf_WatchdogSummaryShape(t *testing.T) {
	newTaskLogDir(t)
	resetConfigWatchdogForTest(t)
	te := newWireTestEngine(t)
	server := fakeCaddyWithRoutes(t, emptyCaddyConfig)
	oldURL := watchdogAdminURLValue
	watchdogAdminURLValue = server.URL
	t.Cleanup(func() { watchdogAdminURLValue = oldURL })
	for i := 1; i <= 60; i++ {
		if err := te.Trigger("config-watchdog", "manual", ""); err != nil {
			t.Fatalf("trigger config-watchdog: %v", err)
		}
	}
	log := readTaskLog(t, "config-watchdog")
	if got := strings.Count(log, "配置一致（心跳，近 60 轮无漂移）"); got != 1 {
		t.Fatalf("watchdog 心跳行=%d, want 1（接线断或心跳窗口失准）: %q", got, log)
	}
	if !strings.Contains(log, "[INFO]") {
		t.Fatalf("watchdog 摘要行形态不符: %q", log)
	}
}

// 收敛（2026-10-03 裁定）：cert-manual-poll 全正常轮（无过期无临期）零任务
// 日志行；仅异常轮（过期或临期>0）记一行带计数的业务结论行。
func TestTaskLogf_CertManualPoll_exceptionRoundsOnly(t *testing.T) {
	_, database := newClusterTestService(t)
	newTaskLogDir(t)
	lastCertServiceMissing.Store(false)
	SetActiveCertificateService(NewCertificateService())
	t.Cleanup(func() { SetActiveCertificateService(nil) })

	// Given：一张 3650 天后才过期的手动证书（全正常形态）。
	farPEM, _ := expiredShapeCertAndKey(t, "manual-far66.test", time.Now().Add(3650*24*time.Hour))
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source,tls_cert) VALUES ('lb_manual_far66','manual-far66','manual-far66.test','http',8080,1,1,'manual',?)`, farPEM); err != nil {
		t.Fatal(err)
	}

	// When：全正常轮。Then：零任务日志行（原「共 N 张，无过期无临期」行删除）。
	CertManualCheckOnce(context.Background())
	if data, err := os.ReadFile(taskengine.TaskLogPath("cert-manual-poll")); err == nil && strings.Contains(string(data), "手动证书到期检查") {
		t.Fatalf("全正常轮不得写任务日志行: %q", string(data))
	}

	// Given：叠加一张 10 天后过期的手动证书（默认阈值 30 天内 → 临期）。
	soonPEM, _ := expiredShapeCertAndKey(t, "manual-soon66.test", time.Now().Add(10*24*time.Hour))
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source,tls_cert) VALUES ('lb_manual_soon66','manual-soon66','manual-soon66.test','http',8080,1,1,'manual',?)`, soonPEM); err != nil {
		t.Fatal(err)
	}

	// When：异常轮。Then：恰一行带计数结论。
	CertManualCheckOnce(context.Background())
	logStr := readTaskLog(t, "cert-manual-poll")
	if got := strings.Count(logStr, "手动证书到期检查"); got != 1 {
		t.Fatalf("异常轮结论行=%d, want 1: %q", got, logStr)
	}
	if !strings.Contains(logStr, "0 张已过期、1 张临期") {
		t.Fatalf("结论行计数不符: %q", logStr)
	}
}

// PEM 损坏/解析失败行此前仅应用日志 warn 不计数，巡检摘要零
// 痕迹。摘要须补「另 N 行解析失败已跳过」（对照续期扫描 skippedNote 口径）；
// 纯解析失败轮（过期/临期计数为零）同属异常轮，必须留一行而非静默。
func TestTaskLogf_CertManualPoll_parseFailureCountedInSummary(t *testing.T) {
	_, database := newClusterTestService(t)
	newTaskLogDir(t)
	lastCertServiceMissing.Store(false)
	SetActiveCertificateService(NewCertificateService())
	t.Cleanup(func() { SetActiveCertificateService(nil) })

	// Given：一张 PEM 损坏的手动证书（解析必失败）
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source,tls_cert) VALUES ('lb_manual_bad_pem','manual-bad','manual-bad.test','http',8080,1,1,'manual','not-a-valid-pem')`); err != nil {
		t.Fatal(err)
	}

	// When：解析失败是行级跳过（非读故障），轮次本身不算失败
	if err := CertManualCheckOnce(context.Background()); err != nil {
		t.Fatalf("解析失败轮 err=%v, want nil", err)
	}

	// Then：恰一行结论，含解析失败计数
	logStr := readTaskLog(t, "cert-manual-poll")
	if got := strings.Count(logStr, "手动证书到期检查"); got != 1 {
		t.Fatalf("解析失败轮结论行=%d, want 1: %q", got, logStr)
	}
	if !strings.Contains(logStr, "另 1 行解析失败已跳过") {
		t.Fatalf("结论行缺失解析失败计数: %q", logStr)
	}
}

var expectedTaskKinds = map[string]taskengine.Kind{
	"threat": taskengine.KindScheduled, "crs": taskengine.KindScheduled,
	"ip2region": taskengine.KindScheduled, "auto-backup": taskengine.KindScheduled,
	"crawlerbot-update": taskengine.KindScheduled,
	"config-watchdog":   taskengine.KindPeriodic, "maintenance-retention": taskengine.KindPeriodic,
	"notification-delivery-retention": taskengine.KindPeriodic,
	"cert-scan":                       taskengine.KindPeriodic,
	"cert-manual-poll":                taskengine.KindPeriodic, "cert-waiting-ca": taskengine.KindPeriodic,
	"autoban": taskengine.KindPeriodic,
	// 云端任务族（专业版）：纳管代理常驻 + 四个循环族
	"cloud-agent":            taskengine.KindDaemon,
	"commercial-ip-feed":     taskengine.KindPeriodic,
	"rule-pack-update":       taskengine.KindPeriodic,
	"crowd-telemetry-report": taskengine.KindPeriodic,
	"release-check":          taskengine.KindPeriodic,
	"rule-stats-report":      taskengine.KindPeriodic,
	"cloud-backup":           taskengine.KindPeriodic,
	"license-expiry-check":   taskengine.KindPeriodic,
	// 运行期常驻族归口（引擎外调度器 → 注册任务）
	"metrics-collector":         taskengine.KindDaemon,
	"threat-rollup-warmer":      taskengine.KindDaemon,
	"caddy-restart-watcher":     taskengine.KindDaemon,
	"ratelimit-bucket-sweep":    taskengine.KindDaemon,
	"apikey-usage-flusher":      taskengine.KindDaemon,
	"runtime-log-threshold":     taskengine.KindDaemon,
	"runtime-tz-refresh":        taskengine.KindDaemon,
	"security-events-ingestion": taskengine.KindDaemon, "cert-issuance": taskengine.KindDaemon,
	"cluster-sync":        taskengine.KindDaemon,
	"startup:config-load": taskengine.KindOneshot,
	AppUpgradeTaskID:      taskengine.KindOneshot,
	// 通知中心（2026-11-18）：投递常驻/日报定时/QQ+飞书长连出站
	"notification-delivery":     taskengine.KindDaemon,
	"qq-bot-connection":         taskengine.KindDaemon,
	"feishu-bot-connection":     taskengine.KindDaemon,
	"notification-daily-report": taskengine.KindScheduled,
	// 集群集中汇聚（2026-11-22）：从节点每日 00:05 上报本节点昨日统计块
	"notification-node-stats-report": taskengine.KindScheduled,
	"notification-apikey-expiry":     taskengine.KindPeriodic,
}

// Given v2.0 四类型标准全量注册。
// When DescribeAll。
// Then Kind 映射：定时 7、循环 8、常驻 12、触发 1；cert-waiting-ca 默认 LoopOn=false。
func TestTaskEngineWire_KindMapping(t *testing.T) {
	te := newWireTestEngine(t)
	got := map[string]taskengine.TaskMeta{}
	for _, m := range te.DescribeAll() {
		got[m.ID] = m
	}
	want := expectedTaskKinds
	for id, kind := range want {
		m, ok := got[id]
		if !ok {
			t.Errorf("%s 未注册", id)
			continue
		}
		if m.Kind != kind {
			t.Errorf("%s Kind=%s, want %s", id, m.Kind, kind)
		}
	}
	if m, ok := got["cert-waiting-ca"]; ok && m.LoopOn {
		t.Error("cert-waiting-ca 默认调度应关闭（LoopOn=false，续期扫描唤醒）")
	}
}

// runtimeLogFile 未打开（旋转写入器打开失败）时日志清理步
// 此前整个 Run 体为空——任务监控恒绿却零动作、任务日志零行。必须留「未启用」行。
func TestTaskLogf_LogCleanupDisabledWhenRuntimeLogFileMissing(t *testing.T) {
	// runtimeLogFile 为空=旋转写入器打开失败的真实形态；InitTaskEngine 会按
	// 生产默认 /app/logs 派生任务日志目录，故引擎装配后再把任务日志目录指回
	// 临时目录（TaskLogPath 为读时取值）。
	te := newWireTestEngineWithRuntimeLog(t, "")
	newTaskLogDir(t)
	// 其余步骤在未初始化 metrics 库时可能失败——本用例只钉日志清理步留痕。
	_ = te.Trigger("maintenance-retention", "manual", "")
	log := readTaskLog(t, "maintenance-retention")
	if !strings.Contains(log, "未启用") {
		t.Fatalf("运行日志文件未打开时必须留“未启用”留痕（此前 Run 体整段静默）: %q", log)
	}
}

// 失败轮任务日志不得写「清理完成」——task_runs 已落 failed，
// 日志称完成会把排障方向带偏（metrics 库不可用/ctx 取消）。
func TestTaskLogf_SecurityEventsRetentionFailureSaysFailed(t *testing.T) {
	newTaskLogDir(t)
	te := newWireTestEngine(t)
	if err := db.InitializeMetricsDB(t.TempDir()); err != nil {
		t.Fatalf("initialize metrics database: %v", err)
	}
	// 指标库表不可用 → 清理在就绪判据处返回 err（真实失败面）。security_events
	// 与 metrics_state 同时破坏，避免“仅事件表缺失 + 回填未就绪→按跳过成功”的
	// 合法降级掩盖失败语义。
	if _, err := db.MetricsDB.Exec(`ALTER TABLE security_events RENAME TO security_events_v87`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MetricsDB.Exec(`ALTER TABLE metrics_state RENAME TO metrics_state_v87`); err != nil {
		t.Fatal(err)
	}
	_ = te.Trigger("maintenance-retention", "manual", "")
	log := readTaskLog(t, "maintenance-retention")
	if !strings.Contains(log, "安全事件保留清理失败") {
		t.Fatalf("失败轮缺安全事件失败摘要行: %q", log)
	}
	if strings.Contains(log, "安全事件保留清理完成") {
		t.Fatalf("失败步不得写“安全事件保留清理完成”（与 task_runs failed 语义冲突）: %q", log)
	}
}

// 孤儿规则指标清理同族。
func TestTaskLogf_MetricsOrphanCleanupFailureSaysFailed(t *testing.T) {
	newTaskLogDir(t)
	te := newWireTestEngine(t)
	if err := db.InitializeMetricsDB(t.TempDir()); err != nil {
		t.Fatalf("initialize metrics database: %v", err)
	}
	// 主库存活规则清单不可读 → PurgeOrphanMetricsHistory 返回 err
	if _, err := db.DB.Exec(`ALTER TABLE lb_rules RENAME TO lb_rules_v87`); err != nil {
		t.Fatal(err)
	}
	_ = te.Trigger("maintenance-retention", "manual", "")
	log := readTaskLog(t, "maintenance-retention")
	if !strings.Contains(log, "孤儿规则指标清理失败") {
		t.Fatalf("失败轮缺孤儿清理失败摘要行: %q", log)
	}
	if strings.Contains(log, "孤儿规则指标清理完成") {
		t.Fatalf("失败步不得写“孤儿规则指标清理完成”（与 task_runs failed 语义冲突）: %q", log)
	}
}
