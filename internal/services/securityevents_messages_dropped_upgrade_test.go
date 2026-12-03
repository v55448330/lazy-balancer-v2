package services

// 改判分支（同请求更强的引擎结论原地 UPDATE 既有行）与插入分支共享同一
// 披露契约：行内 rule_msg 截断标记、写侧 messages_dropped、进程级健康位
// 三处同源披露。改判事务自带 messages_dropped 时必须随首次改判累加一次；
// 去重记忆丢失后的重放（affected==0 重登记）不得二次累加；提交失败回滚
// 不得发布批内累加。

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// dedupeFixtureWithDropped 在 securityEventsDedupeFixture 之上追加顶层
// messages_dropped 字段（写侧单行截断披露，摄取侧按行读取）。
func dedupeFixtureWithDropped(txID, timingID, uri, action string, ruleID, dropped int) string {
	return strings.TrimSuffix(securityEventsDedupeFixture(txID, timingID, uri, action, ruleID), "}") +
		fmt.Sprintf(`,"messages_dropped":%d}`, dropped)
}

// readSecurityEventsUpgradeRow 读第一行事件的 transaction_id/action/rule_msg。
func readSecurityEventsUpgradeRow(t *testing.T) (transactionID, action, ruleMsg string) {
	t.Helper()
	if err := db.MetricsDB.QueryRow(
		`SELECT COALESCE(transaction_id,''), action, COALESCE(rule_msg,'') FROM security_events ORDER BY id LIMIT 1`,
	).Scan(&transactionID, &action, &ruleMsg); err != nil {
		t.Fatalf("read upgraded row: %v", err)
	}
	return transactionID, action, ruleMsg
}

// countSecurityEventsRows 返回事件表行数（重放不得新增行）。
func countSecurityEventsRows(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events`).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

// 目标：同一请求先 logged 后 blocked（第二事务披露 messages_dropped=4），
// 改判必须把该值累加进进程级计数并体现在健康快照与事件行标记上。
func TestSecurityEventsMessagesDropped_upgradeBranchCountsDropped(t *testing.T) {
	logPath, offsetPath := seedSecurityEventsDedupeDB(t)
	SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{})
	t.Cleanup(func() { SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{}) })

	// Given：同一请求（共享计时头）的两个引擎事务——先 logged（dropped=0，
	// 插入分支），后 blocked 且 messages_dropped=4（改判分支）。
	writeSecurityEventsDedupeLog(t, logPath,
		dedupeFixtureWithDropped("tx-drop-a", "cc11drop00000001", "/orders", "logged", 942100, 0),
		dedupeFixtureWithDropped("tx-drop-b", "cc11drop00000001", "/orders", "blocked", 949110, 4),
	)

	// When：一轮摄取完成提交。
	runSecurityEventsDedupeTick(t, securityEventsNewTailer(logPath, offsetPath))

	// Then：改判事务的丢弃量进入进程级计数与健康快照，行内标记同源披露。
	if got := securityEventsMessagesDropped.Load(); got != 4 {
		t.Fatalf("upgrade branch messages_dropped=%d, want 4 (改判分支漏累加)", got)
	}
	status := SecurityEventsIngestionHealthSnapshot()
	if status.MessagesDropped != 4 {
		t.Fatalf("health snapshot MessagesDropped=%d, want 4", status.MessagesDropped)
	}
	if !status.DataLoss {
		t.Fatal("health snapshot DataLoss=false, want true (messages_dropped>0 必须置位)")
	}
	transactionID, action, ruleMsg := readSecurityEventsUpgradeRow(t)
	if transactionID != "tx-drop-a" || action != "blocked" {
		t.Fatalf("row=(%s,%s), want (tx-drop-a,blocked)（改判原地 UPDATE 首行）", transactionID, action)
	}
	if !strings.Contains(ruleMsg, "另有 4 条") {
		t.Fatalf("rule_msg=%q, want 含「另有 4 条」截断标记", ruleMsg)
	}
	if n := countSecurityEventsRows(t); n != 1 {
		t.Fatalf("rows=%d, want 1（归并不产生第二行）", n)
	}
}

// 去重记忆丢失（进程重启/表清空）后整份日志重放：affected==0 的重放行会以
// 自身 rank 重新登记归并状态，改判分支会再次进入——UPDATE 幂等，但丢弃量
// 累加必须只在行结论真实提升时发生，重放不得翻倍。
func TestSecurityEventsMessagesDropped_upgradeReplayDoesNotDoubleCount(t *testing.T) {
	logPath, offsetPath := seedSecurityEventsDedupeDB(t)
	SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{})
	t.Cleanup(func() { SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{}) })

	// Given：首轮摄取已把改判丢弃量累计为 4。
	writeSecurityEventsDedupeLog(t, logPath,
		dedupeFixtureWithDropped("tx-replay-a", "cc22drop00000002", "/orders", "logged", 942100, 0),
		dedupeFixtureWithDropped("tx-replay-b", "cc22drop00000002", "/orders", "blocked", 949110, 4),
	)
	runSecurityEventsDedupeTick(t, securityEventsNewTailer(logPath, offsetPath))
	if got := securityEventsMessagesDropped.Load(); got != 4 {
		t.Fatalf("first pass messages_dropped=%d, want 4（重放前置条件）", got)
	}

	// When：offset 丢失 + 去重记忆清空（模拟重启后整份重放）——忽略行按自身
	// rank 重新登记归并状态，第二条事务重入改判分支并被 rank 门跳过（行结论已同级）。
	isolateSecurityEventsSharedDedupe(t)
	if err := os.Remove(offsetPath); err != nil {
		t.Fatal(err)
	}
	runSecurityEventsDedupeTick(t, securityEventsNewTailer(logPath, offsetPath))

	// Then：行结论已是 blocked（rank 相同），重放不产生第二次累加，也不新增行。
	if got := securityEventsMessagesDropped.Load(); got != 4 {
		t.Fatalf("replayed messages_dropped=%d, want 4（重放不得翻倍）", got)
	}
	if n := countSecurityEventsRows(t); n != 1 {
		t.Fatalf("rows after replay=%d, want 1", n)
	}
	if _, action, _ := readSecurityEventsUpgradeRow(t); action != "blocked" {
		t.Fatalf("action after replay=%q, want blocked（重放不得降级）", action)
	}
}

// 同结论/更弱结论的重复事务即使自带 messages_dropped 也必须整体丢弃：
// 只有 rank 严格更高的改判才允许累加。
func TestSecurityEventsMessagesDropped_weakerDuplicateNotCounted(t *testing.T) {
	logPath, offsetPath := seedSecurityEventsDedupeDB(t)
	SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{})
	t.Cleanup(func() { SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{}) })

	// Given：先 blocked（dropped=0，插入）后同结论 blocked（dropped=4，重复）。
	writeSecurityEventsDedupeLog(t, logPath,
		dedupeFixtureWithDropped("tx-dup-a", "cc33drop00000003", "/orders", "blocked", 949110, 0),
		dedupeFixtureWithDropped("tx-dup-b", "cc33drop00000003", "/orders", "blocked", 949110, 4),
	)

	// When：一轮摄取。
	runSecurityEventsDedupeTick(t, securityEventsNewTailer(logPath, offsetPath))

	// Then：重复事务整体丢弃，丢弃量不得计数；行内也只保留首行无标记的 rule_msg。
	if got := securityEventsMessagesDropped.Load(); got != 0 {
		t.Fatalf("duplicate messages_dropped=%d, want 0（同结论重复不计数）", got)
	}
	transactionID, action, ruleMsg := readSecurityEventsUpgradeRow(t)
	if transactionID != "tx-dup-a" || action != "blocked" {
		t.Fatalf("row=(%s,%s), want (tx-dup-a,blocked)", transactionID, action)
	}
	if strings.Contains(ruleMsg, "另有") {
		t.Fatalf("rule_msg=%q, want 无截断标记（重复事务不得改写首行）", ruleMsg)
	}
	if n := countSecurityEventsRows(t); n != 1 {
		t.Fatalf("rows=%d, want 1", n)
	}
}

// 提交失败回滚：批内累加不得发布（健康位不得提前置位）；偏移未推进，
// 恢复轮对同一对事务重放时按「首次改判」恰好累加一次。
func TestSecurityEventsMessagesDropped_upgradeCommitFailureNotPublished(t *testing.T) {
	// Given：隔离库（与恢复用例同构：需要 dataDir 才能把驱动替身套在同一
	// metrics 文件上），规则/策略/绑定与去重夹具同库。
	isolateSecurityEventsSharedDedupe(t)
	dataDir := t.TempDir()
	if err := initSecurityEventsTestDB(t, dataDir); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeMetricsDB(dataDir); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_rule1','test rule','http','go029.com',443,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id,name,enabled,mode,custom_rules,crs_rule_groups) VALUES (7,'policy-seven',1,'blocking','[]','[]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_rule1',7)`); err != nil {
		t.Fatal(err)
	}
	SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{})
	t.Cleanup(func() { SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{}) })

	// Given：metrics 库换成提交必败的驱动替身（真实失败机制，非标志位短路）。
	driverStub := registerCommitFailDriver(t)
	driverStub.fail.Store(false)
	wrapped, err := sql.Open(commitFailDriverName, filepath.Join(dataDir, db.MetricsDBFilename)+"?_pragma=busy_timeout(30000)")
	if err != nil {
		t.Fatal(err)
	}
	wrapped.SetMaxOpenConns(1)
	oldMetrics := db.MetricsDB
	db.MetricsDB = wrapped
	t.Cleanup(func() {
		_ = wrapped.Close()
		db.MetricsDB = oldMetrics
	})
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	offsetPath := filepath.Join(dir, "security_events.offset")
	useSecurityEventsPollFiles(t, logPath, offsetPath)

	// Given：同一对 logged→blocked 改判事务。
	writeSecurityEventsDedupeLog(t, logPath,
		dedupeFixtureWithDropped("tx-fail-a", "cc44drop00000004", "/orders", "logged", 942100, 0),
		dedupeFixtureWithDropped("tx-fail-b", "cc44drop00000004", "/orders", "blocked", 949110, 4),
	)

	// When：提交失败（驱动层错误，事务回滚，偏移不推进）。
	driverStub.fail.Store(true)
	if got, _ := securityEventsPollOnce(context.Background()); got != 0 {
		t.Fatalf("提交失败轮摄取=%d, want 0（未提交的行不得计入）", got)
	}

	// Then：批内累加未发布——进程计数与健康快照均为 0。
	if got := securityEventsMessagesDropped.Load(); got != 0 {
		t.Fatalf("failed commit messages_dropped=%d, want 0（回滚批不得发布累计）", got)
	}
	if status := SecurityEventsIngestionHealthSnapshot(); status.MessagesDropped != 0 {
		t.Fatalf("failed commit health MessagesDropped=%d, want 0", status.MessagesDropped)
	}

	// When：恢复后重放同一对事务（行不在库：首轮已回滚）。
	driverStub.fail.Store(false)
	if got, _ := securityEventsPollOnce(context.Background()); got != 1 {
		t.Fatalf("恢复轮摄取=%d, want 1（归并对只计 1 条）", got)
	}

	// Then：改判丢弃量恰好累加一次，行结论 blocked。
	if got := securityEventsMessagesDropped.Load(); got != 4 {
		t.Fatalf("recovered messages_dropped=%d, want 4（恢复轮恰好累加一次）", got)
	}
	if n := countSecurityEventsRows(t); n != 1 {
		t.Fatalf("rows=%d, want 1", n)
	}
	if _, action, ruleMsg := readSecurityEventsUpgradeRow(t); action != "blocked" || !strings.Contains(ruleMsg, "另有 4 条") {
		t.Fatalf("recovered row action=%q rule_msg=%q, want blocked/含截断标记", action, ruleMsg)
	}
}
