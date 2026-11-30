package services

// 证书任务消息无键写点契约：任何覆盖 cert_jobs.message 的写点都不得残留
// 上一状态遗留的 message_key/message_params——消息列与消息键列必须同写同清，
// 否则前端按 message_key 渲染出与 message 矛盾的旧文案（排队中的行显示
// 「签发失败」/进度中的行显示「开始申请证书」）。

import (
	"database/sql"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// seedCertJobMessageRow 造一条带 message_key/message_params 的 cert_jobs 行
// （以及规则行守卫所需的 lb_rules 行），返回任务行 id。
func seedCertJobMessageRow(t *testing.T, database *sql.DB, ruleID, domain, status, message, key, params string) int64 {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source)
		VALUES (?, 'msgkey', 'http', ?, 8443, 1, 1, 'acme_dns')`, ruleID, domain); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	var paramsArg any
	if params != "" {
		paramsArg = params
	}
	res, err := database.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,message,message_key,message_params,renewal_attempts,last_error_code)
		VALUES (?,?,?,?,?,?,2,'issuance_failed')`, ruleID, domain, status, message, key, paramsArg)
	if err != nil {
		t.Fatalf("seed job: %v", err)
	}
	id, _ := res.LastInsertId()
	return id
}

// readCertJobMessageColumns 读任务行的 status/message/message_key/message_params。
func readCertJobMessageColumns(t *testing.T, id int64) (status, message string, key, params sql.NullString) {
	t.Helper()
	if err := db.DB.QueryRow("SELECT status, message, message_key, message_params FROM cert_jobs WHERE id=?", id).
		Scan(&status, &message, &key, &params); err != nil {
		t.Fatalf("read job: %v", err)
	}
	return
}

// assertCertJobMessageKeyCleared 是三条契约共用的收口断言：无键写点落库后
// message_key/message_params 必须为 NULL（与 message 同步清理）。
func assertCertJobMessageKeyCleared(t *testing.T, id int64) {
	t.Helper()
	_, _, key, params := readCertJobMessageColumns(t, id)
	if key.Valid {
		t.Fatalf("无键写点落库后 message_key 仍残留 %q（消息列与消息键列未同清）", key.String)
	}
	if params.Valid {
		t.Fatalf("无键写点落库后 message_params 仍残留 %q", params.String)
	}
}

// Given failed 行带键 cert.jobIssuanceFailed + 参数（CA 签发失败遗留）。
// When 手工重签触发 upsertQueuedCertJob（ON CONFLICT DO UPDATE 改写为排队行）。
// Then 行 message='重新排队签发' 且 message_key/message_params 均为 NULL。
func TestUpsertQueuedCertJob_clearsStaleMessageKeyFromFailedRow(t *testing.T) {
	_, database := newClusterTestService(t)
	ruleID := "lb_msgkey_requeue_failed"
	domain := "msgkey-requeue-failed.example.test"
	id := seedCertJobMessageRow(t, database, ruleID, domain, "failed",
		"CA 签发失败: old-ca-error", "cert.jobIssuanceFailed", `["old-ca-error"]`)

	gotID, changed, err := upsertQueuedCertJob(ruleID, []string{domain}, 0)
	if err != nil || !changed || int64(gotID) != id {
		t.Fatalf("upsert 未发生状态迁移: id=%d changed=%v err=%v", gotID, changed, err)
	}
	status, message, _, _ := readCertJobMessageColumns(t, id)
	if status != "queued" || message != "重新排队签发" {
		t.Fatalf("重排队写点未落库: status=%q message=%q", status, message)
	}
	assertCertJobMessageKeyCleared(t, id)
}

// Given issued 行带键 cert.jobIssued（签发成功遗留，params 本就为空）。
// When 手工重签触发 upsertQueuedCertJob。
// Then 同样清键：message_key IS NULL 且 message_params IS NULL。
func TestUpsertQueuedCertJob_clearsStaleMessageKeyFromIssuedRow(t *testing.T) {
	_, database := newClusterTestService(t)
	ruleID := "lb_msgkey_requeue_issued"
	domain := "msgkey-requeue-issued.example.test"
	id := seedCertJobMessageRow(t, database, ruleID, domain, "issued",
		"签发成功", "cert.jobIssued", "")
	if _, err := database.Exec("UPDATE cert_jobs SET renewal_attempts=0, last_error_code=NULL WHERE id=?", id); err != nil {
		t.Fatalf("reset: %v", err)
	}

	gotID, changed, err := upsertQueuedCertJob(ruleID, []string{domain}, 0)
	if err != nil || !changed || int64(gotID) != id {
		t.Fatalf("upsert 未发生状态迁移: id=%d changed=%v err=%v", gotID, changed, err)
	}
	status, message, _, _ := readCertJobMessageColumns(t, id)
	if status != "queued" || message != "重新排队签发" {
		t.Fatalf("重排队写点未落库: status=%q message=%q", status, message)
	}
	assertCertJobMessageKeyCleared(t, id)
}

// Given creating_account 行带键 cert.jobIssuanceStarted（签发启动写点遗留）。
// When 签发进度经 jobLogger.Log 写入下一阶段（只改 status/message，不带键）。
// Then 进度写点落库后 message_key/message_params 均为 NULL——进度写是
// 「无键写点」，不得让启动键一直挂到终态。
func TestJobLoggerLog_clearsStaleMessageKeyOnProgressWrite(t *testing.T) {
	_, database := newClusterTestService(t)
	ruleID := "lb_msgkey_progress"
	domain := "msgkey-progress.example.test"
	id := seedCertJobMessageRow(t, database, ruleID, domain, "creating_account",
		"开始申请证书", "cert.jobIssuanceStarted", "")
	if _, err := database.Exec("UPDATE cert_jobs SET message_params=NULL, renewal_attempts=0, last_error_code=NULL WHERE id=?", id); err != nil {
		t.Fatalf("reset: %v", err)
	}

	logger := &jobLogger{jobID: int(id), ruleID: ruleID, file: NewCertJobFileLogger(ruleID)}
	logger.Log("creating_order", "正在创建 ACME 订单（阶段原文）")

	status, message, _, _ := readCertJobMessageColumns(t, id)
	if status != "creating_order" || message != "正在创建 ACME 订单（阶段原文）" {
		t.Fatalf("进度写点未落库: status=%q message=%q", status, message)
	}
	assertCertJobMessageKeyCleared(t, id)
}
