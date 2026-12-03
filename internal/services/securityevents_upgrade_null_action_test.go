package services

// 改判路径的 rank 门先读行内现有结论：历史/带外行 action 可能为 NULL（列
// DEFAULT '' 但可空）。NULL 不得让整批摄取回滚停摆（同偏移每 tick 重试）——
// 按「无结论=最低 rank」处理，照常改判。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestUpgradeDedupedEvent_nullActionRowUpgradesInsteadOfFailing(t *testing.T) {
	dataDir := t.TempDir()
	if err := initSecurityEventsTestDB(t, dataDir); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeMetricsDB(dataDir); err != nil {
		t.Fatal(err)
	}
	// Given action 为 NULL 的事件行（带外/遗留形态）。
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events
		(event_time, rule_caddy_id, policy_id, client_ip, method, uri, event_type, rule_triggered, rule_msg, action, anomaly_score, rule_name, policy_name, transaction_id, duration_us, precheck_us, request_headers, request_body)
		VALUES ('2026-10-14 10:00:00','lb_rule1',7,'45.33.32.9','GET','/x','1','score rule','score msg',NULL,5,'rule name','policy-seven','tid-null',10,20,'','')`); err != nil {
		t.Fatal(err)
	}

	// When 更强结论到达。
	tx, err := db.MetricsDB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	rec := &securityEventRecord{Action: "blocked", AnomalyScore: 9, RuleTriggered: "blocked-rule", DurationUs: 30, PrecheckUs: 40}
	upgraded, err := securityEventsUpgradeDedupedEvent(tx, "tid-null", rec, securityEventsRuleRef{}, 0, "")
	if err != nil {
		tx.Rollback()
		t.Fatalf("NULL action 行改判不得失败: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Then 真实改判，行结论落为 blocked。
	if !upgraded {
		t.Fatal("NULL action 行被更强结论改判必须 upgraded=true")
	}
	var action string
	if err := db.MetricsDB.QueryRow(`SELECT action FROM security_events WHERE transaction_id='tid-null'`).Scan(&action); err != nil {
		t.Fatal(err)
	}
	if action != "blocked" {
		t.Fatalf("action=%q, want blocked", action)
	}
}
