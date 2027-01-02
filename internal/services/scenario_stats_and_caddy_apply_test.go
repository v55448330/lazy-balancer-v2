package services

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// 场景站点流量视图只统计站点表内 caddy_id 对应规则：非站点规则不得进入 estimates，
// 也不得因非站点规则的原始快照参与 P95 计算而改变站点估算结果。
func TestLoadScenarioCurrentStateFiltersTrafficEstimatesToSiteRuleIDs(t *testing.T) {
	scenarioTestEnv(t)
	origMetrics := db.MetricsDB
	t.Cleanup(func() { db.MetricsDB = origMetrics })

	m, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := m.Exec(`CREATE TABLE metrics_daily_agg (
		rule_id TEXT NOT NULL, local_date TEXT NOT NULL,
		requests_delta INTEGER DEFAULT 0, blocked_delta INTEGER DEFAULT 0, logged_delta INTEGER DEFAULT 0,
		PRIMARY KEY(rule_id, local_date));
		CREATE TABLE metrics_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, timestamp DATETIME NOT NULL,
		requests_total INTEGER DEFAULT 0, requests_2xx INTEGER DEFAULT 0, requests_3xx INTEGER DEFAULT 0,
		requests_4xx INTEGER DEFAULT 0, requests_5xx INTEGER DEFAULT 0, requests_blocked INTEGER DEFAULT 0,
		requests_logged INTEGER DEFAULT 0, bytes_in BIGINT DEFAULT 0, bytes_out BIGINT DEFAULT 0,
		latency_p50 INTEGER DEFAULT 0, latency_p95 INTEGER DEFAULT 0, latency_p99 INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	db.MetricsDB = m

	seedScenarioSite(t, 1, "site_a", "http", "a.test")
	seedScenarioSite(t, 2, "site_b", "http", "b.test")

	now := time.Now()
	day1 := now.AddDate(0, 0, -1).Format("2006-01-02")
	if _, err := m.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES
		('site_a', ?, 3600, 0), ('site_b', ?, 7200, 0), ('noise_rule_1', ?, 999999, 0), ('noise_rule_2', ?, 888888, 0)`,
		day1, day1, day1, day1); err != nil {
		t.Fatal(err)
	}
	for i := range 120 {
		ts := now.Add(-time.Duration(120-i) * time.Minute).UTC().Format("2006-01-02 15:04:05")
		if _, err := m.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total, requests_blocked) VALUES
			('noise_rule_1', ?, ?, 0), ('noise_rule_2', ?, ?, 0)`, ts, 100000+i*1000, ts, 100000+i*500); err != nil {
			t.Fatal(err)
		}
	}

	state, err := loadScenarioCurrentState()
	if err != nil {
		t.Fatalf("loadScenarioCurrentState: %v", err)
	}
	if !state.statsAvailable {
		t.Fatal("statsAvailable 应为 true")
	}
	if _, ok := state.estimates["noise_rule_1"]; ok {
		t.Errorf("非站点规则 noise_rule_1 混入场景站点 estimates（键数=%d）", len(state.estimates))
	}
	for k := range state.estimates {
		if k != "site_a" && k != "site_b" {
			t.Errorf("estimates 含非站点表 caddy_id 键 %q", k)
		}
	}
	estA := state.siteEstimate("site_a")
	if !estA.Available || estA.Requests7D != 3600 {
		t.Errorf("site_a 估算丢失或数值不符: %+v", estA)
	}
}
