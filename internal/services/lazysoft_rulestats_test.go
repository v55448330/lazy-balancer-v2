package services

// 规则命中统计：把商业规则的拦截命中按规则号按天汇总（不含 IP、域名、URI），
// 经云端代理心跳带给云端做规则评审；面板「误报」只累计到规则号。非商业规则
// （CRS、自定义规则）不计。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

var commercialCatalogForStats = []entitlement.RulePackInfo{{
	PackID: "pack-a",
	Rules:  []entitlement.RuleMeta{{RuleID: "98011", Status: "canary"}, {RuleID: "98012"}},
}}

func insertSecurityEventAt(t *testing.T, ruleID, action, eventTime string) {
	t.Helper()
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (client_ip, event_type, action, rule_triggered, uri, method, event_time) VALUES (?,?,?,?,?,?,?)`,
		"203.0.113.7", "waf", action, ruleID, "/x", "GET", eventTime); err != nil {
		t.Fatalf("insert security event: %v", err)
	}
}

func TestAggregateRuleHits_countsBlockedCommercialRulesPerDay(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: commercialCatalogForStats})
	const day = "2026-12-14"
	for i := range 3 {
		insertSecurityEventAt(t, "98011", "blocked", day+" 0"+string(rune('1'+i))+":00:00")
	}
	insertSecurityEventAt(t, "98012", "blocked", day+" 05:00:00")
	insertSecurityEventAt(t, "913100", "blocked", day+" 05:00:00") // CRS：不计
	insertSecurityEventAt(t, "98011", "allowed", day+" 06:00:00")  // 未拦截：不计
	insertSecurityEventAt(t, "98011", "blocked", "2026-12-13 23:59:59")
	insertSecurityEventAt(t, "98011", "blocked", "2026-12-15 00:00:00")

	// When: 汇总 2026-12-14
	rows, err := aggregateRuleHits(context.Background(), day)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	got := map[string]int64{}
	for _, row := range rows {
		got[row.RuleID] = row.Hits
	}
	if got["98011"] != 3 || got["98012"] != 1 || len(rows) != 2 {
		t.Fatalf("应只计当天被拦截的商业规则命中: %+v", rows)
	}
	for _, row := range rows {
		if row.Day != day {
			t.Fatalf("统计行应带日期: %+v", row)
		}
	}
}

func TestAggregateRuleHits_withoutCatalogCountsNothing(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	insertSecurityEventAt(t, "98011", "blocked", "2026-12-14 01:00:00")

	// When: 没有安装任何商业规则包
	rows, err := aggregateRuleHits(context.Background(), "2026-12-14")
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("没有商业规则目录时不应统计: %+v", rows)
	}
}

func TestRecordRuleFalsePositive_countsPerRuleAndDay(t *testing.T) {
	setupIsolatedDBWithMetrics(t)

	// When: 同一规则两次误报
	if err := RecordRuleFalsePositive("98011"); err != nil {
		t.Fatal(err)
	}
	if err := RecordRuleFalsePositive("98011"); err != nil {
		t.Fatal(err)
	}
	if err := RecordRuleFalsePositive(""); err == nil {
		t.Fatal("空规则号不得记录")
	}

	today := time.Now().UTC().Format("2006-01-02")
	var falsePositives int
	if err := db.MetricsDB.QueryRow(`SELECT false_positives FROM lazysoft_rule_hit_stats WHERE day=? AND rule_id='98011'`, today).Scan(&falsePositives); err != nil {
		t.Fatalf("读取误报计数: %v", err)
	}
	if falsePositives != 2 {
		t.Fatalf("误报应累计 2 次，实际 %d", falsePositives)
	}
}

func TestCloudHeartbeatMetrics_carriesRuleHitsCrowdStateAndSlaves(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: commercialCatalogForStats})
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	if _, err := db.MetricsDB.Exec(`INSERT INTO lazysoft_rule_hit_stats (day, rule_id, hits, false_positives) VALUES (?,?,?,?)`, today, "98011", 7, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO nodes (name, mode, ip_address, port, is_approved, health_json) VALUES ('slave-a','slave','10.0.0.2',8000,1,'{"version":"2.4.6"}')`); err != nil {
		t.Fatal(err)
	}

	metrics := CloudHeartbeatMetrics()
	if len(metrics.RuleHits) != 1 || metrics.RuleHits[0].RuleID != "98011" || metrics.RuleHits[0].Hits != 7 || metrics.RuleHits[0].FalsePositives != 1 || metrics.RuleHits[0].Day != today || metrics.RuleHits[0].Action != "log" {
		t.Fatalf("心跳应携带规则命中统计（试点规则动作为仅记录）: %+v", metrics.RuleHits)
	}
	if !metrics.CrowdOptIn || metrics.ConsentVersion != CrowdConsentTextVersion {
		t.Fatalf("心跳应携带众包参与状态与授权文本版本: %+v", metrics)
	}
	if len(metrics.SlaveNodes) != 1 || metrics.SlaveNodes[0].Name != "slave-a" || metrics.SlaveNodes[0].Version != "2.4.6" {
		t.Fatalf("心跳应携带已审批从节点清单: %+v", metrics.SlaveNodes)
	}
	raw, _ := json.Marshal(metrics)
	var wire map[string]json.RawMessage
	_ = json.Unmarshal(raw, &wire)
	for _, key := range []string{"slave_nodes", "crowd_opt_in", "consent_version", "rule_hits"} {
		if wire[key] == nil {
			t.Fatalf("心跳 JSON 缺少 %s", key)
		}
	}
}

func TestRuleStatsReportTask_aggregatesYesterdayAndLogsCount(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: commercialCatalogForStats})
	yesterday := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02")
	insertSecurityEventAt(t, "98011", "blocked", yesterday+" 01:00:00")
	insertSecurityEventAt(t, "98011", "blocked", yesterday+" 02:00:00")

	if err := runRuleStatsReportTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	var hits int64
	if err := db.MetricsDB.QueryRow(`SELECT hits FROM lazysoft_rule_hit_stats WHERE day=? AND rule_id='98011'`, yesterday).Scan(&hits); err != nil {
		t.Fatalf("昨日统计未落库: %v", err)
	}
	if hits != 2 {
		t.Fatalf("昨日命中应为 2，实际 %d", hits)
	}
	if !strings.Contains(readTaskLog(t, RuleStatsReportTaskID), "1 条规则，共 2 次拦截") {
		t.Fatal("任务日志应写明汇总的规则条数与拦截次数")
	}
}

func TestRuleStatsReportTask_skipsWithoutCommercialWaf(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	err := runRuleStatsReportTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"})
	if err == nil {
		t.Fatal("社区版应跳过")
	}
}
