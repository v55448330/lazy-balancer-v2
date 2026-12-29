package services

// 规则命中统计：把商业规则的拦截命中按规则号按天汇总（不含 IP、域名、URI），
// 经云端代理心跳带给云端做规则评审；面板「误报」只累计到规则号。非商业规则
// （CRS、自定义规则）不计。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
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

// canary/仅记录规则的真实动作形态是 logged（专业版引擎试点规则不中断请求）：
// 统计按规则动作取数——canary 只认 logged、deny 只认 blocked，夹具不得替引擎
// 伪造动作（否则测错对象，试点规则命中永远进不了统计）。
func TestAggregateRuleHits_countsHitsByRuleAction(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: commercialCatalogForStats})
	const day = "2026-12-14"
	for i := range 3 {
		insertSecurityEventAt(t, "98011", "logged", day+" 0"+string(rune('1'+i))+":00:00") // canary：仅记录
	}
	insertSecurityEventAt(t, "98012", "blocked", day+" 05:00:00")  // deny：拦截
	insertSecurityEventAt(t, "913100", "blocked", day+" 05:00:00") // CRS：不计
	insertSecurityEventAt(t, "98011", "allowed", day+" 06:00:00")  // 未命中：不计
	insertSecurityEventAt(t, "98011", "blocked", day+" 07:00:00")  // canary 不产生拦截：不计
	insertSecurityEventAt(t, "98012", "logged", day+" 08:00:00")   // deny 规则的观察事件：不计
	insertSecurityEventAt(t, "98011", "logged", "2026-12-13 23:59:59")
	insertSecurityEventAt(t, "98011", "logged", "2026-12-15 00:00:00")

	// When: 汇总 2026-12-14
	rows, err := aggregateRuleHits(context.Background(), day)
	if err != nil {
		t.Fatalf("aggregate: %v", err)
	}
	got := map[string]int64{}
	action := map[string]string{}
	for _, row := range rows {
		got[row.RuleID] = row.Hits
		action[row.RuleID] = row.Action
	}
	if got["98011"] != 3 || got["98012"] != 1 || len(rows) != 2 {
		t.Fatalf("应按规则动作计入当天命中（canary=logged、deny=blocked）: %+v", rows)
	}
	if action["98011"] != "log" || action["98012"] != "deny" {
		t.Fatalf("统计行动作应与规则动作一致: %+v", rows)
	}
	for _, row := range rows {
		if row.Day != day {
			t.Fatalf("统计行应带日期: %+v", row)
		}
	}
}

// Given 三天合计 6000 行（每天 2000 条「日期×规则号」）。When 心跳取最近三天。
// Then 最新一天必须完整上报（不得按日期升序硬截断把最新一天整日挤出行外）。
func TestRecentRuleHits_keepsNewestDayWhenThreeDaysExceedQuota(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	const dayCount, rulesPerDay = 3, 2000
	catalog := []entitlement.RulePackInfo{{PackID: "pack-big"}}
	for i := range rulesPerDay {
		catalog[0].Rules = append(catalog[0].Rules, entitlement.RuleMeta{RuleID: "990" + fmt.Sprintf("%04d", i)})
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: catalog})
	today := time.Now().UTC()
	for d := range dayCount {
		day := today.AddDate(0, 0, -d).Format("2006-01-02")
		for i := range rulesPerDay {
			if _, err := db.MetricsDB.Exec(`INSERT OR IGNORE INTO lazysoft_rule_hit_stats (day, rule_id, hits, false_positives) VALUES (?,?,1,0)`,
				day, "990"+fmt.Sprintf("%04d", i)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// When
	rows := recentRuleHits(dayCount)

	// Then：配额恒 4000 行，且最新一天的行必须在场（升序截断会让它整日落出；
	// 最新优先把截断缺口移到最旧一天——云端评审的正是最新试点效果）。
	if len(rows) != 4000 {
		t.Fatalf("心跳配额应恒为 4000 行，实际 %d", len(rows))
	}
	newestDay := today.Format("2006-01-02")
	oldestDay := today.AddDate(0, 0, -(dayCount - 1)).Format("2006-01-02")
	seenNewest, seenOldest := 0, 0
	for _, row := range rows {
		switch row.Day {
		case newestDay:
			seenNewest++
		case oldestDay:
			seenOldest++
		}
	}
	if seenNewest != rulesPerDay {
		t.Fatalf("最新一天 %s 应完整上报 %d 行，实际 %d（升序截断把最新一天挤出了）", newestDay, rulesPerDay, seenNewest)
	}
	if seenOldest != 0 {
		t.Fatalf("最新优先语义下最旧一天 %s 应整日落出配额，实际 %d 行", oldestDay, seenOldest)
	}
	// 线格式稳定：按日期升序、日内按规则号升序。
	for i := 1; i < len(rows); i++ {
		if rows[i-1].Day > rows[i].Day || (rows[i-1].Day == rows[i].Day && rows[i-1].RuleID > rows[i].RuleID) {
			t.Fatalf("心跳载荷应保持（day, rule_id）升序: %v … %v", rows[i-1], rows[i])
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
	resetCloudRuleHitsThrottleForTest()
	t.Cleanup(resetCloudRuleHitsThrottleForTest)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", catalog: commercialCatalogForStats})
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

// —— 每日规则命中汇总子步骤（原 rule-stats-report 任务，2026-12-23 约定任务聚合）——
// 以下用例取代原 TestRuleStatsReportTask_*（任务体已并入 cloud-agent 循环：
// 汇总落库/授权门/单飞与墙钟门控/失败留痕全覆盖）。
// 工作体挂 cloud-agent 常驻循环：墙钟 24h 门控（daemon 启动后首轮即做）+ 独立超时 +
// 单飞；失败只向 tasks/cloud-agent.log 留 WARN，永不致命（上报本身已随心跳）。

// resetCloudAgentRuleStatsStepForTest 复位子步骤状态（跨用例隔离；进程级标记
// 不复位会串用例）。
func resetCloudAgentRuleStatsStepForTest() {
	cloudAgentRuleStatsLastTick.Store(0)
	cloudAgentRuleStatsRunning.Store(false)
}

// resetRuleStatsStepFixture 复位子步骤进程级状态，并保存节拍/超时/工作体注入
// （用例结束恢复——进程级标记不复位会串用例）。
func resetRuleStatsStepFixture(t *testing.T) {
	t.Helper()
	resetCloudAgentRuleStatsStepForTest()
	oldInterval, oldTimeout, oldAggregate := cloudAgentRuleStatsInterval, cloudAgentRuleStatsTimeout, cloudAgentRuleStatsAggregate
	t.Cleanup(func() {
		resetCloudAgentRuleStatsStepForTest()
		cloudAgentRuleStatsInterval, cloudAgentRuleStatsTimeout, cloudAgentRuleStatsAggregate = oldInterval, oldTimeout, oldAggregate
	})
}

// Given 专业版（含 commercial_waf）与昨日 blocked/logged 两类事件。When 首次调用
// cloud-agent 循环的汇总子步骤。Then 异步完成汇总落库，按动作分列的结论行写进
// tasks/cloud-agent.log（原任务日志随任务退役，业务结论行的归属是宿主任务）。
func TestCloudAgentRuleStatsStep_aggregatesYesterdayIntoCloudAgentLog(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: commercialCatalogForStats})
	resetRuleStatsStepFixture(t)
	yesterday := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02")
	insertSecurityEventAt(t, "98011", "logged", yesterday+" 01:00:00")
	insertSecurityEventAt(t, "98011", "logged", yesterday+" 02:00:00")
	insertSecurityEventAt(t, "98012", "blocked", yesterday+" 03:00:00")

	cloudAgentRuleStatsStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return !cloudAgentRuleStatsRunning.Load() })

	var hits int64
	if err := db.MetricsDB.QueryRow(`SELECT hits FROM lazysoft_rule_hit_stats WHERE day=? AND rule_id='98011'`, yesterday).Scan(&hits); err != nil {
		t.Fatalf("昨日统计未落库: %v", err)
	}
	if hits != 2 {
		t.Fatalf("昨日命中应为 2，实际 %d", hits)
	}
	// 试点（仅记录）规则的命中不得被表述成拦截：宿主任务日志按动作分列。
	logText := readTaskLog(t, CloudAgentTaskID)
	if !strings.Contains(logText, "2 条规则，共 3 次命中（拦截 1 / 仅记录 2）") {
		t.Fatalf("cloud-agent 任务日志应写明汇总条数并按动作分列命中: %s", logText)
	}
}

// Given 社区版（未激活）。When 调用子步骤。Then 汇总工作体零调用（原任务
// ErrTaskSkipped 语义收窄为子步骤静默门）。
func TestCloudAgentRuleStatsStep_skipsWithoutCommercialWaf(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	resetRuleStatsStepFixture(t)
	var calls atomic.Int32
	cloudAgentRuleStatsAggregate = func(context.Context) error { calls.Add(1); return nil }

	cloudAgentRuleStatsStep(context.Background())
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("社区版不应执行汇总工作体（调用 %d 次）", calls.Load())
	}
}

// Given 首轮在途 / 墙钟间隔未到期 / ctx 已取消三种门控形态。When 再次调用。
// Then 在途单飞不叠加、间隔内不重复、取消后不再开新轮。
func TestCloudAgentRuleStatsStep_intervalSingleFlightAndCancelGates(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	resetRuleStatsStepFixture(t)
	cloudAgentRuleStatsInterval = time.Hour
	release := make(chan struct{})
	var calls atomic.Int32
	cloudAgentRuleStatsAggregate = func(context.Context) error {
		calls.Add(1)
		<-release
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cloudAgentRuleStatsStep(ctx) // bootstrap：启动后首轮即做
	waitForCond(t, time.Second, func() bool { return calls.Load() == 1 })
	cloudAgentRuleStatsStep(ctx) // 在途：单飞不叠加
	cloudAgentRuleStatsStep(ctx)
	if got := calls.Load(); got != 1 {
		t.Fatalf("在途汇总未结束时叠加了 %d 轮, want 1（单飞）", got)
	}
	close(release)
	waitForCond(t, time.Second, func() bool { return !cloudAgentRuleStatsRunning.Load() })
	cloudAgentRuleStatsStep(ctx) // 墙钟间隔未到期：不重复
	time.Sleep(30 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("墙钟间隔内重复汇总：%d 轮, want 1", got)
	}
	cancel()
	cloudAgentRuleStatsStep(ctx) // ctx 取消：不再开新轮
	time.Sleep(30 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("连接循环停止后仍开新轮：%d 轮", got)
	}
}

// Given 汇总工作体失败（指标库不可用形态）。When 子步骤收尾。
// Then tasks/cloud-agent.log 留 WARN（含原因），错误不外抛（宿主连接循环零感知）。
func TestCloudAgentRuleStatsStep_failureWarnsCloudAgentLog(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	resetRuleStatsStepFixture(t)
	cloudAgentRuleStatsAggregate = func(context.Context) error { return errors.New("指标库未初始化") }

	cloudAgentRuleStatsStep(context.Background())
	waitForCond(t, 2*time.Second, func() bool { return !cloudAgentRuleStatsRunning.Load() })
	logText := readTaskLog(t, CloudAgentTaskID)
	if !strings.Contains(logText, "规则命中汇总未完成") || !strings.Contains(logText, "指标库未初始化") {
		t.Fatalf("cloud-agent 任务日志缺失败留痕: %s", logText)
	}
}

// Given 汇总超过独立超时（压缩阈值 30ms）。When watchdog 到点。
// Then cloud-agent 任务日志留一条超时说明；单飞标记待工作体自行落定后清除
// （清除会让卡住的汇总与下一拍叠加并发写统计表）。
func TestCloudAgentRuleStatsStep_timeoutLeavesWatchdogTrail(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	resetRuleStatsStepFixture(t)
	cloudAgentRuleStatsTimeout = 30 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cloudAgentRuleStatsAggregate = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

	cloudAgentRuleStatsStep(ctx)
	waitForCond(t, 2*time.Second, func() bool {
		return strings.Contains(readTaskLogIfPresent(t, CloudAgentTaskID), "未结束")
	})
	cancel()
	waitForCond(t, 2*time.Second, func() bool { return !cloudAgentRuleStatsRunning.Load() })
}
