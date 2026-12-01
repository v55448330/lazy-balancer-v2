package handlers

// 人机事件分钟聚合（security_event_human_rollup）钉测——今日人机挑战/失败计数
// 原先只直算原始表：行帽触顶后被裁掉的早期人机事件静默少计，而同页今日拦截/
// 检测有 rollup 兜底。本表与攻击 rollup 同机制（同分钟固化事务、同覆盖水位、
// 同迟到/裁剪纪律、同保留清理），但独立成表——攻击 rollup 的不变量是「只含攻击
// 事件」（:1219/:1548 两处跨 action 读点依赖它），人机事件不得混入。
//   - 固化写入：人机行落独立表，攻击主表/总览维度表零污染；
//   - 增量迟到行按差量 upsert（不重置）；
//   - 原始行被裁剪后：保留已固化的计数，只并入迟到差量（不得从剩余原始行重建）；
//   - 读侧：rollup 可用（覆盖水位 + 人机就绪标记）才读 rollup，否则原始表直算；
//   - 升级回填：就绪标记缺失触发重建意图，历史已固化分钟的人机行补齐，收敛后置位。

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func humanRollupCountFor(t *testing.T, minute, rule string) int {
	t.Helper()
	var total int
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(SUM(count),0) FROM security_event_human_rollup WHERE minute=? AND rule_triggered=?`, minute, rule).Scan(&total); err != nil {
		t.Fatalf("human rollup count: %v", err)
	}
	return total
}

func seedHumanEvent(t *testing.T, eventTime, clientIP, rule string) {
	t.Helper()
	seedThreatScreenEvent(t, eventTime, clientIP, rule, "人机验证", "challenged")
}

// 固化写入：人机行落独立表（两类规则各一行）；CC 触发的 challenged 事件不是
// 人机事件、不计入；攻击主表与总览维度表不出现任何 challenged 行（零污染）。
func TestThreatFixMinute_writesHumanRollupWithoutPollutingAttackRollup(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	m := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	minute := m.Format(threatRewindMinuteLayout)
	eventTime := m.Format("2006-01-02 15:04:05")
	seedHumanEvent(t, eventTime, "93.184.216.7", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.8", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.9", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.10", "human_failed")
	seedThreatScreenEvent(t, eventTime, "93.184.216.11", "cc_rate_reject", "CC 限流", "challenged")
	seedThreatScreenEvent(t, eventTime, "93.184.216.12", "942100", "SQL Injection", "blocked")

	fixThreatOverviewMinute(t, m, false)

	// Then 人机行落独立表
	if got := humanRollupCountFor(t, minute, "human_challenge"); got != 3 {
		t.Fatalf("human_challenge 计数=%d, want 3", got)
	}
	if got := humanRollupCountFor(t, minute, "human_failed"); got != 1 {
		t.Fatalf("human_failed 计数=%d, want 1", got)
	}
	// Then 攻击面零污染：主 rollup 与总览两表不得出现 challenged
	for _, table := range []string{"security_event_rollup", "security_event_ip_rollup", "security_event_rule_rollup"} {
		var n int
		if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE minute=? AND action='challenged'`, minute).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s 出现 %d 行 challenged——人机事件污染攻击 rollup", table, n)
		}
	}
	// 回归形状：攻击计数本身不受影响（blocked 1 行）
	if got := overviewIPCountFor(t, minute, "93.184.216.12", "blocked"); got != 1 {
		t.Fatalf("攻击 blocked 计数=%d, want 1", got)
	}
}

// 增量：分钟已固化后到达的迟到人机行按差量 upsert，已固化计数不重置。
func TestThreatFixMinute_incrementalLateHumanRowsUpsertDelta(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	m := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	minute := m.Format(threatRewindMinuteLayout)
	eventTime := m.Format("2006-01-02 15:04:05")
	seedHumanEvent(t, eventTime, "93.184.216.7", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.8", "human_challenge")
	fixThreatOverviewMinute(t, m, false)

	// When 迟到人机行（id 更大）到达后再次固化（增量）
	seedHumanEvent(t, eventTime, "93.184.216.9", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.10", "human_failed")
	fixThreatOverviewMinute(t, m, false)

	if got := humanRollupCountFor(t, minute, "human_challenge"); got != 3 {
		t.Fatalf("增量后 human_challenge=%d, want 3（2 已固化 + 1 迟到）", got)
	}
	if got := humanRollupCountFor(t, minute, "human_failed"); got != 1 {
		t.Fatalf("增量后 human_failed=%d, want 1", got)
	}
}

// 裁剪后迟到：分钟已固化、原始人机行已被行帽裁掉，之后该分钟又到达迟到行——
// 必须保留已固化计数只并入迟到差量（整分钟重算会把已裁掉的部分永久丢掉）。
func TestThreatFixMinute_prunedMinuteKeepsFixedHumanCountsAndMergesLateRows(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	m := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	minute := m.Format(threatRewindMinuteLayout)
	eventTime := m.Format("2006-01-02 15:04:05")
	seedHumanEvent(t, eventTime, "93.184.216.7", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.8", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.9", "human_failed")
	fixThreatOverviewMinute(t, m, false)

	// Given 原始行被裁剪（模拟行帽触顶），之后迟到一行
	if _, err := db.MetricsDB.Exec(`DELETE FROM security_events WHERE event_time >= ? AND event_time < ?`, eventTime, m.Add(time.Minute).Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}
	seedHumanEvent(t, eventTime, "93.184.216.10", "human_challenge")

	// When 全量重固（升级回填/口径变更路径）
	fixThreatOverviewMinute(t, m, true)

	// Then 保留已固化计数并并入迟到差量：3 条挑战（2 + 1），1 条失败
	if got := humanRollupCountFor(t, minute, "human_challenge"); got != 3 {
		t.Fatalf("裁剪后重固 human_challenge=%d, want 3（不得从剩余 1 行原始表重建）", got)
	}
	if got := humanRollupCountFor(t, minute, "human_failed"); got != 1 {
		t.Fatalf("裁剪后重固 human_failed=%d, want 1（已裁掉的固化计数必须保留）", got)
	}
}

// 读侧：fromRollup=true 读 rollup（原始表已裁剪仍给出完整计数）；false 直算原始表。
func TestSecurityOverviewTodayHumanCounts_readsRollupOnlyWhenFromRollup(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	now := time.Now().UTC().Truncate(time.Minute)
	todayStart := now.Add(-2 * time.Hour)
	eventTime := now.Format("2006-01-02 15:04:05")
	seedHumanEvent(t, eventTime, "93.184.216.7", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.8", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.9", "human_failed")
	minute := now.Format("2006-01-02 15:04")
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_human_rollup (minute, rule_triggered, count) VALUES (?, 'human_challenge', 5), (?, 'human_failed', 2)`, minute, minute); err != nil {
		t.Fatal(err)
	}

	challenged, failed, err := securityOverviewTodayHumanCounts(db.MetricsDB, todayStart, true)
	if err != nil || challenged != 5 || failed != 2 {
		t.Fatalf("rollup 读路径 challenged=%d failed=%d err=%v, want 5/2", challenged, failed, err)
	}
	challenged, failed, err = securityOverviewTodayHumanCounts(db.MetricsDB, todayStart, false)
	if err != nil || challenged != 2 || failed != 1 {
		t.Fatalf("原始表直算 challenged=%d failed=%d err=%v, want 2/1", challenged, failed, err)
	}
}

func fetchOverviewTodayHuman(t *testing.T) (challenged, failed int) {
	t.Helper()
	recorder := getRequest(t, newSecurityEventsRouter(t), "/security/overview")
	if recorder.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Data struct {
			TodayChallenged int `json:"today_challenged"`
			TodayHumanFail  int `json:"today_human_fail"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp.Data.TodayChallenged, resp.Data.TodayHumanFail
}

// 端到端读侧门控：原始表已裁剪、覆盖可用、人机就绪标记在场 → 今日人机计数来自
// rollup；就绪标记缺失（升级回填未完成）→ 回退原始表直算。
func TestGetSecurityOverview_todayHumanCountsUseRollupOnlyWhenHumanReady(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Minute)
	todayStart := time.Now().Add(-2 * time.Hour)
	eventTime := now.Format("2006-01-02 15:04:05")
	minute := now.Format("2006-01-02 15:04")

	// 库 A：覆盖可用 + 人机就绪标记 → rollup 读路径
	setupSecurityPolicyTestDB(t)
	seedHumanEvent(t, eventTime, "93.184.216.7", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.8", "human_failed")
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_human_rollup (minute, rule_triggered, count) VALUES (?, 'human_challenge', 7), (?, 'human_failed', 4)`, minute, minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MetricsDB.Exec(`DELETE FROM security_events WHERE event_time >= ? AND event_time < ?`, eventTime, now.Add(time.Minute).Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}
	seedRollupCoverage(t, todayStart.AddDate(0, 0, -6), true)
	if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_state (key, value) VALUES (?, '1') ON CONFLICT(key) DO UPDATE SET value='1'`, threatRollupHumanReadyKey); err != nil {
		t.Fatal(err)
	}
	challenged, failed := fetchOverviewTodayHuman(t)
	if challenged != 7 || failed != 4 {
		t.Fatalf("就绪时今日人机 challenged=%d failed=%d, want 7/4（rollup 读路径）", challenged, failed)
	}

	// 库 B：同一形态但人机就绪标记缺失 → 原始表直算（已裁剪 → 0/0）
	setupSecurityPolicyTestDB(t)
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_human_rollup (minute, rule_triggered, count) VALUES (?, 'human_challenge', 7), (?, 'human_failed', 4)`, minute, minute); err != nil {
		t.Fatal(err)
	}
	seedRollupCoverage(t, todayStart.AddDate(0, 0, -6), true)
	challenged, failed = fetchOverviewTodayHuman(t)
	if challenged != 0 || failed != 0 {
		t.Fatalf("人机就绪标记缺失时今日人机 challenged=%d failed=%d, want 0/0（必须回退已裁剪的原始表）", challenged, failed)
	}
}

// 升级回填：人机就绪标记缺失 → 触发重建意图；历史已固化分钟（旧版本固化产物，
// 人机表无行）被补齐；覆盖底端到达意图起点后置位并清除意图。
func TestEnsureThreatRollup_humanRollupUpgradeBackfill(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	base := time.Date(2026, 10, 18, 12, 0, 30, 0, time.UTC)
	installThreatClock(t, base)
	threatRollupRequestedHours.Store(0)
	t.Cleanup(func() { threatRollupRequestedHours.Store(0) })
	seedThreatRollupCoveredWindow(t, base, 24*7)
	if _, err := db.MetricsDB.Exec(`DELETE FROM metrics_state WHERE key=?`, threatRollupHumanReadyKey); err != nil {
		t.Fatal(err)
	}
	// 36h 前已固化分钟：攻击主表行 + 高水位 + 原始人机事件在场，人机表无行。
	eventTime := base.Add(-36 * time.Hour)
	eventMinute := eventTime.Truncate(time.Minute)
	minuteStr := eventMinute.Format(threatRewindMinuteLayout)
	seedThreatScreenEvent(t, eventTime.Format("2006-01-02 15:04:05"), "93.184.216.7", "942100", "SQL Injection", "blocked")
	seedHumanEvent(t, eventTime.Format("2006-01-02 15:04:05"), "93.184.216.8", "human_challenge")
	var eventID int64
	if err := db.MetricsDB.QueryRow(`SELECT MAX(id) FROM security_events`).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_rollup (minute, country, family, rule, action, count) VALUES (?, '', '', 'SQL 注入', 'blocked', 1)`, minuteStr); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_state (key, value) VALUES (?, ?)`,
		services.ThreatRollupEventHighwaterPrefix+minuteStr, strconv.FormatInt(eventID, 10)); err != nil {
		t.Fatal(err)
	}

	if err := ensureThreatRollup(24); err != nil {
		t.Fatal(err)
	}
	var intent int
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM metrics_state WHERE key=?`, services.ThreatRollupRebuildFromKey).Scan(&intent); err != nil {
		t.Fatal(err)
	}
	if intent != 1 {
		t.Fatal("人机就绪标记缺失时首轮必须持久化重建意图")
	}
	var ready string
	if err := db.MetricsDB.QueryRow(`SELECT value FROM metrics_state WHERE key=?`, threatRollupHumanReadyKey).Scan(&ready); err == nil && ready == "1" {
		t.Fatal("回填未完成就置位人机就绪标记")
	}
	converged := false
	for range 12 {
		if err := ensureThreatRollup(24); err != nil {
			t.Fatal(err)
		}
		if err := db.MetricsDB.QueryRow(`SELECT value FROM metrics_state WHERE key=?`, threatRollupHumanReadyKey).Scan(&ready); err == nil && ready == "1" {
			converged = true
			break
		}
	}
	if !converged {
		t.Fatalf("人机回填未收敛（human_ready=%q）", ready)
	}
	if got := humanRollupCountFor(t, minuteStr, "human_challenge"); got != 1 {
		t.Fatalf("回填后历史分钟人机行=%d, want 1", got)
	}
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM metrics_state WHERE key=?`, services.ThreatRollupRebuildFromKey).Scan(&intent); err != nil {
		t.Fatal(err)
	}
	if intent != 0 {
		t.Fatal("覆盖到达意图起点后必须清除重建标记")
	}
}

// 畸形：高水位与迟到基线都缺失（状态键丢失）而人机表仍有固化值、原始行已被
// 部分裁剪——无基线时无法区分迟到与已计入，必须保留固化值、不得把剩余原始行
// 叠加进去（与主 rollup「无基线不做增量叠加」同纪律）。
func TestThreatFixMinute_noBaselineKeepsFixedHumanCountsWithoutDoubleCount(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	m := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	minute := m.Format(threatRewindMinuteLayout)
	eventTime := m.Format("2006-01-02 15:04:05")
	seedHumanEvent(t, eventTime, "93.184.216.7", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.8", "human_challenge")
	seedHumanEvent(t, eventTime, "93.184.216.9", "human_failed")
	fixThreatOverviewMinute(t, m, false)

	// Given 状态键丢失 + 原始行部分裁剪（只剩 1 条挑战）
	if _, err := db.MetricsDB.Exec(`DELETE FROM metrics_state WHERE key IN (?, ?)`,
		services.ThreatRollupEventHighwaterPrefix+minute, services.ThreatRollupLateBaselinePrefix+minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MetricsDB.Exec(`DELETE FROM security_events WHERE event_time >= ? AND event_time < ? AND client_ip='93.184.216.7'`, eventTime, m.Add(time.Minute).Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}

	// When 全量重固
	fixThreatOverviewMinute(t, m, true)

	// Then 固化值保持 2/1（叠加剩余原始行会变成 3/2）
	if got := humanRollupCountFor(t, minute, "human_challenge"); got != 2 {
		t.Fatalf("无基线重固 human_challenge=%d, want 2（不得重复计入剩余原始行）", got)
	}
	if got := humanRollupCountFor(t, minute, "human_failed"); got != 1 {
		t.Fatalf("无基线重固 human_failed=%d, want 1", got)
	}
}

// 升级回填 · 外来意图形态：旧版本停在回填半途（意图在、覆盖区间已部分推进、
// 总览就绪标记在场）→ 人机就绪标记缺失仍必须按空覆盖重走窗口，否则覆盖区间
// 内按旧口径固化的分钟（如 36h 前）不会被重固，人机表缺行却置位就绪。
func TestEnsureThreatRollup_pendingWithExistingIntentResetsCoverage(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	base := time.Date(2026, 10, 18, 12, 0, 30, 0, time.UTC)
	installThreatClock(t, base)
	threatRollupRequestedHours.Store(0)
	t.Cleanup(func() { threatRollupRequestedHours.Store(0) })
	seedThreatRollupCoveredWindow(t, base, 24*7)
	// 谓词/action 枚举代际同样预置：缺失会触发整窗重固，掩盖「外来意图下覆盖区间
	// 不重置」的被测前提。
	for key, value := range map[string]string{
		threatRollupPredicateVersionKey:  threatRollupPredicateVersion,
		threatRollupActionEnumVersionKey: threatRollupActionEnumVersion,
	} {
		if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.MetricsDB.Exec(`DELETE FROM metrics_state WHERE key=?`, threatRollupHumanReadyKey); err != nil {
		t.Fatal(err)
	}
	// 旧版本留下的意图（下界已在总览窗口底）+ 覆盖区间内一个已固化分钟。
	if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_state (key, value) VALUES (?, ?)`,
		services.ThreatRollupRebuildFromKey, base.Add(-24*7*time.Hour).Format("2006-01-02 15:04")); err != nil {
		t.Fatal(err)
	}
	eventTime := base.Add(-36 * time.Hour)
	minuteStr := eventTime.Truncate(time.Minute).Format(threatRewindMinuteLayout)
	seedHumanEvent(t, eventTime.Format("2006-01-02 15:04:05"), "93.184.216.8", "human_challenge")
	var eventID int64
	if err := db.MetricsDB.QueryRow(`SELECT MAX(id) FROM security_events`).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_state (key, value) VALUES (?, ?)`,
		services.ThreatRollupEventHighwaterPrefix+minuteStr, strconv.FormatInt(eventID, 10)); err != nil {
		t.Fatal(err)
	}

	converged := false
	var ready string
	for range 12 {
		if err := ensureThreatRollup(24); err != nil {
			t.Fatal(err)
		}
		if err := db.MetricsDB.QueryRow(`SELECT value FROM metrics_state WHERE key=?`, threatRollupHumanReadyKey).Scan(&ready); err == nil && ready == "1" {
			converged = true
			break
		}
	}
	if !converged {
		t.Fatalf("外来意图形态回填未收敛（human_ready=%q）", ready)
	}
	if got := humanRollupCountFor(t, minuteStr, "human_challenge"); got != 1 {
		t.Fatalf("置位就绪后覆盖区间内旧分钟人机行=%d, want 1（置位前该分钟必须被重固）", got)
	}
}
