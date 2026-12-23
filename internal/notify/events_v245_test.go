package notify

// v2.4.5 事件体系修正：目录条目/默认订阅、安全库终态事件、摄取降级/恢复、
// 启动事件单发、用户配置变更、登录/MFA 失败去抖、拦截聚合降噪与计数。

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// ---- 目录：新增/改写条目（级别+默认订阅+文案） ----

func TestV245CatalogEntries(t *testing.T) {
	cases := []struct {
		id    string
		level Level
		def   bool
		title string
		body  string
	}{
		{EvtLibUpdated, LevelInfo, false, "规则库更新", "“%s”%s更新%s（%s）"},
		{EvtIngestDegraded, LevelWarn, true, "安全事件摄取降级", "安全事件摄取降级：%s"},
		{EvtIngestRecovered, LevelInfo, true, "安全事件摄取恢复", "安全事件摄取已恢复（降级原因：%s）"},
		{EvtUserUpdated, LevelWarn, true, "用户配置变更", "用户 %s 修改了用户“%s”（%s）"},
	}
	for _, c := range cases {
		e, ok := catalogByID(c.id)
		if !ok {
			t.Errorf("事件 %s 未进目录", c.id)
			continue
		}
		if e.Level != c.level || e.DefaultSub != c.def || e.TitleFormat != c.title || e.BodyFormat != c.body {
			t.Errorf("目录 %s = {%s,%v,%q,%q}, want {%s,%v,%q,%q}",
				c.id, e.Level, e.DefaultSub, e.TitleFormat, e.BodyFormat,
				c.level, c.def, c.title, c.body)
		}
	}
	// 旧键保留且语义改为「手动发起」。
	if EvtLibUpdated != "sec.lib_updated" {
		t.Fatalf("旧键变更: %q", EvtLibUpdated)
	}
}

func TestBlockedAggregateCatalogBodyIncludesCounters(t *testing.T) {
	e, ok := catalogByID(EvtBlockedAggregate)
	if !ok {
		t.Fatal("拦截聚合事件不在目录")
	}
	for _, want := range []string{"拦截 %s 次", "挑战 %s 次", "自动封禁 %s 次", "TOP 规则"} {
		if !strings.Contains(e.BodyFormat, want) {
			t.Errorf("聚合模板缺 %q: %q", want, e.BodyFormat)
		}
	}
	if e.Level != LevelInfo || !e.DefaultSub {
		t.Fatalf("拦截聚合级别/默认订阅变更: {%s,%v}", e.Level, e.DefaultSub)
	}
}

// 两个聚合事件都从 info 起步、按 50/200 升级：目录基础级别必须一致，
// 否则事件选择卡片会把同类阈值事件分到不同级别段。
func TestAggregateEventsShareBaseLevel(t *testing.T) {
	blocked, ok := catalogByID(EvtBlockedAggregate)
	if !ok {
		t.Fatal("拦截事件聚合不在目录")
	}
	challenge, ok := catalogByID(EvtChallengeSummary)
	if !ok {
		t.Fatal("挑战事件聚合不在目录")
	}
	if blocked.Level != challenge.Level {
		t.Fatalf("聚合事件基础级别不一致: blocked=%s challenge=%s", blocked.Level, challenge.Level)
	}
	if blocked.Level != LevelInfo {
		t.Fatalf("聚合事件基础级别=%s, want info（阈值 10 起步）", blocked.Level)
	}
}

// ---- 安全库终态事件：成功/失败各一条，字段序=1 库 2 触发 3 版本/错误 ----

func TestLibUpdateResultEvents(t *testing.T) {
	ok := libUpdateResultEvent(true, "CRS规则库", "auto", "版本 4.5.0")
	if ok.Type != EvtLibUpdated || ok.Level != LevelInfo {
		t.Fatalf("成功事件 = {%s,%q}, want {%s,info}", ok.Type, ok.Level, EvtLibUpdated)
	}
	if ok.Fields["2"] != "自动" || ok.Fields["3"] != "成功" {
		t.Fatalf("成功字段=%v", ok.Fields)
	}
	body := renderBody(mustCatalog(t, ok.Type), ok)
	if want := "“CRS规则库”自动更新成功（版本 4.5.0）"; body != want {
		t.Fatalf("成功正文=%q, want %q", body, want)
	}
	bad := libUpdateResultEvent(false, "威胁情报库", "manual", "下载失败：timeout")
	if bad.Type != EvtLibUpdated || bad.Level != LevelWarn {
		t.Fatalf("失败事件 = {%s,%q}, want {%s,warn}", bad.Type, bad.Level, EvtLibUpdated)
	}
	body = renderBody(mustCatalog(t, bad.Type), bad)
	if want := "“威胁情报库”手动更新失败（下载失败：timeout）"; body != want {
		t.Fatalf("失败正文=%q, want %q", body, want)
	}
}

func mustCatalog(t *testing.T, id string) catalogEntry {
	t.Helper()
	e, ok := catalogByID(id)
	if !ok {
		t.Fatalf("事件 %s 不在目录", id)
	}
	return e
}

// ---- 登录/MFA 失败去抖：用户|IP 10 分钟；终态原因绕过去抖 ----

func resetAuthFailureDebounceForTest(t *testing.T) time.Time {
	t.Helper()
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	oldNow := authFailureNow
	authFailureNow = func() time.Time { return now }
	authFailureMu.Lock()
	authFailureSeen = map[string]*authFailureState{}
	authFailureMu.Unlock()
	t.Cleanup(func() {
		authFailureNow = oldNow
		authFailureMu.Lock()
		authFailureSeen = map[string]*authFailureState{}
		authFailureMu.Unlock()
	})
	return now
}

func TestPublishLoginFailedDebounce(t *testing.T) {
	resetBlockedStateForTest(t)
	ensureBusStoppedForTest(t)
	base := resetAuthFailureDebounceForTest(t)
	before := DroppedCount()
	date := time.Now().In(dailyLocation()).Format("2006-01-02")
	_, failBefore, _ := readAuthCounters(date)

	for i := 0; i < 4; i++ {
		PublishLoginFailed("alice", "认证失败", "203.0.113.9")
	}
	if got := DroppedCount() - before; got != 0 {
		t.Fatalf("低于阈值发布 %d 条, want 0", got)
	}
	PublishLoginFailed("alice", "认证失败", "203.0.113.9") // 第 5 次达阈值
	if got := DroppedCount() - before; got != 1 {
		t.Fatalf("达到阈值发布 %d 条, want 1", got)
	}
	PublishLoginFailed("alice", "认证失败", "203.0.113.9") // 窗口内继续静默
	if got := DroppedCount() - before; got != 1 {
		t.Fatalf("阈值后窗口内又发布：累计 %d 条, want 1", got)
	}
	for i := 0; i < 5; i++ {
		PublishLoginFailed("alice", "认证失败", "203.0.113.10") // 不同 IP 独立计数
	}
	if got := DroppedCount() - before; got != 2 {
		t.Fatalf("不同 IP 应独立达阈值：累计 %d 条, want 2", got)
	}
	authFailureNow = func() time.Time { return base.Add(10*time.Minute + time.Second) }
	for i := 0; i < 5; i++ {
		PublishLoginFailed("alice", "认证失败", "203.0.113.9")
	}
	if got := DroppedCount() - before; got != 3 {
		t.Fatalf("10 分钟窗口滑出后应重新计数发布：累计 %d 条, want 3", got)
	}
	// 通知阈值不得让日报失败计数少记（每次尝试都累加）。
	if _, failAfter, _ := readAuthCounters(date); failAfter-failBefore != 16 {
		t.Fatalf("日报登录失败计数增量=%d, want 16（阈值只作用于通知）", failAfter-failBefore)
	}
}

func TestPublishLoginFailedTerminalReasonBypassesDebounce(t *testing.T) {
	ensureBusStoppedForTest(t)
	resetAuthFailureDebounceForTest(t)
	before := DroppedCount()

	for _, reason := range []string{"账户已锁定", "账号已禁用"} {
		PublishLoginFailed("bob", reason, "198.51.100.7")
		PublishLoginFailed("bob", reason, "198.51.100.7")
	}
	if got := DroppedCount() - before; got != 4 {
		t.Fatalf("终态原因必须绕过去抖每次发布：累计 %d 条, want 4", got)
	}
}

func TestPublishMFAVerifyFailedDebounce(t *testing.T) {
	ensureBusStoppedForTest(t)
	resetAuthFailureDebounceForTest(t)
	before := DroppedCount()

	PublishMFAVerifyFailed("carol", "MFA step-up 验证失败", "203.0.113.11")
	PublishMFAVerifyFailed("carol", "MFA step-up 验证失败", "203.0.113.11")
	if got := DroppedCount() - before; got != 0 {
		t.Fatalf("低于阈值 MFA 发布 %d 条, want 0", got)
	}
	// 与登录失败共用同一用户|IP 计数：非终态 MFA 失败不得绕过阈值。
	PublishMFAVerifyFailed("carol", "禁用 MFA 前验证失败", "203.0.113.11")
	PublishMFAVerifyFailed("carol", "MFA step-up 验证失败", "203.0.113.11")
	PublishMFAVerifyFailed("carol", "MFA step-up 验证失败", "203.0.113.11") // 第 5 次
	if got := DroppedCount() - before; got != 1 {
		t.Fatalf("达到阈值 MFA 发布 %d 条, want 1", got)
	}
	date := time.Now().In(dailyLocation()).Format("2006-01-02")
	if _, _, mfa := readAuthCounters(date); mfa < 5 {
		t.Fatalf("日报 MFA 失败计数=%d, want ≥5（阈值不减少计数）", mfa)
	}
}

// ---- 启动事件：completed 只发一次 ----

func TestPublishStartupCompletedOnce(t *testing.T) {
	ensureBusStoppedForTest(t)
	startupCompletedSent.Store(false)
	t.Cleanup(func() { startupCompletedSent.Store(false) })
	before := DroppedCount()

	PublishStartupCompleted(":8000")
	PublishStartupCompleted(":8000")
	if got := DroppedCount() - before; got != 1 {
		t.Fatalf("startup_completed 发布 %d 条, want 1（幂等）", got)
	}
}

// TestPublishStartupAbnormal_landsPendingRowWithoutBus 启动失败通知不走异步
// 队列：分发循环停止（Stop 之后）库仍可用时，事件必须同步落为 pending 投递行
// ——启动失败是进程最后一条事件，走队列会被「关停优先」整批丢弃、永不落库。
func TestPublishStartupAbnormal_landsPendingRowWithoutBus(t *testing.T) {
	ensureBusStoppedForTest(t)
	newDailyTestDBs(t)
	// 日报夹具没有订阅表：dispatch 的订阅者查询需要它（空表=全按目录默认集）。
	if _, err := db.DB.Exec(`CREATE TABLE notification_subscriptions (
		user_id INTEGER NOT NULL, event_type TEXT NOT NULL, min_level TEXT NOT NULL DEFAULT 'info',
		body_template TEXT NOT NULL DEFAULT '', channel_ids TEXT NOT NULL DEFAULT '',
		channel_templates TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
		updated_at DATETIME DEFAULT (datetime('now')), updated_by INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (user_id, event_type))`); err != nil {
		t.Fatal(err)
	}
	seedDailyDeliverableUser(t, db.DB, 7)

	PublishStartupAbnormal("initialize database: disk full")

	var rows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE event_type=? AND user_id=7 AND status='pending'`, EvtStartupAbnormal).Scan(&rows); err != nil {
		t.Fatalf("count deliveries: %v", err)
	}
	if rows != 1 {
		t.Fatalf("总线停止后 sys.startup_abnormal 落库行数=%d, want 1（同步分发不依赖分发循环）", rows)
	}
}

// ---- 拦截聚合：窗内静默累计 / 窗末按最高级别单发 1 条 / 挑战与自动封禁计数 ----

// 窗末单发契约：窗内累计不发布；低于 info 阈值不结算；10 次窗末单发 1 条
// info（正文含三项计数与 TOP 维度）；结算后窗口清空，同窗后续拦截开新窗。
func TestBlockedAggregateSingleBlockPublishesOnce(t *testing.T) {
	resetBlockedStateForTest(t)
	for range 9 {
		if evs := recordBlocked("r1", "203.0.113.5", "/login"); len(evs) != 0 {
			t.Fatalf("窗内拦截低于最低阈值却发布: %v", levels(evs))
		}
	}
	if ev := takeBlockedWindowEvent(); ev != nil {
		t.Fatalf("9 次拦截低于最低阈值却结算: %+v", ev)
	}

	// 重新开窗累计 10 次：窗末单发 1 条 info
	resetBlockedStateForTest(t)
	for range 10 {
		if evs := recordBlocked("r1", "203.0.113.5", "/login"); len(evs) != 0 {
			t.Fatalf("窗内拦截发布了 %v, want 0（窗末才结算）", levels(evs))
		}
	}
	evt := takeBlockedWindowEvent()
	if evt == nil || evt.Type != EvtBlockedAggregate || evt.Level != LevelInfo {
		t.Fatalf("10 次拦截窗末=%+v, want 1 条 info 聚合", evt)
	}
	body := renderBody(mustCatalog(t, EvtBlockedAggregate), *evt)
	if !strings.Contains(body, "拦截 10 次 / 挑战 0 次 / 自动封禁 0 次") {
		t.Fatalf("聚合正文未含三项计数: %q", body)
	}
	if !strings.Contains(body, "TOP IP：203.0.113.5") || !strings.Contains(body, "TOP 路径：/login") {
		t.Fatalf("聚合正文缺 TOP IP/路径: %q", body)
	}
	if ev := takeBlockedWindowEvent(); ev != nil {
		t.Fatalf("窗口结算后再次结算又发布: %+v", ev)
	}
	if evs := recordBlocked("r1", "203.0.113.5", "/login"); len(evs) != 0 {
		t.Fatalf("新窗累计又发布了 %v", levels(evs))
	}
}

// 内置默认 10/50/200：50 次窗末单发 1 条 warn、200 次窗末只发 1 条 critical
// （不含 info/warn——旧实现逐级补发 info+warn+critical 三条）。
func TestBlockedAggregateWindowEndDefaultThresholds(t *testing.T) {
	newNotifySettingsDB(t) // 空配置=内置默认 10/50/200
	resetBlockedStateForTest(t)
	t.Cleanup(func() { resetBlockedStateForTest(t) })

	for range 50 {
		recordBlocked("x", "203.0.113.5", "/x")
	}
	if evt := takeBlockedWindowEvent(); evt == nil || evt.Level != LevelWarn {
		t.Fatalf("50 次拦截窗末=%+v, want 1 条 warn", evt)
	}

	resetBlockedStateForTest(t)
	for range 200 {
		recordBlocked("x", "203.0.113.5", "/x")
	}
	evt := takeBlockedWindowEvent()
	if evt == nil || evt.Level != LevelCritical {
		t.Fatalf("200 次拦截窗末=%+v, want 仅 1 条 critical", evt)
	}
}

// 自定义三档阈值（notify_settings 三键）窗末判级：1<warn<critical 形状下
// count=2→info、count=4→warn、count=6→critical，每窗至多 1 条。
func TestBlockedAggregateWindowEndLevelByConfiguredThresholds(t *testing.T) {
	newNotifySettingsDB(t)
	if err := SetSettings(map[string]string{
		"notify.attack_info_at": "2", "notify.attack_warn_at": "4", "notify.attack_critical_at": "6",
	}); err != nil {
		t.Fatal(err)
	}
	resetBlockedStateForTest(t)
	t.Cleanup(func() { resetBlockedStateForTest(t) })

	// count=1：低于 info → 不发
	recordBlocked("x", "203.0.113.5", "/x")
	if evt := takeBlockedWindowEvent(); evt != nil {
		t.Fatalf("count=1 结算=%+v, want nil", evt)
	}

	// count=2 → 窗末 1 条 info
	resetBlockedStateForTest(t)
	for range 2 {
		recordBlocked("x", "203.0.113.5", "/x")
	}
	if evt := takeBlockedWindowEvent(); evt == nil || evt.Level != LevelInfo {
		t.Fatalf("count=2（info=2）窗末=%+v, want 1 条 info", evt)
	}

	// count=4 → 窗末 1 条 warn（窗内不先发 info）
	resetBlockedStateForTest(t)
	for i := range 4 {
		if evs := recordBlocked("x", "203.0.113.5", "/x"); len(evs) != 0 {
			t.Fatalf("窗内第 %d 次拦截发布了 %v, want 0（旧实现窗内逐级补发）", i+1, levels(evs))
		}
	}
	if evt := takeBlockedWindowEvent(); evt == nil || evt.Level != LevelWarn {
		t.Fatalf("count=4（warn=4）窗末=%+v, want 仅 1 条 warn", evt)
	}

	// count=6 → 窗末 1 条 critical（不含 info/warn）
	resetBlockedStateForTest(t)
	for range 6 {
		recordBlocked("x", "203.0.113.5", "/x")
	}
	evt := takeBlockedWindowEvent()
	if evt == nil || evt.Level != LevelCritical {
		t.Fatalf("count=6（critical=6）窗末=%+v, want 仅 1 条 critical", evt)
	}
}

func TestBlockedAggregateCountsChallengesAndAutobans(t *testing.T) {
	newNotifySettingsDB(t)
	if err := SetSettings(map[string]string{
		"notify.attack_info_at": "2", "notify.attack_warn_at": "100", "notify.attack_critical_at": "200",
	}); err != nil {
		t.Fatal(err)
	}
	resetBlockedStateForTest(t)
	t.Cleanup(func() { resetBlockedStateForTest(t) })

	recordBlocked("SQLi", "203.0.113.6", "/item?id=1")
	RecordChallengeEvent("cc_rate", "203.0.113.1")
	RecordChallengeEvent("cc_rate", "203.0.113.1")
	recordAutobanInWindow()
	recordBlocked("SQLi", "203.0.113.6", "/item?id=1")
	evt := takeBlockedWindowEvent()
	if evt == nil {
		t.Fatal("count=2（info=2）窗末应结算 1 条聚合")
	}
	body := renderBody(mustCatalog(t, EvtBlockedAggregate), *evt)
	if !strings.Contains(body, "拦截 2 次 / 挑战 2 次 / 自动封禁 1 次") {
		t.Fatalf("聚合正文计数错误: %q", body)
	}
	if !strings.Contains(body, "SQLi") {
		t.Fatalf("聚合正文缺 TOP 规则: %q", body)
	}
}

func TestChallengeSummaryThreshold(t *testing.T) {
	resetBlockedStateForTest(t)
	ensureBusStoppedForTest(t)
	for i := 0; i < 9; i++ {
		recordChallengeSummary("cc_rate", "203.0.113.20", false)
	}
	if evt := takeChallengeWindowEvent(); evt != nil {
		t.Fatalf("低于挑战阈值发布 %+v, want nil", evt)
	}
	for i := 0; i < 10; i++ {
		recordChallengeSummary("cc_rate", "203.0.113.21", false)
	}
	evt := takeChallengeWindowEvent()
	if evt == nil || evt.Level != LevelInfo {
		t.Fatalf("达到 10 次阈值=%+v, want info", evt)
	}
	if !strings.Contains(evt.Body, "挑战发放 10 次 / 失败 0 次") {
		t.Fatalf("挑战摘要正文=%q, want 发放/失败计数", evt.Body)
	}

	resetBlockedStateForTest(t)
	for i := 0; i < 50; i++ {
		recordChallengeSummary("human_failed", "203.0.113.22", true)
	}
	evt = takeChallengeWindowEvent()
	if evt == nil || evt.Level != LevelWarn {
		t.Fatalf("50 次挑战失败=%+v, want warn", evt)
	}
	if !strings.Contains(evt.Body, "失败 50 次") {
		t.Fatalf("挑战失败摘要正文=%q, want 失败 50", evt.Body)
	}
}

func TestAutobanBurstSummary(t *testing.T) {
	resetBlockedStateForTest(t)
	ensureBusStoppedForTest(t)
	before := DroppedCount()
	for i := 0; i < 4; i++ {
		PublishAutobanTriggered("198.51.100."+strconv.Itoa(i+1), "命中 5 次")
	}
	if got := DroppedCount() - before; got != 4 {
		t.Fatalf("前 4 个封禁逐条发布 %d 条, want 4", got)
	}
	for i := 4; i < 8; i++ {
		PublishAutobanTriggered("198.51.100."+strconv.Itoa(i+1), "命中 5 次")
	}
	if got := DroppedCount() - before; got != 5 {
		t.Fatalf("第 5 个起应合并为 1 条摘要：累计 %d 条, want 5", got)
	}
}

func levels(evs []Event) []Level {
	out := make([]Level, len(evs))
	for i, e := range evs {
		out[i] = e.Level
	}
	return out
}
