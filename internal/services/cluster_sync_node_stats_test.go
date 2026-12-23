package services

// 从节点统计上报子步骤（cluster-sync 循环内）：每日 00:05（配置时区）到期后
// 单次上报昨日统计块至主节点；循环等待按下一上报槽收口，长 sync_interval 下
// 仍按日槽醒来；上报失败只留任务日志告警，不影响同步轮结果、不落同步错误。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/notify"
)

// fakeClock 循环子步骤的时间注入口：只在 waitRunDelay 内推进（与 run 同
// goroutine 顺序执行，一轮迭代内时刻稳定）。
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestNodeStatsReportDue_slotSemantics(t *testing.T) {
	// Given：固定时区与当日槽（00:05），宽限窗与 nodeStatsSlotAt 同源。
	loc := time.FixedZone("UTC+8", 8*3600)
	slot := time.Date(2026, 12, 23, 0, 5, 0, 0, loc)

	// Then：槽前不得到期。
	if nodeStatsReportDue(slot.Add(-time.Second), loc, "") {
		t.Fatal("槽前不得到期")
	}
	// Then：宽限窗内且当日未成功上报 → 到期。
	if !nodeStatsReportDue(slot.Add(30*time.Second), loc, "") {
		t.Fatal("槽后宽限窗内必须到期")
	}
	// Then：当日已成功上报 → 同日不得重复到期。
	if nodeStatsReportDue(slot.Add(30*time.Second), loc, "2026-12-23") {
		t.Fatal("当日已成功上报后不得重复到期")
	}
	// Then：超过宽限窗后当日不再到期（顺延次日槽，与既有任务语义同源）。
	if nodeStatsReportDue(slot.Add(nodeStatsSlotGrace+time.Second), loc, "") {
		t.Fatal("超过宽限窗后当日不再到期")
	}
	// Then：新的一天：次日槽前未到期，槽后重新到期；昨日键不再拦截。
	nextSlot := slot.AddDate(0, 0, 1)
	if nodeStatsReportDue(nextSlot.Add(-time.Second), loc, "2026-12-23") {
		t.Fatal("次日槽前不得到期")
	}
	if !nodeStatsReportDue(nextSlot.Add(30*time.Second), loc, "2026-12-23") {
		t.Fatal("次日槽后必须重新到期")
	}
}

func TestNodeStatsReportDue_timezoneBoundary(t *testing.T) {
	// Given：同一物理时刻在北京（UTC+8）已入槽宽限窗，在 UTC 距当日槽远超宽限。
	beijing := time.FixedZone("UTC+8", 8*3600)
	// 宽限窗取半开区间 [槽, 槽+1min)——宽限窗内时刻用槽后 30s。
	instant := time.Date(2026, 12, 23, 0, 5, 30, 0, beijing) // UTC 2026-12-22 16:05:30

	// Then：到期判定按配置时区，不由墙钟/UTC 决定。
	if !nodeStatsReportDue(instant, beijing, "") {
		t.Fatal("北京时区 00:05:30（宽限窗内）必须到期")
	}
	if nodeStatsReportDue(instant, time.UTC, "") {
		t.Fatal("同一时刻在 UTC（距槽远超宽限）不得到期")
	}
	// Then：日期键同样按配置时区——北京 00:06 的上报键是 12-23，不是 UTC 的 12-22。
	if got := nodeStatsDateKey(instant, beijing); got != "2026-12-23" {
		t.Fatalf("nodeStatsDateKey=%q, want 2026-12-23", got)
	}
	if got := nodeStatsDateKey(instant, time.UTC); got != "2026-12-22" {
		t.Fatalf("nodeStatsDateKey=%q, want 2026-12-22", got)
	}
}

// nodeStatsTestMaster 依次放行快照 304 与状态上报 200，并记录统计上报请求。
func nodeStatsTestMaster(t *testing.T, statsStatus int) (*httptest.Server, func() []struct {
	Date  string `json:"date"`
	Token string
}) {
	t.Helper()
	var mu sync.Mutex
	var posts []struct {
		Date  string `json:"date"`
		Token string
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/cluster/node-stats/report":
			var stats notify.ClusterNodeStats
			_ = json.NewDecoder(r.Body).Decode(&stats)
			mu.Lock()
			posts = append(posts, struct {
				Date  string `json:"date"`
				Token string
			}{stats.Date, r.Header.Get("X-Cluster-Token")})
			mu.Unlock()
			if statsStatus != http.StatusOK {
				w.WriteHeader(statsStatus)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"data":{"date":"2026-12-22","node":"slave-a"}}`))
		case "/api/v1/cluster/sync/snapshot":
			w.WriteHeader(http.StatusNotModified)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(server.Close)
	snapshot := func() []struct {
		Date  string `json:"date"`
		Token string
	} {
		mu.Lock()
		defer mu.Unlock()
		return append([]struct {
			Date  string `json:"date"`
			Token string
		}{}, posts...)
	}
	return server, snapshot
}

func TestSyncService_run_reportsNodeStatsOncePerDayWithClusterToken(t *testing.T) {
	// Given：从节点 + 真实统计上报链路（httptest 主节点）+ 可控时钟。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	_, database := newClusterTestService(t)
	master, posts := nodeStatsTestMaster(t, http.StatusOK)
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=60 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	clock := &fakeClock{now: time.Date(2026, 12, 23, 0, 4, 0, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	rounds := 0
	service.waitRunDelay = func(context.Context, time.Duration) bool {
		rounds++
		switch rounds {
		case 1:
			clock.Advance(time.Minute) // 00:04 → 00:05：槽点醒来
		case 2:
			clock.Advance(12 * time.Hour) // 当日白天轮：不得重复上报
		case 3:
			clock.Advance(12 * time.Hour) // 次日 00:05：新的一天重新上报
		case 4:
			clock.Advance(12 * time.Hour) // 次日白天轮：不得重复上报
		}
		return rounds < 5
	}

	// When：跑 5 轮循环（2 天）。
	service.run(context.Background())

	// Then：每天恰好一次 POST，携带集群令牌与「昨日」日期键。
	got := posts()
	if len(got) != 2 {
		t.Fatalf("node-stats POSTs=%d, want 2（每日恰一次）: %+v", len(got), got)
	}
	if got[0].Date != "2026-12-22" || got[1].Date != "2026-12-23" {
		t.Fatalf("dates=%q,%q, want 2026-12-22,2026-12-23（昨日口径）", got[0].Date, got[1].Date)
	}
	if got[0].Token != "cluster-token" || got[1].Token != "cluster-token" {
		t.Fatalf("tokens=%q,%q, want cluster-token", got[0].Token, got[1].Token)
	}
}

func TestSyncService_run_capsWaitDelayToNodeStatsSlot(t *testing.T) {
	// Given：sync_interval=24h，时钟在当日槽前 5 分钟——等待必须收口到槽点。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	_, database := newClusterTestService(t)
	master, _ := nodeStatsTestMaster(t, http.StatusOK)
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=86400 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	clock := &fakeClock{now: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	var delay time.Duration
	service.waitRunDelay = func(_ context.Context, d time.Duration) bool {
		delay = d
		return false
	}
	service.run(context.Background())
	if delay != 5*time.Minute {
		t.Fatalf("capped delay=%s, want 5m（长 sync_interval 收口到下一上报槽）", delay)
	}
}

func TestSyncService_run_capsWaitDelayToRetryInsideGraceWindow(t *testing.T) {
	// Given：已入槽宽限窗且当日上报失败——本轮等待收口为窗内短重试。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	_, database := newClusterTestService(t)
	master, _ := nodeStatsTestMaster(t, http.StatusInternalServerError)
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=86400 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	clock := &fakeClock{now: time.Date(2026, 12, 23, 0, 5, 30, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	var delay time.Duration
	service.waitRunDelay = func(_ context.Context, d time.Duration) bool {
		delay = d
		return false
	}
	service.run(context.Background())
	if delay != nodeStatsSyncRetryDelay {
		t.Fatalf("delay=%s, want %s（宽限窗内失败后短重试，不得按 24h 顺延错过当日）", delay, nodeStatsSyncRetryDelay)
	}
}

func TestSyncService_run_nodeStatsFailureDoesNotFailSyncRound(t *testing.T) {
	// Given：统计上报恒 500，快照链路正常（304）。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	_, database := newClusterTestService(t)
	master, posts := nodeStatsTestMaster(t, http.StatusInternalServerError)
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=60 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	clock := &fakeClock{now: time.Date(2026, 12, 23, 0, 5, 0, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	rounds := 0
	service.waitRunDelay = func(context.Context, time.Duration) bool {
		rounds++
		clock.Advance(20 * time.Second) // 保持在宽限窗内（[槽, 槽+1min)）
		return rounds < 3
	}

	// When：跑 3 轮。
	service.run(context.Background())

	// Then：同步错误通道保持干净（上报失败不得落 last_sync_error）。
	var stored string
	if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "" {
		t.Fatalf("last_sync_error=%q, want 空（统计上报失败不影响同步轮）", stored)
	}
	// Then：每轮都重试（失败不登记当日已完成），未进入任何终止态。
	if got := posts(); len(got) != 3 {
		t.Fatalf("node-stats POSTs=%d, want 3（失败不登记当日，下一轮重试）", len(got))
	}
	if service.IsHalted() {
		t.Fatal("统计上报失败不得置 Halted")
	}
}

func TestSyncService_run_masterRoleDoesNotReportNodeStats(t *testing.T) {
	// Given：主节点角色 + 统计上报计数端点。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	_, database := newClusterTestService(t)
	_, posts := nodeStatsTestMaster(t, http.StatusOK)
	if _, err := database.Exec("UPDATE global_config SET is_master=1, master_url='', cluster_token='' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	clock := &fakeClock{now: time.Date(2026, 12, 23, 0, 5, 0, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	service.waitRunDelay = func(context.Context, time.Duration) bool { return false }

	// When：主节点角色进入 run（应在角色门立即返回）。
	service.run(context.Background())

	// Then：零统计上报。
	if got := posts(); len(got) != 0 {
		t.Fatalf("master node-stats POSTs=%d, want 0", len(got))
	}
}
