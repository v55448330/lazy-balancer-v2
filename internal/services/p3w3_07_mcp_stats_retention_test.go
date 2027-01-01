package services

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func p3w3_07SeedToolStats(t *testing.T, date string, tool string, keyID int, calls int) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT OR REPLACE INTO mcp_tool_stats (date, tool, key_id, calls, errors) VALUES (?, ?, ?, ?, 0)`, date, tool, keyID, calls); err != nil {
		t.Fatalf("insert mcp_tool_stats (%s, %s, %d): %v", date, tool, keyID, err)
	}
}

func p3w3_07CountToolStatsDate(t *testing.T, date string) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_tool_stats WHERE date = ?`, date).Scan(&n); err != nil {
		t.Fatalf("count mcp_tool_stats date=%s: %v", date, err)
	}
	return n
}

func TestP3W3_07_McpToolStatsWindow_KeepsRecentRows(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	SetMetricsCollector(&MetricsService{})
	t.Cleanup(func() { SetMetricsCollector(nil) })

	now := time.Now()
	today := now.Format("2006-01-02")
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	trendDate := now.AddDate(0, 0, -7).Format("2006-01-02")

	p3w3_07SeedToolStats(t, today, "list_rules", 101, 12)
	p3w3_07SeedToolStats(t, yesterday, "get_rule", 101, 7)
	p3w3_07SeedToolStats(t, trendDate, "list_rules", 102, 5)

	if err := runMaintenanceRetentionRound(context.Background(), filepath.Join(t.TempDir(), "app.log")); err != nil {
		t.Fatalf("maintenance cleanup returned unexpected error: %v", err)
	}

	for _, d := range []string{today, yesterday, trendDate} {
		if got := p3w3_07CountToolStatsDate(t, d); got != 1 {
			t.Fatalf("近期窗口内的工具统计行不得被清理：date=%s 剩余 %d 行，want 1", d, got)
		}
	}
}

func TestP3W3_07_McpToolStatsWindow_PurgesExpiredRows(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	SetMetricsCollector(&MetricsService{})
	t.Cleanup(func() { SetMetricsCollector(nil) })

	now := time.Now()
	today := now.Format("2006-01-02")
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	staleDate := now.AddDate(0, 0, -120).Format("2006-01-02")

	// 过期日含已不存在的 API Key（无外部键级联）与正常 key_id 的历史计数。
	for k := range 40 {
		p3w3_07SeedToolStats(t, staleDate, "tool_a", 90000+k, 3)
	}
	p3w3_07SeedToolStats(t, staleDate, "tool_b", 4242, 99)
	p3w3_07SeedToolStats(t, today, "tool_a", 90000, 2)
	p3w3_07SeedToolStats(t, yesterday, "tool_b", 4242, 4)

	if err := runMaintenanceRetentionRound(context.Background(), filepath.Join(t.TempDir(), "app.log")); err != nil {
		t.Fatalf("maintenance cleanup returned unexpected error: %v", err)
	}

	if got := p3w3_07CountToolStatsDate(t, staleDate); got != 0 {
		t.Fatalf("mcp_tool_stats 保留期缺口：120 天前的本地运行态统计（%d 行，含已删除 Key 孤儿行）在维护清理后仍全部残留，期望按日键保留窗口清理为 0；当前消费方只读今日/昨日与近 7 天趋势", got)
	}
	if got := p3w3_07CountToolStatsDate(t, today); got != 1 {
		t.Fatalf("今日统计行应保留：剩余 %d 行，want 1", got)
	}
	if got := p3w3_07CountToolStatsDate(t, yesterday); got != 1 {
		t.Fatalf("昨日统计行（日报口径）应保留：剩余 %d 行，want 1", got)
	}
}
