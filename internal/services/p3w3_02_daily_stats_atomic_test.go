package services

import (
	"encoding/json"
	"errors"
	"maps"
	"testing"
	"time"

	"lazy-balancer-v2/internal/notify"
)

// 读取指定日期的 (node -> stats_json) 映射，用于比对调用前后表内容是否完全未变。
func dailyStatsRowsByNode(t *testing.T, svc *ClusterService, date string) map[string]string {
	t.Helper()
	rows, err := svc.db.Query(`SELECT node, stats_json FROM cluster_node_daily_stats WHERE date=?`, date)
	if err != nil {
		t.Fatalf("query daily stats: %v", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var node, raw string
		if err := rows.Scan(&node, &raw); err != nil {
			t.Fatalf("scan daily stats: %v", err)
		}
		out[node] = raw
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate daily stats: %v", err)
	}
	return out
}

func TestP3W3_02_DailyStatsRoleGuardAndAtomicity(t *testing.T) {
	ctx := t.Context()
	date := time.Now().UTC().Format("2006-01-02")

	t.Run("正常对照_主节点写入迁移旧键并更新统计", func(t *testing.T) {
		svc, database := newClusterTestService(t)
		nodeID := insertApprovedClusterNode(t, database, "edge-daily-ok")
		_, label, err := svc.NodeIdentity(ctx, nodeID)
		if err != nil {
			t.Fatalf("NodeIdentity: %v", err)
		}
		if _, err := database.Exec(`INSERT INTO cluster_node_daily_stats (date,node,stats_json) VALUES (?,?,?)`, date, "edge-daily-ok", `{"legacy":1}`); err != nil {
			t.Fatalf("seed legacy row: %v", err)
		}
		name, gotLabel, err := svc.RecordNodeDailyStats(ctx, nodeID, notify.ClusterNodeStats{Date: date, Requests: 42, Blocked: 3})
		if err != nil {
			t.Fatalf("主节点正常写入应成功，实际 err=%v", err)
		}
		if name != "edge-daily-ok" || gotLabel != label {
			t.Fatalf("返回身份 name=%q label=%q，期望 label=%q", name, gotLabel, label)
		}
		got := dailyStatsRowsByNode(t, svc, date)
		if len(got) != 1 {
			t.Fatalf("迁移后当日应只有 1 行标准标签键，实际 %v", got)
		}
		raw, ok := got[label]
		if !ok {
			t.Fatalf("目标标签键 %q 不存在，实际 %v", label, got)
		}
		var parsed notify.ClusterNodeStats
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil || parsed.Requests != 42 || parsed.Blocked != 3 {
			t.Fatalf("写入 stats_json=%s 解析不符: parsed=%+v err=%v", raw, parsed, err)
		}
	})

	t.Run("降级后拒绝写入且旧键迁移也不得生效", func(t *testing.T) {
		svc, database := newClusterTestService(t)
		nodeID := insertApprovedClusterNode(t, database, "edge-daily")
		_, label, err := svc.NodeIdentity(ctx, nodeID)
		if err != nil {
			t.Fatalf("NodeIdentity: %v", err)
		}
		if _, err := database.Exec(`INSERT INTO cluster_node_daily_stats (date,node,stats_json) VALUES (?,?,?)`, date, "edge-daily", `{"legacy":1}`); err != nil {
			t.Fatalf("seed legacy row: %v", err)
		}
		before := dailyStatsRowsByNode(t, svc, date)
		if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
			t.Fatalf("demote: %v", err)
		}

		_, _, callErr := svc.RecordNodeDailyStats(ctx, nodeID, notify.ClusterNodeStats{Date: date, Requests: 9})
		if !errors.Is(callErr, ErrNotMasterNode) {
			t.Fatalf("降级后 RecordNodeDailyStats 必须返回 ErrNotMasterNode，实际 err=%v", callErr)
		}
		after := dailyStatsRowsByNode(t, svc, date)
		if !maps.Equal(before, after) {
			t.Fatalf("报错拒绝的调用不得改动任何统计行：调用前 %v，调用后 %v（裸 name 旧键 %q 与标准标签键 %q）",
				before, after, "edge-daily", label)
		}
	})

	t.Run("最终写入失败时已迁移旧键必须回滚", func(t *testing.T) {
		svc, database := newClusterTestService(t)
		if _, err := database.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
			t.Fatalf("ensure master: %v", err)
		}
		nodeID := insertApprovedClusterNode(t, database, "edge-rollback")
		if _, err := database.Exec(`INSERT INTO cluster_node_daily_stats (date,node,stats_json) VALUES (?,?,?)`, date, "edge-rollback", `{"legacy":7}`); err != nil {
			t.Fatalf("seed legacy row: %v", err)
		}
		if _, err := database.Exec(`CREATE TRIGGER p3w3_02_abort_daily_insert BEFORE INSERT ON cluster_node_daily_stats
			BEGIN SELECT RAISE(ABORT, 'injected daily stats insert failure'); END`); err != nil {
			t.Fatalf("create abort trigger: %v", err)
		}
		before := dailyStatsRowsByNode(t, svc, date)

		_, _, callErr := svc.RecordNodeDailyStats(ctx, nodeID, notify.ClusterNodeStats{Date: date, Requests: 99})
		if callErr == nil {
			t.Fatal("注入 INSERT 失败后 RecordNodeDailyStats 必须返回错误，实际返回 nil")
		}
		after := dailyStatsRowsByNode(t, svc, date)
		if !maps.Equal(before, after) {
			t.Fatalf("最终 upsert 失败时旧键迁移必须回滚，表内容不得部分生效：调用前 %v，调用后 %v", before, after)
		}
	})
}
