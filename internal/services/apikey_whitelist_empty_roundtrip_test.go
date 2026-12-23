package services

// 显式空数组白名单的快照往返形态门：主库 mcp_ip_whitelist='[]'（deny-all）经快照
// 解码为非 nil 空切片后，apply 必须落回显式 '[]'——塌缩成 '' 会把该 Key 从
// 「拒绝所有来源」翻转成「不限制来源」，并把主从 users 节哈希写成恒不一致。

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"lazy-balancer-v2/internal/models"
)

func insertSnapshotKeyForWhitelistRoundTrip(t *testing.T, database *sql.DB, key models.ClusterAPIKey) string {
	t.Helper()
	ctx := context.Background()
	tx, err := database.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	if err := insertSnapshotUsersAndKeys(ctx, tx, models.ClusterSnapshot{APIKeys: []models.ClusterAPIKey{key}}); err != nil {
		t.Fatalf("insert snapshot keys: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	var raw string
	if err := database.QueryRow(`SELECT COALESCE(mcp_ip_whitelist,'') FROM api_keys WHERE name=?`, key.Name).Scan(&raw); err != nil {
		t.Fatalf("read whitelist: %v", err)
	}
	return raw
}

func TestInsertSnapshotUsersAndKeys_explicitEmptyWhitelistStaysDenyAll(t *testing.T) {
	// 第一代：主库带外形态 '[]' → 快照解码为非 nil 空切片 → apply 必须落显式 '[]'
	// （deny-all），不得塌缩为 ''（无白名单 = 全来源放行）。
	_, databaseA := newClusterTestService(t)
	landed := insertSnapshotKeyForWhitelistRoundTrip(t, databaseA, models.ClusterAPIKey{
		ID: 21, Name: "explicit-empty", KeyHash: "h21", KeyPrefix: "p21", CreatedBy: 1,
		IsEnabled: true, CreatedAt: time.Now(), MCPIPWhitelist: []string{},
	})
	if landed != "[]" {
		t.Fatalf("显式空数组白名单落库=%q, want \"[]\"（deny-all 形态必须保留）", landed)
	}

	// 第二代：该从节点升主后再向下一级同步——从库读出的 '[]' 解码仍是非 nil 空
	// 切片，apply 到另一库必须保持 '[]'（往返多次不变）。
	var decoded []string
	if err := json.Unmarshal([]byte(landed), &decoded); err != nil {
		t.Fatalf("decode landed whitelist: %v", err)
	}
	if decoded == nil {
		t.Fatal("夹具前置：'[]' 解码必须得到非 nil 空切片（快照读取同形态）")
	}
	_, databaseB := newClusterTestService(t)
	relanded := insertSnapshotKeyForWhitelistRoundTrip(t, databaseB, models.ClusterAPIKey{
		ID: 21, Name: "explicit-empty", KeyHash: "h21", KeyPrefix: "p21", CreatedBy: 1,
		IsEnabled: true, CreatedAt: time.Now(), MCPIPWhitelist: decoded,
	})
	if relanded != "[]" {
		t.Fatalf("第二次快照同步后白名单=%q, want \"[]\"（两次同步不得把 deny-all 塌缩成不限制）", relanded)
	}

	// nil 对照：无白名单语义落 ''（不限制来源），两种空形态不得混同。
	_, databaseC := newClusterTestService(t)
	if got := insertSnapshotKeyForWhitelistRoundTrip(t, databaseC, models.ClusterAPIKey{
		ID: 22, Name: "nil-whitelist", KeyHash: "h22", KeyPrefix: "p22", CreatedBy: 1,
		IsEnabled: true, CreatedAt: time.Now(),
	}); got != "" {
		t.Fatalf("nil 白名单落库=%q, want ''（无白名单 = 不限制来源）", got)
	}
}
