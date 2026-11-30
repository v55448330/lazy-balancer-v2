package services

// MCP 会话清理的角色覆盖契约：MCP 会话行是节点本地状态（在线 Agent 页以
// 表内行即在线），过期清理不能只挂在主节点投递主循环上——从节点长期运行
// 会积累幽灵会话行。从节点分支（RunTicker bootstrap 立即首跑）也必须执行
// 同一轮清理；主节点分支既有清理行为保持不变。

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// seedMCPSessionCleanupRows 造一条过期行（last_seen 超清理阈值 30 分钟）
// 与一条活跃行，返回两者 session_id。
func seedMCPSessionCleanupRows(t *testing.T, expiredID, activeID string) {
	t.Helper()
	for _, tc := range []struct {
		id     string
		seenAt string
	}{
		{expiredID, `datetime('now','-40 minutes')`},
		{activeID, `datetime('now')`},
	} {
		if _, err := db.DB.Exec(`INSERT INTO mcp_sessions
			(session_id, user_id, api_key_id, ip, first_seen, last_seen)
			VALUES (?, 1, 1, '10.0.0.8', datetime('now','-45 minutes'), `+tc.seenAt+`)`, tc.id); err != nil {
			t.Fatalf("seed mcp session %s: %v", tc.id, err)
		}
	}
}

func countMCPSessionRows(t *testing.T, sessionID string) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id=?`, sessionID).Scan(&n); err != nil {
		t.Fatalf("count mcp session %s: %v", sessionID, err)
	}
	return n
}

// pollMCPSessionGone 轮询等待会话行被清理；超时仍存在返回 false（由用例
// 决定失败文案），保留行断言不轮询、直接读终值。
func pollMCPSessionGone(t *testing.T, sessionID string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if countMCPSessionRows(t, sessionID) == 0 {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return countMCPSessionRows(t, sessionID) == 0
}

// Given 从节点角色（IsMaster=false）上的 notification-delivery 常驻任务，
// 库中已有过期与活跃 MCP 会话行（播种先于换代，保证从节点的 bootstrap
// 首跑能看到它们）。
// When 任务 Run 体以从节点分支跑过一轮（RunTicker bootstrap 立即首跑）。
// Then 过期行被删除、活跃行保留——清理不再只属于主节点分支。
func TestNotificationDelivery_slaveRunCleansExpiredMCPSessions(t *testing.T) {
	te := newWireTestEngine(t)
	// 播种先于角色换代：主节点代的清理 tick（10s）远未到点，行不会在
	// 换代前被主分支误清；从节点代 bootstrap 首跑必然见到这两行。
	const expiredID = "sess-slave-expired"
	const activeID = "sess-slave-active"
	seedMCPSessionCleanupRows(t, expiredID, activeID)

	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	te.SetRole(false) // RestartOnRoleFlip：投递任务换代为从节点分支
	te.StartLoop("notification-delivery")

	if !pollMCPSessionGone(t, expiredID, 8*time.Second) {
		t.Fatalf("从节点投递任务跑过一轮后，过期 MCP 会话行仍未清理（清理只挂在主节点分支）")
	}
	if got := countMCPSessionRows(t, activeID); got != 1 {
		t.Fatalf("从节点清理误删活跃 MCP 会话行（剩余 %d 行），want 1", got)
	}
}

// Given 主节点角色上的 notification-delivery（既有正确行为基线钉）。
// When 主节点分支（投递主循环）过清理节拍。
// Then 过期行同样被删除、活跃行保留——修复不得在补从节点分支时破坏
// 主节点分支（例如重构投递循环时把清理从节拍里丢掉）。
func TestNotificationDelivery_masterRunStillCleansExpiredMCPSessions(t *testing.T) {
	te := newWireTestEngine(t)
	const expiredID = "sess-master-expired"
	const activeID = "sess-master-active"
	seedMCPSessionCleanupRows(t, expiredID, activeID)
	te.StartLoop("notification-delivery") // 默认角色即主节点，显式重申启动意图

	if !pollMCPSessionGone(t, expiredID, 18*time.Second) {
		t.Fatalf("主节点投递主循环过清理节拍后，过期 MCP 会话行仍未清理（主分支行为被破坏）")
	}
	if got := countMCPSessionRows(t, activeID); got != 1 {
		t.Fatalf("主节点清理误删活跃 MCP 会话行（剩余 %d 行），want 1", got)
	}
}
