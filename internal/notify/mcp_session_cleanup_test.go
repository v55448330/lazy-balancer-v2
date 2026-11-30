package notify

// MCP 会话过期清理契约：清理入口必须可被外部调用方（投递 daemon 的
// 从节点分支等）复用，且语义为「删行」——在线 Agent 页以表内行即在线，
// 30 分钟无活动的会话行删除后页面即呈现离线。

import (
	"context"
	"database/sql"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// newMCPSessionsDB 建本契约所需最小表（mcp_sessions），并临时替换全局句柄。
func newMCPSessionsDB(t *testing.T) *sql.DB {
	t.Helper()
	old := db.DB
	database, err := sql.Open("sqlite", t.TempDir()+"/notify-mcp-sessions.db")
	if err != nil {
		t.Fatal(err)
	}
	db.DB = database
	t.Cleanup(func() {
		db.DB = old
		database.Close()
	})
	if _, err := database.Exec(`
CREATE TABLE mcp_sessions (
	session_id TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	api_key_id INTEGER NOT NULL,
	ip TEXT NOT NULL DEFAULT '',
	user_agent TEXT DEFAULT '',
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL
);`); err != nil {
		t.Fatal(err)
	}
	return database
}

func mustSeedMCPSession(t *testing.T, database *sql.DB, sessionID, lastSeenExpr string) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO mcp_sessions
		(session_id, user_id, api_key_id, ip, first_seen, last_seen)
		VALUES (?, 1, 1, '10.0.0.9', datetime('now','-45 minutes'), `+lastSeenExpr+`)`, sessionID); err != nil {
		t.Fatalf("seed mcp session %s: %v", sessionID, err)
	}
}

func countMCPSession(t *testing.T, database *sql.DB, sessionID string) int {
	t.Helper()
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id=?`, sessionID).Scan(&n); err != nil {
		t.Fatalf("count mcp session %s: %v", sessionID, err)
	}
	return n
}

// Given 一条 last_seen 已超 30 分钟的过期会话行与一条活跃会话行。
// When CleanupExpiredMCPSessions 执行一轮。
// Then 过期行被删除（表内即在线的语义），活跃行保留。
func TestCleanupExpiredMCPSessions_removesStaleRowsKeepsActive(t *testing.T) {
	database := newMCPSessionsDB(t)
	mustSeedMCPSession(t, database, "sess-expired", `datetime('now','-40 minutes')`)
	mustSeedMCPSession(t, database, "sess-active", `datetime('now')`)

	CleanupExpiredMCPSessions(context.Background())

	if got := countMCPSession(t, database, "sess-expired"); got != 0 {
		t.Fatalf("过期 MCP 会话行未被清理（剩余 %d 行），在线 Agent 页将持续显示幽灵会话", got)
	}
	if got := countMCPSession(t, database, "sess-active"); got != 1 {
		t.Fatalf("活跃 MCP 会话行被误删（剩余 %d 行），want 1", got)
	}
}
