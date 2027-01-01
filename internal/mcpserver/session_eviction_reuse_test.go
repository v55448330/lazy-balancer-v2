package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

// TestSessionEvictionReuseNotGhost 验证空闲超 30 分钟被清理的 MCP 会话再次沿用
// 旧会话 ID 请求时，要么被明确拒绝（需重新握手），要么重新登记回管理表可管可断，
// 绝不成为管理页不可见、无法强制断开、收不到推送的「幽灵会话」。
func TestSessionEvictionReuseNotGhost(t *testing.T) {
	// Given 会话 expiredID 与未超时会话 freshID 均已 initialize 并登记在 mcp_sessions
	withIsolatedMCPDatabase(t)
	rest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"ok":true}}`))
	}))
	defer rest.Close()

	prevPush := pushTargetServer.Load()
	t.Cleanup(func() { pushTargetServer.Store(prevPush) })

	const userID = 7
	handler := sessionRegistryTestHandler(t, rest.URL, rest.Client(), userID, 42)
	srv := pushTargetServer.Load()
	if srv == nil {
		t.Fatal("pushTargetServer not registered")
	}

	expiredID := initializeMCPSession(t, handler)
	freshID := initializeMCPSession(t, handler)
	t.Cleanup(func() {
		srv.UnregisterSession(context.Background(), expiredID)
		srv.UnregisterSession(context.Background(), freshID)
	})

	// expiredID 空闲超过 30 分钟；freshID 仅空闲 5 分钟
	if _, err := db.DB.Exec(`UPDATE mcp_sessions SET last_seen='2020-01-01 00:00:00' WHERE session_id=?`, expiredID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE mcp_sessions SET last_seen=datetime('now','-5 minutes') WHERE session_id=?`, freshID); err != nil {
		t.Fatal(err)
	}

	// When 执行周期性 30 分钟空闲会话清理
	notify.CleanupExpiredMCPSessions(context.Background())

	// Then 前置：过期会话行已被清理、未超时会话行保留且可正常继续使用
	var expiredRowsAfterClean, freshRowsAfterClean int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id=?`, expiredID).Scan(&expiredRowsAfterClean)
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id=?`, freshID).Scan(&freshRowsAfterClean)
	if expiredRowsAfterClean != 0 || freshRowsAfterClean != 1 {
		t.Fatalf("cleanup precondition: expired rows=%d (want 0), fresh rows=%d (want 1)", expiredRowsAfterClean, freshRowsAfterClean)
	}
	freshResp := postMCPJSON(t, handler, freshID, `{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	if freshResp.Code != http.StatusOK {
		t.Fatalf("non-expired session affected by cleanup: ping status=%d body=%s", freshResp.Code, freshResp.Body.String())
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id=?`, freshID).Scan(&freshRowsAfterClean); err != nil || freshRowsAfterClean != 1 {
		t.Fatalf("non-expired session lost registration after ping: rows=%d err=%v", freshRowsAfterClean, err)
	}

	// When 客户端沿用同一个已过期的旧会话 ID 继续发起调用
	resume := postMCPJSON(t, handler, expiredID, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"list_rules","arguments":{}}}`)
	var rowsAfterResume int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM mcp_sessions WHERE session_id=?`, expiredID).Scan(&rowsAfterResume); err != nil {
		t.Fatal(err)
	}

	// Then 合法契约二选一：
	// A) 拒绝旧会话（404/410 要求重建），且不在 mcp_sessions 残留活跃行；
	// B) 无感续用但重新登记回 mcp_sessions（管理表可查、推送可达、面板可强制断开）。
	rejected := resume.Code == http.StatusNotFound || resume.Code == http.StatusGone
	reRegistered := resume.Code == http.StatusOK && rowsAfterResume == 1
	if !rejected && !reRegistered {
		t.Fatalf("evicted session reused old ID became an unmanaged ghost: http=%d mcp_sessions_rows=%d body=%q (want 404/410 session rebuild or re-registered row in mcp_sessions)",
			resume.Code, rowsAfterResume, resume.Body.String())
	}

	if rejected {
		if rowsAfterResume != 0 {
			t.Fatalf("rejected stale session still has %d rows in mcp_sessions", rowsAfterResume)
		}
		return
	}

	// 若走重新登记路径：推送应能到达该会话，且管理员强制断开立即生效
	pushTitle := "re-registered-session-push-marker"
	pushToUserSessions(srv, userID, notify.Message{EventType: "cert.failed", Level: "critical", Title: pushTitle})
	pushResp := postMCPJSON(t, handler, expiredID, `{"jsonrpc":"2.0","id":11,"method":"ping"}`)
	if !strings.Contains(pushResp.Body.String(), pushTitle) {
		t.Fatalf("re-registered session did not receive push in next response: %s", pushResp.Body.String())
	}
	deleted, err := DisconnectSession(expiredID)
	if err != nil || !deleted {
		t.Fatalf("admin DisconnectSession on re-registered session = (%v,%v), want deleted=true", deleted, err)
	}
	afterDisconnect := postMCPJSON(t, handler, expiredID, `{"jsonrpc":"2.0","id":12,"method":"ping"}`)
	if afterDisconnect.Code != http.StatusNotFound {
		t.Fatalf("request after admin disconnect status=%d, want 404", afterDisconnect.Code)
	}
}
