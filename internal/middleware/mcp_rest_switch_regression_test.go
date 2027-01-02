package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/mcpserver"
	"lazy-balancer-v2/internal/services"
)

// REST 端点 /api/v1/mcp/tools 与 /api/v1/mcp/ops-playbook 是普通 business REST
// 路由，不是 /api/v1/mcp 传输端点：全局 api_enabled 关闭时必须 503、Key 级
// api_enabled=0 时必须 403，恢复开启后 200 且计入 REST 接入统计；内部 MCP 回环
// 转发（带内部认证头）保持豁免。
func TestAPIKeyAuth_MCPRestPathsRespectRestSwitches(t *testing.T) {
	router := newMiddlewareTestRouter(t)
	const key = "lb_sk_mcp_rest_switch_key_991"
	const userID = 9813
	addClusterRouteTestAPIKey(t, userID, "mcprest", "admin", key)

	upsertSetting := func(k, v string) {
		t.Helper()
		if _, err := db.DB.Exec(`INSERT INTO notify_settings (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			t.Fatalf("upsert %s: %v", k, err)
		}
	}
	paths := []string{"/api/v1/mcp/tools", "/api/v1/mcp/ops-playbook"}

	// ① 全局 REST 关 + 全局 MCP 关、Key 两开关全开：REST 端点必须 503。
	upsertSetting("notify.api_enabled", "0")
	upsertSetting("notify.mcp_enabled", "0")
	for _, p := range paths {
		rec := requestWithAPIKey(router, http.MethodGet, p, key)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("全局 REST 关闭时 GET %s status=%d body=%s, want 503", p, rec.Code, rec.Body.String())
		}
		if body := rec.Body.String(); !strings.Contains(body, "apikey.restApiDisabled") {
			t.Fatalf("GET %s body=%s, want message_key apikey.restApiDisabled", p, body)
		}
	}

	// 内部回环（MCP 工具执行回合）不受 REST 开关阻断。
	internalReq := httptest.NewRequest(http.MethodGet, "/api/v1/mcp/tools", nil)
	internalReq.Header.Set("X-API-Key", key)
	internalReq.Header.Set(mcpserver.InternalAuthHeader, internalMCPAuthSecret)
	internalRec := httptest.NewRecorder()
	router.ServeHTTP(internalRec, internalReq)
	if internalRec.Code != http.StatusOK {
		t.Fatalf("内部 MCP 回环 GET /api/v1/mcp/tools status=%d, want 200", internalRec.Code)
	}

	// ② 全局 REST 开、Key 级 api_enabled=0：REST 端点必须 403。
	upsertSetting("notify.api_enabled", "1")
	if _, err := db.DB.Exec(`UPDATE api_keys SET api_enabled=0 WHERE created_by=?`, userID); err != nil {
		t.Fatalf("disable key api_enabled: %v", err)
	}
	for _, p := range paths {
		rec := requestWithAPIKey(router, http.MethodGet, p, key)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Key api_enabled=0 时 GET %s status=%d body=%s, want 403", p, rec.Code, rec.Body.String())
		}
		if body := rec.Body.String(); !strings.Contains(body, "apikey.apiAccessDisabled") {
			t.Fatalf("GET %s body=%s, want message_key apikey.apiAccessDisabled", p, body)
		}
	}

	// ③ 重新开启 Key 级 api_enabled：恢复 200 且计入 REST 接入统计。
	if _, err := db.DB.Exec(`UPDATE api_keys SET api_enabled=1 WHERE created_by=?`, userID); err != nil {
		t.Fatalf("re-enable key api_enabled: %v", err)
	}
	before := services.GetRESTCallOverview().TodayCalls
	for _, p := range paths {
		rec := requestWithAPIKey(router, http.MethodGet, p, key)
		if rec.Code != http.StatusOK {
			t.Fatalf("恢复开启后 GET %s status=%d body=%s, want 200", p, rec.Code, rec.Body.String())
		}
	}
	if got := services.GetRESTCallOverview().TodayCalls; got != before+2 {
		t.Fatalf("REST 调用统计增量=%d, want 2（/mcp/tools 与 /mcp/ops-playbook 属普通 REST）", got-before)
	}
}
