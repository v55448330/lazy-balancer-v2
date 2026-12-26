package middleware

// 场景防护三路由的权限装配钉测（计划第 4 节）：写族（PUT apply、POST reset）
// 与其它安全写端点同门——从节点只读 403、非管理员 403；读视图（GET）从节点
// 可读。契约钉在生产路由表（SetupRouter）上，自建裸 router 不验证装配。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func scenarioRouteRequest(t *testing.T, router *gin.Engine, method, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestSetupRouter_scenarioRouteGuards 场景三路由的守卫装配：
//   - 从节点（is_master=0）：写族 403（readOnlyGuard）、GET 视图 200；
//   - 主节点非管理员 Key：写族 403（adminOnly）、GET 视图放行；
//   - 主节点管理员 Key：写族通过守卫（业务码 200/400 由 handler 决定，不得 403）。
func TestSetupRouter_scenarioRouteGuards(t *testing.T) {
	router := newMiddlewareTestRouter(t)
	adminKey := "lb_sk_scenario-admin"
	addClusterRouteTestAPIKey(t, 211, "scenario-admin", "admin", adminKey)
	userKey := "lb_sk_scenario-user"
	addClusterRouteTestAPIKey(t, 212, "scenario-user", "user", userKey)

	// 主节点：非管理员写 403、管理员写过守卫、读全员放行。
	if rec := scenarioRouteRequest(t, router, http.MethodPut, "/api/v1/security/scenarios/apply", userKey, `{"intent":{}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("非管理员 apply status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if rec := scenarioRouteRequest(t, router, http.MethodPost, "/api/v1/security/scenarios/webAttack/reset", userKey, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("非管理员 reset status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/security/scenarios/apply", `{"intent":{}}`},
		{http.MethodPost, "/api/v1/security/scenarios/webAttack/reset", ""},
	} {
		if rec := scenarioRouteRequest(t, router, tc.method, tc.path, adminKey, tc.body); rec.Code == http.StatusForbidden {
			t.Fatalf("管理员 %s %s 被拒 403 body=%s（守卫装配缺写权限）", tc.method, tc.path, rec.Body.String())
		}
	}
	if rec := scenarioRouteRequest(t, router, http.MethodGet, "/api/v1/security/scenarios", userKey, ""); rec.Code == http.StatusForbidden {
		t.Fatalf("只读视图被误拦 body=%s", rec.Body.String())
	}

	// 从节点：写族 403、读放行。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatalf("set slave: %v", err)
	}
	if rec := scenarioRouteRequest(t, router, http.MethodPut, "/api/v1/security/scenarios/apply", adminKey, `{"intent":{}}`); rec.Code != http.StatusForbidden {
		t.Fatalf("从节点 apply status=%d body=%s, want 403（从节点只读）", rec.Code, rec.Body.String())
	}
	if rec := scenarioRouteRequest(t, router, http.MethodPost, "/api/v1/security/scenarios/webAttack/reset", adminKey, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("从节点 reset status=%d body=%s, want 403（从节点只读）", rec.Code, rec.Body.String())
	}
	if rec := scenarioRouteRequest(t, router, http.MethodGet, "/api/v1/security/scenarios", adminKey, ""); rec.Code == http.StatusForbidden {
		t.Fatalf("从节点读视图被误拦 body=%s", rec.Body.String())
	}
}
