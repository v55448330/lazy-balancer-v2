package middleware

// 面板守卫中间件钉测：未启用放行 / 启用+拦截档 403（API 键化、页面纯文本）/
// 回环恒放行 / 观察档放行 / CIDR 条目匹配放行。判定输入从启用且绑定的
// 后台保护策略行与引用地址推导，夹具直接写策略行与绑定表。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func newPanelGuardTestDB(t *testing.T) {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		restoreTestDBHandles(oldDB, oldMetricsDB, oldAuditDB)
	})
}

func seedPanelGuardList(t *testing.T, entries string) {
	t.Helper()
	var items []struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal([]byte(entries), &items); err != nil {
		t.Fatalf("parse seed entries: %v", err)
	}
	parts := make([]string, 0, len(items))
	for _, it := range items {
		parts = append(parts, it.Value)
	}
	intent, err := services.LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load scenario intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	paramsRaw, _ := json.Marshal(map[string]any{"allowed_addresses": parts})
	intent.Params[models.SecurityScenarioAdminProtect] = paramsRaw
	if err := services.SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatalf("save adminProtect intent: %v", err)
	}
}

func panelGuardRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(panelGuardMiddleware())
	r.GET("/api/v1/ping", func(c *gin.Context) { c.String(http.StatusOK, "pong") })
	r.GET("/", func(c *gin.Context) { c.String(http.StatusOK, "page") })
	return r
}

func TestPanelGuardMiddleware(t *testing.T) {
	newPanelGuardTestDB(t)
	r := panelGuardRouter()

	// 未启用：放行。
	res := httptest.NewRecorder()
	r.ServeHTTP(res, httptest.NewRequest("GET", "/api/v1/ping", nil))
	if res.Code != http.StatusOK {
		t.Fatalf("未启用应放行，得到 %d", res.Code)
	}

	// 启用（平台原生：意图 adminProtect 总开关开 + allowed_addresses 两地址）。
	seedPanelGuardList(t, `[{"value":"203.0.113.9"},{"value":"198.51.100.0/24"}]`)

	// 允许名单内（精确 IP）放行。
	res = httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/ping", nil)
	req.RemoteAddr = "203.0.113.9:51000"
	r.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("名单内精确 IP 应放行，得到 %d", res.Code)
	}

	// 允许名单内（CIDR）放行。
	res = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/ping", nil)
	req.RemoteAddr = "198.51.100.77:51001"
	r.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("名单内网段应放行，得到 %d", res.Code)
	}

	// 拦截档：名单外 /api/ 键化 403。
	res = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/ping", nil)
	req.RemoteAddr = "192.0.2.66:51002"
	r.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden {
		t.Fatalf("名单外应 403，得到 %d", res.Code)
	}
	if !strings.Contains(res.Body.String(), "security.panelGuardBlocked") {
		t.Fatalf("API 拦截应带稳定键: %s", res.Body.String())
	}

	// 拦截档：名单外页面纯 403（非 JSON）。
	res = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.66:51003"
	r.ServeHTTP(res, req)
	if res.Code != http.StatusForbidden || strings.Contains(res.Body.String(), "message_key") {
		t.Fatalf("页面拦截应为纯 403 文本，得到 %d %s", res.Code, res.Body.String())
	}

	// 回环恒放行（healthcheck 通道）。
	res = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/ping", nil)
	req.RemoteAddr = "127.0.0.1:51004"
	r.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("回环应恒放行，得到 %d", res.Code)
	}

	// 观察档（每场景处置覆盖 detection）：名单外放行。
	intentObs, err := services.LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load scenario intent for observe: %v", err)
	}
	intentObs.ModeOverrides[models.SecurityScenarioAdminProtect] = "detection"
	if err := services.SaveSecurityScenarioIntent(intentObs, 1); err != nil {
		t.Fatalf("set intent detection mode: %v", err)
	}
	res = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/ping", nil)
	req.RemoteAddr = "192.0.2.66:51005"
	r.ServeHTTP(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("观察档应放行，得到 %d", res.Code)
	}
}
