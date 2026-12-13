package handlers

// IPv6 数据源开关端点与同族写端点同口径：超限请求体在绑定解析前按
// 「请求体过大」413 拒绝（guardConfiguredJSONBody 同一族），不得把超限
// 交给 ShouldBindJSON 后折成 200/400 的另一类结果。

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestSetIP2RegionV6Enabled_oversizedBodyReturns413(t *testing.T) {
	setupIP2RegionHandlerTest(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET request_body_max_size_mb=1 WHERE id=1`); err != nil {
		t.Fatalf("seed body limit: %v", err)
	}
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	adminURL := dead.URL
	dead.Close()
	h := &Handlers{cfg: &config.Config{CaddyAdminURL: adminURL}, caddyService: services.NewCaddyService(adminURL)}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PUT("/security/ip2region/v6-enabled", h.SetIP2RegionV6Enabled)

	// 合法 JSON、但 Content-Length 超过配置上限：预检必须 413。
	pad := bytes.Repeat([]byte("x"), 2<<20)
	raw := append([]byte(`{"enabled":true,"pad":"`), pad...)
	raw = append(raw, []byte(`"}`)...)
	body := bytes.NewReader(raw)
	req := httptest.NewRequest(http.MethodPut, "/security/ip2region/v6-enabled", body)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d, want 413（超限请求体必须在绑定解析前拒绝）", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "common.requestBodyTooLarge") {
		t.Fatalf("响应缺 messageKey common.requestBodyTooLarge: %s", rec.Body.String())
	}
}
