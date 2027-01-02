package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func newImportRuleTestHandlersWithCapture(t *testing.T) *Handlers {
	t.Helper()
	h := newBackupTestHandlers(t)
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost && (r.URL.Path == "/load" || r.URL.Path == "/config/") {
			_, _ = io.Copy(io.Discard, r.Body)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(fakeCaddy.Close)
	h.cfg.CaddyAdminURL = fakeCaddy.URL
	h.caddyService = services.NewCaddyService(fakeCaddy.URL)
	return h
}

func waitForImportWindowIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for configImportBusy() && time.Now().Before(deadline) {
		waitImportCleanup()
		time.Sleep(10 * time.Millisecond)
	}
	if configImportBusy() {
		t.Fatal("import window still busy after 5s")
	}
}

func TestUpdateRule_enablingUpstreamOfImportedZeroUpstreamRuleChecksDomainConflict(t *testing.T) {
	// Given：导入 enabled=1 但全部上游停用的规则 A（合法导入占位形态）。
	h := newImportRuleTestHandlersWithCapture(t)
	a86SeedLiveAdmin(t)
	domain := "overlap-import.example.test"
	port := 18250
	ruleA := map[string]any{
		"caddy_id": "lb_link7_a", "name": "imported-a", "protocol": "http",
		"domain": domain, "listen_port": port, "enabled": 1, "strategy": "weighted_round_robin",
	}
	upA := map[string]any{"rule_id": "lb_link7_a", "host": "127.0.0.1", "port": 9301, "weight": 1, "enabled": 0}
	body := legacyBackupJSON(t, map[string][]map[string]any{
		"lb_rules": {ruleA}, "upstreams": {upA},
	}, nil, []string{"rules"})
	rec := importBackupShared(h, t, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	waitForImportWindowIdle(t)

	var ruleEnabled, upEnabled int
	if err := db.DB.QueryRow(`SELECT enabled FROM lb_rules WHERE caddy_id='lb_link7_a'`).Scan(&ruleEnabled); err != nil {
		t.Fatalf("read imported rule enabled: %v", err)
	}
	if err := db.DB.QueryRow(`SELECT enabled FROM upstreams WHERE rule_id='lb_link7_a'`).Scan(&upEnabled); err != nil {
		t.Fatalf("read imported upstream enabled: %v", err)
	}
	if ruleEnabled != 1 || upEnabled != 0 {
		t.Fatalf("imported A state rule.enabled=%d up.enabled=%d, want 1/0", ruleEnabled, upEnabled)
	}

	// When：新建同域同端口启用规则 B（A 不占域名，B 创建成功）。
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) { c.Set("user_id", 1); c.Next() })
	router.POST("/rules", h.CreateRule)
	router.PUT("/rules/:caddy_id", h.UpdateRule)
	router.POST("/rules/:caddy_id/enable", h.EnableRule)

	createBody := fmt.Sprintf(`{"name":"rule-b","protocol":"http","domain":%q,"listen_port":%d,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9302,"weight":100,"enabled":true,"protocol":"http"}]}`, domain, port)
	createReq := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(createBody))
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	router.ServeHTTP(createRec, createReq)
	if createRec.Code < 200 || createRec.Code >= 300 {
		t.Fatalf("create rule B status=%d body=%s, want 2xx", createRec.Code, createRec.Body.String())
	}

	// And：经 UpdateRule 把 A 的上游启用——从「不占域名」变为「占域名」，必须命中域名冲突门拒绝。
	putBody := `{"upstreams":[{"host":"127.0.0.1","port":9301,"weight":100,"enabled":true,"protocol":"http"}]}`
	putReq := httptest.NewRequest(http.MethodPut, "/rules/lb_link7_a", strings.NewReader(putBody))
	putReq.Header.Set("Content-Type", "application/json")
	putRec := httptest.NewRecorder()
	router.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusBadRequest && putRec.Code != http.StatusConflict {
		t.Fatalf("enabling A upstream over conflicting B status=%d body=%s, want 400/409 conflict", putRec.Code, putRec.Body.String())
	}
	if !strings.Contains(putRec.Body.String(), "rule.saveDomainConflict") {
		t.Fatalf("PUT response lacks domain conflict message key: %s", putRec.Body.String())
	}

	// Then：库内 A 上游仍为停用、同端口同域仅 B 占用；全局配置可正常渲染且不出现双路由卡死。
	if err := db.DB.QueryRow(`SELECT enabled FROM upstreams WHERE rule_id='lb_link7_a'`).Scan(&upEnabled); err != nil {
		t.Fatal(err)
	}
	if upEnabled != 0 {
		t.Fatalf("A upstream persisted enabled=%d after rejected conflict update, want 0", upEnabled)
	}
	generated := services.GenerateCaddyConfig()
	if message, failed := generated["__lazy_balancer_generation_error"].(string); failed {
		t.Fatalf("global Caddy render failed (double route lockout): %s", message)
	}
	rawGen, _ := json.Marshal(generated)
	var hostCount int
	_ = hostCount
	// 统计全量渲染中该域名的主路由条数（应为 1，即规则 B）。
	var fullCfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []map[string]any `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(rawGen, &fullCfg); err != nil {
		t.Fatal(err)
	}
	for _, srv := range fullCfg.Apps.HTTP.Servers {
		for _, r := range srv.Routes {
			ms, _ := r["match"].([]any)
			for _, mv := range ms {
				m, _ := mv.(map[string]any)
				for _, hv := range m["host"].([]any) {
					if s, ok := hv.(string); ok && s == domain {
						hostCount++
					}
				}
			}
		}
	}
	if hostCount != 1 {
		t.Fatalf("rendered routes matching %s = %d, want 1 (only rule B)", domain, hostCount)
	}
	// 幂等开关门：对零启用上游规则点「启用」返回 200 但必须在 data.warnings 披露暂不接收流量。
	enableReq := httptest.NewRequest(http.MethodPost, "/rules/lb_link7_a/enable", nil)
	enableRec := httptest.NewRecorder()
	router.ServeHTTP(enableRec, enableReq)
	if enableRec.Code != http.StatusOK {
		t.Fatalf("EnableRule on already-enabled zero-upstream rule status=%d body=%s, want 200", enableRec.Code, enableRec.Body.String())
	}
	if !strings.Contains(enableRec.Body.String(), `"no_enabled_upstreams"`) {
		t.Fatalf("EnableRule response must disclose no enabled upstream in data.warnings, got: %s", enableRec.Body.String())
	}
}

func TestEnableRule_zeroUpstreamPlaceholderFromDisabledDisclosesWarning(t *testing.T) {
	// Given：enabled=0 且唯一上游 enabled=0 的占位规则（导入或禁用上游后可达）。
	h := newImportRuleTestHandlersWithCapture(t)
	domain := "placeholder-from-disabled.example.test"
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,health_check_interval,health_check_unhealthy_threshold,health_check_healthy_threshold,enabled) VALUES ('lb_zero_up_c','zero-c','http',?,18253,'weighted_round_robin',10,2,1,0)`, domain); err != nil {
		t.Fatalf("seed disabled placeholder rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_zero_up_c','127.0.0.1',19301,1,0,'http')`); err != nil {
		t.Fatalf("seed disabled upstream: %v", err)
	}

	// When：调用完整 EnableRule（非 originalEnabled 幂等早退分支）。
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules/:caddy_id/enable", h.EnableRule)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/rules/lb_zero_up_c/enable", nil))

	// Then：按零上游占位契约返回 200，但响应 data.warnings 含披露标识且库内规则 enabled=1。
	if rec.Code != http.StatusOK {
		t.Fatalf("EnableRule placeholder status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var body struct {
		Data struct {
			Warnings []string `json:"warnings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	found := false
	for _, w := range body.Data.Warnings {
		if w == "no_enabled_upstreams" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected warnings to contain no_enabled_upstreams, got %+v (body=%s)", body.Data.Warnings, rec.Body.String())
	}
	var enabledFlag int
	if err := db.DB.QueryRow(`SELECT enabled FROM lb_rules WHERE caddy_id='lb_zero_up_c'`).Scan(&enabledFlag); err != nil || enabledFlag != 1 {
		t.Fatalf("rule enabled=%d err=%v, want 1", enabledFlag, err)
	}
}
