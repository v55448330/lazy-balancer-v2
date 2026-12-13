package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// CreateRule 支持显式 enabled（缺省=启用，显式 false=禁用）----

func TestCreateRule_persists_explicit_enabled_false(t *testing.T) {
	// Given：UI 复制向导以 enabled:false 创建副本（预览展示「禁用」）
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	body := `{"name":"copy","protocol":"tcp","listen_port":17001,"enabled":false,` +
		`"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,` +
		`"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：落库终态必须为禁用
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s, want 201", response.Code, response.Body.String())
	}
	var enabled int
	if err := db.DB.QueryRow(`SELECT IIF(enabled IN ('1',1),1,0) FROM lb_rules WHERE listen_port=17001`).Scan(&enabled); err != nil {
		t.Fatalf("read created rule: %v", err)
	}
	if enabled != 0 {
		t.Fatalf("created rule enabled=%d, want 0 (explicit enabled:false must persist disabled)", enabled)
	}
}

func TestCreateRule_defaults_to_enabled_when_field_absent(t *testing.T) {
	// Given：不带 enabled 字段的历史调用方（向后兼容）
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	body := `{"name":"classic","protocol":"tcp","listen_port":17002,` +
		`"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,` +
		`"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：缺省保持创建即启用
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s, want 201", response.Code, response.Body.String())
	}
	var enabled int
	if err := db.DB.QueryRow(`SELECT IIF(enabled IN ('1',1),1,0) FROM lb_rules WHERE listen_port=17002`).Scan(&enabled); err != nil {
		t.Fatalf("read created rule: %v", err)
	}
	if enabled != 1 {
		t.Fatalf("created rule enabled=%d, want 1 (absent enabled must default to enabled)", enabled)
	}
}

// UpdateRule 的 TCP 三字段指针化（nil=沿用存量，显式 0=真实零值）----

func seedTCPRuleForZeroMerge(t *testing.T, caddyID string, listenPort int) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,
		health_check_path,health_check_interval,health_check_timeout,health_check_unhealthy_threshold,health_check_healthy_threshold,
		enable_active_health_check,tcp_health_check_port,tcp_proxy_protocol,tcp_try_duration,tcp_try_interval,
		request_body_max_size_mb,upstream_keepalive_timeout,server_tokens_hidden,
		enable_tls,tls_source,acme_config_id,ca_provider_id,tls_cert,tls_key,tls_http_redirect,
		enable_compress,compress_types,enabled,created_by,host_header,log_enabled,
		custom_routes_enabled,
		proxy_dial_timeout,proxy_response_header_timeout,proxy_read_timeout,proxy_write_timeout,proxy_stream_timeout,proxy_flush_interval,proxy_stream_close_delay)
		VALUES (?,'tcp-zero','','tcp','',?,'weighted_round_robin',
		'',10,5,3,2,
		0,9001,0,5000,300,
		0,0,0,
		0,'manual',0,0,'','',0,
		1,'gzip',1,0,'',0,
		0,
		0,0,0,0,0,0,0)`, caddyID, listenPort); err != nil {
		t.Fatalf("seed tcp rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES (?,'127.0.0.1',9000,1,1,'tcp')`, caddyID); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
}

func readTCPZeroFields(t *testing.T, caddyID string) (hcPort, tryDuration, tryInterval int) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT COALESCE(tcp_health_check_port,0), COALESCE(tcp_try_duration,0), COALESCE(tcp_try_interval,0)
		FROM lb_rules WHERE caddy_id = ?`, caddyID).Scan(&hcPort, &tryDuration, &tryInterval); err != nil {
		t.Fatalf("read tcp rule fields: %v", err)
	}
	return
}

func TestUpdateRule_persists_explicit_zero_tcp_fields(t *testing.T) {
	// Given：存量 TCP 规则带非零重试窗口/间隔与自定义检查端口
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	seedTCPRuleForZeroMerge(t, "lb_tcpzero", 17003)
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	body := `{"name":"zeroed","tcp_try_duration":0,"tcp_try_interval":0,"tcp_health_check_port":0}`
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_tcpzero", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When：部分更新显式清零（UI 文案承诺 0=不重试/默认间隔/跟随上游端口）
	router.ServeHTTP(response, request)

	// Then：DB 终态必须为真实 0
	if response.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	hcPort, tryDuration, tryInterval := readTCPZeroFields(t, "lb_tcpzero")
	if hcPort != 0 || tryDuration != 0 || tryInterval != 0 {
		t.Fatalf("explicit zeros must persist: tcp_health_check_port=%d tcp_try_duration=%d tcp_try_interval=%d, want all 0", hcPort, tryDuration, tryInterval)
	}
}

func TestUpdateRule_keeps_tcp_fields_when_absent(t *testing.T) {
	// Given：同上存量；请求不携带 TCP 三字段（部分更新语义 nil=沿用）
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	seedTCPRuleForZeroMerge(t, "lb_tcpkeep", 17004)
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_tcpkeep", strings.NewReader(`{"name":"kept"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：存量值保留
	if response.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	hcPort, tryDuration, tryInterval := readTCPZeroFields(t, "lb_tcpkeep")
	if hcPort != 9001 || tryDuration != 5000 || tryInterval != 300 {
		t.Fatalf("absent fields must keep existing: tcp_health_check_port=%d tcp_try_duration=%d tcp_try_interval=%d, want 9001/5000/300", hcPort, tryDuration, tryInterval)
	}
}

// 监听端口不得与本进程管理端口（面板口/Caddy admin 口）冲突 ----

func TestCreateRule_rejects_configured_admin_panel_port(t *testing.T) {
	// Given：部署把管理面板端口配置为 8800（非硬编码默认 8000）
	handler := newRuleFeatureTestHandlers(t)
	handler.cfg.Port = 8800
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	body := `{"name":"panel-port","protocol":"tcp","listen_port":8800,` +
		`"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,` +
		`"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：拒绝占用管理端口
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "管理端口") {
		t.Fatalf("create on panel port status=%d body=%s, want 400 管理端口", response.Code, response.Body.String())
	}
}

func TestUpdateRule_rejects_configured_admin_panel_port(t *testing.T) {
	// Given：存量 TCP 规则（18080），部署面板端口 8800，更新尝试迁到 8800
	handler := newRuleFeatureTestHandlers(t)
	handler.cfg.Port = 8800
	gin.SetMode(gin.TestMode)
	seedTCPRuleForZeroMerge(t, "lb_panelport", 18080)
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_panelport", strings.NewReader(fmt.Sprintf(`{"name":"migrate","listen_port":%d}`, 8800)))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：拒绝占用管理端口
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "管理端口") {
		t.Fatalf("update to panel port status=%d body=%s, want 400 管理端口", response.Code, response.Body.String())
	}
}

// 契约口径（勘误：读侧 COALESCE 归一并未退役）：health_check_timeout 在
// fresh DDL 为 NOT NULL 值型列（db.go DEFAULT 2），存量库 NULL 由启动回填报
// 2（updateWhere health_check_timeout IS NULL OR <=0）；读投影 lbRuleColumns
// 仍保留 COALESCE(health_check_timeout, db.DefaultHealthCheckTimeout) 作 NULL
// 兜底（rules_lifecycle_test 投影常量绑定钉测 + rules_audit_test 的 NULL 行
// ListRules 回退 2 断言为活契约）。本用例钉的是另一半：非 NULL 库值原样
// 展示，无缺省替换。

func TestListRules_displaysStoredHealthCheckTimeoutVerbatim(t *testing.T) {
	// Given：治理后合法落库值（如 7）——列表接口原样展示，不替换默认
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled,health_check_timeout)
		VALUES ('lb_hcnull','hc-null','http','hcnull.example.test',18083,'weighted_round_robin',1,7)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol) VALUES ('lb_hcnull','127.0.0.1',9000,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	router := gin.New()
	router.GET("/rules", handler.ListRules)
	request := httptest.NewRequest(http.MethodGet, "/rules", nil)
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：列表响应中该规则的 health_check_timeout 原样回显库值 7（无缺省替换）
	if response.Code != http.StatusOK {
		t.Fatalf("list rules status=%d body=%s", response.Code, response.Body.String())
	}
	var listed struct {
		Code int `json:"code"`
		Data []struct {
			CaddyID            string `json:"caddy_id"`
			HealthCheckTimeout int    `json:"health_check_timeout"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode list rules: %v", err)
	}
	for _, rule := range listed.Data {
		if rule.CaddyID != "lb_hcnull" {
			continue
		}
		if rule.HealthCheckTimeout != 7 {
			t.Fatalf("stored health_check_timeout read back as %d, want 7 (库值直读，无默认替换)", rule.HealthCheckTimeout)
		}
		return
	}
	t.Fatalf("seeded rule lb_hcnull missing from list response: %s", response.Body.String())
}

// caddy-config 响应并列返回规则全部路由（主路由+路径路由等兄弟路由）----

func TestGetRuleCaddyConfig_returns_sibling_path_routes(t *testing.T) {
	// Given：启用自定义路由的规则；运行配置含其主路由与两条路径路由（及其他规则路由）
	initializeRuleFeatureTestDB(t)
	runningConfig := `{"apps":{"http":{"servers":{"http_8080":{"listen":[":8080"],"routes":[` +
		`{"@id":"lb_other","handle":[]},` +
		`{"@id":"lb_ctx","match":[{"host":["ctx.example.test"]}],"handle":[{"handler":"static_response"}]},` +
		`{"@id":"lb_ctx_path_0","match":[{"host":["ctx.example.test"],"path":["/a","/a/*"]}],"handle":[]},` +
		`{"@id":"lb_ctx_path_1","match":[{"host":["ctx.example.test"],"path":["/b"]}],"handle":[]}` +
		`]}}}}}`
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/config/":
			_, _ = response.Write([]byte(runningConfig))
		case request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/id/"):
			_, _ = response.Write([]byte(`{"@id":"lb_ctx","match":[{"host":["ctx.example.test"]}],"handle":[{"handler":"static_response"}]}`))
		default:
			_, _ = response.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(fakeCaddy.Close)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled,custom_routes_enabled)
		VALUES ('lb_ctx','ctx','http','ctx.example.test',8080,'weighted_round_robin',1,1)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol) VALUES ('lb_ctx','127.0.0.1',9000,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	handler := &Handlers{
		cfg:          &config.Config{CaddyAdminURL: fakeCaddy.URL},
		caddyService: services.NewCaddyService(fakeCaddy.URL),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/rules/:caddy_id/caddy-config", handler.GetRuleCaddyConfig)
	request := httptest.NewRequest(http.MethodGet, "/rules/lb_ctx/caddy-config", nil)
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：config.routes 含主路由+两条路径路由（按运行顺序），不含他规则路由
	if response.Code != http.StatusOK {
		t.Fatalf("caddy-config status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Code int `json:"code"`
		Data struct {
			Config struct {
				Route  map[string]interface{}   `json:"route"`
				Routes []map[string]interface{} `json:"routes"`
			} `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode caddy-config: %v", err)
	}
	if payload.Data.Config.Route["@id"] != "lb_ctx" {
		t.Fatalf("config.route @id=%v, want lb_ctx (向后兼容保留)", payload.Data.Config.Route["@id"])
	}
	var ids []string
	for _, route := range payload.Data.Config.Routes {
		ids = append(ids, fmt.Sprintf("%v", route["@id"]))
	}
	if strings.Join(ids, ",") != "lb_ctx,lb_ctx_path_0,lb_ctx_path_1" {
		t.Fatalf("config.routes @ids=%v, want [lb_ctx lb_ctx_path_0 lb_ctx_path_1]（含主路由、按运行顺序、排除他规则）", ids)
	}
}

// UpdateRule 健康检查双阈值指针化 ----
// （nil=沿用存量，显式值落库；显式 0 不是「沿用存量」也不是渲染默认——
// 写入侧要求 ≥1，显式 0 直接 400）

func seedHCThresholdRule(t *testing.T, caddyID string, listenPort int) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,
		health_check_unhealthy_threshold,health_check_healthy_threshold,enable_tls,tls_source,enabled,enable_compress)
		VALUES (?,'hc-threshold','','http',?,?,'weighted_round_robin',5,4,0,'manual',1,1)`,
		caddyID, strings.ReplaceAll(caddyID, "_", "-")+".example.test", listenPort); err != nil {
		t.Fatalf("seed hc threshold rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES (?,'127.0.0.1',9000,1,1,'http')`, caddyID); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
}

func readHCThresholds(t *testing.T, caddyID string) (unhealthy, healthy int) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT COALESCE(health_check_unhealthy_threshold,0), COALESCE(health_check_healthy_threshold,0)
		FROM lb_rules WHERE caddy_id = ?`, caddyID).Scan(&unhealthy, &healthy); err != nil {
		t.Fatalf("read hc thresholds: %v", err)
	}
	return
}

func TestUpdateRule_keeps_health_check_thresholds_when_absent(t *testing.T) {
	// Given：存量规则健康检查双阈值为 5/4（非默认）
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	seedHCThresholdRule(t, "lb_hc_keep", 17111)
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_hc_keep", strings.NewReader(`{"name":"renamed"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When：部分更新仅改名（不携带双阈值）
	router.ServeHTTP(response, request)

	// Then：阈值必须保持 5/4——此前非指针 int 无合并，部分更新静默重置为 0
	if response.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	unhealthy, healthy := readHCThresholds(t, "lb_hc_keep")
	if unhealthy != 5 || healthy != 4 {
		t.Fatalf("absent thresholds must keep existing: unhealthy=%d healthy=%d, want 5/4", unhealthy, healthy)
	}
}

func TestUpdateRule_persists_explicit_health_check_thresholds(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	put := func(caddyID, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, "/rules/"+caddyID, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	// 形状一：显式更新 7/6 → 落库 7/6
	seedHCThresholdRule(t, "lb_hc_set", 17112)
	rec := put("lb_hc_set", `{"health_check_unhealthy_threshold":7,"health_check_healthy_threshold":6}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	unhealthy, healthy := readHCThresholds(t, "lb_hc_set")
	if unhealthy != 7 || healthy != 6 {
		t.Fatalf("explicit thresholds must persist: unhealthy=%d healthy=%d, want 7/6", unhealthy, healthy)
	}

	// 形状二（库值唯一真相批 1+2 改判）：显式 0 → 400——阈值列为类型①值型，
	// 0 无效（原 「显式 0=落库 0，渲染兜底 3/2」随渲染兜底废除一并退役；
	// 0=「沿用存量」仅是非指针字段的 API 编码，指针阈值列显式 0 直达 <1 门）。
	seedHCThresholdRule(t, "lb_hc_zero", 17113)
	rec = put("lb_hc_zero", `{"health_check_unhealthy_threshold":0,"health_check_healthy_threshold":0}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "阈值必须 ≥ 1") {
		t.Fatalf("explicit zero thresholds must 400, got %d %s", rec.Code, rec.Body.String())
	}
	// 形状三：合法显式阈值照常落库
	rec = put("lb_hc_zero", `{"health_check_unhealthy_threshold":5,"health_check_healthy_threshold":4}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	unhealthy, healthy = readHCThresholds(t, "lb_hc_zero")
	if unhealthy != 5 || healthy != 4 {
		t.Fatalf("explicit thresholds must persist: unhealthy=%d healthy=%d, want 5/4", unhealthy, healthy)
	}
}

// 健康检查双阈值小于 1 一律 400（负值与显式 0 同属无效值；0 不再是「默认」语义）----

func TestCreateRule_rejects_negative_health_check_thresholds(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	post := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	rec := post(`{"name":"neg-unhealthy","protocol":"tcp","listen_port":17121,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":-1,` +
		`"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "失败阈值") {
		t.Fatalf("negative unhealthy threshold must 400, got %d %s", rec.Code, rec.Body.String())
	}

	rec = post(`{"name":"neg-healthy","protocol":"tcp","listen_port":17122,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":-1,` +
		`"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "恢复阈值") {
		t.Fatalf("negative healthy threshold must 400, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestUpdateRule_rejects_negative_health_check_thresholds(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	seedHCThresholdRule(t, "lb_hc_neg", 17123)
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	put := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, "/rules/lb_hc_neg", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	rec := put(`{"health_check_unhealthy_threshold":-2}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "失败阈值") {
		t.Fatalf("negative unhealthy threshold must 400, got %d %s", rec.Code, rec.Body.String())
	}

	rec = put(`{"health_check_healthy_threshold":-2}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "恢复阈值") {
		t.Fatalf("negative healthy threshold must 400, got %d %s", rec.Code, rec.Body.String())
	}
}

// 配置查看框的 route/routes 与 server_context 必须同源（运行配置）。
// 库态≠运行态（apply 失败/外部改动/集群未收敛）时，存量非法 protocol 或
// 库内 TLS 就绪态都不得再把按库渲染的上下文混进响应——否则对话框里的
// server/TLS 信息与运行中的路由互相矛盾。
func TestGetRuleCaddyConfig_serverContextFollowsRunningConfig(t *testing.T) {
	initializeRuleFeatureTestDB(t)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled,enable_tls,tls_source)
		VALUES ('lb_bad_protocol','bad','sctp','bad.example.test',8080,'weighted_round_robin',1,1,'manual')`); err != nil {
		t.Fatal(err)
	}
	// 运行配置里该规则只有明文路由、无 TLS 策略——库内的 enable_tls=1
	// 属未收敛状态，不得出现在 server_context 中。
	runningConfig := `{"apps":{"http":{"servers":{"http_8080":{"listen":[":8080"],"routes":[{"@id":"lb_bad_protocol","handle":[]}]}}}}}`
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(runningConfig))
	}))
	t.Cleanup(fakeCaddy.Close)
	handler := &Handlers{cfg: &config.Config{CaddyAdminURL: fakeCaddy.URL}, caddyService: services.NewCaddyService(fakeCaddy.URL)}
	router := gin.New()
	router.GET("/rules/:caddy_id/caddy-config", handler.GetRuleCaddyConfig)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/rules/lb_bad_protocol/caddy-config", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200（运行配置可读即返回，库值不参与上下文构建）", response.Code, response.Body.String())
	}
	var body struct {
		Data struct {
			Config struct {
				ServerContext struct {
					ServerName string `json:"server_name"`
				} `json:"server_context"`
				TLSConnectionPolicies []interface{} `json:"tls_connection_policies"`
			} `json:"config"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v body=%s", err, response.Body.String())
	}
	if body.Data.Config.ServerContext.ServerName != "http_8080" {
		t.Fatalf("server_context.server_name=%q, want http_8080（必须取自运行配置）", body.Data.Config.ServerContext.ServerName)
	}
	if len(body.Data.Config.TLSConnectionPolicies) != 0 {
		t.Fatalf("tls_connection_policies=%v, want empty（运行配置无 TLS 策略，库内 enable_tls=1 不得混入）", body.Data.Config.TLSConnectionPolicies)
	}
}

// caddy-config 的证书上下文与 GetRule 同敏感级口径：私钥字段（load_files 的
// 私钥文件路径、load_pem 的 PEM 正文）不向非管理员/只读 Key 明文返回。
// Ruling：掩码而非升 admin 组——配置查看框对所有登录用户可用，证书/策略
// 上下文对排障有价值，唯独私钥字段对只读身份无用，掩码后置 key_redacted 供
// 前端区分「未配置」与「已隐藏」。
func TestGetRuleCaddyConfig_masksTLSKeyForNonPrivilegedIdentities(t *testing.T) {
	initializeRuleFeatureTestDB(t)
	runningConfig := `{"apps":{"http":{"servers":{"http_8443":{"listen":[":8443"],"routes":[{"@id":"lb_tlsview","handle":[]}]}}},` +
		`"tls":{"certificates":{"load_files":[{"certificate":"/etc/lazy-balancer/certs/lb_tlsview.crt","key":"/etc/lazy-balancer/certs/lb_tlsview.key","tags":["lb_tlsview"]}]}}}}`
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/config/" {
			_, _ = w.Write([]byte(runningConfig))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(fakeCaddy.Close)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled,enable_tls,tls_source,tls_cert,tls_key)
		VALUES ('lb_tlsview','tls','http','tlsview.example.test',8443,'weighted_round_robin',1,1,'manual','CERTPEM','-----BEGIN PRIVATE KEY-----SECRET')`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	// 夹具须是「可发布」规则：预览的 TLS 就绪判据与全量渲染同口径
	// （enabled=1 ∧ enable_tls=1 ∧ 存在启用上游），无上游的规则不会加载证书。
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol) VALUES ('lb_tlsview','127.0.0.1',9000,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	handler := &Handlers{cfg: &config.Config{CaddyAdminURL: fakeCaddy.URL}, caddyService: services.NewCaddyService(fakeCaddy.URL)}

	cases := []struct {
		name        string
		identity    func(*gin.Context)
		wantVisible bool
	}{
		{"admin jwt", func(c *gin.Context) { c.Set("role", "admin"); c.Set("auth_type", "jwt") }, true},
		{"non-admin jwt", func(c *gin.Context) { c.Set("role", "user"); c.Set("auth_type", "jwt") }, false},
		{"admin read-only api key", func(c *gin.Context) {
			c.Set("role", "admin")
			c.Set("auth_type", "api_key")
			c.Set("api_key_read_only", true)
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			router := gin.New()
			router.Use(tc.identity)
			router.GET("/rules/:caddy_id/caddy-config", handler.GetRuleCaddyConfig)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/rules/lb_tlsview/caddy-config", nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var payload struct {
				Data struct {
					Config struct {
						TLSCertificates []map[string]interface{} `json:"tls_certificates"`
					} `json:"config"`
				} `json:"data"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode caddy-config: %v", err)
			}
			certs := payload.Data.Config.TLSCertificates
			if len(certs) == 0 {
				t.Fatalf("tls_certificates empty for manual TLS rule: %s", response.Body.String())
			}
			for _, cert := range certs {
				key, _ := cert["key"].(string)
				if tc.wantVisible {
					if key == "" {
						t.Errorf("privileged identity must see certificate key field: %v", cert)
					}
					if _, marked := cert["key_redacted"]; marked {
						t.Errorf("privileged identity must not get key_redacted marker: %v", cert)
					}
					continue
				}
				if key != "" {
					t.Errorf("non-privileged identity received private key field %q", key)
				}
				if cert["key_redacted"] != true {
					t.Errorf("masked certificate entry must set key_redacted=true: %v", cert)
				}
			}
			if strings.Contains(response.Body.String(), "BEGIN PRIVATE KEY") {
				t.Fatalf("response leaked private key material: %s", response.Body.String())
			}
		})
	}
}

// load_pem 形态的私钥正文同样不得下发：掩码按「证书条目携带 key 字段」识别，
// 覆盖 load_pem（PEM 正文）与 load_files（私钥文件路径）两种证书来源。
func TestMaskRuleCaddyPrivateKeys_loadPEMBody(t *testing.T) {
	payload := map[string]interface{}{
		"config": map[string]interface{}{
			"tls_certificates": []interface{}{
				map[string]interface{}{
					"certificate": "CERTPEM",
					"key":         "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----",
					"tags":        []string{"lb_tlsview"},
				},
			},
		},
	}
	maskRuleCaddyPrivateKeys(payload)
	config := payload["config"].(map[string]interface{})
	cert := config["tls_certificates"].([]interface{})[0].(map[string]interface{})
	if cert["key"] != "" {
		t.Fatalf("load_pem private key body must be masked, got %v", cert["key"])
	}
	if cert["key_redacted"] != true {
		t.Fatalf("masked load_pem entry must set key_redacted=true: %v", cert)
	}
	if cert["certificate"] != "CERTPEM" {
		t.Fatalf("certificate must stay intact, got %v", cert["certificate"])
	}
}

// load_files 形态：证书与私钥以文件路径嵌套在 load_files 下——掩码按
// 「条目含 certificate 字段」递归识别，嵌套键同样清空并置 key_redacted。
func TestMaskRuleCaddyPrivateKeys_loadFilesPath(t *testing.T) {
	payload := map[string]interface{}{
		"config": map[string]interface{}{
			"tls_certificates": []interface{}{
				map[string]interface{}{
					"load_files": map[string]interface{}{
						"certificate": "/etc/lazy-balancer/certs/cert.pem",
						"key":         "/etc/lazy-balancer/certs/key.pem",
					},
					"tags": []string{"lb_tlsview"},
				},
			},
		},
	}
	maskRuleCaddyPrivateKeys(payload)
	config := payload["config"].(map[string]interface{})
	entry := config["tls_certificates"].([]interface{})[0].(map[string]interface{})
	files := entry["load_files"].(map[string]interface{})
	if files["key"] != "" {
		t.Fatalf("load_files private key path must be masked, got %v", files["key"])
	}
	if files["key_redacted"] != true {
		t.Fatalf("masked load_files entry must set key_redacted=true: %v", files)
	}
	if files["certificate"] != "/etc/lazy-balancer/certs/cert.pem" {
		t.Fatalf("certificate path must stay intact, got %v", files["certificate"])
	}
}
