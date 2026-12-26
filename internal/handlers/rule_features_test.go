package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func TestRuleFeatures_rejects_invalid_path_rule_inputs(t *testing.T) {
	tests := []struct {
		name      string
		input     ruleFeatureInput
		wantError string
	}{
		{
			name: "path rules while disabled",
			input: ruleFeatureInput{Protocol: "http", PathRules: []models.PathRule{{
				MatchType: "prefix",
				Path:      "/metrics/",
			}}},
			wantError: "自定义路径规则未启用",
		},
		{
			name: "path without slash",
			input: ruleFeatureInput{Protocol: "http", CustomRoutesEnabled: true, PathRules: []models.PathRule{{
				MatchType: "prefix",
				Path:      "metrics/",
			}}},
			wantError: "必须以 / 开头",
		},
		{
			name: "invalid match type",
			input: ruleFeatureInput{Protocol: "http", CustomRoutesEnabled: true, PathRules: []models.PathRule{{
				MatchType: "regex",
				Path:      "/metrics/",
			}}},
			wantError: "匹配类型",
		},
		{
			name: "blank custom upstream address",
			input: ruleFeatureInput{Protocol: "http", CustomRoutesEnabled: true, PathRules: []models.PathRule{{
				MatchType: "prefix",
				Path:      "/metrics/",
				Upstreams: []models.PathRuleUpstream{{Address: " ", Port: 9090, Weight: 1}},
			}}},
			wantError: "上游地址不能为空",
		},
		{
			name: "custom upstream port out of range",
			input: ruleFeatureInput{Protocol: "http", CustomRoutesEnabled: true, PathRules: []models.PathRule{{
				MatchType: "prefix",
				Path:      "/metrics/",
				Upstreams: []models.PathRuleUpstream{{Address: "127.0.0.1", Port: 65536, Weight: 1}},
			}}},
			wantError: "端口必须在 1-65535",
		},
		{
			name: "negative custom upstream weight",
			input: ruleFeatureInput{Protocol: "http", CustomRoutesEnabled: true, PathRules: []models.PathRule{{
				MatchType: "exact",
				Path:      "/health",
				Upstreams: []models.PathRuleUpstream{{Address: "127.0.0.1", Port: 9090, Weight: -1}},
			}}},
			wantError: "权重必须为不小于 1",
		},
		{
			// 与主池 handlers.go（weight<1 响亮拒绝，0→1 静默归一已约定废除）
			// 同口径：0 渲染层虽归一为 1，但保存侧不得让 0 落库（「权重 0=停用」
			// 直觉落空；API/备份导入/集群快照路径均可带 0）。
			name: "zero custom upstream weight",
			input: ruleFeatureInput{Protocol: "http", CustomRoutesEnabled: true, PathRules: []models.PathRule{{
				MatchType: "prefix",
				Path:      "/health",
				Upstreams: []models.PathRuleUpstream{{Address: "127.0.0.1", Port: 9090, Weight: 0}},
			}}},
			wantError: "权重必须为不小于 1",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// When
			err := validateRuleFeatures(test.input)

			// Then
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("validateRuleFeatures() error = %v, want containing %q", err, test.wantError)
			}
		})
	}
}

func TestValidateRuleFeatures_protocol_aware_strategy_whitelist(t *testing.T) {
	tests := []struct {
		name      string
		input     ruleFeatureInput
		wantError string
	}{
		{
			name:      "TCP with cookie rejected",
			input:     ruleFeatureInput{Protocol: "tcp", Strategy: "cookie"},
			wantError: "TCP 规则仅支持",
		},
		{
			name:      "HTTP with cookie allowed",
			input:     ruleFeatureInput{Protocol: "http", Strategy: "cookie"},
			wantError: "",
		},
		{
			name:      "TCP with weighted_round_robin allowed",
			input:     ruleFeatureInput{Protocol: "tcp", Strategy: "weighted_round_robin"},
			wantError: "",
		},
		{
			name:      "HTTP with bogus strategy rejected",
			input:     ruleFeatureInput{Protocol: "http", Strategy: "bogus"},
			wantError: "HTTP 规则仅支持",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateRuleFeatures(test.input)
			if test.wantError == "" {
				if err != nil {
					t.Fatalf("validateRuleFeatures() error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("validateRuleFeatures() error = %v, want containing %q", err, test.wantError)
			}
		})
	}
}

func TestValidateRuleFeatures_rejects_tcp_with_dynamic_dns(t *testing.T) {
	tests := []struct {
		name      string
		input     ruleFeatureInput
		wantError string
	}{
		{
			name:      "TCP with dynamic DNS rejected",
			input:     ruleFeatureInput{Protocol: "tcp", DynamicDNS: true},
			wantError: "TCP 规则不支持动态上游",
		},
		{
			name:      "HTTP with dynamic DNS allowed",
			input:     ruleFeatureInput{Protocol: "http", DynamicDNS: true, EnabledUpstreamCount: 1},
			wantError: "",
		},
		{
			name:      "TCP without dynamic DNS allowed",
			input:     ruleFeatureInput{Protocol: "tcp"},
			wantError: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// When
			err := validateRuleFeatures(test.input)

			// Then
			if test.wantError == "" {
				if err != nil {
					t.Fatalf("validateRuleFeatures() error = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("validateRuleFeatures() error = %v, want containing %q", err, test.wantError)
			}
		})
	}
}

// TCP 自愈族：TCP+cookie 源行不再「复制即 400」——
// 保存族自愈把 HTTP-only 策略归一为默认策略后复制（与此前 400 拒绝的
// 历史约定相比，死端被消除；显式创建仍 400，见 CreateRule 门）。
func TestDuplicateRule_heals_TCP_with_cookie_strategy(t *testing.T) {
	// Given：源规则为 TCP + cookie 策略（直改 DB/旧导入残留形态）
	handler, _ := newRuleFeatureTestHandlersWithCapture(t)
	gin.SetMode(gin.TestMode)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,strategy,enabled,enable_compress,
		health_check_interval,health_check_timeout,health_check_unhealthy_threshold,health_check_healthy_threshold)
		VALUES ('lb_duptcpcookie','tcp-cookie','tcp',13010,'cookie',1,1,10,2,3,2)`); err != nil {
		t.Fatalf("seed tcp cookie rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_duptcpcookie','127.0.0.1',9000,1,1,'tcp')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	router := gin.New()
	router.POST("/rules/:caddy_id/duplicate", func(c *gin.Context) {
		c.Set("user_id", 1)
		handler.DuplicateRule(c)
	})
	request := httptest.NewRequest(http.MethodPost, "/rules/lb_duptcpcookie/duplicate", nil)
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then：201，副本策略归一为默认（cookie 属 HTTP-only）
	if response.Code != http.StatusCreated {
		t.Fatalf("duplicate tcp+cookie status=%d body=%s, want 201（自愈）", response.Code, response.Body.String())
	}
	var strategy string
	if err := db.DB.QueryRow(`SELECT strategy FROM lb_rules WHERE caddy_id != 'lb_duptcpcookie'`).Scan(&strategy); err != nil {
		t.Fatalf("read duplicated strategy: %v", err)
	}
	if strategy != "weighted_round_robin" {
		t.Fatalf("duplicated strategy=%q, want weighted_round_robin", strategy)
	}
}

func TestCreateRule_rejects_empty_domain_for_HTTP(t *testing.T) {
	// Given
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(`{"name":"no-domain","protocol":"http","listen_port":8080,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "域名不能为空") {
		t.Fatalf("create empty-domain status=%d body=%s, want 400", response.Code, response.Body.String())
	}
}

func TestUpdateRule_rejects_empty_domain_for_HTTP(t *testing.T) {
	// Given：存量空域名 HTTP 规则（历史/导入数据），更新后仍为空域名必须拒绝
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,health_check_path,enabled,enable_compress) VALUES ('lb_nodomain','legacy','','http','',8080,'weighted_round_robin','',1,1)`); err != nil {
		t.Fatalf("seed legacy empty-domain rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_nodomain','127.0.0.1',9000,1,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_nodomain", strings.NewReader(`{"name":"after"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "域名不能为空") {
		t.Fatalf("update empty-domain status=%d body=%s, want 400", response.Code, response.Body.String())
	}
}

func TestCreateRule_rejects_manual_TLS_without_certificate(t *testing.T) {
	// Given
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(`{"name":"manual-nocert","protocol":"http","domain":"manual-nocert.example.test","listen_port":8443,"enable_tls":true,"tls_source":"manual","health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "手动证书模式下必须提供 TLS 证书和私钥") {
		t.Fatalf("create manual TLS without material status=%d body=%s, want 400", response.Code, response.Body.String())
	}
}

func TestCreateRule_rejects_unknown_tls_source(t *testing.T) {
	// Given：启用 TLS 时证书来源必须为 manual 或 acme_dns，否则保存为无证书材料的死 TLS
	tests := []struct {
		name      string
		tlsSource string
		domain    string
	}{
		{name: "empty source", tlsSource: "", domain: "tls-empty-source.example.test"},
		{name: "bogus source", tlsSource: "bogus", domain: "tls-bogus-source.example.test"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler := newRuleFeatureTestHandlers(t)
			gin.SetMode(gin.TestMode)
			router := gin.New()
			router.POST("/rules", handler.CreateRule)
			body := fmt.Sprintf(`{"name":"tls-source","protocol":"http","domain":%q,"listen_port":0,"enable_tls":true,"tls_source":%q,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, test.domain, test.tlsSource)
			request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			// When
			router.ServeHTTP(response, request)

			// Then
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "证书来源") {
				t.Fatalf("create tls_source=%q status=%d body=%s, want 400", test.tlsSource, response.Code, response.Body.String())
			}
		})
	}
}

func TestUpdateRule_replaces_path_rules_wholesale_within_rule_save(t *testing.T) {
	// Given
	handler, postedConfig := newRuleFeatureTestHandlersWithCapture(t)
	gin.SetMode(gin.TestMode)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,health_check_path,enabled,enable_compress) VALUES ('lb_updatepaths','paths','','http','example.test',8080,'weighted_round_robin','',1,1)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_updatepaths','127.0.0.1',9000,1,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO path_rules (rule_id,sort_order,match_type,path) VALUES ('lb_updatepaths',0,'prefix','/old-a/'),('lb_updatepaths',1,'exact','/old-b')`); err != nil {
		t.Fatalf("seed path rules: %v", err)
	}
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_updatepaths", strings.NewReader(`{"custom_routes_enabled":true,"path_rules":[{"sort_order":5,"match_type":"prefix","path":"/new/","upstreams":null}]}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", response.Code, response.Body.String())
	}
	var path string
	var count int
	if err := db.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM path_rules WHERE rule_id='lb_updatepaths'),(SELECT path FROM path_rules WHERE rule_id='lb_updatepaths') FROM lb_rules WHERE caddy_id='lb_updatepaths'`).Scan(&count, &path); err != nil {
		t.Fatalf("read updated rule features: %v", err)
	}
	if count != 1 || path != "/new/" {
		t.Fatalf("updated rule features count=%d path=%q", count, path)
	}
	if !strings.Contains(*postedConfig, `"/new/*"`) {
		t.Fatalf("posted Caddy config missing path route: %s", *postedConfig)
	}
}

// 导入/带外写入的原始 path_rules 行（match_type=”）在「部分更新」路径上必须
// 先归一再进保存门：updateRuleFeatures 此前把库原始行直接喂给
// validateRuleFeatures，空 match_type 恒 400「匹配类型只能是 prefix 或 exact」
// ——即使请求体根本不带 path_rules（MCP update_rule 只交 name、PUT 只改端口），
// 该规则的任何字段都改不动。归一后同一请求必须 200，且落库形态收敛为 prefix
// （与创建侧 normalizePathRules 单源）。
func TestUpdateRule_normalizesStoredPathRulesBeforeSaveGate(t *testing.T) {
	// Given：存量行带 match_type=''（旧版本/导入遗留形态）
	handler, _ := newRuleFeatureTestHandlersWithCapture(t)
	gin.SetMode(gin.TestMode)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,health_check_path,enabled,custom_routes_enabled) VALUES ('lb_stalepaths','paths','','http','stale-paths.test',8080,'weighted_round_robin','',1,1)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_stalepaths','127.0.0.1',9000,1,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO path_rules (rule_id,sort_order,match_type,path) VALUES ('lb_stalepaths',0,'','/api/')`); err != nil {
		t.Fatalf("seed path rules: %v", err)
	}
	router := gin.New()
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	request := httptest.NewRequest(http.MethodPut, "/rules/lb_stalepaths", strings.NewReader(`{"name":"renamed-stale"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When：部分更新，不携带 path_rules
	router.ServeHTTP(response, request)

	// Then：不得因存量空 match_type 恒 400
	if response.Code != http.StatusOK {
		t.Fatalf("partial update status=%d body=%s（存量 match_type='' 不得让无关字段更新恒 400）", response.Code, response.Body.String())
	}
	var matchType string
	if err := db.DB.QueryRow(`SELECT match_type FROM path_rules WHERE rule_id='lb_stalepaths'`).Scan(&matchType); err != nil {
		t.Fatalf("read stored match_type: %v", err)
	}
	if matchType != "prefix" {
		t.Fatalf("落库 match_type=%q, want prefix（归一结果必须落库，否则下次部分更新再次 400）", matchType)
	}
}

func newRuleFeatureTestHandlers(t *testing.T) *Handlers {
	handler, _ := newRuleFeatureTestHandlersWithCapture(t)
	return handler
}

func newRuleFeatureTestHandlersWithCapture(t *testing.T) (*Handlers, *string) {
	t.Helper()
	initializeRuleFeatureTestDB(t)
	fullConfig := `{"apps":{"http":{"servers":{"http_8080":{"routes":[{"@id":"lb_updatepaths","handle":[]}]}}}}}`
	postedConfig := ""
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		if request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/id/") {
			_, _ = response.Write([]byte(`{"@id":"lb_updatepaths","handle":[]}`))
			return
		}
		if request.Method == http.MethodGet && request.URL.Path == "/config/" {
			_, _ = response.Write([]byte(fullConfig))
			return
		}
		if request.Method == http.MethodPost && request.URL.Path == "/config/" {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				response.WriteHeader(http.StatusInternalServerError)
				return
			}
			postedConfig = string(body)
		}
		if request.Method == http.MethodPost && request.URL.Path == "/load" {
			body, err := io.ReadAll(request.Body)
			if err != nil {
				response.WriteHeader(http.StatusInternalServerError)
				return
			}
			postedConfig = string(body)
			fullConfig = string(body)
		}
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte(`{}`))
	}))
	t.Cleanup(fakeCaddy.Close)
	cfg := &config.Config{CaddyAdminURL: fakeCaddy.URL}
	return &Handlers{
		cfg:            cfg,
		caddyService:   services.NewCaddyService(fakeCaddy.URL),
		clusterService: services.NewClusterService(db.DB, ""),
	}, &postedConfig
}

func TestCreateRule_accepts_API_key_user_ID_and_succeeds_with_all_feature_columns(t *testing.T) {
	// Given：全列 INSERT（曾出现 44/45 占位符不匹配，防回归）
	handler, _ := newRuleFeatureTestHandlersWithCapture(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", func(c *gin.Context) {
		c.Set("user_id", 1)
		handler.CreateRule(c)
	})
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(`{
		"name":"全字段 TCP 规则","protocol":"tcp","listen_port":13000,
		"tcp_health_check_port":9000,"tcp_proxy_protocol":true,"tcp_try_duration":5,"tcp_try_interval":250,
		"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,
		"upstreams":[{"host":"127.0.0.1","port":9000,"weight":1,"enabled":true}]
	}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s, want 201", response.Code, response.Body.String())
	}
	var name string
	var proxyProtocol bool
	var createdBy int64
	if err := db.DB.QueryRow(`SELECT name, COALESCE(tcp_proxy_protocol,0), created_by FROM lb_rules WHERE listen_port=13000`).Scan(&name, &proxyProtocol, &createdBy); err != nil {
		t.Fatalf("read created rule: %v", err)
	}
	if !proxyProtocol || createdBy != 1 {
		t.Fatalf("created rule proxy_protocol=%v created_by=%d", proxyProtocol, createdBy)
	}
}

func TestDuplicateRule_accepts_API_key_user_ID_and_copies_rule_upstreams_and_path_rules(t *testing.T) {
	// Given：复制规则全链路（曾出现 48/46 与 9/10 占位符不匹配，防回归）
	handler, _ := newRuleFeatureTestHandlersWithCapture(t)
	gin.SetMode(gin.TestMode)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,dynamic_dns,enable_dns_server,dns_server,dns_family,
		health_check_path,health_check_interval,health_check_timeout,health_check_unhealthy_threshold,health_check_healthy_threshold,
		enable_active_health_check,tcp_health_check_port,tcp_proxy_protocol,tcp_try_duration,tcp_try_interval,
		request_body_max_size_mb,upstream_keepalive_timeout,server_tokens_hidden,
		enable_tls,tls_source,acme_config_id,ca_provider_id,tls_cert,tls_key,tls_http_redirect,
		enable_compress,compress_types,enabled,created_by,updated_by,host_header,log_enabled,
		custom_routes_enabled,
		proxy_dial_timeout,proxy_response_header_timeout,proxy_read_timeout,proxy_write_timeout,proxy_stream_timeout,proxy_flush_interval,proxy_stream_close_delay)
		VALUES ('lb_dupsrc','源规则','','http','dup.example.test',8080,'weighted_round_robin',0,0,'','ipv4',
		'',10,5,3,2,0,0,0,5,250,0,0,0,1,'manual',0,0,'','',0,1,'gzip',1,1,1,'',1,
		1,5,15,30,30,0,0,0)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_dupsrc','127.0.0.1',9000,1,1,'http')`); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO path_rules (rule_id,sort_order,match_type,path) VALUES ('lb_dupsrc',0,'prefix','/metrics/')`); err != nil {
		t.Fatalf("seed path rule: %v", err)
	}
	router := gin.New()
	router.POST("/rules/:caddy_id/duplicate", func(c *gin.Context) {
		c.Set("user_id", 1)
		handler.DuplicateRule(c)
	})
	request := httptest.NewRequest(http.MethodPost, "/rules/lb_dupsrc/duplicate", nil)
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusCreated {
		t.Fatalf("duplicate status=%d body=%s, want 201", response.Code, response.Body.String())
	}
	var newID string
	var upstreamCount, pathCount, customRoutes int
	var createdBy, updatedBy int64
	if err := db.DB.QueryRow(`SELECT caddy_id, custom_routes_enabled, created_by, updated_by,
		(SELECT COUNT(*) FROM upstreams WHERE rule_id=lb_rules.caddy_id),
		(SELECT COUNT(*) FROM path_rules WHERE rule_id=lb_rules.caddy_id)
		FROM lb_rules WHERE caddy_id != 'lb_dupsrc'`).Scan(&newID, &customRoutes, &createdBy, &updatedBy, &upstreamCount, &pathCount); err != nil {
		t.Fatalf("read duplicated rule: %v", err)
	}
	if newID == "" || customRoutes != 1 || createdBy != 1 || updatedBy != 1 || upstreamCount != 1 || pathCount != 1 {
		t.Fatalf("duplicated rule incomplete: id=%q custom=%d created_by=%d updated_by=%d ups=%d paths=%d", newID, customRoutes, createdBy, updatedBy, upstreamCount, pathCount)
	}
}

func TestCreateRule_persists_requested_DNS_family(t *testing.T) {
	tests := []struct {
		family string
		port   int
	}{
		{family: "ipv6", port: 13001},
		{family: "both", port: 13002},
	}
	for _, test := range tests {
		t.Run(test.family, func(t *testing.T) {
			// Given
			handler, _ := newRuleFeatureTestHandlersWithCapture(t)
			router := gin.New()
			router.POST("/rules", handler.CreateRule)
			// TCP+dynamic_dns 保存侧已拒绝，dns_family 持久化改用 HTTP 载体。
			body := strings.NewReader(fmt.Sprintf(`{"name":"dns-%s","protocol":"http","domain":"dns-%s.example.test","listen_port":%d,"dynamic_dns":true,"dns_family":"%s","health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"example.test","port":9000,"enabled":true}]}`, test.family, test.family, test.port, test.family))
			request := httptest.NewRequest(http.MethodPost, "/rules", body)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			// When
			router.ServeHTTP(response, request)

			// Then
			if response.Code != http.StatusCreated {
				t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
			}
			var family string
			if err := db.DB.QueryRow("SELECT dns_family FROM lb_rules WHERE listen_port = ?", test.port).Scan(&family); err != nil {
				t.Fatalf("read dns_family: %v", err)
			}
			if family != test.family {
				t.Fatalf("dns_family=%q, want %q", family, test.family)
			}
		})
	}
}

func TestCreateRule_does_not_require_CA_provider_outside_ACME(t *testing.T) {
	tests := []struct {
		name string
		body func(t *testing.T) string
		port int
	}{
		{
			name: "TCP rule",
			body: func(*testing.T) string {
				return `{"name":"tcp-no-ca","protocol":"tcp","listen_port":13003,"ca_provider_id":999,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
			},
			port: 13003,
		},
		{
			name: "manual TLS rule",
			body: func(t *testing.T) string {
				certPEM, keyPEM, err := generateTestCert("manual.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
				if err != nil {
					t.Fatalf("generate certificate: %v", err)
				}
				payload, err := json.Marshal(map[string]any{
					"name": "manual-no-ca", "protocol": "http", "domain": "manual.example.test", "listen_port": 13004,
					"enable_tls": true, "tls_source": "manual", "tls_cert": certPEM, "tls_key": keyPEM,
					"health_check_interval": 10, "health_check_timeout": 2, "health_check_unhealthy_threshold": 3, "health_check_healthy_threshold": 2,
					"upstreams": []map[string]any{{"host": "127.0.0.1", "port": 9000, "enabled": true}},
				})
				if err != nil {
					t.Fatalf("encode request: %v", err)
				}
				return string(payload)
			},
			port: 13004,
		},
		{
			name: "HTTP rule without TLS",
			body: func(*testing.T) string {
				return `{"name":"http-no-ca","protocol":"http","domain":"plain.example.test","listen_port":13005,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`
			},
			port: 13005,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Given
			t.Cleanup(services.SetCertDirForTest(t.TempDir()))
			handler, _ := newRuleFeatureTestHandlersWithCapture(t)
			if _, err := db.DB.Exec("UPDATE ca_providers SET enabled=0"); err != nil {
				t.Fatalf("disable CA providers: %v", err)
			}
			router := gin.New()
			router.POST("/rules", handler.CreateRule)
			request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(test.body(t)))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()

			// When
			router.ServeHTTP(response, request)

			// Then
			if response.Code != http.StatusCreated {
				t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
			}
			var providerID int
			if err := db.DB.QueryRow("SELECT ca_provider_id FROM lb_rules WHERE listen_port=?", test.port).Scan(&providerID); err != nil {
				t.Fatalf("read persisted CA provider: %v", err)
			}
			if providerID != 0 {
				t.Fatalf("persisted provider=%d, want 0", providerID)
			}
		})
	}
}

func TestCreateRule_resolves_default_CA_provider_for_ACME(t *testing.T) {
	// Given
	handler, _ := newRuleFeatureTestHandlersWithCapture(t)
	var defaultProviderID int
	if err := db.DB.QueryRow("SELECT default_ca_provider_id FROM global_config WHERE id=1").Scan(&defaultProviderID); err != nil {
		t.Fatalf("read default CA provider: %v", err)
	}
	result, err := db.DB.Exec(`INSERT INTO certificate_configs (name,dns_provider,dns_credentials,enabled) VALUES ('default-ca-dns','dnspod','{"token":"test"}',1)`)
	if err != nil {
		t.Fatalf("seed DNS provider: %v", err)
	}
	dnsConfigID, err := result.LastInsertId()
	if err != nil {
		t.Fatalf("read DNS provider ID: %v", err)
	}
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	requestBody := fmt.Sprintf(`{"name":"default-ca","protocol":"http","domain":"default-ca.example.test","listen_port":13006,"enable_tls":true,"tls_source":"acme_dns","acme_config_id":%d,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, dnsConfigID)
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(requestBody))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()

	// When
	router.ServeHTTP(response, request)

	// Then
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}
	var providerID int
	if err := db.DB.QueryRow("SELECT ca_provider_id FROM lb_rules WHERE listen_port=13006").Scan(&providerID); err != nil {
		t.Fatalf("read persisted CA provider: %v", err)
	}
	if providerID != defaultProviderID || providerID == 0 {
		t.Fatalf("persisted provider=%d, want resolved default %d", providerID, defaultProviderID)
	}
}

func TestReplacePathRulesTx_replaces_all_rows_and_preserves_nullable_upstreams(t *testing.T) {
	// Given
	database := initializeRuleFeatureTestDB(t)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port) VALUES ('lb_paths1','paths','http',8080)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO path_rules (rule_id,sort_order,match_type,path,upstreams_json) VALUES
		('lb_paths1',0,'prefix','/old-a/',NULL),
		('lb_paths1',1,'exact','/old-b','[]')`); err != nil {
		t.Fatalf("seed path rules: %v", err)
	}
	tx, err := database.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin transaction: %v", err)
	}
	newRules := []models.PathRule{
		{SortOrder: 10, MatchType: "prefix", Path: "/inherited/", Upstreams: nil},
		{SortOrder: 20, MatchType: "exact", Path: "/custom", Upstreams: []models.PathRuleUpstream{{Address: "127.0.0.1", Port: 9100, Weight: 2}}},
	}

	// When
	if err := replacePathRulesTx(context.Background(), tx, "lb_paths1", newRules); err != nil {
		_ = tx.Rollback()
		t.Fatalf("replace path rules: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit replacement: %v", err)
	}
	loaded, err := db.LoadPathRules(context.Background(), database, "lb_paths1")

	// Then
	if err != nil {
		t.Fatalf("load path rules: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("path rule count = %d, want 2", len(loaded))
	}
	if loaded[0].Path != "/inherited/" || loaded[0].Upstreams != nil {
		t.Fatalf("inherited path rule = %#v", loaded[0])
	}
	if loaded[1].Path != "/custom" || len(loaded[1].Upstreams) != 1 || loaded[1].Upstreams[0].Port != 9100 {
		t.Fatalf("custom path rule = %#v", loaded[1])
	}
}

// loader 与渲染侧同口径（NULL 视禁用）——此前 COALESCE(enabled,1)
// 把遗留 NULL 行视为启用，UI 显示与生成配置分裂。
func TestLoadUpstreamsBatch_defaults_NULL_enabled_to_false(t *testing.T) {
	// Given
	database := initializeRuleFeatureTestDB(t)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port) VALUES ('lb_null_upstream','nullable upstream','http',8080)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	simulateLegacyNullableUpstreams(t, database)
	if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled) VALUES ('lb_null_upstream','127.0.0.1',9000,NULL)`); err != nil {
		t.Fatalf("seed nullable upstream: %v", err)
	}

	// When
	upstreams, err := loadUpstreamsBatch(context.Background(), []string{"lb_null_upstream"})

	// Then NULL 视禁用（与渲染 IIF(enabled IN ('1',1),1,0) 一致）
	if err != nil {
		t.Fatalf("load upstreams: %v", err)
	}
	if len(upstreams["lb_null_upstream"]) != 1 || upstreams["lb_null_upstream"][0].Enabled {
		t.Fatalf("loaded upstreams = %#v, want one disabled upstream", upstreams["lb_null_upstream"])
	}
}

// 存量库的 NULL enabled 上游在初始化迁移后归一化为 0（NULL 视禁用），
// 不再存在 NULL 行；迁移幂等，重跑无副作用。
func TestMigration_upstreamsEnabledNullNormalizedToDisabled(t *testing.T) {
	// Given 模拟迁移前的存量库：先初始化建表，再回退为可空 enabled 并写入 NULL 行
	dir := t.TempDir()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("first initialize: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port) VALUES ('lb_null_mig','nullable','http',8081)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	simulateLegacyNullableUpstreams(t, db.DB)
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled) VALUES ('lb_null_mig','127.0.0.1',9000,NULL), ('lb_null_mig','127.0.0.1',9001,1)`); err != nil {
		t.Fatalf("seed nullable upstreams: %v", err)
	}

	// When 再次初始化触发迁移（UPDATE upstreams SET enabled=0 WHERE enabled IS NULL）
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("second initialize (migration): %v", err)
	}

	// Then NULL 行消失，原 NULL 行走 0，正常行保持 1
	var nullCount, enabledSum int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM upstreams WHERE rule_id='lb_null_mig' AND enabled IS NULL`).Scan(&nullCount); err != nil {
		t.Fatalf("count null upstreams: %v", err)
	}
	if nullCount != 0 {
		t.Fatalf("null enabled rows=%d, want 0 after migration", nullCount)
	}
	if err := db.DB.QueryRow(`SELECT SUM(enabled) FROM upstreams WHERE rule_id='lb_null_mig'`).Scan(&enabledSum); err != nil {
		t.Fatalf("sum enabled upstreams: %v", err)
	}
	if enabledSum != 1 {
		t.Fatalf("enabled sum=%d, want 1 (NULL→0, 1 保持)", enabledSum)
	}
}

// 存量库的 NULL enabled 规则在初始化迁移后归一化为 0（NULL 视禁用，
// 与渲染侧 WHERE enabled=1 口径一致），不再存在 NULL 行；迁移幂等，重跑无副作用。
func TestMigration_lbRulesEnabledNullNormalizedToDisabled(t *testing.T) {
	// Given 模拟迁移前的存量库：先初始化建表，再回退为可空 enabled 并写入 NULL 行
	dir := t.TempDir()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("first initialize: %v", err)
	}
	simulateLegacyNullableLbRules(t, db.DB)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,enabled) VALUES
		('lb_null_mig2','nullable','http',8082,NULL), ('lb_null_mig2b','normal','http',8083,1)`); err != nil {
		t.Fatalf("seed nullable rules: %v", err)
	}

	// When 再次初始化触发迁移（UPDATE lb_rules SET enabled=0 WHERE enabled IS NULL）
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("second initialize (migration): %v", err)
	}

	// Then NULL 行消失，原 NULL 行走 0，正常行保持 1
	var nullCount, enabledSum int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM lb_rules WHERE caddy_id IN ('lb_null_mig2','lb_null_mig2b') AND enabled IS NULL`).Scan(&nullCount); err != nil {
		t.Fatalf("count null rules: %v", err)
	}
	if nullCount != 0 {
		t.Fatalf("null enabled rows=%d, want 0 after migration", nullCount)
	}
	if err := db.DB.QueryRow(`SELECT SUM(enabled) FROM lb_rules WHERE caddy_id IN ('lb_null_mig2','lb_null_mig2b')`).Scan(&enabledSum); err != nil {
		t.Fatalf("sum enabled rules: %v", err)
	}
	if enabledSum != 1 {
		t.Fatalf("enabled sum=%d, want 1 (NULL→0, 1 保持)", enabledSum)
	}
}

// 列表/详情读取点（lbRuleListColumns + scanLbRules，即 ListRules/GetRule
// 路径）与渲染侧同口径（NULL 视禁用）——此前 COALESCE(enabled,1) 把遗留 NULL 行视为
// 启用，UI 显示与生成配置分裂。
func TestListRules_defaults_NULL_enabled_to_false(t *testing.T) {
	// Given 回退为迁移前的可空 enabled 结构并写入 NULL 行
	database := initializeRuleFeatureTestDB(t)
	simulateLegacyNullableLbRules(t, database)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,enabled) VALUES
		('lb_null_rule','nullable','http',8084,NULL), ('lb_on_rule','normal','http',8085,1)`); err != nil {
		t.Fatalf("seed rules: %v", err)
	}

	// When 走 ListRules 的读取路径
	rows, err := database.Query(`SELECT ` + lbRuleListColumns + ` FROM lb_rules WHERE caddy_id IN ('lb_null_rule','lb_on_rule') ORDER BY caddy_id`)
	if err != nil {
		t.Fatalf("query rules: %v", err)
	}
	defer rows.Close()
	rules, err := scanLbRules(rows)

	// Then NULL 视禁用（与渲染 IIF(enabled IN ('1',1),1,0) 一致），enabled=1 正常显示启用
	if err != nil {
		t.Fatalf("scan rules: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("rule count=%d, want 2", len(rules))
	}
	if rules[0].Enabled {
		t.Fatalf("NULL-enabled rule shows enabled, want disabled (rules[0]=%#v)", rules[0])
	}
	if !rules[1].Enabled {
		t.Fatalf("enabled=1 rule shows disabled, want enabled (rules[1]=%#v)", rules[1])
	}
}

// simulateLegacyNullableLbRules 把 lb_rules 回退为迁移前的可空 enabled 结构
// （schema 已 NOT NULL，NULL 仅存在于迁移前存量库），供测试构造遗留 NULL 行。
// 列结构与 migrateLbRulesPrimaryKey 重建 DDL 一致（caddy_id 主键，enabled 可空）。
func simulateLegacyNullableLbRules(t *testing.T, database *sql.DB) {
	t.Helper()
	if _, err := database.Exec(`DROP TABLE lb_rules`); err != nil {
		t.Fatalf("drop lb_rules: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE lb_rules (
		id INTEGER,
		name VARCHAR(100) NOT NULL,
		description VARCHAR(300),
		protocol VARCHAR(10) NOT NULL,
		domain VARCHAR(255),
		listen_port INTEGER NOT NULL,
		strategy VARCHAR(20) DEFAULT 'weighted_round_robin',
		dynamic_dns BOOLEAN DEFAULT FALSE,
		enable_dns_server BOOLEAN DEFAULT FALSE,
		dns_server VARCHAR(255) DEFAULT '',
		dns_family VARCHAR(20) DEFAULT 'ipv4',
		health_check_path VARCHAR(255),
		health_check_interval INTEGER DEFAULT 10,
		health_check_timeout INTEGER DEFAULT 5,
		health_check_unhealthy_threshold INTEGER DEFAULT 3,
		health_check_healthy_threshold INTEGER DEFAULT 2,
		enable_active_health_check BOOLEAN DEFAULT FALSE,
		tcp_health_check_port INTEGER DEFAULT 0,
		tcp_proxy_protocol BOOLEAN DEFAULT 0,
		tcp_try_duration INTEGER DEFAULT 0,
		tcp_try_interval INTEGER DEFAULT 250,
		request_body_max_size_mb INTEGER DEFAULT 0,
		upstream_keepalive_timeout INTEGER DEFAULT 0,
		server_tokens_hidden INTEGER DEFAULT 0,
		security_headers_x_content_type_options TEXT NOT NULL DEFAULT 'off',
		security_headers_referrer_policy TEXT NOT NULL DEFAULT 'off',
		security_headers_x_frame_options TEXT NOT NULL DEFAULT 'off',
		security_headers_hsts_enabled INTEGER NOT NULL DEFAULT 0,
		security_headers_hsts_max_age INTEGER NOT NULL DEFAULT 0,
		security_headers_hsts_include_subdomains INTEGER NOT NULL DEFAULT 0,
		security_headers_csp_mode TEXT NOT NULL DEFAULT 'off',
		security_headers_csp_value TEXT NOT NULL DEFAULT '',
		ntlm_compatible INTEGER DEFAULT 0,
		upstream_force_http1 INTEGER DEFAULT 0,
		forward_auth_enabled INTEGER NOT NULL DEFAULT 0,
		forward_auth_upstream TEXT NOT NULL DEFAULT '',
		forward_auth_uri TEXT NOT NULL DEFAULT '',
		forward_auth_copy_headers TEXT NOT NULL DEFAULT '',
		custom_routes_enabled BOOLEAN NOT NULL DEFAULT 0,
		proxy_dial_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_response_header_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_read_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_write_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_stream_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_flush_interval INTEGER NOT NULL DEFAULT 0,
		proxy_stream_close_delay INTEGER NOT NULL DEFAULT 0,
		host_header VARCHAR(255),
		health_check_host TEXT NOT NULL DEFAULT '',
		enable_tls BOOLEAN DEFAULT FALSE,
		tls_cert TEXT,
		tls_key TEXT,
		tls_http_redirect BOOLEAN DEFAULT FALSE,
		tls_source VARCHAR(20) DEFAULT 'manual',
		acme_config_id INTEGER DEFAULT 0,
		ca_provider_id INTEGER DEFAULT 0,
		enable_compress BOOLEAN DEFAULT FALSE,
		compress_types VARCHAR(100) DEFAULT 'gzip',
		enabled BOOLEAN DEFAULT TRUE,
		log_enabled BOOLEAN DEFAULT 0,
		block_page_stage1_id INTEGER NOT NULL DEFAULT 0,
		block_page_stage1_status INTEGER NOT NULL DEFAULT 0,
		block_page_stage3_id INTEGER NOT NULL DEFAULT 0,
		block_page_stage3_status INTEGER NOT NULL DEFAULT 0,
		created_by INTEGER,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME,
		updated_by INTEGER,
		caddy_id VARCHAR(20) PRIMARY KEY
	)`); err != nil {
		t.Fatalf("recreate legacy lb_rules: %v", err)
	}
}

// simulateLegacyNullableUpstreams 把 upstreams 回退为迁移前的可空 enabled 结构
// （schema 已 NOT NULL，NULL 仅存在于迁移前存量库），供测试构造遗留 NULL 行。
func simulateLegacyNullableUpstreams(t *testing.T, database *sql.DB) {
	t.Helper()
	if _, err := database.Exec(`DROP TABLE upstreams`); err != nil {
		t.Fatalf("drop upstreams: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE upstreams (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id VARCHAR(20) NOT NULL,
		host VARCHAR(255) NOT NULL,
		port INTEGER NOT NULL,
		weight INTEGER DEFAULT 1,
		dynamic_dns BOOLEAN DEFAULT FALSE,
		enabled BOOLEAN DEFAULT TRUE,
		protocol VARCHAR(10) DEFAULT 'http',
		max_connections INTEGER DEFAULT 0,
		origin_domain TEXT NOT NULL DEFAULT '',
		FOREIGN KEY (rule_id) REFERENCES lb_rules(caddy_id) ON DELETE CASCADE
	)`); err != nil {
		t.Fatalf("recreate legacy upstreams: %v", err)
	}
}

func initializeRuleFeatureTestDB(t *testing.T) *sql.DB {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize test database: %v", err)
	}
	database := db.DB
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})
	return database
}

// 预校验渲染输入必须回填本日新特性列——
// toPathRuleConfigs 此前丢 response_mode/response_status/response_body/
// response_content_type/redirect_to 五列，EnableRule/启动聚合预检把直返/301
// 路径规则当转发链渲染，与真实渲染（static_response 单 handler 路由）分叉。
func TestToPathRuleConfigs_carriesResponseFields(t *testing.T) {
	// Given：直返 + 301 两条路径规则（全五列非默认）
	input := []models.PathRule{
		{SortOrder: 0, MatchType: "exact", Path: "/maint", ResponseMode: "static",
			ResponseStatus: 503, ResponseBody: "维护中", ResponseContentType: "text/html"},
		{SortOrder: 1, MatchType: "prefix", Path: "/old", ResponseMode: "redirect",
			RedirectTo: "https://new.example.com/landing"},
	}

	// When
	configs := toPathRuleConfigs(input)

	// Then：五列全保真
	if len(configs) != 2 {
		t.Fatalf("configs=%d, want 2", len(configs))
	}
	if configs[0].ResponseMode != "static" || configs[0].ResponseStatus != 503 ||
		configs[0].ResponseBody != "维护中" || configs[0].ResponseContentType != "text/html" {
		t.Fatalf("static 路径规则五列丢失: %+v", configs[0])
	}
	if configs[1].ResponseMode != "redirect" || configs[1].RedirectTo != "https://new.example.com/landing" {
		t.Fatalf("redirect 路径规则五列丢失: %+v", configs[1])
	}
}

// 同族：预检 SingleRuleConfig 回填 origin_domain（逐上游回源域名，
// 真实渲染经 map 处理器消费）与 host_header/health_check_host/enable_compress
// 族；TLS 材料/开关为有意保留的空口子集（GenerateSingleRuleCaddyConfig 单规则
// 形态约定，钉零防误回填）。
func TestPrecheckRuleConfig_carriesNewFeatureColumns(t *testing.T) {
	// Given
	rule := models.LbRule{
		CaddyID: "lb_precheck", Protocol: "http", Domain: "precheck.test", ListenPort: 8080,
		Strategy: "weighted_round_robin", HostHeader: "backend.example", HealthCheckHost: "probe.example",
		EnableCompress: true, CompressTypes: "zstd",
		Upstreams: []models.Upstream{
			{Host: "10.0.0.1", Port: 8443, Weight: 1, Enabled: true, Protocol: "https", OriginDomain: "origin.example"},
		},
		PathRules: []models.PathRule{
			{SortOrder: 0, MatchType: "exact", Path: "/ping", ResponseMode: "static", ResponseStatus: 200, ResponseBody: "pong"},
		},
	}

	// When
	// 全局请求体上限由调用方传入（聚合校验一次读取）。
	config := precheckRuleConfig(rule, 128)

	// Then：新特性列全保真
	if len(config.Upstreams) != 1 || config.Upstreams[0].OriginDomain != "origin.example" {
		t.Fatalf("upstreams 丢 origin_domain: %+v", config.Upstreams)
	}
	if config.HostHeader != "backend.example" || config.HealthCheckHost != "probe.example" {
		t.Fatalf("丢 host_header/health_check_host: %q/%q", config.HostHeader, config.HealthCheckHost)
	}
	if !config.EnableCompress || config.CompressTypes != "zstd" {
		t.Fatalf("丢压缩配置: %v/%q", config.EnableCompress, config.CompressTypes)
	}
	if len(config.PathRules) != 1 || config.PathRules[0].ResponseMode != "static" || config.PathRules[0].ResponseBody != "pong" {
		t.Fatalf("丢路径规则直返列: %+v", config.PathRules)
	}
	// 有意子集钉零：TLS 材料不随预检渲染（单规则形态约定，勿回填）。
	// 该不变量现由类型强制：SingleRuleConfig 不持有 TLS 字段，任何回填都会
	// 先在编译期失败；此处再用反射钉住字段名，防止有人「以别名字段」绕回
	// 私钥载荷路径（单规则渲染不得再出现 apps.tls / tls_connection_policies）。
	configType := reflect.TypeOf(config)
	for i := range configType.NumField() {
		switch field := configType.Field(i).Name; field {
		case "EnableTLS", "TLSSource", "TLSCert", "TLSKey":
			t.Fatalf("SingleRuleConfig 重新引入了 TLS 字段 %s：单规则渲染不得承载证书/私钥", field)
		}
	}
}

// 聚合校验一次读取全局 request_body_max_size_mb，不随规则数线性加点查。
func TestValidateEnabledStoredRuleConfigs_readsGlobalBodyLimitOnce(t *testing.T) {
	newBackupTestHandlers(t)
	for i := range 3 {
		id := fmt.Sprintf("lb_a87_body_%d", i)
		domain := fmt.Sprintf("body%d.example.test", i)
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,health_check_path,
			health_check_interval,health_check_timeout,health_check_unhealthy_threshold,health_check_healthy_threshold,enabled,enable_tls)
			VALUES (?,?,'http',?,8080,'weighted_round_robin','/',10,2,3,2,1,0)`, id, id, domain); err != nil {
			t.Fatalf("seed rule: %v", err)
		}
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES (?,'127.0.0.1',9000,1,1,'http')`, id); err != nil {
			t.Fatalf("seed upstream: %v", err)
		}
	}
	probe := &prepareProbe{}
	wrapHandlerDBWithProbe(t, probe)

	if err := validateEnabledStoredRuleConfigs(context.Background()); err != nil {
		t.Fatalf("aggregate validation: %v", err)
	}
	if count := probe.count("SELECT request_body_max_size_mb FROM global_config"); count != 1 {
		t.Fatalf("全局请求体上限读取 %d 次, want 1（N 条规则不得 N 次点查）", count)
	}
}

// 关系批量查询按 500 分块——IN (...) 占位符不再随规则数无限增长。
func TestRuleRelationBatchQueriesChunkLargeRuleSets(t *testing.T) {
	newBackupTestHandlers(t)
	ids := make([]string, 1200)
	for i := range ids {
		ids[i] = fmt.Sprintf("lb_a87_chunk_%d", i)
	}
	probe := &prepareProbe{}
	wrapHandlerDBWithProbe(t, probe)

	if _, err := loadUpstreamsBatch(context.Background(), ids); err != nil {
		t.Fatalf("load upstreams: %v", err)
	}
	if count := probe.count("FROM upstreams u WHERE rule_id IN"); count != 3 {
		t.Errorf("上游批量查询 %d 次, want 3（1200/500 向上取整）", count)
	}
	if _, err := loadPathRulesBatch(context.Background(), ids); err != nil {
		t.Fatalf("load path rules: %v", err)
	}
	if count := probe.count("FROM path_rules WHERE rule_id IN"); count != 3 {
		t.Errorf("路径规则批量查询 %d 次, want 3（1200/500 向上取整）", count)
	}
}

// 主动健康检查未启用时其专属字段（path/host/port）渲染零消费——
// 保存侧归一清零并返回被清字段名（审计披露）；启用时零触碰。
func TestNormalizeInactiveHealthCheckFields(t *testing.T) {
	path, host, port := "/health", "probe.example.test", 8081
	cleared := normalizeInactiveHealthCheckFields(false, &path, &host, &port)
	if path != "" || host != "" || port != 0 {
		t.Fatalf("active=false 必须清零三字段: path=%q host=%q port=%d", path, host, port)
	}
	if len(cleared) != 3 {
		t.Fatalf("披露字段=%v, want 3 项", cleared)
	}
	if hint := inactiveHealthCheckAuditHint(cleared); !strings.Contains(hint, "health_check_path") || !strings.Contains(hint, "tcp_health_check_port") {
		t.Fatalf("审计披露缺字段名: %q", hint)
	}

	// active=true：零触碰。
	path2, host2, port2 := "/health", "probe.example.test", 8081
	if got := normalizeInactiveHealthCheckFields(true, &path2, &host2, &port2); len(got) != 0 {
		t.Fatalf("active=true 不得归一: %v", got)
	}
	if path2 != "/health" || host2 != "probe.example.test" || port2 != 8081 {
		t.Fatalf("active=true 不得改值: %q %q %d", path2, host2, port2)
	}
	if inactiveHealthCheckAuditHint(nil) != "" {
		t.Fatal("无清零时披露必须为空")
	}
}

// 认证网关身份头规范名归一（写侧单源 normalizeForwardAuthValues）：非规范名
// （remote-user/REMOTE-USER）落库前收敛为 http.CanonicalHeaderKey 规范形——
// Caddy 响应头占位符注册键恒为规范形（Go http.Header），非规范名经引擎后
// 静默失注入（认证照常放行、后端收不到身份头、无任何报错）。归一只动大小写
// 与项首尾空白（分隔空格形态同收敛）；项内空白/冒号/CRLF 原样保留仍由既有门
// 拒绝；重复检测随规范化后进行（remote-user 与 Remote-User 判重复）。
func TestCreateRule_canonicalizesForwardAuthCopyHeaders(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	create := func(name, domain string, port int, headers string) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{
			"name":%q,"protocol":"http","domain":%q,"listen_port":%d,
			"forward_auth_enabled":1,"forward_auth_upstream":"http://gw.internal:7000",
			"forward_auth_uri":"/api/authz","forward_auth_copy_headers":%q,
			"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,
			"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]
		}`, name, domain, port, headers)
		request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	t.Run("非规范名保存后读回规范形", func(t *testing.T) {
		response := create("fa-canonical", "fa-canonical.example.test", 13011, "remote-user,REMOTE-GROUPS,remote-email")
		if response.Code != http.StatusCreated {
			t.Fatalf("create status=%d body=%s, want 201（小写形态本就该放行保存）", response.Code, response.Body.String())
		}
		var stored string
		if err := db.DB.QueryRow(`SELECT forward_auth_copy_headers FROM lb_rules WHERE listen_port=13011`).Scan(&stored); err != nil {
			t.Fatalf("read created rule: %v", err)
		}
		if stored != "Remote-User,Remote-Groups,Remote-Email" {
			t.Fatalf("落库身份头=%q, want 规范形（非规范名经引擎会静默失注入）", stored)
		}
	})

	t.Run("规范化后重复判 400", func(t *testing.T) {
		response := create("fa-dup", "fa-dup.example.test", 13012, "remote-user,Remote-User")
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "重复") {
			t.Fatalf("mixed-case duplicate status=%d body=%s, want 400 重复（同一头的两种写法）", response.Code, response.Body.String())
		}
	})

	t.Run("非法字符仍拒绝（归一不洗白，稳定键契约）", func(t *testing.T) {
		response := create("fa-bad", "fa-bad.example.test", 13013, "remote-user,Remote User")
		if response.Code != http.StatusBadRequest {
			t.Fatalf("malformed header status=%d body=%s, want 400（token 字符集外的头名不得落库）", response.Code, response.Body.String())
		}
		// 响应契约=message_key rule.forwardAuthHeaderNameInvalid + 参数携带被拒
		// 头名（前端按界面语言渲染；不得放宽为「400 即可」）。
		var envelope struct {
			MessageKey    string   `json:"message_key"`
			MessageParams []string `json:"message_params"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("decode envelope: %v body=%s", err, response.Body.String())
		}
		if envelope.MessageKey != "rule.forwardAuthHeaderNameInvalid" {
			t.Fatalf("message_key=%q, want rule.forwardAuthHeaderNameInvalid", envelope.MessageKey)
		}
		if len(envelope.MessageParams) == 0 || envelope.MessageParams[0] != "Remote User" {
			t.Fatalf("message_params=%v, want 参数携带被拒头名 Remote User", envelope.MessageParams)
		}
	})

	// 空格分隔形态（「remote-user, remote-email」用户常见输入）：归一必须先
	// 逐项 TrimSpace 再 canonical 化——前导空格是非法 token 字节，不剥离则
	// CanonicalHeaderKey 原样返回，落库值带空白/非规范名，渲染拼出的占位符
	// 键恒 miss（认证照常放行、身份头静默失注入、无报错）。
	t.Run("带空格形态保存后读回规范形", func(t *testing.T) {
		response := create("fa-space", "fa-space.example.test", 13014, " remote-user , remote-email ")
		if response.Code != http.StatusCreated {
			t.Fatalf("create status=%d body=%s, want 201（分隔空格形态本就该放行保存）", response.Code, response.Body.String())
		}
		var stored string
		if err := db.DB.QueryRow(`SELECT forward_auth_copy_headers FROM lb_rules WHERE listen_port=13014`).Scan(&stored); err != nil {
			t.Fatalf("read created rule: %v", err)
		}
		if stored != "Remote-User,Remote-Email" {
			t.Fatalf("落库身份头=%q, want 规范形（分隔空格与首尾空白须剥离后 canonical 化）", stored)
		}
	})

	t.Run("空格分隔混合大小写重复判 400", func(t *testing.T) {
		response := create("fa-space-dup", "fa-space-dup.example.test", 13015, "remote-user, Remote-User")
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "重复") {
			t.Fatalf("space-separated duplicate status=%d body=%s, want 400 重复（同一头的两种写法经规范化后判重）", response.Code, response.Body.String())
		}
	})
}

// 认证网关开关越界必须显式 400（与 ntlm_compatible 同口径），不得被写侧
// 归一静默归零：用户提交 forward_auth_enabled=2 表达开启意图，静默落 0
// 会让用户以为网关已生效而实际零防护。保存族 Create/Update 同门；
// TCP+越界同样先命中值域门（越界判定先于协议判定）。
func TestRuleWrites_rejectOutOfRangeForwardAuthEnabled(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	for _, value := range []int{2, -1} {
		t.Run(fmt.Sprintf("create-%d", value), func(t *testing.T) {
			body := fmt.Sprintf(`{
				"name":"fa-range-%d","protocol":"http","domain":"fa-range-%d.example.test","listen_port":%d,
				"forward_auth_enabled":%d,"forward_auth_upstream":"http://gw.internal:7000",
				"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,
				"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]
			}`, value, value, 13016+value, value)
			response := do(http.MethodPost, "/rules", body)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "forward_auth_enabled 必须为 0 或 1") {
				t.Fatalf("status=%d body=%.300s, want 400 值域点名（不得静默归零）", response.Code, response.Body.String())
			}
			var count int
			if err := db.DB.QueryRow(`SELECT COUNT(*) FROM lb_rules WHERE name=?`, fmt.Sprintf("fa-range-%d", value)).Scan(&count); err != nil {
				t.Fatalf("count rule: %v", err)
			}
			if count != 0 {
				t.Fatalf("rejected create must not persist (count=%d)", count)
			}
		})
	}

	t.Run("create-tcp-2", func(t *testing.T) {
		body := `{
			"name":"fa-range-tcp","protocol":"tcp","listen_port":13019,
			"forward_auth_enabled":2,
			"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,
			"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]
		}`
		response := do(http.MethodPost, "/rules", body)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "forward_auth_enabled 必须为 0 或 1") {
			t.Fatalf("status=%d body=%.300s, want 400 值域点名（TCP 越界先于协议判定）", response.Code, response.Body.String())
		}
	})

	t.Run("update-2", func(t *testing.T) {
		seedAuditRule(t, "lb_fa_range", "fa-range", "fa-range.example.test", 13020, false, "manual", false)
		seedAuditUpstream(t, "lb_fa_range")
		response := do(http.MethodPut, "/rules/lb_fa_range", `{"forward_auth_enabled":2}`)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "forward_auth_enabled 必须为 0 或 1") {
			t.Fatalf("status=%d body=%.300s, want 400 值域点名（不得静默归零）", response.Code, response.Body.String())
		}
		var stored int
		if err := db.DB.QueryRow(`SELECT forward_auth_enabled FROM lb_rules WHERE caddy_id='lb_fa_range'`).Scan(&stored); err != nil {
			t.Fatalf("read rule: %v", err)
		}
		if stored != 0 {
			t.Fatalf("rejected update must keep stored value, got %d", stored)
		}
	})

	t.Run("update-tcp-2", func(t *testing.T) {
		seedTCPStoredRule(t, "lb_fa_range_tcp", "fa-range-tcp", 13021, false, "weighted_round_robin", false)
		response := do(http.MethodPut, "/rules/lb_fa_range_tcp", `{"forward_auth_enabled":2}`)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "forward_auth_enabled 必须为 0 或 1") {
			t.Fatalf("status=%d body=%.300s, want 400 值域点名（TCP 显式携带越界同拒）", response.Code, response.Body.String())
		}
	})
}

// 导入链与保存链同门：越界 forward_auth_enabled 不得被写侧归一静默归零
// 后放行（validateV2BackupRules 直调形状，镜像保存侧值域门测试）。
func TestValidateV2BackupRules_rejectsOutOfRangeForwardAuthEnabled(t *testing.T) {
	newRuleFeatureTestHandlers(t)
	for _, value := range []int{2, -1} {
		tables := ruleTablesShared()
		tables["lb_rules"][0]["forward_auth_enabled"] = value
		err := validateV2BackupRules(tables)
		if err == nil || !strings.Contains(err.Error(), "forward_auth_enabled 必须为 0 或 1") {
			t.Fatalf("value=%d import err=%v, want 值域拒绝（不得静默归零）", value, err)
		}
	}
	// 合法 0/1 形态回归放行。
	for _, value := range []int{0, 1} {
		tables := ruleTablesShared()
		tables["lb_rules"][0]["forward_auth_enabled"] = value
		if value == 1 {
			tables["lb_rules"][0]["forward_auth_upstream"] = "http://gw.internal:7000"
		}
		if err := validateV2BackupRules(tables); err != nil {
			t.Fatalf("value=%d legal shape rejected: %v", value, err)
		}
	}
}
