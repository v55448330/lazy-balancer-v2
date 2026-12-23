package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"

	"github.com/gin-gonic/gin"
)

// 创建即禁用：创建即禁用（enabled 显式 false）跳过冲突门——禁用规则不渲染、
// 零冲突（UI 复制向导按预览「禁用」态创建副本，旧码被域名/端口门恒 400）；
// 启用方向由 EnableRule 既有二次门把守（与 DuplicateRule 无门、UpdateRule
// 启用方向检查同构）。enabled=true/缺省的创建行为完全不变。
func TestCreateRule_disabled_create_skips_conflict_gates(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	router.POST("/rules/:caddy_id/enable", handler.EnableRule)

	seedEnabledHTTP := func(caddyID, domain string, port int) {
		t.Helper()
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,enabled,enable_compress,enable_tls,tls_source,tls_cert,tls_key,tls_http_redirect)
			VALUES (?,?,?,'http',?,?,'weighted_round_robin',1,1,0,'manual','','',0)`, caddyID, caddyID, "", domain, port); err != nil {
			t.Fatalf("seed rule %s: %v", caddyID, err)
		}
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES (?,'127.0.0.1',9000,1,1,'http')`, caddyID); err != nil {
			t.Fatalf("seed upstream %s: %v", caddyID, err)
		}
	}
	seedEnabledTCP := func(caddyID string, port int) {
		t.Helper()
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,enabled,enable_compress,enable_tls,tls_source,tls_cert,tls_key,tls_http_redirect)
			VALUES (?,?,?,'tcp','',?,'weighted_round_robin',1,1,0,'manual','','',0)`, caddyID, caddyID, "", port); err != nil {
			t.Fatalf("seed tcp rule %s: %v", caddyID, err)
		}
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES (?,'127.0.0.1',9001,1,1,'tcp')`, caddyID); err != nil {
			t.Fatalf("seed tcp upstream %s: %v", caddyID, err)
		}
	}
	create := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	httpBody := func(name, domain string, port int, enabled string) string {
		return fmt.Sprintf(`{"name":%q,"protocol":"http","domain":%q,"listen_port":%d,"enabled":%s,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, name, domain, port, enabled)
	}
	tcpBody := func(name string, port int, enabled string) string {
		return fmt.Sprintf(`{"name":%q,"protocol":"tcp","listen_port":%d,"enabled":%s,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`, name, port, enabled)
	}

	t.Run("disabled copy with same domain and port passes conflict gates", func(t *testing.T) {
		seedEnabledHTTP("lb_cp_src1", "copy-a.test", 18080)
		response := create(httpBody("copy-a-disabled", "copy-a.test", 18080, "false"))
		if response.Code != http.StatusCreated {
			t.Fatalf("status=%d body=%s, want 201（禁用态共存允许，启用时把关）", response.Code, response.Body.String())
		}
	})

	t.Run("enabled create with same domain still rejected", func(t *testing.T) {
		response := create(httpBody("copy-a-enabled", "copy-a.test", 18080, "true"))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "域名已被其他 HTTP/HTTPS 规则使用") {
			t.Fatalf("status=%d body=%s, want 400 domain conflict（回归形状）", response.Code, response.Body.String())
		}
	})

	t.Run("enabled omitted defaults to enabled and still rejected", func(t *testing.T) {
		body := strings.Replace(httpBody("copy-a-default", "copy-a.test", 18080, "true"), `"enabled":true,`, "", 1)
		response := create(body)
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "域名已被其他 HTTP/HTTPS 规则使用") {
			t.Fatalf("status=%d body=%s, want 400（缺省=创建即启用）", response.Code, response.Body.String())
		}
	})

	t.Run("disabled copy of TCP rule passes port gate", func(t *testing.T) {
		seedEnabledTCP("lb_cp_tcpsrc", 19001)
		response := create(tcpBody("copy-tcp-disabled", 19001, "false"))
		if response.Code != http.StatusCreated {
			t.Fatalf("status=%d body=%s, want 201（禁用 TCP 副本不占端口）", response.Code, response.Body.String())
		}
	})

	t.Run("enabled TCP create with same port still rejected", func(t *testing.T) {
		response := create(tcpBody("copy-tcp-enabled", 19001, "true"))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "端口 19001 已被其他规则占用") {
			t.Fatalf("status=%d body=%s, want 400 port conflict（回归形状）", response.Code, response.Body.String())
		}
	})

	t.Run("enable of disabled copy hits EnableRule second gate", func(t *testing.T) {
		// Given 禁用副本已存在（首个子测试创建，同域名同端口）
		var caddyID string
		if err := db.DB.QueryRow("SELECT caddy_id FROM lb_rules WHERE name='copy-a-disabled'").Scan(&caddyID); err != nil {
			t.Fatalf("query disabled copy: %v", err)
		}
		// When 直接启用
		request := httptest.NewRequest(http.MethodPost, "/rules/"+caddyID+"/enable", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		// Then 启用方向二次门拒绝（冲突面不变）
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "已被其他启用中的规则使用") {
			t.Fatalf("status=%d body=%s, want 400 enable second gate", response.Code, response.Body.String())
		}
	})
}

// 更新方向与创建/复制同契约：「禁用规则不占运行时端口，冲突留到启用时检查」。
// 终态 enabled=false 的更新跳过端口占用与 TLS 混布两道运行时占用门
// （复制向导产生的禁用副本只改名称必须放行；历史双启用冲突行也要能经
// PUT enabled=false 解除），字段合法性校验与启用端点二次门保持不变。
// 真值表（存量 enabled × 终态 enabled × 端口被启用规则占用）：
//
//	存F→终F：跳过占用门（本批修复；旧码恒执行占用门=误拦）
//	存F→终T：执行占用门（启用方向，400）
//	存T→终F：跳过占用门（禁用冲突行解除占用，本批修复；旧码恒执行=误拦）
//	存T→终T：执行占用门（启用态编辑，行为不变）
func TestUpdateRule_disabledFinalStateSkipsRuntimeOccupancyGates(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	router.PUT("/rules/:caddy_id", handler.UpdateRule)

	create := func(body string) string {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusCreated {
			t.Fatalf("create status=%d body=%s, want 201", response.Code, response.Body.String())
		}
		var out struct {
			Data struct {
				CaddyID string `json:"caddy_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &out); err != nil || out.Data.CaddyID == "" {
			t.Fatalf("decode create: %v body=%s", err, response.Body.String())
		}
		return out.Data.CaddyID
	}
	update := func(caddyID, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPut, "/rules/"+caddyID, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	t.Run("disabled TCP copy rename passes port gate", func(t *testing.T) {
		seedEnabledTCP := func(name string, port int) string {
			t.Helper()
			return create(fmt.Sprintf(`{"name":%q,"protocol":"tcp","listen_port":%d,"enabled":%s,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`, name, port, "true"))
		}
		seedEnabledTCP("upd-tcp-enabled", 19021)
		disabled := create(fmt.Sprintf(`{"name":"upd-tcp-disabled","protocol":"tcp","listen_port":19021,"enabled":false,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`))
		if response := update(disabled, `{"name":"upd-tcp-renamed","protocol":"tcp","listen_port":19021,"enabled":false,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`); response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200（终态禁用跳过端口占用门）", response.Code, response.Body.String())
		}
	})

	t.Run("disabled HTTP opposite TLS form rename passes mix gate", func(t *testing.T) {
		certPEM, keyPEM := testCertPEMShared(t, "upd-mix.example.test")
		certJSON, _ := json.Marshal(certPEM)
		keyJSON, _ := json.Marshal(keyPEM)
		create(fmt.Sprintf(`{"name":"upd-mix-tls","protocol":"http","domain":"upd-mix.example.test","listen_port":19022,"enabled":true,"enable_tls":true,"tls_source":"manual","tls_cert":%s,"tls_key":%s,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, certJSON, keyJSON))
		disabled := create(fmt.Sprintf(`{"name":"upd-mix-plain","protocol":"http","domain":"upd-mix.example.test","listen_port":19022,"enabled":false,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`))
		if response := update(disabled, `{"name":"upd-mix-renamed","protocol":"http","domain":"upd-mix.example.test","listen_port":19022,"enabled":false,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`); response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200（终态禁用跳过 TLS 混布门）", response.Code, response.Body.String())
		}
	})

	t.Run("legacy double enabled conflict row can be disabled via update", func(t *testing.T) {
		create(fmt.Sprintf(`{"name":"upd-legacy-a","protocol":"tcp","listen_port":19023,"enabled":true,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`))
		second := create(fmt.Sprintf(`{"name":"upd-legacy-b","protocol":"tcp","listen_port":19023,"enabled":false,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`))
		if response := update(second, fmt.Sprintf(`{"name":"upd-legacy-b","protocol":"tcp","listen_port":19023,"enabled":true,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`)); response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400（启用方向占用门仍在）", response.Code, response.Body.String())
		}
		if response := update(second, fmt.Sprintf(`{"name":"upd-legacy-b-renamed","protocol":"tcp","listen_port":19023,"enabled":false,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`)); response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200（终态禁用必须放行改名，旧码恒 400）", response.Code, response.Body.String())
		}
	})

	t.Run("enabled final state keeps occupancy gate", func(t *testing.T) {
		// 同端口双启用形态 API 创建不了（创建门会拦），占用方按带外存量直插库。
		enabled := create(fmt.Sprintf(`{"name":"upd-en-a","protocol":"tcp","listen_port":19024,"enabled":true,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`))
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,description,protocol,domain,listen_port,strategy,enabled,enable_compress,enable_tls,tls_source,tls_cert,tls_key,tls_http_redirect)
			VALUES ('upd-en-legacy','upd-en-legacy','','tcp','',19024,'weighted_round_robin',1,1,0,'manual','','',0)`); err != nil {
			t.Fatalf("seed legacy occupant: %v", err)
		}
		if response := update(enabled, fmt.Sprintf(`{"name":"upd-en-a","protocol":"tcp","listen_port":19024,"enabled":true,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9001,"enabled":true}]}`)); response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400（启用态编辑仍执行占用门）", response.Code, response.Body.String())
		}
	})
}

// 「跟随默认」CA 提供商解析不到任何启用提供商（管理端删除/禁用全部 CA）
// 是可修复的配置状态，必须是 400 + 可操作文案，而不是 500 服务器故障——
// 后者会让用户以为服务损坏且刷新页面后无任何持久痕迹。
func TestCreateRule_acmeDnsWithoutEnabledCAProviderIsBadRequest(t *testing.T) {
	handler := newRuleFeatureTestHandlers(t)
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)

	if _, err := db.DB.Exec(`UPDATE ca_providers SET enabled = 0`); err != nil {
		t.Fatalf("disable ca providers: %v", err)
	}
	dnsResult, err := db.DB.Exec(`INSERT INTO certificate_configs (name,dns_provider,dns_credentials,enabled) VALUES ('dns','dnspod','{"token":"x"}',1)`)
	if err != nil {
		t.Fatalf("seed certificate config: %v", err)
	}
	dnsConfigID, err := dnsResult.LastInsertId()
	if err != nil {
		t.Fatalf("certificate config id: %v", err)
	}

	body := fmt.Sprintf(`{"name":"no-ca","protocol":"http","domain":"no-ca.example.test","listen_port":18443,"enabled":true,"enable_tls":true,"tls_source":"acme_dns","acme_config_id":%d,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"127.0.0.1","port":9000,"enabled":true}]}`, dnsConfigID)
	request := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s, want 400（无可用 CA 提供商是可修复配置状态）", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "没有可用的 CA 提供商") {
		t.Fatalf("文案必须给出可操作指引: %s", response.Body.String())
	}
}
