package services

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// 无自定义拦截页时，默认 403 也必须获得本规则的安全响应头。
func TestSecurityHeadersDefault403RouteAndEngine(t *testing.T) {
	rule := configuredSecurityHeadersRule()
	rule.ServerTokensHidden = 0
	config := GenerateSingleRuleCaddyConfig(rule)
	errorRoutes, _ := serverErrorRoutes(t, config, "http_80")
	if len(errorRoutes) == 0 {
		t.Fatal("default 403 without a custom block page must have a rule-scoped security-header route")
	}
	found := false
	for _, routeValue := range errorRoutes {
		route := mustMap(t, routeValue, "error route")
		handlers, ok := route["handle"].([]interface{})
		if !ok {
			continue
		}
		for _, handlerValue := range handlers {
			handler := mustMap(t, handlerValue, "error handler")
			if handler["handler"] != "headers" {
				continue
			}
			response := mustMap(t, handler["response"], "error response ops")
			if deferred, _ := response["deferred"].(bool); deferred {
				t.Fatal("error responses require immediate header operations; deferred ops are skipped on errors")
			}
			set := mustMap(t, response["set"], "error security headers")
			assertEqual(t, set["X-Content-Type-Options"], []string{"nosniff"})
			found = true
		}
	}
	if !found {
		t.Fatalf("default 403 route lacks immediate security headers: %#v", errorRoutes)
	}

	// 真实引擎：用 Caddy error handler 触发与 Coraza 相同的 403/message，再经
	// 生成的 errors.routes 验证即时安全头确实出现在默认错误响应上。
	binary := caddyBinaryForAcceptance(t)
	port := securityHeaderFreePort(t)
	serverConfig := map[string]interface{}{
		"admin": map[string]interface{}{"disabled": true},
		"apps": map[string]interface{}{"http": map[string]interface{}{"servers": map[string]interface{}{
			"default_error": map[string]interface{}{
				"listen": []string{"127.0.0.1:" + strconv.Itoa(port)},
				"routes": []interface{}{map[string]interface{}{"handle": []interface{}{map[string]interface{}{
					"handler": "error", "status_code": 403, "error": "interruption triggered by rule 949110 (deny)",
				}}}},
				"errors": map[string]interface{}{"routes": errorRoutes},
			},
		}}},
	}
	rendered, err := json.Marshal(serverConfig)
	if err != nil {
		t.Fatalf("marshal default-error config: %v", err)
	}
	configPath := filepath.Join(t.TempDir(), "default-403.json")
	if err := os.WriteFile(configPath, rendered, 0o600); err != nil {
		t.Fatalf("write default-error config: %v", err)
	}
	if output, err := exec.CommandContext(t.Context(), binary, "validate", "--config", configPath).CombinedOutput(); err != nil {
		t.Fatalf("caddy validate default 403: %v\n%s", err, output)
	}
	cmd := exec.CommandContext(t.Context(), binary, "run", "--config", configPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start caddy: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	waitForListener(t, base)
	req, err := http.NewRequest(http.MethodGet, base+"/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "example.com"
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("default 403 request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("default 403 security headers missing: status=%d headers=%v", resp.StatusCode, resp.Header)
	}
}

// Server Tokens 旧行为不得因新增静态/跳转安全头支持而扩散到此前未处理的响应。
func TestPathRuleRoute_serverTokensOnlyPreservesLegacyStaticResponse(t *testing.T) {
	rule := baseHTTPRule()
	rule.CaddyID = "lb_prresp"
	rule.ServerTokensHidden = 1
	rule.CustomRoutesEnabled = true
	rule.PathRules = []PathRuleConfig{{SortOrder: 0, MatchType: "exact", Path: "/legacy", ResponseMode: "static", ResponseStatus: 200, ResponseBody: "ok"}}
	routes := buildPathRuleRoutesForTest(t, rule)
	route := findPathRoute(routes, "path_0")
	handlers := route["handle"].([]interface{})
	if len(handlers) != 2 {
		t.Fatalf("Server-only config must preserve legacy metrics + static_response chain: %#v", handlers)
	}
}
