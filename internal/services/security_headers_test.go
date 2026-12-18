package services

import (
	"encoding/json"
	"testing"
)

func configuredSecurityHeadersRule() SingleRuleConfig {
	rule := baseHTTPRule()
	rule.ServerTokensHidden = 1
	rule.SecurityHeadersXContentTypeOptions = "nosniff"
	rule.SecurityHeadersReferrerPolicy = "strict-origin-when-cross-origin"
	rule.SecurityHeadersXFrameOptions = "SAMEORIGIN"
	rule.SecurityHeadersHSTSEnabled = 1
	rule.SecurityHeadersHSTSMaxAge = 31536000
	rule.SecurityHeadersHSTSIncludeSubdomains = 1
	rule.SecurityHeadersCSPMode = "enforce"
	rule.SecurityHeadersCSPValue = "default-src 'self'; object-src 'none'"
	return rule
}

func securityHeadersRoute(t *testing.T, config map[string]interface{}) []interface{} {
	t.Helper()
	routes := httpRoutesFromServer(t, config, "http_80")
	route := mustMap(t, routes[0], "route")
	handlers, ok := route["handle"].([]interface{})
	if !ok {
		t.Fatalf("route handlers missing: %#v", route)
	}
	return handlers
}

func TestGenerateSingleRuleCaddyConfig_securityHeadersDefaultOff(t *testing.T) {
	config := GenerateSingleRuleCaddyConfig(baseHTTPRule())
	for _, value := range securityHeadersRoute(t, config) {
		handler := mustMap(t, value, "handler")
		if handler["handler"] == "headers" {
			t.Fatalf("off rule must not emit a response headers handler: %#v", handler)
		}
	}
}

func TestGenerateSingleRuleCaddyConfig_securityHeadersDeferredMergeAndEngine(t *testing.T) {
	rule := configuredSecurityHeadersRule()
	config := GenerateSingleRuleCaddyConfig(rule)
	handlers := securityHeadersRoute(t, config)
	headerCount := 0
	proxyIndex := -1
	for i, value := range handlers {
		handler := mustMap(t, value, "handler")
		if handler["handler"] == "reverse_proxy" {
			proxyIndex = i
		}
		if handler["handler"] != "headers" {
			continue
		}
		headerCount++
		if proxyIndex >= 0 {
			t.Fatalf("headers handler must precede reverse_proxy: %#v", handlers)
		}
		response := mustMap(t, handler["response"], "response ops")
		assertEqual(t, response["deferred"], true)
		assertEqual(t, response["delete"], []string{"Server"})
		set := mustMap(t, response["set"], "security response headers")
		assertEqual(t, set["X-Content-Type-Options"], []string{"nosniff"})
		assertEqual(t, set["Referrer-Policy"], []string{"strict-origin-when-cross-origin"})
		assertEqual(t, set["X-Frame-Options"], []string{"SAMEORIGIN"})
		assertEqual(t, set["Strict-Transport-Security"], []string{"max-age=31536000; includeSubDomains"})
		assertEqual(t, set["Content-Security-Policy"], []string{"default-src 'self'; object-src 'none'"})
		if _, present := set["Content-Security-Policy-Report-Only"]; present {
			t.Fatalf("enforce mode must not emit report-only header: %#v", set)
		}
	}
	if headerCount != 1 {
		t.Fatalf("security headers and Server deletion must share one handler, got %d", headerCount)
	}
	rendered, err := json.Marshal(caddyPayload(config))
	if err != nil {
		t.Fatalf("marshal security-header config: %v", err)
	}
	validateCaddyJSONForAcceptance(t, caddyBinaryForAcceptance(t), rendered)
}

func TestGenerateSingleRuleCaddyConfig_securityHeadersReportOnly(t *testing.T) {
	rule := configuredSecurityHeadersRule()
	rule.ServerTokensHidden = 0
	rule.SecurityHeadersCSPMode = "report-only"
	rule.SecurityHeadersHSTSMaxAge = 0
	rule.SecurityHeadersHSTSIncludeSubdomains = 0
	handlers := securityHeadersRoute(t, GenerateSingleRuleCaddyConfig(rule))
	for _, value := range handlers {
		handler := mustMap(t, value, "handler")
		if handler["handler"] != "headers" {
			continue
		}
		response := mustMap(t, handler["response"], "response ops")
		set := mustMap(t, response["set"], "security response headers")
		assertEqual(t, set["Strict-Transport-Security"], []string{"max-age=0"})
		assertEqual(t, set["Content-Security-Policy-Report-Only"], []string{rule.SecurityHeadersCSPValue})
		if _, present := set["Content-Security-Policy"]; present {
			t.Fatalf("report-only mode must not emit enforced CSP: %#v", set)
		}
		if _, present := response["delete"]; present {
			t.Fatalf("Server deletion must remain off: %#v", response)
		}
		return
	}
	t.Fatal("configured report-only rule emitted no headers handler")
}

func TestPathRuleRoute_securityHeadersPrecedeStaticResponse(t *testing.T) {
	rule := configuredSecurityHeadersRule()
	rule.CaddyID = "lb_prresp"
	rule.CustomRoutesEnabled = true
	rule.PathRules = []PathRuleConfig{{SortOrder: 0, MatchType: "exact", Path: "/health", ResponseMode: "static", ResponseStatus: 200, ResponseBody: "ok"}}
	routes := buildPathRuleRoutesForTest(t, rule)
	route := findPathRoute(routes, "path_0")
	handlers := route["handle"].([]interface{})
	if len(handlers) != 3 {
		t.Fatalf("static route must be metrics + headers + static_response: %#v", handlers)
	}
	headerHandler := mustMap(t, handlers[1], "security headers handler")
	if headerHandler["handler"] != "headers" || mustMap(t, handlers[2], "terminal")["handler"] != "static_response" {
		t.Fatalf("security headers must precede static response: %#v", handlers)
	}
	response := mustMap(t, headerHandler["response"], "response ops")
	assertEqual(t, response["deferred"], true)
	set := mustMap(t, response["set"], "security response headers")
	assertEqual(t, set["X-Content-Type-Options"], []string{"nosniff"})
}
