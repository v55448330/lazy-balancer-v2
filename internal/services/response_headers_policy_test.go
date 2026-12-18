package services

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func configuredResponseHeadersPolicyRule() SingleRuleConfig {
	rule := baseHTTPRule()
	rule.ResponseHeaders = &models.SecurityHeaderValues{
		XContentTypeOptions:   "nosniff",
		ReferrerPolicy:        "no-referrer",
		XFrameOptions:         "SAMEORIGIN",
		HSTSEnabled:           1,
		HSTSMaxAge:            31536000,
		HSTSIncludeSubdomains: 1,
		CSPMode:               "report-only",
		CSPValue:              "default-src 'self'",
	}
	return rule
}

func TestGenerateSingleRuleCaddyConfig_responseHeadersPolicySetSemantics(t *testing.T) {
	// Given an enabled response-header policy on a normal upstream chain.
	rule := configuredResponseHeadersPolicyRule()
	rule.ServerTokensHidden = 0
	config := GenerateSingleRuleCaddyConfig(rule)

	// When inspecting the deferred headers handler.
	var response map[string]interface{}
	for _, value := range securityHeadersRoute(t, config) {
		handler := mustMap(t, value, "handler")
		if handler["handler"] == "headers" {
			response = mustMap(t, handler["response"], "response")
			break
		}
	}
	if response == nil {
		t.Fatal("response policy emitted no headers handler")
	}

	// Then only managed values are set; report-only CSP never deletes enforced upstream CSP.
	assertEqual(t, response["deferred"], true)
	set := mustMap(t, response["set"], "set")
	assertEqual(t, set["X-Content-Type-Options"], []string{"nosniff"})
	assertEqual(t, set["Referrer-Policy"], []string{"no-referrer"})
	assertEqual(t, set["X-Frame-Options"], []string{"SAMEORIGIN"})
	assertEqual(t, set["Strict-Transport-Security"], []string{"max-age=31536000; includeSubDomains"})
	assertEqual(t, set["Content-Security-Policy-Report-Only"], []string{"default-src 'self'"})
	if _, present := set["Content-Security-Policy"]; present {
		t.Fatalf("report-only policy set enforced CSP: %#v", set)
	}
	if _, present := response["delete"]; present {
		t.Fatalf("response policy deleted unmanaged headers: %#v", response)
	}
	rendered, err := json.Marshal(caddyPayload(config))
	if err != nil {
		t.Fatal(err)
	}
	validateCaddyJSONForAcceptance(t, caddyBinaryForAcceptance(t), rendered)
}

func TestGenerateSingleRuleCaddyConfig_legacyRuleHeadersDoNotRender(t *testing.T) {
	// Given only retired rule-level response header values.
	rule := configuredSecurityHeadersRule()
	rule.ResponseHeaders = nil
	rule.ServerTokensHidden = 0

	// When rendering the rule.
	// Then those inert DB fields no longer produce a headers handler.
	for _, value := range securityHeadersRoute(t, GenerateSingleRuleCaddyConfig(rule)) {
		handler := mustMap(t, value, "handler")
		if handler["handler"] == "headers" {
			t.Fatalf("legacy rule response headers rendered: %#v", handler)
		}
	}
}

func TestResponseHeadersPolicy_blockPageErrorRoutesCarryImmediateHeaders(t *testing.T) {
	// Given a response policy and a WAF policy with a custom block page, bound to one rule.
	rule := configuredResponseHeadersPolicyRule()
	responsePolicy := &models.SecurityPolicy{ID: 70, PolicyType: models.PolicyTypeResponseHeaders, Enabled: true}
	wafPolicy := &models.SecurityPolicy{ID: 71, PolicyType: models.PolicyTypeStage3, Enabled: true, BlockPageID: 9}
	ctx := &securityPolicyContext{
		policyByRule:      map[string][]*models.SecurityPolicy{rule.CaddyID: {responsePolicy, wafPolicy}},
		blockPageByID:     map[int]string{9: "<html>blocked</html>"},
		blockPageJSONByID: map[int]string{9: `{"error":"blocked"}`},
		blockPageTypeByID: map[int]string{9: "text/html; charset=utf-8"},
		policySynthetic:   map[int]int{71: 483},
	}

	// When building the server's error routes for that rule.
	routes, err := buildServerErrorRoutes([]errorRouteRuleInput{{rule.CaddyID, rule.Domain, rule.ResponseHeaders}}, ctx)
	if err != nil {
		t.Fatalf("build error routes: %v", err)
	}
	if len(routes) < 2 {
		t.Fatalf("default/custom block routes missing: %#v", routes)
	}

	// Then default 403 and every custom-page variant carry immediate headers first in their chains;
	// the fallback stays host scoped while the single-rule attribution route keeps the shared shape.
	foundDefault, foundCustom := false, false
	for _, route := range routes {
		handles, ok := route["handle"].([]interface{})
		if !ok || len(handles) == 0 {
			t.Fatalf("error route has no handlers: %#v", route)
		}
		header := mustMap(t, handles[0], "immediate headers")
		if header["handler"] != "headers" {
			t.Fatalf("headers are not first: %#v", route)
		}
		assertEqual(t, mustMap(t, header["response"], "response")["deferred"], false)
		encoded, _ := json.Marshal(route)
		text := string(encoded)
		matcher := routeMatcher(t, route)
		if strings.Contains(text, "483") {
			foundCustom = true
			if _, hasHost := matcher["host"]; hasHost {
				t.Fatalf("single-rule attribution route must not carry host matcher: %#v", matcher)
			}
		} else {
			foundDefault = true
			assertEqual(t, matcher["host"], splitAndTrim(rule.Domain))
		}
	}
	if !foundDefault || !foundCustom {
		t.Fatalf("default=%v custom=%v, routes=%#v", foundDefault, foundCustom, routes)
	}
	errorRoutes := make([]interface{}, len(routes))
	for i := range routes {
		errorRoutes[i] = routes[i]
	}
	engineConfig := map[string]interface{}{
		"admin": map[string]interface{}{"disabled": true},
		"apps": map[string]interface{}{"http": map[string]interface{}{"servers": map[string]interface{}{
			"response_errors": map[string]interface{}{
				"listen": []string{"127.0.0.1:18081"}, "automatic_https": map[string]interface{}{"disable": true},
				"routes": []interface{}{map[string]interface{}{"handle": []interface{}{map[string]interface{}{"handler": "static_response", "body": "ok"}}}},
				"errors": map[string]interface{}{"routes": errorRoutes},
			},
		}}},
	}
	rendered, err := json.Marshal(engineConfig)
	if err != nil {
		t.Fatal(err)
	}
	validateCaddyJSONForAcceptance(t, caddyBinaryForAcceptance(t), rendered)
}

func TestApplySecurityTables_responseHeaderBindingInvariants(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		enableTLS bool
		policies  string
		bindings  string
	}{
		{"duplicate", true, `[{"id":1,"name":"r1","policy_type":"response_headers"},{"id":2,"name":"r2","policy_type":"response_headers"}]`, `[{"rule_caddy_id":"lb_sync","policy_id":1},{"rule_caddy_id":"lb_sync","policy_id":2}]`},
		{"HSTS without TLS", false, `[{"id":1,"name":"r1","policy_type":"response_headers","response_headers_hsts_enabled":1}]`, `[{"rule_caddy_id":"lb_sync","policy_id":1}]`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, database := newClusterTestService(t)
			if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls) VALUES ('lb_sync','sync','http','sync.example.test',18080,1,?)`, testCase.enableTLS); err != nil {
				t.Fatal(err)
			}
			tx, err := database.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			snapshot := models.ClusterSnapshot{SecurityPolicies: json.RawMessage(testCase.policies), SecurityBindings: json.RawMessage(testCase.bindings)}
			if err := applySecurityTables(context.Background(), tx, snapshot, true); err == nil {
				t.Fatal("cluster apply accepted invalid response-header bindings")
			}
		})
	}
}

func TestGenerateCaddyConfig_duplicateResponseBindingsFailLoud(t *testing.T) {
	_, database := newClusterTestService(t)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls) VALUES ('lb_duplicate','duplicate','http','duplicate.example.test',18080,1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES ('lb_duplicate','127.0.0.1',19000,1,'http',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO security_policies (id,name,policy_type,enabled,response_headers_x_content_type_options) VALUES
		(81,'enabled-response','response_headers',1,'nosniff'),(82,'disabled-response','response_headers',0,'nosniff')`); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int{81, 82} {
		if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_duplicate',?)`, id); err != nil {
			t.Fatal(err)
		}
	}
	config := GenerateCaddyConfig()
	if message, failed := config[caddyConfigGenerationErrorKey]; !failed || !strings.Contains(fmt.Sprint(message), "response") {
		t.Fatalf("duplicate response bindings silently rendered: error=%v config=%#v", message, config)
	}
}

func TestGenerateCaddyConfig_responseHeaderCustomBlockRoutesNeverShadowed(t *testing.T) {
	for _, order := range [][]string{{"lb_a", "lb_b"}, {"lb_b", "lb_a"}} {
		t.Run(order[0]+"-first", func(t *testing.T) {
			_, database := newClusterTestService(t)
			for _, id := range order {
				domain := "a.example.test"
				if id == "lb_b" {
					domain = "b.example.test"
				}
				if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls) VALUES (?,?,'http',?,18080,1,0)`, id, id, domain); err != nil {
					t.Fatal(err)
				}
				if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES (?,'127.0.0.1',19000,1,'http',1)`, id); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := database.Exec(`INSERT INTO security_block_pages (id,name,content,content_type) VALUES (99,'shared-block','blocked','text/html; charset=utf-8')`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,block_page_id) VALUES (91,'shared-waf','off','stage1',1,99)`); err != nil {
				t.Fatal(err)
			}
			if _, err := database.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,response_headers_x_content_type_options) VALUES (92,'response-a','off','response_headers',1,'nosniff')`); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"lb_a", "lb_b"} {
				if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES (?,91,1)`, id); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES ('lb_a',92,2)`); err != nil {
				t.Fatal(err)
			}

			config := GenerateCaddyConfig()
			if message, failed := config[caddyConfigGenerationErrorKey]; failed {
				t.Fatalf("generation failed: %v", message)
			}
			server := mustMap(t, mustMap(t, mustMap(t, config["apps"], "apps")["http"], "http")["servers"], "servers")
			server = mustMap(t, server["http_18080"], "server")
			errorRoutes := mustMap(t, server["errors"], "errors")["routes"].([]interface{})
			hostACandidates, hostARoutes, hostBRoutes := 0, 0, 0
			for _, rawRoute := range errorRoutes {
				route := mustMap(t, rawRoute, "error route")
				encoded, _ := json.Marshal(route)
				if !strings.Contains(string(encoded), "483") {
					continue
				}
				matches := route["match"].([]interface{})
				matcher := mustMap(t, matches[0], "matcher")
				rawHosts, hasHost := matcher["host"]
				if !hasHost {
					t.Fatalf("unscoped synthetic route can shadow response host: order=%v route=%s", order, encoded)
				}
				hosts := rawHosts.([]string)
				for _, host := range hosts {
					switch host {
					case "a.example.test":
						hostARoutes++
						handles := route["handle"].([]interface{})
						header := mustMap(t, handles[0], "headers")
						if header["handler"] != "headers" {
							t.Fatalf("host A synthetic route lacks response headers: %s", encoded)
						}
					case "b.example.test":
						hostBRoutes++
					}
				}
				if len(hosts) == 0 || responseHeaderContainsString(hosts, "a.example.test") {
					hostACandidates++
				}
			}
			if hostARoutes == 0 || hostBRoutes == 0 || hostACandidates != hostARoutes {
				t.Fatalf("shadowing remains: order=%v candidates=%d A=%d B=%d routes=%#v", order, hostACandidates, hostARoutes, hostBRoutes, errorRoutes)
			}
		})
	}
}

func responseHeaderContainsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func TestResponseHeadersPolicy_resolutionUsesOnlyBoundEnabledPolicy(t *testing.T) {
	// Given a rule context containing an enabled response policy and unrelated request policy.
	rule := configuredResponseHeadersPolicyRule()
	responsePolicy := &models.SecurityPolicy{ID: 80, PolicyType: models.PolicyTypeResponseHeaders, Enabled: true,
		ResponseHeadersXContentTypeOptions: "nosniff", ResponseHeadersCSPMode: "enforce", ResponseHeadersCSPValue: "default-src 'self'",
		ResponseHeadersCSPConfig: `{"defaultSrc":["https://not-rendered.example"]}`}
	wafPolicy := &models.SecurityPolicy{ID: 81, PolicyType: models.PolicyTypeStage3, Enabled: true, Mode: "blocking"}
	ctx := &securityPolicyContext{policyByRule: map[string][]*models.SecurityPolicy{rule.CaddyID: {wafPolicy, responsePolicy}}}

	// When resolving response policy values.
	values := responseHeaderValuesForRule(ctx, rule.CaddyID)

	// Then the enabled response policy is the sole response-header source.
	if values == nil || values.XContentTypeOptions != "nosniff" || values.CSPMode != models.SecurityHeadersCSPEnforce || values.CSPValue != "default-src 'self'" {
		t.Fatalf("resolved values = %+v", values)
	}
}
