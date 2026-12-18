package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func newResponseHeadersPolicyRouter(t *testing.T) *gin.Engine {
	t.Helper()
	h := newFakeCaddyHandlers(t)
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.GET("/security/policies", h.ListSecurityPolicies)
	router.GET("/security/policies/:id", h.GetSecurityPolicy)
	router.PUT("/security/policies/:id", h.UpdateSecurityPolicy)
	router.POST("/security/policies/:id/split", h.SplitSecurityPolicy)
	router.POST("/security/policies/:id/bind", h.BindRuleToPolicy)
	router.POST("/security/policies/:id/bindings/bulk", h.BulkUpdatePolicyBindings)
	router.PUT("/security/rules/:caddy_id/policies", h.SetRuleSecurityPolicies)
	router.PUT("/rules/:caddy_id", h.UpdateRule)
	return router
}

func responseHeadersPolicyPayload(name string) map[string]any {
	return map[string]any{
		"name": name, "policy_type": "response_headers", "enabled": true,
		"response_headers_x_content_type_options":  "nosniff",
		"response_headers_referrer_policy":         "no-referrer",
		"response_headers_x_frame_options":         "SAMEORIGIN",
		"response_headers_hsts_enabled":            true,
		"response_headers_hsts_max_age":            31536000,
		"response_headers_hsts_include_subdomains": true,
		"response_headers_csp_mode":                "report-only",
		"response_headers_csp_value":               "default-src 'self'",
		"response_headers_csp_template":            "general",
		"response_headers_csp_config":              `{"defaultSrc":["self"]}`,
	}
}

func TestCreateSecurityPolicy_responseHeadersRoundTripAndRequestZeroing(t *testing.T) {
	// Given an explicit response-header policy whose request side is all zero/irrelevant.
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	payload := responseHeadersPolicyPayload("response-baseline")
	payload["mode"] = "blocking"
	payload["ip_acl_enabled"] = true

	// When creating it.
	id := createTestPolicy(t, router, payload)

	// Then all ten explicit response columns round-trip and request-stage fields are inert.
	var policyType, mode, xcto, referrer, frame, cspMode, cspValue, cspTemplate, cspConfig string
	var hstsEnabled, hstsInclude, aclEnabled bool
	var hstsMaxAge int
	if err := db.DB.QueryRow(`SELECT policy_type, mode, ip_acl_enabled,
		response_headers_x_content_type_options, response_headers_referrer_policy, response_headers_x_frame_options,
		response_headers_hsts_enabled, response_headers_hsts_max_age, response_headers_hsts_include_subdomains,
		response_headers_csp_mode, response_headers_csp_value, response_headers_csp_template, response_headers_csp_config
		FROM security_policies WHERE id=?`, id).Scan(&policyType, &mode, &aclEnabled, &xcto, &referrer, &frame,
		&hstsEnabled, &hstsMaxAge, &hstsInclude, &cspMode, &cspValue, &cspTemplate, &cspConfig); err != nil {
		t.Fatalf("read response policy: %v", err)
	}
	if policyType != "response_headers" || mode != "off" || aclEnabled || xcto != "nosniff" || referrer != "no-referrer" ||
		frame != "SAMEORIGIN" || !hstsEnabled || hstsMaxAge != 31536000 || !hstsInclude || cspMode != "report-only" ||
		cspValue != "default-src 'self'" || cspTemplate != "general" || cspConfig != `{"defaultSrc":["self"]}` {
		t.Fatalf("stored response policy mismatch: type=%q mode=%q acl=%v values=%q/%q/%q hsts=%v/%d/%v csp=%q/%q/%q/%s",
			policyType, mode, aclEnabled, xcto, referrer, frame, hstsEnabled, hstsMaxAge, hstsInclude, cspMode, cspValue, cspTemplate, cspConfig)
	}

	// A partial update without policy_type preserves the response type and guided config.
	recorder := putJSON(t, router, policyPath(int64(id)), map[string]any{"response_headers_x_frame_options": "DENY", "mode": "blocking", "ip_acl_enabled": true})
	if recorder.Code != http.StatusOK {
		t.Fatalf("partial update: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	detail := getRequest(t, router, policyPath(int64(id)))
	var body map[string]any
	if err := json.Unmarshal(detail.Body.Bytes(), &body); err != nil || detail.Code != http.StatusOK {
		t.Fatalf("detail: status=%d body=%s err=%v", detail.Code, detail.Body.String(), err)
	}
	policy := body["data"].(map[string]any)["policy"].(map[string]any)
	if policy["policy_type"] != "response_headers" || policy["response_headers_x_frame_options"] != "DENY" ||
		policy["response_headers_csp_config"] != `{"defaultSrc":["self"]}` || policy["mode"] != "off" || policy["ip_acl_enabled"] != false {
		t.Fatalf("detail did not round-trip response fields: %s", detail.Body.String())
	}
}

func TestListSecurityPolicies_responseHeadersSummaryFields(t *testing.T) {
	// Given a response policy with non-default sentinels in all ten fields.
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	createTestPolicy(t, router, responseHeadersPolicyPayload("response-summary"))

	// When listing policies.
	recorder := getRequest(t, router, "/security/policies")
	var response struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || recorder.Code != http.StatusOK || len(response.Data) != 1 {
		t.Fatalf("list status=%d body=%s err=%v", recorder.Code, recorder.Body.String(), err)
	}

	// Then list/fallback consumers receive the complete response policy, not only detail readers.
	want := map[string]any{
		"response_headers_x_content_type_options": "nosniff", "response_headers_referrer_policy": "no-referrer",
		"response_headers_x_frame_options": "SAMEORIGIN", "response_headers_hsts_enabled": true,
		"response_headers_hsts_max_age": float64(31536000), "response_headers_hsts_include_subdomains": true,
		"response_headers_csp_mode": "report-only", "response_headers_csp_value": "default-src 'self'",
		"response_headers_csp_template": "general", "response_headers_csp_config": `{"defaultSrc":["self"]}`,
	}
	for field, expected := range want {
		if got := response.Data[0][field]; got != expected {
			t.Errorf("%s = %#v, want %#v", field, got, expected)
		}
	}
}

func TestCreateSecurityPolicy_responseHeadersValidation(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	cases := map[string]map[string]any{
		"referrer":          {"response_headers_referrer_policy": "unsafe-url"},
		"hsts":              {"response_headers_hsts_max_age": 63072001},
		"csp required":      {"response_headers_csp_mode": "enforce", "response_headers_csp_value": ""},
		"csp template":      {"response_headers_csp_template": "unknown"},
		"csp guided config": {"response_headers_csp_config": `[]`},
	}
	for name, mutation := range cases {
		t.Run(name, func(t *testing.T) {
			payload := responseHeadersPolicyPayload("invalid-" + name)
			for key, value := range mutation {
				payload[key] = value
			}
			recorder := postJSON(t, router, "/security/policies", payload)
			var response keyedResponse
			_ = json.Unmarshal(recorder.Body.Bytes(), &response)
			if recorder.Code != http.StatusBadRequest || response.MessageKey != "security.responseHeadersInvalid" {
				t.Fatalf("status=%d key=%q body=%s, want 400 security.responseHeadersInvalid", recorder.Code, response.MessageKey, recorder.Body.String())
			}
		})
	}
}

func TestResponseHeadersPolicyBinding_uniqueEvenWhenDisabledAndTLSRequired(t *testing.T) {
	// Given two response policies, the first disabled, and an HTTPS rule.
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	seedHTTPRule(t, "lb_response_tls")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1, domain='response.test' WHERE caddy_id='lb_response_tls'`); err != nil {
		t.Fatal(err)
	}
	firstPayload := responseHeadersPolicyPayload("disabled-response")
	firstPayload["enabled"] = false
	first := createTestPolicy(t, router, firstPayload)
	second := createTestPolicy(t, router, responseHeadersPolicyPayload("second-response"))

	// When binding the disabled policy and then a second response policy.
	if recorder := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", first), map[string]any{"rule_caddy_id": "lb_response_tls"}); recorder.Code != http.StatusOK {
		t.Fatalf("first bind: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	conflict := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", second), map[string]any{"rule_caddy_id": "lb_response_tls"})

	// Then disabled bindings still enforce uniqueness and identify the existing binding.
	var response keyedResponse
	_ = json.Unmarshal(conflict.Body.Bytes(), &response)
	if conflict.Code != http.StatusBadRequest || response.MessageKey != "security.responseHeadersPolicyConflict" ||
		!strings.Contains(conflict.Body.String(), fmt.Sprintf(`"existing_policy_id":%d`, first)) {
		t.Fatalf("conflict status=%d body=%s", conflict.Code, conflict.Body.String())
	}

	// Rule-side full replacement explicitly replaces the old response binding.
	replaced := putJSON(t, router, "/security/rules/lb_response_tls/policies", map[string]any{"policy_ids": []int{second}})
	if replaced.Code != http.StatusOK {
		t.Fatalf("explicit replacement: status=%d body=%s", replaced.Code, replaced.Body.String())
	}
	assertIDSlice(t, queryBoundPolicyIDs(t, "lb_response_tls"), []int{second})

	// A non-TLS rule rejects an HSTS-enabled binding.
	seedHTTPRule(t, "lb_response_plain")
	plain := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", second), map[string]any{"rule_caddy_id": "lb_response_plain"})
	_ = json.Unmarshal(plain.Body.Bytes(), &response)
	if plain.Code != http.StatusBadRequest || response.MessageKey != "security.responseHeadersHSTSTLSRequired" {
		t.Fatalf("plain bind status=%d body=%s", plain.Code, plain.Body.String())
	}

	// TCP is rejected even if the policy itself is disabled.
	seedTCPRule(t, "lb_response_tcp")
	tcp := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", first), map[string]any{"rule_caddy_id": "lb_response_tcp"})
	if tcp.Code != http.StatusBadRequest {
		t.Fatalf("TCP bind status=%d body=%s", tcp.Code, tcp.Body.String())
	}
}

func TestUpdateRule_disableTLSRejectedWhileHSTSPolicyBound(t *testing.T) {
	// Given an HTTP rule with an enabled HSTS response policy.
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	seedHTTPRule(t, "lb_response_disable")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1, domain='response-disable.test' WHERE caddy_id='lb_response_disable'`); err != nil {
		t.Fatal(err)
	}
	seedAuditUpstream(t, "lb_response_disable")
	policy := createTestPolicy(t, router, responseHeadersPolicyPayload("hsts-bound"))
	if recorder := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", policy), map[string]any{"rule_caddy_id": "lb_response_disable"}); recorder.Code != http.StatusOK {
		t.Fatalf("bind: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// When attempting to disable TLS through the public rule API.
	recorder := putJSON(t, router, "/rules/lb_response_disable", map[string]any{"enable_tls": false})

	// Then the write is rejected with a stable key and the stored TLS flag survives.
	var response keyedResponse
	_ = json.Unmarshal(recorder.Body.Bytes(), &response)
	if recorder.Code != http.StatusBadRequest || response.MessageKey != "security.responseHeadersHSTSTLSRequired" {
		t.Fatalf("disable TLS status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var enabled bool
	if err := db.DB.QueryRow(`SELECT enable_tls FROM lb_rules WHERE caddy_id='lb_response_disable'`).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("TLS flag changed after rejection: enabled=%v err=%v", enabled, err)
	}
}

func TestValidateBackupRuleReferences_responseHeaderBindingInvariants(t *testing.T) {
	base := func() map[string][]map[string]any {
		return map[string][]map[string]any{
			"lb_rules": {{"caddy_id": "lb_backup", "protocol": "http", "enable_tls": int64(1)}},
			"security_policies": {
				{"id": int64(1), "policy_type": "response_headers", "response_headers_hsts_enabled": int64(0)},
				{"id": int64(2), "policy_type": "response_headers", "response_headers_hsts_enabled": int64(0)},
			},
			"security_policy_bindings": {{"rule_caddy_id": "lb_backup", "policy_id": int64(1)}, {"rule_caddy_id": "lb_backup", "policy_id": int64(2)}},
		}
	}
	if err := validateBackupRuleReferences(base()); err == nil {
		t.Fatal("backup accepted duplicate response policies on one rule")
	}
	hsts := base()
	hsts["lb_rules"][0]["enable_tls"] = int64(0)
	hsts["security_policies"] = hsts["security_policies"][:1]
	hsts["security_policies"][0]["response_headers_hsts_enabled"] = int64(1)
	hsts["security_policy_bindings"] = hsts["security_policy_bindings"][:1]
	if err := validateBackupRuleReferences(hsts); err == nil {
		t.Fatal("backup accepted HSTS response policy on a non-TLS rule")
	}
}

func TestUpdateSecurityPolicy_inferredResponseTypeEnforcesBindingInvariants(t *testing.T) {
	t.Run("uniqueness", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		router := newResponseHeadersPolicyRouter(t)
		seedHTTPRule(t, "lb_inferred_conflict")
		if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1,domain='inferred-conflict.test' WHERE caddy_id='lb_inferred_conflict'`); err != nil {
			t.Fatal(err)
		}
		existing := createTestPolicy(t, router, responseHeadersPolicyPayload("existing-response"))
		target := createTestPolicy(t, router, map[string]any{"name": "request-to-response", "policy_type": "stage3", "mode": "off"})
		for _, id := range []int{existing, target} {
			if r := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", id), map[string]any{"rule_caddy_id": "lb_inferred_conflict"}); r.Code != http.StatusOK {
				t.Fatalf("bind %d: %s", id, r.Body.String())
			}
		}
		r := putJSON(t, router, policyPath(int64(target)), map[string]any{"response_headers_x_content_type_options": "nosniff"})
		var response keyedResponse
		_ = json.Unmarshal(r.Body.Bytes(), &response)
		if r.Code != http.StatusBadRequest || response.MessageKey != "security.responseHeadersPolicyConflict" {
			t.Fatalf("inferred response conflict status=%d body=%s", r.Code, r.Body.String())
		}
		var policyType, xcto string
		if err := db.DB.QueryRow(`SELECT policy_type,response_headers_x_content_type_options FROM security_policies WHERE id=?`, target).Scan(&policyType, &xcto); err != nil || policyType != "stage3" || xcto != "off" {
			t.Fatalf("rejected inference changed row: type=%q xcto=%q err=%v", policyType, xcto, err)
		}
	})
	t.Run("HSTS TLS", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		router := newResponseHeadersPolicyRouter(t)
		seedHTTPRule(t, "lb_inferred_hsts")
		target := createTestPolicy(t, router, map[string]any{"name": "request-to-hsts", "policy_type": "stage3", "mode": "off"})
		if r := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bind", target), map[string]any{"rule_caddy_id": "lb_inferred_hsts"}); r.Code != http.StatusOK {
			t.Fatalf("bind: %s", r.Body.String())
		}
		r := putJSON(t, router, policyPath(int64(target)), map[string]any{"response_headers_hsts_enabled": true, "response_headers_hsts_max_age": 3600})
		var response keyedResponse
		_ = json.Unmarshal(r.Body.Bytes(), &response)
		if r.Code != http.StatusBadRequest || response.MessageKey != "security.responseHeadersHSTSTLSRequired" {
			t.Fatalf("inferred HSTS status=%d body=%s", r.Code, r.Body.String())
		}
	})
}

func TestUpdateSecurityPolicy_responseOnlyChangesWriteAllAuditDeltas(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	if err := db.InitializeAuditDB(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	router := newResponseHeadersPolicyRouter(t)
	id := createTestPolicy(t, router, responseHeadersPolicyPayload("audit-response"))
	r := putJSON(t, router, policyPath(int64(id)), map[string]any{
		"response_headers_x_content_type_options": "off", "response_headers_referrer_policy": "strict-origin-when-cross-origin",
		"response_headers_x_frame_options": "DENY", "response_headers_hsts_enabled": false,
		"response_headers_hsts_max_age": 0, "response_headers_hsts_include_subdomains": false,
		"response_headers_csp_mode": "enforce", "response_headers_csp_value": "default-src 'none'",
		"response_headers_csp_template": "static", "response_headers_csp_config": `{"defaultSrc":["none"]}`,
	})
	if r.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", r.Code, r.Body.String())
	}
	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='更新' AND resource='安全策略' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"响应内容类型保护", "响应来源引用策略", "响应框架保护", "HSTS 启用", "HSTS 最大时长", "HSTS 子域", "CSP 模式", "CSP 文本", "CSP 模板", "CSP 向导配置"} {
		if !strings.Contains(detail, label) {
			t.Errorf("audit detail missing %q: %s", label, detail)
		}
	}
	if strings.Contains(detail, "无字段变化") {
		t.Fatalf("response-only update reported no changes: %s", detail)
	}
}

func TestSplitSecurityPolicy_responseMixedRowsRejectWithoutLoss(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newResponseHeadersPolicyRouter(t)
	seedHTTPRule(t, "lb_split_response")
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,response_headers_x_content_type_options,response_headers_hsts_enabled,response_headers_hsts_max_age)
		VALUES (44,'mixed-response','blocking','mixed',1,'nosniff',1,3600)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_split_response',44)`); err != nil {
		t.Fatal(err)
	}
	r := postJSON(t, router, "/security/policies/44/split", map[string]any{})
	var response keyedResponse
	_ = json.Unmarshal(r.Body.Bytes(), &response)
	if r.Code != http.StatusBadRequest || response.MessageKey != "security.splitResponseHeadersUnsupported" {
		t.Fatalf("split status=%d body=%s", r.Code, r.Body.String())
	}
	var count, bindings, hstsMax int
	var xcto string
	if err := db.DB.QueryRow(`SELECT COUNT(*),COALESCE(MAX(response_headers_x_content_type_options),''),COALESCE(MAX(response_headers_hsts_max_age),0) FROM security_policies WHERE id=44 AND policy_type='mixed'`).Scan(&count, &xcto, &hstsMax); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_split_response' AND policy_id=44`).Scan(&bindings); err != nil {
		t.Fatal(err)
	}
	if count != 1 || bindings != 1 || xcto != "nosniff" || hstsMax != 3600 {
		t.Fatalf("split lost source state: count=%d bindings=%d xcto=%q hsts=%d", count, bindings, xcto, hstsMax)
	}
}
