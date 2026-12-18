package handlers

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func seedResponseHeadersSiteTestPolicy(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO security_policies (
		id,name,mode,policy_type,enabled,
		response_headers_x_content_type_options,response_headers_referrer_policy,response_headers_x_frame_options,
		response_headers_hsts_enabled,response_headers_hsts_max_age,response_headers_csp_mode,response_headers_csp_value)
		VALUES (3,'响应安全头','off','response_headers',1,'nosniff','no-referrer','SAMEORIGIN',1,31536000,'report-only','default-src ''self''')`); err != nil {
		t.Fatalf("seed response policy: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES ('r1',3,1)`); err != nil {
		t.Fatalf("bind response policy: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='r1'`); err != nil {
		t.Fatalf("enable fixture TLS: %v", err)
	}
}

func TestSecurityTestSimulate_responseHeadersWillSetOrUnmanaged(t *testing.T) {
	// Given a bound response-header policy with four managed and two unmanaged header variants.
	g := newSiteTestEnv(t)
	seedResponseHeadersSiteTestPolicy(t)

	// When simulating only that policy.
	code, out, raw := postSiteTest(t, g, "/security/test/simulate", map[string]any{
		"rule_id": "r1", "policy_ids": []int{3}, "request": map[string]any{"method": "GET", "uri": "/"},
	})

	// Then each managed header is will-set/unmanaged, never a request hit/miss/pass result.
	if code != http.StatusOK {
		t.Fatalf("simulate status=%d body=%s", code, raw)
	}
	policies := siteTestPolicies(t, out)
	if len(policies) != 1 || policies[0]["status"] != "will_set" {
		t.Fatalf("response policy status: %s", raw)
	}
	if rules, ok := policies[0]["rules"].([]any); !ok || len(rules) != 0 {
		t.Fatalf("response policy produced request-rule hits: %s", raw)
	}
	headers, ok := policies[0]["response_headers"].([]any)
	if !ok || len(headers) != 6 {
		t.Fatalf("response_headers=%#v, want six managed variants: %s", policies[0]["response_headers"], raw)
	}
	want := map[string]string{
		"X-Content-Type-Options": "will_set", "Referrer-Policy": "will_set", "X-Frame-Options": "will_set",
		"Strict-Transport-Security": "will_set", "Content-Security-Policy": "unmanaged", "Content-Security-Policy-Report-Only": "will_set",
	}
	for _, rawHeader := range headers {
		header := rawHeader.(map[string]any)
		name := header["name"].(string)
		if header["status"] != want[name] {
			t.Errorf("%s status=%v want=%s", name, header["status"], want[name])
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Fatalf("missing response header variants %v: %s", want, raw)
	}
}

func TestSecurityTestReal_responseHeadersReturnsOnlyManagedObservedValues(t *testing.T) {
	// Given a real response containing all six managed variants plus arbitrary upstream headers.
	g := newSiteTestEnv(t)
	seedResponseHeadersSiteTestPolicy(t)
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Content-Security-Policy-Report-Only", "default-src 'self'")
		w.Header().Set("Set-Cookie", "secret=1")
		w.Header().Set("X-Arbitrary-Upstream", "do-not-return")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(site.Close)
	_, port, _ := net.SplitHostPort(site.Listener.Addr().String())
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id='r1'`, port); err != nil {
		t.Fatal(err)
	}

	// When running the real-request test for only the response policy.
	code, out, raw := postSiteTest(t, g, "/security/test/real", map[string]any{
		"rule_id": "r1", "policy_ids": []int{3}, "source_ip": "203.0.113.9",
		"request": map[string]any{"method": "GET", "uri": "/"},
	})

	// Then only actually observed managed response headers are returned and none become WAF events.
	if code != http.StatusOK {
		t.Fatalf("real status=%d body=%s", code, raw)
	}
	policies := siteTestPolicies(t, out)
	if len(policies) != 1 || policies[0]["status"] != "observed" {
		t.Fatalf("real response policy status: %s", raw)
	}
	if events, ok := policies[0]["events"].([]any); !ok || len(events) != 0 {
		t.Fatalf("response headers called WAF events: %s", raw)
	}
	headers, ok := policies[0]["response_headers"].([]any)
	if !ok || len(headers) != 5 {
		t.Fatalf("observed headers=%#v, want only five policy-managed headers: %s", policies[0]["response_headers"], raw)
	}
	for _, rawHeader := range headers {
		header := rawHeader.(map[string]any)
		if header["status"] != "observed" || header["value"] == "" {
			t.Fatalf("bad observed header: %#v", header)
		}
		if header["name"] == "Content-Security-Policy" {
			t.Fatalf("report-only policy reported upstream enforced CSP: %s", raw)
		}
	}
	encoded, _ := json.Marshal(out.Data["http"])
	var httpResult map[string]any
	_ = json.Unmarshal(encoded, &httpResult)
	if _, exists := httpResult["header"]; exists {
		t.Fatalf("arbitrary upstream HTTP headers leaked: %s", raw)
	}
	encodedData, _ := json.Marshal(out.Data)
	if strings.Contains(string(encodedData), "secret=1") || strings.Contains(string(encodedData), "do-not-return") {
		t.Fatalf("arbitrary upstream values leaked: %s", raw)
	}
}
