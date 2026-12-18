package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type securityHeaderRuleResponse struct {
	CaddyID                              string `json:"caddy_id"`
	SecurityHeadersXContentTypeOptions   string `json:"security_headers_x_content_type_options"`
	SecurityHeadersReferrerPolicy        string `json:"security_headers_referrer_policy"`
	SecurityHeadersXFrameOptions         string `json:"security_headers_x_frame_options"`
	SecurityHeadersHSTSEnabled           int    `json:"security_headers_hsts_enabled"`
	SecurityHeadersHSTSMaxAge            int    `json:"security_headers_hsts_max_age"`
	SecurityHeadersHSTSIncludeSubdomains int    `json:"security_headers_hsts_include_subdomains"`
	SecurityHeadersCSPMode               string `json:"security_headers_csp_mode"`
	SecurityHeadersCSPValue              string `json:"security_headers_csp_value"`
}

func newSecurityHeaderRuleRouter(t *testing.T) *gin.Engine {
	t.Helper()
	handler := newRuleFeatureTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/rules", handler.CreateRule)
	router.GET("/rules/:caddy_id", handler.GetRule)
	router.PUT("/rules/:caddy_id", handler.UpdateRule)
	return router
}

func callSecurityHeaderRule(router *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	return recorder
}

func securityHeaderRuleBody(name string) string {
	return fmt.Sprintf(`{"name":%q,"protocol":"http","domain":"headers.example.test","listen_port":18080,"enabled":false,
		"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,
		"upstreams":[{"host":"127.0.0.1","port":9000,"weight":1,"enabled":true,"protocol":"http"}]}`, name)
}

func decodeSecurityHeaderRule(t *testing.T, recorder *httptest.ResponseRecorder) securityHeaderRuleResponse {
	t.Helper()
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode rule envelope %d: %v; body=%s", recorder.Code, err, recorder.Body.String())
	}
	payload := recorder.Body.Bytes()
	if len(envelope.Data) > 0 && string(envelope.Data) != "null" {
		payload = envelope.Data
	}
	var rule securityHeaderRuleResponse
	if err := json.Unmarshal(payload, &rule); err != nil {
		t.Fatalf("decode rule response %d: %v; body=%s", recorder.Code, err, recorder.Body.String())
	}
	return rule
}

func TestRuleSecurityHeaders_createRoundTripPartialUpdateAndClear(t *testing.T) {
	router := newSecurityHeaderRuleRouter(t)
	body := strings.TrimSuffix(securityHeaderRuleBody("headers-roundtrip"), "}") + `,
		"security_headers_x_content_type_options":"nosniff",
		"security_headers_referrer_policy":"strict-origin-when-cross-origin",
		"security_headers_x_frame_options":"SAMEORIGIN",
		"security_headers_csp_mode":"report-only",
		"security_headers_csp_value":"default-src 'self'"}`
	created := callSecurityHeaderRule(router, http.MethodPost, "/rules", body)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	rule := decodeSecurityHeaderRule(t, created)
	if rule.CaddyID == "" {
		t.Fatalf("create response missing caddy_id: %s", created.Body.String())
	}
	if rule.SecurityHeadersXContentTypeOptions != "nosniff" || rule.SecurityHeadersReferrerPolicy != "strict-origin-when-cross-origin" ||
		rule.SecurityHeadersXFrameOptions != "SAMEORIGIN" || rule.SecurityHeadersCSPMode != "report-only" || rule.SecurityHeadersCSPValue != "default-src 'self'" {
		t.Fatalf("create did not persist security headers: %+v", rule)
	}

	updated := callSecurityHeaderRule(router, http.MethodPut, "/rules/"+rule.CaddyID, `{"security_headers_x_frame_options":"DENY"}`)
	if updated.Code != http.StatusOK {
		t.Fatalf("partial update status=%d body=%s", updated.Code, updated.Body.String())
	}
	rule = decodeSecurityHeaderRule(t, callSecurityHeaderRule(router, http.MethodGet, "/rules/"+rule.CaddyID, ""))
	if rule.SecurityHeadersXFrameOptions != "DENY" || rule.SecurityHeadersXContentTypeOptions != "nosniff" || rule.SecurityHeadersCSPMode != "report-only" {
		t.Fatalf("partial update must retain omitted fields: %+v", rule)
	}

	cleared := callSecurityHeaderRule(router, http.MethodPut, "/rules/"+rule.CaddyID, `{
		"security_headers_hsts_enabled":0,"security_headers_hsts_max_age":123,"security_headers_hsts_include_subdomains":1,
		"security_headers_csp_mode":"off","security_headers_csp_value":"default-src 'self'"}`)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", cleared.Code, cleared.Body.String())
	}
	rule = decodeSecurityHeaderRule(t, callSecurityHeaderRule(router, http.MethodGet, "/rules/"+rule.CaddyID, ""))
	if rule.SecurityHeadersHSTSMaxAge != 0 || rule.SecurityHeadersHSTSIncludeSubdomains != 0 || rule.SecurityHeadersCSPValue != "" {
		t.Fatalf("disabled HSTS/CSP must clear dependent fields: %+v", rule)
	}
}

func TestRuleSecurityHeaders_defaultOffAndValidation(t *testing.T) {
	router := newSecurityHeaderRuleRouter(t)
	created := callSecurityHeaderRule(router, http.MethodPost, "/rules", securityHeaderRuleBody("headers-default"))
	if created.Code != http.StatusCreated {
		t.Fatalf("default create status=%d body=%s", created.Code, created.Body.String())
	}
	rule := decodeSecurityHeaderRule(t, created)
	if rule.SecurityHeadersXContentTypeOptions != "off" || rule.SecurityHeadersReferrerPolicy != "off" || rule.SecurityHeadersXFrameOptions != "off" ||
		rule.SecurityHeadersHSTSEnabled != 0 || rule.SecurityHeadersHSTSMaxAge != 0 || rule.SecurityHeadersCSPMode != "off" || rule.SecurityHeadersCSPValue != "" {
		t.Fatalf("new rule security headers must default off: %+v", rule)
	}

	cases := []struct {
		name  string
		field string
	}{
		{`"security_headers_x_content_type_options":"invalid"`, "security_headers_x_content_type_options"},
		{`"security_headers_referrer_policy":"unsafe-url"`, "security_headers_referrer_policy"},
		{`"security_headers_x_frame_options":"ALLOWALL"`, "security_headers_x_frame_options"},
		{`"security_headers_hsts_enabled":1,"security_headers_hsts_max_age":63072001`, "security_headers_hsts_max_age"},
		{`"security_headers_csp_mode":"enforce"`, "security_headers_csp_value"},
		{`"security_headers_csp_mode":"report-only","security_headers_csp_value":"default-src 'self'\n"`, "security_headers_csp_value"},
		{`"security_headers_hsts_enabled":1,"security_headers_hsts_max_age":31536000`, "enable_tls"},
	}
	for i, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			body := strings.TrimSuffix(securityHeaderRuleBody(fmt.Sprintf("headers-invalid-%d", i)), "}") + "," + tc.name + "}"
			if !json.Valid([]byte(body)) {
				t.Fatalf("invalid test fixture JSON: %q", body)
			}
			response := callSecurityHeaderRule(router, http.MethodPost, "/rules", body)
			if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), tc.field) {
				t.Fatalf("invalid security-header input status=%d body=%s, want 400 naming %s; request=%q", response.Code, response.Body.String(), tc.field, body)
			}
		})
	}

	tcpBody := `{"name":"headers-tcp","protocol":"tcp","listen_port":19000,"enabled":false,
		"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,
		"security_headers_x_frame_options":"SAMEORIGIN",
		"upstreams":[{"host":"127.0.0.1","port":9000,"weight":1,"enabled":true,"protocol":"tcp"}]}`
	response := callSecurityHeaderRule(router, http.MethodPost, "/rules", tcpBody)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "security_headers") {
		t.Fatalf("TCP security headers status=%d body=%s, want 400", response.Code, response.Body.String())
	}
}
