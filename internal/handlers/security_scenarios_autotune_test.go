package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

type autotuneHandlerProvider struct {
	entitlement.Provider
	granted bool
}

func (p *autotuneHandlerProvider) FeatureEnabled(f string) bool {
	return p.granted && f == "traffic_autotune"
}
func (p *autotuneHandlerProvider) AgentToken() string { return "" }
func (p *autotuneHandlerProvider) Status() entitlement.Status {
	return entitlement.Status{Edition: "pro", Active: true}
}

func TestTrafficAutotuneEndpointsLicenseGateAndMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	setupSecurityPolicyTestDB(t)
	services.SetSecurityScenarioReloader(func() error { return nil })
	t.Cleanup(func() {
		services.SetSecurityScenarioReloader(nil)
		entitlement.SetProvider(entitledEntitlementForTests{})
	})

	h := newFakeCaddyHandlers(t)
	r := gin.New()
	r.GET("/security/scenarios/autotune", h.GetSecurityScenarioAutotune)
	r.PUT("/security/scenarios/autotune", h.UpdateSecurityScenarioAutotune)
	r.PUT("/security/scenarios/autotune/apply", h.ApplySecurityScenarioAutotune)

	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// 无 traffic_autotune 授权：GET 可读（licensed=false），开启非 off 模式返回 403 稳定键。
	entitlement.SetProvider(&autotuneHandlerProvider{granted: false})
	recGet := do(http.MethodGet, "/security/scenarios/autotune", "")
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET autotune status=%d body=%s", recGet.Code, recGet.Body.String())
	}
	if strings.Contains(recGet.Body.String(), `"licensed":true`) {
		t.Fatalf("unlicensed view must not report licensed=true: %s", recGet.Body.String())
	}
	if rec := do(http.MethodPut, "/security/scenarios/autotune", `{"mode":"auto"}`); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "trafficAutotuneLicenseRequired") {
		t.Fatalf("unlicensed auto mode must return 403 trafficAutotuneLicenseRequired, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPut, "/security/scenarios/autotune/apply", `{"action":"apply_suggested"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("unlicensed apply_suggested must return 403, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPut, "/security/scenarios/autotune", `{"mode":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid mode must return 400, got %d", rec.Code)
	}
	if rec := do(http.MethodPut, "/security/scenarios/autotune/apply", `{"action":"bogus"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid action must return 400, got %d", rec.Code)
	}
	// 空历史回退幂等 200，不报错。
	if rec := do(http.MethodPut, "/security/scenarios/autotune/apply", `{"action":"revert"}`); rec.Code != http.StatusOK {
		t.Fatalf("revert with empty history should succeed (no-op), got %d %s", rec.Code, rec.Body.String())
	}

	// 有离线 traffic_autotune 授权（AgentToken 恒空）：可开启 advise 模式并保存下发。
	entitlement.SetProvider(&autotuneHandlerProvider{granted: true})
	recOn := do(http.MethodPut, "/security/scenarios/autotune", `{"mode":"advise"}`)
	if recOn.Code != http.StatusOK {
		t.Fatalf("licensed advise mode must return 200, got %d %s", recOn.Code, recOn.Body.String())
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Mode string `json:"mode"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recOn.Body.Bytes(), &env); err != nil || env.Code != 0 || env.Data.Mode != "advise" {
		t.Fatalf("unexpected mode response envelope: %s err=%v", recOn.Body.String(), err)
	}
	// 关闭回 off 无需授权也可执行。
	if rec := do(http.MethodPut, "/security/scenarios/autotune", `{"mode":"off"}`); rec.Code != http.StatusOK {
		t.Fatalf("switch back to off must return 200, got %d", rec.Code)
	}
}
