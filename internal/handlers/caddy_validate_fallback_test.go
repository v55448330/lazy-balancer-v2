package handlers

// /config/validate 的 CLI 校验器不可用回退路径（真实 /load + 回弹）：Caddy
// 拒绝候选（admin 4xx）时稳定回 400 caddy.configValidationFailed——回弹成功
// 后「配置无效」分类才可信；admin 5xx 是系统故障，保持 500 口径。候选载荷
// 携带的渲染器私有通道键不得短路校验分类（注入生成错误键会让回退路径在
// 未触达 Caddy 的情况下按系统故障回 500）。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postValidateConfig(f *hotPathIPListFixture, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/config/validate", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func TestValidateConfigFallback_adminRejectReturns400(t *testing.T) {
	f := newHotPathIPListFixture(t)
	f.router.POST("/config/validate", f.h.ValidateConfig)
	f.rejectLoads(1)
	// 载荷携带顶层内部键：剥除后 Caddy 只见到业务键；剥除前生成错误键会
	// 短路校验、把配置拒绝误分类成系统故障（500）。
	rec := postValidateConfig(f, `{"apps":{"http":{"servers":{}}},"__lazy_balancer_generation_error":"注入"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s, want 400 配置拒绝（回弹成功后「配置无效」才可信）", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "caddy.configValidationFailed") {
		t.Fatalf("响应缺 messageKey caddy.configValidationFailed: %s", rec.Body.String())
	}
}

func TestValidateConfigFallback_admin500Stays500(t *testing.T) {
	f := newHotPathIPListFixture(t)
	f.router.POST("/config/validate", f.h.ValidateConfig)
	f.failNextLoadsStatus(http.StatusInternalServerError, 1)
	rec := postValidateConfig(f, `{"apps":{"http":{"servers":{}}}}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500 系统故障", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "caddy.validationRequestFailedConfigRestored") {
		t.Fatalf("响应缺 messageKey caddy.validationRequestFailedConfigRestored: %s", rec.Body.String())
	}
}
