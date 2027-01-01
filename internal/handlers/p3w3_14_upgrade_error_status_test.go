package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// 升级域稳定错误键 → HTTP 状态码契约：预检令牌失效必须是客户端 400，不得退化为上游 502。
// 表驱动断言同时核对 writeAppUpgradeError 的响应码、code、message_key 与 data.error_key。
func TestAppUpgradeErrorStatusAndEnvelopeContract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name       string
		key        string
		wantStatus int
	}{
		{"no_newer_version_conflict", appupgrade.ErrorNoNewerVersion, http.StatusConflict},
		{"upgrade_active_conflict", appupgrade.ErrorUpgradeActive, http.StatusConflict},
		{"preflight_invalid_bad_request", appupgrade.ErrorPreflightInvalid, http.StatusBadRequest},
		{"storage_internal_error", appupgrade.ErrorStorage, http.StatusInternalServerError},
		{"backup_invalid_internal_error", appupgrade.ErrorBackupInvalid, http.StatusInternalServerError},
		{"catalog_unavailable_bad_gateway", appupgrade.ErrorCatalogUnavailable, http.StatusBadGateway},
		{"unknown_key_falls_back_bad_gateway", "upgrade.futureUnmappedKey", http.StatusBadGateway},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := appUpgradeErrorStatus(tc.key); got != tc.wantStatus {
				t.Errorf("appUpgradeErrorStatus(%q)=%d, want %d", tc.key, got, tc.wantStatus)
			}

			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/upgrade", nil)
			writeAppUpgradeError(c, &appupgrade.Error{Key: tc.key})

			var body struct {
				Code       int            `json:"code"`
				MessageKey string         `json:"message_key"`
				Data       map[string]any `json:"data"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode error envelope: %v body=%s", err, rec.Body.String())
			}
			if rec.Code != tc.wantStatus || body.Code != tc.wantStatus {
				t.Errorf("writeAppUpgradeError(%q) http=%d body.code=%d, want %d", tc.key, rec.Code, body.Code, tc.wantStatus)
			}
			if body.MessageKey != tc.key {
				t.Errorf("message_key=%q, want %q", body.MessageKey, tc.key)
			}
			if body.Data["error_key"] != tc.key {
				t.Errorf("data.error_key=%v, want %q", body.Data["error_key"], tc.key)
			}
		})
	}
}
