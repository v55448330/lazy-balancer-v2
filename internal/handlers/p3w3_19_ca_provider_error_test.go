package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func p3w3_19RenderUpdateConfigError(t *testing.T, err error) (int, models.APIResponse) {
	t.Helper()
	if err == nil {
		t.Fatal("期望校验错误，实际为 nil")
	}
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	writeUpdateConfigValidationFailure(c, err, false)
	var body models.APIResponse
	if unmarshalErr := json.Unmarshal(rec.Body.Bytes(), &body); unmarshalErr != nil {
		t.Fatalf("解析响应 JSON 失败: %v (%s)", unmarshalErr, rec.Body.String())
	}
	return rec.Code, body
}

// 正常对照：0（运行时回落）与启用中的 CA 提供商均合法。
func TestValidateDefaultCAProviderValidAndZeroControl(t *testing.T) {
	h := newBackupTestHandlers(t)
	_ = h
	zero := 0
	if err := validateUpdateConfigRequest(&models.UpdateConfigRequest{DefaultCAProviderID: &zero}); err != nil {
		t.Fatalf("DefaultCAProviderID=0 应合法，got %v", err)
	}
	var enabledID int
	if err := db.DB.QueryRow(`SELECT id FROM ca_providers ORDER BY id LIMIT 1`).Scan(&enabledID); err != nil {
		t.Fatalf("查询种子 CA 提供商失败: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE ca_providers SET enabled=1 WHERE id=?`, enabledID); err != nil {
		t.Fatal(err)
	}
	if err := validateUpdateConfigRequest(&models.UpdateConfigRequest{DefaultCAProviderID: &enabledID}); err != nil {
		t.Fatalf("启用中的默认 CA 应合法，got %v", err)
	}
}

// API/MCP 提交不存在或已禁用的默认 CA：返回 400 + 稳定 message_key
// rule.caProviderNotFoundOrDisabled + 登记中文母本，而非无键英文裸错误串。
func TestValidateDefaultCAProviderInvalidEnvelopeKeyed(t *testing.T) {
	_ = newBackupTestHandlers(t)

	var enabledID int
	if err := db.DB.QueryRow(`SELECT id FROM ca_providers ORDER BY id LIMIT 1`).Scan(&enabledID); err != nil {
		t.Fatalf("查询种子 CA 提供商失败: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE ca_providers SET enabled=0 WHERE id=?`, enabledID); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		id   int
	}{
		{"不存在的提供商", 987654},
		{"已禁用的提供商", enabledID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := tc.id
			err := validateUpdateConfigRequest(&models.UpdateConfigRequest{DefaultCAProviderID: &id})
			status, body := p3w3_19RenderUpdateConfigError(t, err)
			if status != http.StatusBadRequest {
				t.Errorf("%s HTTP status=%d，期望 400，body=%+v", tc.name, status, body)
			}
			if body.MessageKey != "rule.caProviderNotFoundOrDisabled" {
				t.Errorf("%s message_key=%q，期望 rule.caProviderNotFoundOrDisabled", tc.name, body.MessageKey)
			}
			if want := apimsg.T("rule.caProviderNotFoundOrDisabled"); body.Message != want {
				t.Errorf("%s message=%q，期望登记母本 %q", tc.name, body.Message, want)
			}
			if strings.Contains(body.Message, "does not exist") || strings.Contains(body.Message, "is disabled") {
				t.Errorf("%s message 仍是英文裸串: %q", tc.name, body.Message)
			}
		})
	}
}

// 默认 CA 表查询本身故障（非载荷非法）必须走 500 内部错误键，不透出 SQL 原文、
// 不冒充 400 参数错误。
func TestValidateDefaultCAProviderDBFailureMaps500Keyed(t *testing.T) {
	_ = newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`ALTER TABLE ca_providers RENAME TO p3w3_19_ca_providers_bak`); err != nil {
		t.Fatalf("重命名 ca_providers 以模拟读故障失败: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.DB.Exec(`ALTER TABLE p3w3_19_ca_providers_bak RENAME TO ca_providers`)
	})

	id := 1
	err := validateUpdateConfigRequest(&models.UpdateConfigRequest{DefaultCAProviderID: &id})
	status, body := p3w3_19RenderUpdateConfigError(t, err)
	if status != http.StatusInternalServerError {
		t.Errorf("DB 查询故障 HTTP status=%d，期望 500，body=%+v", status, body)
	}
	if body.MessageKey == "" {
		t.Errorf("DB 查询故障 500 响应缺少内部错误 message_key: %+v", body)
	}
	lower := strings.ToLower(body.Message)
	if strings.Contains(lower, "no such table") || strings.Contains(lower, "sql") || strings.Contains(lower, "check ca provider enabled") {
		t.Errorf("DB 查询故障响应泄漏底层错误原文: %q", body.Message)
	}
}
