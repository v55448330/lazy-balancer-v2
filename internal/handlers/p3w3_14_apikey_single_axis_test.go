package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// 单轴只读开关提交后，合并列 read_only 与列表返回必须恒等于生效后的 (api_read_only AND mcp_read_only)。
func TestAPIKeySingleAxisReadOnlySyncsLegacyColumn(t *testing.T) {
	database := setupAPIKeyTestDB(t)
	if _, err := database.Exec(`CREATE TABLE global_config (id INTEGER PRIMARY KEY, mfa_write_guard INTEGER DEFAULT 0); INSERT INTO global_config (id,mfa_write_guard) VALUES (1,0)`); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	h := &Handlers{}

	cases := []struct {
		name     string
		body     string
		startSQL string
		wantAPI  bool
		wantMCP  bool
	}{
		{"target_api_axis_true_on_asym", `{"api_read_only":true}`, `read_only=0, api_read_only=0, mcp_read_only=1`, true, true},
		{"target_mcp_axis_true_on_asym", `{"mcp_read_only":true}`, `read_only=0, api_read_only=1, mcp_read_only=0`, true, true},
		{"target_api_axis_false_on_both_ro", `{"api_read_only":false}`, `read_only=1, api_read_only=1, mcp_read_only=1`, false, true},
		{"target_mcp_axis_false_on_both_ro", `{"mcp_read_only":false}`, `read_only=1, api_read_only=1, mcp_read_only=1`, true, false},
		{"control_legacy_read_only_true", `{"read_only":true}`, `read_only=0, api_read_only=0, mcp_read_only=0`, true, true},
		{"control_legacy_read_only_false", `{"read_only":false}`, `read_only=1, api_read_only=1, mcp_read_only=1`, false, false},
		{"control_both_axes_true", `{"api_read_only":true,"mcp_read_only":true}`, `read_only=0, api_read_only=0, mcp_read_only=0`, true, true},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := 200 + i
			if _, err := database.Exec(`INSERT INTO api_keys (id,name,key_hash,key_prefix,created_by,is_enabled) VALUES (?, ?, 'hash', ?, 1, 1)`, id, fmt.Sprintf("key-%d", id), fmt.Sprintf("p3w314-%d", id)); err != nil {
				t.Fatal(err)
			}
			if _, err := database.Exec(`UPDATE api_keys SET `+tc.startSQL+` WHERE id=?`, id); err != nil {
				t.Fatal(err)
			}

			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/api/v1/api-keys/%d/status", id), strings.NewReader(tc.body))
			c.Request.Header.Set("Content-Type", "application/json")
			c.Params = gin.Params{{Key: "id", Value: fmt.Sprint(id)}}
			c.Set("user_id", int64(1))
			c.Set("username", "alice")
			c.Set("role", "admin")
			c.Set("auth_type", "jwt")
			h.UpdateAPIKeyStatus(c)
			if rec.Code != http.StatusOK {
				t.Fatalf("PATCH status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}

			var legacyRO, apiRO, mcpRO bool
			if err := db.DB.QueryRow(`SELECT COALESCE(read_only,0), COALESCE(api_read_only,0), COALESCE(mcp_read_only,0) FROM api_keys WHERE id=?`, id).Scan(&legacyRO, &apiRO, &mcpRO); err != nil {
				t.Fatal(err)
			}
			if apiRO != tc.wantAPI || mcpRO != tc.wantMCP {
				t.Fatalf("生效协议轴不符：api_read_only=%v mcp_read_only=%v, want %v/%v", apiRO, mcpRO, tc.wantAPI, tc.wantMCP)
			}
			if legacyRO != (apiRO && mcpRO) {
				t.Errorf("DB 合并列漂移：read_only=%v, 但 (api_read_only AND mcp_read_only)=%v (api=%v mcp=%v)", legacyRO, apiRO && mcpRO, apiRO, mcpRO)
			}

			lrec := httptest.NewRecorder()
			lc, _ := gin.CreateTestContext(lrec)
			lc.Request = httptest.NewRequest(http.MethodGet, "/api/v1/api-keys", nil)
			lc.Set("role", "admin")
			lc.Set("user_id", int64(1))
			h.ListAPIKeys(lc)
			if lrec.Code != http.StatusOK {
				t.Fatalf("ListAPIKeys status=%d body=%s", lrec.Code, lrec.Body.String())
			}
			var listed struct {
				Data []map[string]any `json:"data"`
			}
			if err := json.Unmarshal(lrec.Body.Bytes(), &listed); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, row := range listed.Data {
				if int(row["id"].(float64)) != id {
					continue
				}
				found = true
				gotRO, _ := row["read_only"].(bool)
				if gotRO != (tc.wantAPI && tc.wantMCP) {
					t.Errorf("ListAPIKeys 返回 read_only=%v, 期望与两协议只读 AND 一致为 %v", gotRO, tc.wantAPI && tc.wantMCP)
				}
			}
			if !found {
				t.Fatalf("ListAPIKeys 未找到刚更新的 key id=%d", id)
			}
		})
	}
}
