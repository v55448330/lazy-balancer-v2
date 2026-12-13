package handlers

// 日志存储统计行的时间型清理口径必须同时下发「稳定键 + 字符串参数」与
// 中文兜底文案：前端按当前语言用 key+params 渲染，retention_note 只作
// 中文兜底——只有 note 的行在英文界面无法本地化。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type retentionRowShape struct {
	Key             string   `json:"key"`
	RetentionKey    string   `json:"retention_key"`
	RetentionParams []string `json:"retention_params"`
	RetentionNote   string   `json:"retention_note"`
}

func TestGetLogStats_retentionKeysAndParams(t *testing.T) {
	h := newBackupTestHandlers(t)
	h.cfg.DataDir = t.TempDir()

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/logs/stats", h.GetLogStats)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/logs/stats?keys=audit,security_events,runtime", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			Logs []retentionRowShape `json:"logs"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode: %v body=%s", err, recorder.Body.String())
	}
	byKey := map[string]retentionRowShape{}
	for _, row := range response.Data.Logs {
		byKey[row.Key] = row
	}

	sec := byKey["security_events"]
	if sec.RetentionKey != "security.eventsRetentionPolicySummary" {
		t.Fatalf("security_events retention_key=%q, want security.eventsRetentionPolicySummary", sec.RetentionKey)
	}
	if len(sec.RetentionParams) != 4 {
		t.Fatalf("security_events retention_params=%v, want 4 个字符串参数（天数/行帽/单行上限/理论体积）", sec.RetentionParams)
	}
	for _, param := range sec.RetentionParams {
		if strings.TrimSpace(param) == "" {
			t.Fatalf("security_events retention_params 含空参数: %v", sec.RetentionParams)
		}
	}
	if sec.RetentionNote == "" {
		t.Fatal("security_events retention_note 缺失（中文兜底必须保留）")
	}

	audit := byKey["audit"]
	if audit.RetentionKey != "system.auditLogRetentionNote" {
		t.Fatalf("audit retention_key=%q, want system.auditLogRetentionNote", audit.RetentionKey)
	}
	if len(audit.RetentionParams) != 1 {
		t.Fatalf("audit retention_params=%v, want 1 个字符串参数（保留月数）", audit.RetentionParams)
	}
	if audit.RetentionNote == "" {
		t.Fatal("audit retention_note 缺失")
	}

	if rt := byKey["runtime"]; rt.RetentionKey != "" || len(rt.RetentionParams) != 0 {
		t.Fatalf("runtime 行不得下发 retention_key/params（仅时间型清理行走键化）: %+v", rt)
	}
}
