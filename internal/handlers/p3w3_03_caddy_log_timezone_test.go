package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/services"
)

func fetchP3CaddyLogContent(t *testing.T, router *gin.Engine) string {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/caddy/logs?type=runtime", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GetCaddyLogs status=%d body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Data struct {
			Content string `json:"content"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode GetCaddyLogs response: %v", err)
	}
	return envelope.Data.Content
}

// GetCaddyLogs HTTP 层必须把 UTC 行首时间戳换算到当前配置时区，同时原样保留无时间戳行与 UTC 分支。
func TestP3GetCaddyLogsTimezoneConversion(t *testing.T) {
	h := newBackupTestHandlers(t)
	logPath := filepath.Join(t.TempDir(), "caddy.log")
	input := strings.Join([]string{
		"2027/01/01 00:00:00.000 INFO first",
		"plain line without timestamp",
		"2027/01/01 12:34:56.789 ERROR second",
		"",
	}, "\n")
	if err := os.WriteFile(logPath, []byte(input), 0o644); err != nil {
		t.Fatal(err)
	}
	oldPaths := caddyLogPaths
	caddyLogPaths = map[string]string{"runtime": logPath}
	t.Cleanup(func() { caddyLogPaths = oldPaths })

	prev := services.CurrentLocation()
	prevName := "UTC"
	if prev != nil {
		prevName = prev.String()
	}
	t.Cleanup(func() { _, _ = services.ConfigureLocation(prevName) })

	router := gin.New()
	router.GET("/caddy/logs", h.GetCaddyLogs)

	t.Run("utc_timezone_keeps_timestamp_unchanged", func(t *testing.T) {
		if _, err := services.ConfigureLocation("UTC"); err != nil {
			t.Fatal(err)
		}
		got := fetchP3CaddyLogContent(t, router)
		if !strings.Contains(got, "2027/01/01 00:00:00.000 INFO first") {
			t.Fatalf("UTC branch changed timestamp unexpectedly: %q", got)
		}
	})

	t.Run("shanghai_timezone_shifts_utc_prefix_and_keeps_plain_line", func(t *testing.T) {
		if _, err := services.ConfigureLocation("Asia/Shanghai"); err != nil {
			t.Fatal(err)
		}
		got := fetchP3CaddyLogContent(t, router)
		lines := strings.Split(got, "\n")
		if len(lines) < 3 {
			t.Fatalf("expected at least 3 log lines, got %d (%q)", len(lines), got)
		}
		if lines[0] != "2027/01/01 08:00:00.000 INFO first" {
			t.Errorf("UTC 00:00:00.000 in Asia/Shanghai line prefix = %q, want %q (UTC+8 conversion lost or bypassed)", lines[0], "2027/01/01 08:00:00.000 INFO first")
		}
		if lines[1] != "plain line without timestamp" {
			t.Errorf("non-timestamp line changed: got %q", lines[1])
		}
		if lines[2] != "2027/01/01 20:34:56.789 ERROR second" {
			t.Errorf("UTC 12:34:56.789 in Asia/Shanghai line prefix = %q, want %q", lines[2], "2027/01/01 20:34:56.789 ERROR second")
		}
	})
}
