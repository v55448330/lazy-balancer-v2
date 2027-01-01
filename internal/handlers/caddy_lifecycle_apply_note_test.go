package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 启停成功但配置应用未生效：500 响应必须带稳定键 + 失败原文参数（英文界面按
// 词条渲染，不再拼中文动作词），且配置应用失败只出现一次（note 已含统一后缀，
// 调用方不得再拼同义句首）。通过真实路由驱动 StartCaddy 与 RestartCaddy 验证。
func TestCaddyLifecycleApplyFailureResponse_keyedAndReportsFailureOnce(t *testing.T) {
	note := "；但 Caddy 配置应用失败：dial tcp: connection refused"
	reason := "dial tcp: connection refused"
	if got := caddyApplyFailureNote(note); got != reason {
		t.Fatalf("caddyApplyFailureNote=%q, want %q（前缀必须剥离且只保留失败原文）", got, reason)
	}

	withIsolatedGlobal(t)
	h := newBackupTestHandlers(t)

	var adminUp atomic.Bool
	adminUp.Store(true)
	adminStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			if adminUp.Load() {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			_, _ = w.Write([]byte(`{}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"simulated load rejection"}`))
	}))
	t.Cleanup(adminStub.Close)

	origRun, origStop := caddyRunCommand, caddyStopCommand
	origPause, origPid, origProcRoot, origWait := caddyPauseFile, caddySupervisorPidFile, caddyProcRoot, caddySupervisorWaitTimeout
	tmp := t.TempDir()
	caddyPauseFile = filepath.Join(tmp, "paused")
	caddySupervisorPidFile = filepath.Join(tmp, "supervisor.pid")
	caddyProcRoot = filepath.Join(tmp, "proc-empty")
	caddySupervisorWaitTimeout = 300 * time.Millisecond
	caddyRunCommand = func() *exec.Cmd {
		adminUp.Store(true)
		return exec.Command("sh", "-c", "sleep 1")
	}
	caddyStopCommand = func(string) *exec.Cmd {
		adminUp.Store(false)
		return exec.Command("true")
	}
	t.Cleanup(func() {
		caddyRunCommand, caddyStopCommand = origRun, origStop
		caddyPauseFile, caddySupervisorPidFile, caddyProcRoot, caddySupervisorWaitTimeout = origPause, origPid, origProcRoot, origWait
	})

	h.cfg = &config.Config{CaddyAdminURL: adminStub.URL}
	h.caddyService = services.NewCaddyService(adminStub.URL)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/caddy/start", h.StartCaddy)
	router.POST("/caddy/restart", h.RestartCaddy)

	for _, tc := range []struct {
		path       string
		key        string
		wantPrefix string
	}{
		{"/caddy/start", "caddy.applyFailedAfterStart", "Caddy 已启动；但 Caddy 配置应用失败："},
		{"/caddy/restart", "caddy.applyFailedAfterRestart", "Caddy 已重启；但 Caddy 配置应用失败："},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, nil))
			var response models.APIResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatalf("响应非 JSON: %v (%s)", err, rec.Body.String())
			}
			if rec.Code != http.StatusInternalServerError || response.Code != http.StatusInternalServerError {
				t.Fatalf("%s status=%d code=%d, want 500", tc.path, rec.Code, response.Code)
			}
			if response.MessageKey != tc.key {
				t.Fatalf("%s message_key=%q, want %q", tc.path, response.MessageKey, tc.key)
			}
			if len(response.MessageParams) != 1 || strings.Contains(response.MessageParams[0], "Caddy 配置应用失败") ||
				strings.HasPrefix(response.MessageParams[0], "；") {
				t.Fatalf("%s MessageParams 应只含裸失败原因，实际 %q", tc.path, response.MessageParams)
			}
			if got := strings.Count(response.Message, "Caddy 配置应用失败"); got != 1 {
				t.Fatalf("%s message=%q, 配置应用失败出现 %d 次, want 1", tc.path, response.Message, got)
			}
			if !strings.HasPrefix(response.Message, tc.wantPrefix) || !strings.Contains(response.Message, "simulated load rejection") {
				t.Fatalf("message=%q, want 以 %q 开头并含裸失败原因", response.Message, tc.wantPrefix)
			}
		})
	}
}
