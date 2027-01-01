package handlers

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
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

// 回归用例契约守卫：TestCaddyLifecycleApplyFailureResponse_keyedAndReportsFailureOnce
// 必须真实驱动 StartCaddy 与 RestartCaddy（直接调 handler 方法或经路由 ServeHTTP
// 请求 /caddy/start 与 /caddy/restart），不得只在测试体内自造 apimsg.Envelope 重放
// 固定键自证——否则生产调用点漏剥 caddyApplyFailureNote 或改键时测试仍绿。
func TestCaddyLifecycleApplyRegressionTestDrivesRealHandlers(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "caddy_lifecycle_apply_note_test.go", nil, 0)
	if err != nil {
		t.Fatalf("解析 caddy_lifecycle_apply_note_test.go 失败: %v", err)
	}

	var target *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "TestCaddyLifecycleApplyFailureResponse_keyedAndReportsFailureOnce" {
			target = fn
			break
		}
	}
	if target == nil {
		t.Fatal("未找到回归用例 TestCaddyLifecycleApplyFailureResponse_keyedAndReportsFailureOnce")
	}

	var callsStart, callsRestart, servesHTTP, routeStart, routeRestart bool
	var selfReplayKeys []string
	ast.Inspect(target.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			switch node.Sel.Name {
			case "StartCaddy":
				callsStart = true
			case "RestartCaddy":
				callsRestart = true
			case "ServeHTTP":
				servesHTTP = true
			}
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				switch strings.Trim(node.Value, "`\"") {
				case "/caddy/start":
					routeStart = true
				case "/caddy/restart":
					routeRestart = true
				}
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "Envelope" && sel.Sel.Name != "EnvelopeKeyed") {
				return true
			}
			for _, arg := range node.Args {
				lit, ok := arg.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				key := strings.Trim(lit.Value, "`\"")
				if key == "caddy.applyFailedAfterStart" || key == "caddy.applyFailedAfterRestart" {
					selfReplayKeys = append(selfReplayKeys, key)
				}
			}
		}
		return true
	})

	drivesStart := callsStart || (servesHTTP && routeStart)
	drivesRestart := callsRestart || (servesHTTP && routeRestart)
	if !drivesStart || !drivesRestart || len(selfReplayKeys) > 0 {
		t.Errorf("生命周期配置下发失败回归用例必须真实驱动 StartCaddy/RestartCaddy（或 /caddy/start 与 /caddy/restart 路由）且不得自造 Envelope 重放；实际 drivesStart=%v drivesRestart=%v selfReplayKeys=%v",
			drivesStart, drivesRestart, selfReplayKeys)
	}
}

// 真实端点对照：StartCaddy 与 RestartCaddy 在进程启动成功但 /load 下发失败时，
// 都返回 500 + 各自稳定键 + 仅含裸失败原因的参数，响应中失败句后缀只出现一次。
func TestStartAndRestartCaddyApplyFailureRealEndpoints(t *testing.T) {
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
		wantKey    string
		wantPrefix string
	}{
		{"/caddy/start", "caddy.applyFailedAfterStart", "Caddy 已启动；但 Caddy 配置应用失败："},
		{"/caddy/restart", "caddy.applyFailedAfterRestart", "Caddy 已重启；但 Caddy 配置应用失败："},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, nil))
			var resp models.APIResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatalf("响应非 JSON: %v (%s)", err, rec.Body.String())
			}
			if rec.Code != http.StatusInternalServerError || resp.MessageKey != tc.wantKey {
				t.Fatalf("status=%d message_key=%q，期望 500 %q，body=%s", rec.Code, resp.MessageKey, tc.wantKey, rec.Body.String())
			}
			if len(resp.MessageParams) != 1 || strings.Contains(resp.MessageParams[0], "Caddy 配置应用失败") ||
				strings.HasPrefix(resp.MessageParams[0], "；") {
				t.Fatalf("MessageParams 应只含裸失败原因，实际 %q", resp.MessageParams)
			}
			if got := strings.Count(resp.Message, "Caddy 配置应用失败"); got != 1 {
				t.Fatalf("响应 message 中「Caddy 配置应用失败」出现 %d 次，期望 1 次：%q", got, resp.Message)
			}
			if !strings.HasPrefix(resp.Message, tc.wantPrefix) || !strings.Contains(resp.Message, "simulated load rejection") {
				t.Fatalf("响应 message=%q，期望以 %q 开头并含裸失败原因", resp.Message, tc.wantPrefix)
			}
		})
	}
}
