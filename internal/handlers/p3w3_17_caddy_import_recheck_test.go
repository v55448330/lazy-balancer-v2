package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// 先通过锁前快筛、随后阻塞在 caddyOpMu 上的启停请求：窗口开启后放锁时不得执行进程操作。
func TestP3w3_17CaddyLifecycleRechecksImportWindowAfterLock(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		path string
		fn   func(*Handlers) gin.HandlerFunc
	}{
		{"/caddy/stop", func(h *Handlers) gin.HandlerFunc { return h.StopCaddy }},
		{"/caddy/start", func(h *Handlers) gin.HandlerFunc { return h.StartCaddy }},
		{"/caddy/restart", func(h *Handlers) gin.HandlerFunc { return h.RestartCaddy }},
	} {
		name := strings.TrimPrefix(tc.path, "/caddy/")
		t.Run(name, func(t *testing.T) {
			h, runs, stops := newProcessControlTestHandlers(t)
			importWindowActive.Store(0)
			t.Cleanup(func() { importWindowActive.Store(0) })

			router := gin.New()
			router.POST(tc.path, tc.fn(h))

			h.caddyOpMu.Lock()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, nil))
				done <- rec
			}()

			// 让请求先通过 importWindowActive==0 的前置检查并排在锁后。
			time.Sleep(150 * time.Millisecond)
			// 导入会话开启窗口；收尾顺序为先释放 caddyOpMu、再清 importWindowActive。
			importWindowActive.Store(1)
			h.caddyOpMu.Unlock()

			var rec *httptest.ResponseRecorder
			select {
			case rec = <-done:
			case <-time.After(3 * time.Second):
				importWindowActive.Store(0)
				t.Fatalf("%s 请求在放锁后 3s 内未完成", tc.path)
			}

			if rec.Code != http.StatusConflict {
				t.Errorf("%s 在导入窗口仍活跃（importWindowActive=%d）时返回 %d（body=%s），want 409", tc.path, importWindowActive.Load(), rec.Code, rec.Body.String())
			}
			if got := atomic.LoadInt32(runs); got != 0 {
				t.Errorf("%s 在导入窗口内执行 start 命令 %d 次，want 0", tc.path, got)
			}
			if got := atomic.LoadInt32(stops); got != 0 {
				t.Errorf("%s 在导入窗口内执行 stop 命令 %d 次，want 0", tc.path, got)
			}
			if _, err := os.Stat(caddyPauseFile); err == nil {
				t.Errorf("%s 在导入窗口内创建了 pause 文件 %s", tc.path, caddyPauseFile)
			}
		})
	}
}

// 正常对照：请求到达时导入窗口已开启，前置快筛直接 409 且不触碰进程命令。
func TestP3w3_17CaddyLifecycleImportWindowControl(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h, runs, stops := newProcessControlTestHandlers(t)
	importWindowActive.Store(0)
	t.Cleanup(func() { importWindowActive.Store(0) })
	beginImportWindowForTest(t)

	router := gin.New()
	router.POST("/caddy/stop", h.StopCaddy)
	router.POST("/caddy/start", h.StartCaddy)
	router.POST("/caddy/restart", h.RestartCaddy)

	for _, path := range []string{"/caddy/stop", "/caddy/start", "/caddy/restart"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s status=%d, want 409", path, rec.Code)
		}
	}
	if atomic.LoadInt32(runs) != 0 || atomic.LoadInt32(stops) != 0 {
		t.Fatalf("窗口已开启的对照请求不得执行进程命令：runs=%d stops=%d", runs, stops)
	}
}
