package handlers

// 人机通道 URI 准入段一次性裁剪契约：POST 人机事件（IPC ingest-human，
// kind=rate_reject）携带 12KiB URI 时——库内 uri 已裁剪（现状即如此），
// 拦截聚合一侧拿到的 path 也必须是同一裁剪值：写库与通知聚合共用准入段
// 的一次性裁剪，不得「库里截断了、聚合成 12KiB 路径」。
// 观测方式：handlers 包测试不得装配全局通知总线（守卫
// TestHandlersTestsNeverAssembleNotifyBus；装配会污染本包 DroppedCount 断言），
// 故经 IPC 写点的注入缝 ipcRecordBlockedEvent 捕获聚合一侧实参。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// feedHumanRateRejectBatch 向 IPC ingest-human 端点投一批 rate_reject 行。
func feedHumanRateRejectBatch(t *testing.T, h *SecurityEventsIPCServer, clientIP, uri string) {
	t.Helper()
	var rows []string
	for range 10 {
		rows = append(rows, fmt.Sprintf(`{"ts":%d,"rule_id":"lb-clip","client_ip":%q,"method":"GET","uri":%q,"kind":"rate_reject","reason":"rps_spike"}`,
			time.Now().UnixMilli(), clientIP, uri))
	}
	req := httptest.NewRequest(http.MethodPost, services.SecurityEventsIPCIngestHumanPath, strings.NewReader("["+strings.Join(rows, ",")+"]"))
	rec := httptest.NewRecorder()
	http.HandlerFunc(h.ingestRouter).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ingest-human status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// 目标：12KiB URI 的 rate_reject 批 → 库内 uri 裁剪（对照锚）且聚合一侧
// 拿到的 path 与库内同源（同一裁剪值），不得是原始 12KiB URI。
func TestSecurityEventsIPCHumanIngestClipsURIBeforeAggregateNotify(t *testing.T) {
	withIsolatedGlobal(t) // 改写 ipcRecordBlockedEvent seam
	setupSecurityPolicyTestDB(t)

	// 捕获拦截聚合一侧实参（写点注入缝，不装配全局通知总线）。
	var mu sync.Mutex
	var captured []string
	oldRecord := ipcRecordBlockedEvent
	ipcRecordBlockedEvent = func(_, _, path string) {
		mu.Lock()
		captured = append(captured, path)
		mu.Unlock()
	}
	t.Cleanup(func() { ipcRecordBlockedEvent = oldRecord })

	const uriLen = 12 * 1024 // 12288 字节：落在 Caddy H1 默认上限内、超过 WAF 8KiB 管线上限（网络可达形态）
	longURI := "/" + strings.Repeat("a", uriLen-1)
	h := &SecurityEventsIPCServer{}
	feedHumanRateRejectBatch(t, h, "203.0.113.201", longURI)

	// Then（对照锚）：库内 uri 已裁剪到上限内。
	var stored string
	if err := db.MetricsDB.QueryRow(`SELECT uri FROM security_events WHERE client_ip='203.0.113.201' LIMIT 1`).Scan(&stored); err != nil {
		t.Fatalf("select stored uri: %v", err)
	}
	if len(stored) > 8192+64 {
		t.Fatalf("库内 uri 未裁剪：len=%d", len(stored))
	}

	// Then（目标）：聚合一侧拿到的每条 path 都等于库内裁剪值。
	mu.Lock()
	defer mu.Unlock()
	if len(captured) == 0 {
		t.Fatalf("拦截聚合记录未触发：rate_reject 批应经 ipcRecordBlockedEvent 记录")
	}
	for i, path := range captured {
		if path != stored {
			t.Errorf("聚合实参 path[%d] 与库内裁剪值不同源：len=%d（库内 %d；原始 %d）——通知聚合未共用准入裁剪值",
				i, len(path), len(stored), uriLen)
		}
	}
}
