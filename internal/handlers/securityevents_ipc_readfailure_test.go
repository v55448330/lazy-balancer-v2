package handlers

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 请求体读取失败（连接中断、读超时等瞬态故障）必须回 5xx：写侧只把 400/413
// 当「该批不可入库」直接丢弃，其余错误才落 spool 稍后补采。读失败回 400
// 等于把一批本可重试的事件永久丢弃。
func TestSecurityEventsIPCHandler_bodyReadFailureReturnsRetryable(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	h := &SecurityEventsIPCServer{}

	for _, path := range []string{services.SecurityEventsIPCIngestPath, services.SecurityEventsIPCIngestHumanPath} {
		req := httptest.NewRequest(http.MethodPost, path, io.NopCloser(iotest.ErrReader(errors.New("injected transient read failure"))))
		rec := httptest.NewRecorder()
		http.HandlerFunc(h.ingestRouter).ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s 读失败 status=%d body=%.120s, want 503（写侧据此保留 spool）", path, rec.Code, rec.Body.String())
		}
		if got := securityEventsIPCRowCount(t); got != 0 {
			t.Fatalf("%s 读失败不得有半批落库: rows=%d", path, got)
		}
	}
}

// 归属查询失败的留痕经 LogThrottle 节流（窗口内只放行首条）：人机事件逐事件
// 摄入，DB 持续故障时逐事件留痕会按请求速率刷屏。留痕点缺失则运维无法区分
// 「查询失败按无归属落库」与「规则真的没绑定策略」；节流失效则等于把留痕点
// 退化成日志洪水。
func TestLogHumanEventAttributionFailure_throttledWithinWindow(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	humanEventAttributionFailureLog.Reset()
	t.Cleanup(func() { humanEventAttributionFailureLog.Reset() })
	if err := db.DB.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}
	oldWriter, oldFlags := log.Writer(), log.Flags()
	logs := &bytes.Buffer{}
	log.SetOutput(logs)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	})

	// 归属路径连续两次命中 DB 故障：事件照常按零值归属落库（fail-soft），留痕
	// 只放行窗口首条。
	first := humanEventAttributionFor("lb_throttled_rule")
	if first.policyID != 0 || first.ruleName != "" || first.policyName != "" {
		t.Fatalf("查询失败必须按零值归属继续: %+v", first)
	}
	second := humanEventAttributionFor("lb_throttled_rule")
	if second != first {
		t.Fatalf("第二次查询失败归属=%+v, want 与首次相同的零值", second)
	}
	out := logs.String()
	if got := strings.Count(out, "人机事件归属查询失败"); got != 1 {
		t.Fatalf("节流窗口内留痕=%d 条, want 恰好 1 条\n%s", got, out)
	}
	if !strings.Contains(out, "lb_throttled_rule") || !strings.Contains(out, "database is closed") {
		t.Fatalf("留痕必须带 rule_id 与底层错误\n%s", out)
	}
}
