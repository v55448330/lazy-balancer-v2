package lbhuman

// CC 检测关闭（cc_enabled=false）时的触发门：达到 CC 频率阈值也不得发起
// 挑战——关闭开关若仍按默认阈值挑战就成了装饰性开关。对照形状
// （CCEnabled=true 在同一计数状态下必触发）保证阈值确实灌满、测试不会恒绿。

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// ccFillRPSWindow 预灌 CC 窗口计数到必触发形态（RPS 语义：窗口计数 >
// rpsLimit × 窗口秒数）。
func ccFillRPSWindow(t *testing.T, ruleID, ip string) {
	t.Helper()
	key := ruleID + "|" + normalizeIP(ip)
	for range 64 {
		ccRecord(key, 10, true, "ua")
	}
}

func serveThroughHumanGate(h *HumanHandler) (*httptest.ResponseRecorder, bool) {
	nextCalled := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		nextCalled = true
		return nil
	})
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.RemoteAddr = "203.0.113.9:4444"
	rec := httptest.NewRecorder()
	_ = h.ServeHTTP(rec, req, next)
	return rec, nextCalled
}

func TestServeHTTP_ccDisabledGateSkipsThresholdTrigger(t *testing.T) {
	const ruleID = "lb-cc-gate"
	const ip = "203.0.113.9"
	ccFillRPSWindow(t, ruleID, ip)

	off := &HumanHandler{HumanConfig: HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, RuleID: ruleID, Secret: "secret",
		CCEnabled: false, CCRPSLimit: 1, CCWindowSec: 10,
	}}
	rec, nextCalled := serveThroughHumanGate(off)
	if !nextCalled {
		t.Fatalf("CC 检测关闭时达到阈值不得触发挑战（status=%d x-human-challenge=%q）",
			rec.Code, rec.Header().Get("X-Human-Challenge"))
	}

	// 对照形状：同一计数状态下 CC 启用必须触发（挑战响应、下游不达）。
	on := &HumanHandler{HumanConfig: HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, RuleID: ruleID, Secret: "secret",
		CCEnabled: true, CCRPSLimit: 1, CCWindowSec: 10,
	}}
	// 浏览器 GET 的挑战响应是 HTML 挑战页（无 X-Human-Challenge 头——该头
	// 只在 JSON 分支下发），对照形状以下游不达为准。
	recOn, nextCalledOn := serveThroughHumanGate(on)
	if nextCalledOn {
		t.Fatalf("同一计数状态下 CC 启用必须触发挑战（对照形状，status=%d）", recOn.Code)
	}
}
