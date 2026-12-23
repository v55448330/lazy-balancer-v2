package lbhuman

// CC 触发动作三态分流钉测：challenge=现行挑战页（存量冻结）；queue=等待页
// （200+HTML+queue_widget 倒计时）；reject=429+Retry-After。API/XHR 客户端
// queue/reject 均拿 JSON 429+Retry-After。等待秒数 0=自动取 CC 窗口。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// ccTriggerFixture 构造已触发 CC 的 handler（窗口计数灌满）+ 请求。
func ccTriggerFixture(t *testing.T, action string, waitSec int) (*HumanHandler, *http.Request) {
	t.Helper()
	h := &HumanHandler{HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "0123456789abcdef0123456789abcdef",
		CCEnabled: true, CCRPSLimit: 5, CCWindowSec: 10,
		CCTriggerAction: action, CCQueueWaitSec: waitSec,
		RuleID: "rule-action-" + action,
	}}
	key := h.RuleID + "|" + normalizeIP("203.0.113.50")
	// 真 RPS 语义：5 rps × 10s 窗口 = 50；记 60 请求使 60>50 触发。
	for range 60 {
		ccRecord(key, h.CCWindowSec, false, "ua1")
	}
	r := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	r.RemoteAddr = "203.0.113.50:1234"
	r.Header.Set("Accept", "text/html")
	return h, r
}

func TestCCTriggerAction_challengeDefault(t *testing.T) {
	// 缺省动作（空串）= challenge：现行挑战页行为冻结。
	h, r := ccTriggerFixture(t, "", 0)
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { t.Fatal("触发后不得直通"); return nil })); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("challenge 页 status=%d, want 200", w.Code)
	}
	if !strings.Contains(w.Body.String(), "lb-hv-js") && !strings.Contains(w.Body.String(), "human") {
		t.Fatal("challenge 动作必须发挑战页")
	}
}

func TestCCTriggerAction_queueWaitPage(t *testing.T) {
	h, r := ccTriggerFixture(t, "queue", 0)
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { t.Fatal("触发后不得直通"); return nil })); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("queue 等待页 status=%d, want 200（与挑战页同语义）", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "lb-queue") {
		t.Fatal("queue 等待页必须含倒计时组件")
	}
	// 等待秒数 0=自动取 CC 窗口（10s）
	if !strings.Contains(body, "10") {
		t.Fatal("queue 等待页必须披露等待秒数（自动=CC 窗口 10）")
	}
	if w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("queue Content-Type=%q", w.Header().Get("Content-Type"))
	}
}

func TestCCTriggerAction_queueExplicitWait(t *testing.T) {
	h, r := ccTriggerFixture(t, "queue", 45)
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.Body.String(), "45") {
		t.Fatal("显式等待秒数 45 必须披露")
	}
}

func TestCCTriggerAction_queueCustomPage(t *testing.T) {
	h, r := ccTriggerFixture(t, "queue", 20)
	h.ChallengePageHTML = `<html><body>自定义等待页 {{queue_widget}} 尾</body></html>`
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
	body := w.Body.String()
	if !strings.Contains(body, "自定义等待页") || !strings.Contains(body, "lb-queue") {
		t.Fatal("策略页含 {{queue_widget}} 必须注入倒计时组件")
	}
	if strings.Contains(body, "{{queue_widget}}") {
		t.Fatal("占位符必须被替换")
	}
}

func TestCCTriggerAction_reject429(t *testing.T) {
	h, r := ccTriggerFixture(t, "reject", 0)
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { t.Fatal("触发后不得直通"); return nil })); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("reject status=%d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("reject 必须带 Retry-After")
	}
}

func TestCCTriggerAction_jsonClient429(t *testing.T) {
	for _, action := range []string{"queue", "reject"} {
		t.Run(action, func(t *testing.T) {
			h, r := ccTriggerFixture(t, action, 15)
			r.Header.Set("Accept", "application/json")
			w := httptest.NewRecorder()
			if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusTooManyRequests {
				t.Fatalf("API 客户端 %s status=%d, want 429", action, w.Code)
			}
			// queue 消费显式等待秒数（15）；reject 恒取 CC 窗口（10）——
			// cc_queue_wait_sec 只属于 queue 动作，切动作后的残留值不进 reject。
			want := "15"
			if action == "reject" {
				want = "10"
			}
			if w.Header().Get("Retry-After") != want {
				t.Fatalf("API %s Retry-After=%q, want %s", action, w.Header().Get("Retry-After"), want)
			}
			if !strings.Contains(w.Body.String(), "rate_limited") {
				t.Fatal("API 响应必须含 rate_limited code")
			}
		})
	}
}

// cc_queue_wait_sec 只属于 queue 动作：界面仅在排队动作子参数区展示该字段，
// queue→reject 切换后的残留值不得泄漏进 reject 的 429 响应头。reject 的
// Retry-After 恒取 CC 窗口（窗口过期计数自然清零，是「何时可重试」的唯一定时
// 基准）；窗口未配置时下限 1（与 queueWaitSec 同底）。
func TestCCTriggerAction_rejectRetryAfterIgnoresQueueWaitSec(t *testing.T) {
	h := &HumanHandler{HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "0123456789abcdef0123456789abcdef",
		CCEnabled: true, CCRPSLimit: 5, CCWindowSec: 10,
		CCTriggerAction: "reject", CCQueueWaitSec: 60,
		RuleID: "rule-reject-wait",
	}}
	key := h.RuleID + "|" + normalizeIP("203.0.113.60")
	// 真 RPS 语义：5 rps × 10s 窗口 = 50；记 60 请求触发。
	for range 60 {
		ccRecord(key, h.CCWindowSec, false, "ua1")
	}
	r := httptest.NewRequest(http.MethodGet, "https://example.com/page", nil)
	r.RemoteAddr = "203.0.113.60:1234"
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { t.Fatal("触发后不得直通"); return nil })); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("reject status=%d, want 429", w.Code)
	}
	if got := w.Header().Get("Retry-After"); got != "10" {
		t.Fatalf("reject Retry-After=%q, want CC 窗口 10（cc_queue_wait_sec=60 只属于 queue 动作）", got)
	}
}

func TestCCTriggerAction_rejectJSONRetryAfterTakesWindow(t *testing.T) {
	h, r := ccTriggerFixture(t, "reject", 60)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
	if got := w.Header().Get("Retry-After"); got != "10" {
		t.Fatalf("reject JSON Retry-After=%q, want CC 窗口 10（等待秒数 60 只属于 queue 动作）", got)
	}
	if !strings.Contains(w.Body.String(), `"retry_after":10`) {
		t.Fatalf("reject JSON 正文 retry_after 必须同取窗口: %s", w.Body.String())
	}
}

func TestCCTriggerAction_queueJSONRetryAfterStillUsesWaitSec(t *testing.T) {
	// 对照组：queue 动作的 Retry-After 仍消费 cc_queue_wait_sec（显式 60）。
	h, r := ccTriggerFixture(t, "queue", 60)
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
	if got := w.Header().Get("Retry-After"); got != "60" {
		t.Fatalf("queue JSON Retry-After=%q, want 显式等待秒数 60", got)
	}
}

// rejectRetryAfter 等待基准（ServeHTTP 触发路径无法构造窗口 0——窗口 0 不触发，
// 直接钉 helper 的取值契约）：恒取 CC 窗口、不消费 cc_queue_wait_sec；窗口缺省
// 下限 1（Retry-After: 0 等于叫客户端立即重试）。queueWaitSec 对照：显式等待
// 仍然优先（queue 动作的既有语义不变）。
func TestRejectRetryAfter_takesWindowNotQueueWait(t *testing.T) {
	h := &HumanHandler{HumanConfig{CCWindowSec: 0, CCQueueWaitSec: 0}}
	if got := h.rejectRetryAfter(); got != 1 {
		t.Fatalf("窗口缺省时 rejectRetryAfter=%d, want 下限 1", got)
	}
	h.CCWindowSec = 10
	if got := h.rejectRetryAfter(); got != 10 {
		t.Fatalf("rejectRetryAfter=%d, want CC 窗口 10", got)
	}
	h.CCQueueWaitSec = 60
	if got := h.rejectRetryAfter(); got != 10 {
		t.Fatalf("rejectRetryAfter=%d, 不得消费 cc_queue_wait_sec（want 10）", got)
	}
	if got := h.queueWaitSec(); got != 60 {
		t.Fatalf("queueWaitSec=%d, queue 动作仍须消费显式等待秒数（want 60）", got)
	}
}

func TestCCTriggerAction_forceStillChallenge(t *testing.T) {
	// force 模式（始终验证）不受 CC 动作影响——恒挑战。
	h := &HumanHandler{HumanConfig{
		Mode: "force", Type: "js", TTLMinutes: 30, Secret: "0123456789abcdef0123456789abcdef",
		CCTriggerAction: "reject", RuleID: "rule-force",
	}}
	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r.RemoteAddr = "203.0.113.51:1234"
	r.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("force 模式必须恒挑战页，status=%d", w.Code)
	}
}

// 内置拦截页统一英文标准（用户裁定）：queue 倒计时组件/等待页/拒绝页面向终端
// 访客，不得含中文；文档语言 lang=en（与 blockPageSpecs 英文标准同口径）。
func TestBuiltinRatePages_areEnglishOnly(t *testing.T) {
	cjk := regexp.MustCompile(`[\p{Han}]`)
	pages := map[string]string{
		"queueWidgetHTML": fmt.Sprintf(queueWidgetHTML, 10, 10, `"/"`),
		"queueWaitPage":   fmt.Sprintf(queueWaitPage, ""),
		"rateRejectPage":  rateRejectPage,
	}
	for name, html := range pages {
		if cjk.MatchString(html) {
			t.Fatalf("内置页 %s 含中文（终端访客页面必须英文）", name)
		}
	}
	for name, html := range map[string]string{"queueWaitPage": pages["queueWaitPage"], "rateRejectPage": pages["rateRejectPage"]} {
		if !strings.Contains(html, `<html lang="en">`) {
			t.Fatalf("内置页 %s 文档语言必须为 en", name)
		}
	}
	if !strings.Contains(pages["queueWidgetHTML"], "Retry now") {
		t.Fatal("queue 组件重试按钮必须为英文 Retry now")
	}
}
