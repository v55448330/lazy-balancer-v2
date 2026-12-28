package lbhuman

// 路径规则 reject 自定义拦截页测试：
//   - 规则自带纯 HTML 拦截页（不含 {{human_ 组件占位符）优先于共享 ChallengePageHTML；
//   - block_response_mode=json/html/auto 的响应格式与既有 serveRateReject/serveRateJSON 一致；
//   - BlockPageHTML 为空或含 {{human_ 占位符时回退既有 serveRateReject；
//   - challenge/queue 动作不受 BlockPageHTML 影响；非法 block_response_mode 被 Provision 拒绝。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

var pathRuleBlockPageSeq atomic.Uint64

// armedPathRuleBlockHandler 构造已预热一条请求的路径规则 handler；下一次命中即触发。
func armedPathRuleBlockHandler(t *testing.T, rule HumanPathRule, sharedPage string) *HumanHandler {
	t.Helper()
	n := pathRuleBlockPageSeq.Add(1)
	rule.ID = fmt.Sprintf("bp-%d", n)
	if rule.WindowSec <= 0 {
		rule.WindowSec = 30
	}
	if rule.MaxRequests <= 0 {
		rule.MaxRequests = 1
	}
	if rule.PathPrefixes == nil {
		rule.PathPrefixes = []string{"/p"}
	}
	if rule.Action == "" {
		rule.Action = "reject"
	}
	h := pathRuleHandler(fmt.Sprintf("site-bp-%d", n), []HumanPathRule{rule})
	h.ChallengePageHTML = sharedPage
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	ip := fmt.Sprintf("198.51.100.%d", n%200+1)
	req := httptest.NewRequest(http.MethodGet, "https://example.com/p", nil)
	req.RemoteAddr = ip + ":4444"
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, req, okNext()); err != nil {
		t.Fatalf("预热请求 ServeHTTP: %v", err)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("预热请求应放行, got %d", w.Code)
	}
	return h
}

func pathRuleBlockRequest(t *testing.T, h *HumanHandler, method, ip, accept string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "https://example.com/p", nil)
	req.RemoteAddr = ip + ":4444"
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		t.Errorf("触发路径规则后不得到达下游")
		return nil
	})
	_ = h.ServeHTTP(w, req, next)
	return w
}

func TestPathRuleBlockPage_rejectCustomHTML(t *testing.T) {
	custom := `<html lang="en"><body>path-rule-custom-block-marker</body></html>`
	sliderShared := `<html lang="en"><body>shared-slider-marker{{human_verify_widget}}</body></html>`

	for _, mode := range []string{"", "auto", "html"} {
		t.Run("mode="+mode, func(t *testing.T) {
			rule := HumanPathRule{BlockPageHTML: custom, BlockResponseMode: mode}
			h := armedPathRuleBlockHandler(t, rule, sliderShared)
			ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
			w := pathRuleBlockRequest(t, h, http.MethodGet, ip, "text/html")
			if w.Code != http.StatusTooManyRequests {
				t.Fatalf("自定义拦截页状态码必须保持 429: got %d body=%s", w.Code, w.Body.String())
			}
			if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
				t.Fatalf("Content-Type=%q, want text/html; charset=utf-8", got)
			}
			if got := w.Header().Get("Retry-After"); got != "30" {
				t.Fatalf("Retry-After=%q, want 30（规则窗口）", got)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control=%q, want no-store", got)
			}
			if w.Body.String() != custom {
				t.Fatalf("应原样返回规则自带拦截页（不受共享滑块页影响）: %s", w.Body.String())
			}
		})
	}

	t.Run("html_mode_overrides_json_accept", func(t *testing.T) {
		h := armedPathRuleBlockHandler(t, HumanPathRule{BlockPageHTML: custom, BlockResponseMode: "html"}, sliderShared)
		ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
		w := pathRuleBlockRequest(t, h, http.MethodPost, ip, "application/json")
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Content-Type") != "text/html; charset=utf-8" || w.Body.String() != custom {
			t.Fatalf("mode=html 必须强制返回 HTML 自定义页: code=%d ct=%q body=%s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	})

	t.Run("auto_mode_keeps_api_json_fallback", func(t *testing.T) {
		h := armedPathRuleBlockHandler(t, HumanPathRule{BlockPageHTML: custom, BlockResponseMode: "auto"}, sliderShared)
		ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
		w := pathRuleBlockRequest(t, h, http.MethodGet, ip, "application/json")
		if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("mode=auto 的 API 请求应沿用自动 JSON 判定: code=%d ct=%q", w.Code, w.Header().Get("Content-Type"))
		}
		if strings.Contains(w.Body.String(), "path-rule-custom-block-marker") || !strings.Contains(w.Body.String(), `"code":"rate_limited"`) {
			t.Fatalf("mode=auto JSON 响应应复用 serveRateJSON 格式: %s", w.Body.String())
		}
	})
}

func TestPathRuleBlockPage_rejectJSONMode(t *testing.T) {
	custom := `<html lang="en"><body>must-not-appear-in-json</body></html>`
	h := armedPathRuleBlockHandler(t, HumanPathRule{BlockPageHTML: custom, BlockResponseMode: "json"}, "")
	ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
	// 浏览器 Accept 也必须按显式 json 模式返回 JSON。
	w := pathRuleBlockRequest(t, h, http.MethodGet, ip, "text/html")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("mode=json 状态码=%d, want 429", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("mode=json Content-Type=%q, want application/json", ct)
	}
	if ra := w.Header().Get("Retry-After"); ra != "30" {
		t.Fatalf("mode=json Retry-After=%q, want 30", ra)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("mode=json 响应体必须是合法 JSON: %v body=%s", err, w.Body.String())
	}
	if body["code"] != "rate_limited" || body["action"] != "reject" || body["retry_after"] != float64(30) {
		t.Fatalf("JSON 拦截体必须沿用 serveRateJSON schema: %v", body)
	}
	if strings.Contains(w.Body.String(), "must-not-appear-in-json") {
		t.Fatalf("JSON 响应体不得混入 HTML: %s", w.Body.String())
	}
}

func TestPathRuleBlockPage_fallbackAndOtherActions(t *testing.T) {
	sliderShared := `<html lang="en"><body>{{human_verify_widget}}</body></html>`

	for _, tc := range []struct {
		name string
		html string
	}{
		{"empty_html_falls_back", ""},
		{"human_placeholder_falls_back", `<html><body>custom {{human_verify_widget}}</body></html>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 对照组：同配置无自定义字段时的 serveRateReject 输出。
			baseRule := HumanPathRule{ID: "base", PathPrefixes: []string{"/p"}, WindowSec: 30, MaxRequests: 1, Action: "reject"}
			wantHandler := armedPathRuleBlockHandler(t, baseRule, sliderShared)
			ipWant := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
			want := pathRuleBlockRequest(t, wantHandler, http.MethodGet, ipWant, "text/html")

			h := armedPathRuleBlockHandler(t, HumanPathRule{BlockPageHTML: tc.html}, sliderShared)
			ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
			got := pathRuleBlockRequest(t, h, http.MethodGet, ip, "text/html")
			if got.Code != want.Code || got.Body.String() != want.Body.String() {
				t.Fatalf("回退路径必须与现有 serveRateReject 完全一致: got(%d)=%q want(%d)=%q", got.Code, got.Body.String(), want.Code, want.Body.String())
			}
		})
	}

	t.Run("challenge_action_ignores_block_page", func(t *testing.T) {
		custom := `<html><body>must-not-serve-for-challenge</body></html>`
		h := armedPathRuleBlockHandler(t, HumanPathRule{Action: "challenge", BlockPageHTML: custom}, sliderShared)
		ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
		w := pathRuleBlockRequest(t, h, http.MethodGet, ip, "text/html")
		if strings.Contains(w.Body.String(), "must-not-serve-for-challenge") || strings.Contains(w.Body.String(), "{{human_") {
			t.Fatalf("challenge 动作必须走人机构件流程而非 BlockPageHTML: %s", w.Body.String())
		}
	})

	t.Run("queue_action_ignores_block_page", func(t *testing.T) {
		custom := `<html><body>must-not-serve-for-queue</body></html>`
		h := armedPathRuleBlockHandler(t, HumanPathRule{Action: "queue", BlockPageHTML: custom}, "")
		ip := fmt.Sprintf("198.51.100.%d", pathRuleBlockPageSeq.Load()%200+1)
		w := pathRuleBlockRequest(t, h, http.MethodGet, ip, "text/html")
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "lb-queue") || strings.Contains(w.Body.String(), "must-not-serve-for-queue") {
			t.Fatalf("queue 动作必须走现有排队流程: code=%d body=%s", w.Code, w.Body.String())
		}
	})
}

func TestProvision_pathRuleBlockResponseMode(t *testing.T) {
	for _, bad := range []string{"xml", "JSON", "text/html"} {
		h := pathRuleHandler("site-bad-mode", []HumanPathRule{{
			ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 5,
			Action: "reject", BlockResponseMode: bad,
		}})
		if err := h.Provision(caddy.Context{}); err == nil {
			t.Fatalf("非法 block_response_mode %q 必须被 Provision 拒绝", bad)
		}
	}
	for _, ok := range []string{"", "auto", "html", "json"} {
		h := pathRuleHandler("site-ok-mode", []HumanPathRule{{
			ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 5,
			Action: "reject", BlockPageHTML: "<p>x</p>", BlockResponseMode: ok,
		}})
		if err := h.Provision(caddy.Context{}); err != nil {
			t.Fatalf("合法 block_response_mode %q 不应被拒绝: %v", ok, err)
		}
	}

	raw, err := json.Marshal(HumanPathRule{
		ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 5, Action: "reject",
		BlockPageHTML: "<p>x</p>", BlockResponseMode: "html",
	})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	_ = json.Unmarshal(raw, &keys)
	if keys["block_page_html"] != "<p>x</p>" || keys["block_response_mode"] != "html" {
		t.Fatalf("JSON 契约键不符合跨模块约定: %s", raw)
	}
	rawEmpty, _ := json.Marshal(HumanPathRule{ID: "r1"})
	var keysEmpty map[string]any
	_ = json.Unmarshal(rawEmpty, &keysEmpty)
	if _, ok := keysEmpty["block_page_html"]; ok {
		t.Fatalf("空 block_page_html 应 omitempty: %s", rawEmpty)
	}
	if _, ok := keysEmpty["block_response_mode"]; ok {
		t.Fatalf("空 block_response_mode 应 omitempty: %s", rawEmpty)
	}
}
