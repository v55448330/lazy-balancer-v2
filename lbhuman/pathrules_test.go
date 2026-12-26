package lbhuman

// 路径规则（cc_path_rules）规格测试：
//   - 每条规则独立计数，键 = 站点 | 规则 id | IP；只统计「前缀命中且方法命中」
//     的请求（methods 为空=全部方法）。
//   - status_codes 为空：窗口内请求数超过 max_requests 触发；非空：只统计响应
//     状态码命中这些码的请求，窗口内次数达到 max_requests 触发。
//   - 触发后动作复用 challenge/queue/reject 三态，响应形态与现有 CC 触发一致；
//     豁免路径与有效通行 cookie 均先于路径规则。
//   - Provision 阶段拒绝畸形配置（整份配置拒绝，不静默忽略）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func pathRuleHandler(ruleID string, rules []HumanPathRule) *HumanHandler {
	return &HumanHandler{HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "pathrule-secret",
		CCEnabled: false, RuleID: ruleID,
		CCPathRules: rules,
	}}
}

// serveReqNext 以指定下游处理器穿透人机闸（路径规则状态码统计需要真实响应码）。
func serveReqNext(h *HumanHandler, method, target, ip string, next caddyhttp.HandlerFunc) (*httptest.ResponseRecorder, bool) {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = ip + ":4444"
	called := false
	wrapped := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return next.ServeHTTP(w, r)
	})
	rec := httptest.NewRecorder()
	_ = h.ServeHTTP(rec, req, wrapped)
	return rec, called
}

func serveReq(h *HumanHandler, method, target, ip string) (*httptest.ResponseRecorder, bool) {
	return serveReqNext(h, method, target, ip, okNext())
}

func okNext() caddyhttp.HandlerFunc {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
}

func statusNext(code int) caddyhttp.HandlerFunc {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(code)
		return nil
	})
}

// Given 各类畸形路径规则配置。
// When Provision。
// Then 整份配置报错拒绝，不静默忽略。
func TestProvision_pathRuleValidation(t *testing.T) {
	base := HumanPathRule{ID: "r1", PathPrefixes: []string{"/api"}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}
	cases := []struct {
		name  string
		rules []HumanPathRule
	}{
		{"empty_id", []HumanPathRule{{PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"dup_id", []HumanPathRule{base, {ID: "r1", PathPrefixes: []string{"/x"}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"no_prefixes", []HumanPathRule{{ID: "r1", WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"empty_prefix_item", []HumanPathRule{{ID: "r1", PathPrefixes: []string{""}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"prefix_no_slash", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"api"}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"bad_method", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, Methods: []string{"BAD METHOD"}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"empty_method", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, Methods: []string{""}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"bad_action", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 5, Action: "nuke"}}},
		{"empty_action", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 5}}},
		{"zero_window", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 0, MaxRequests: 5, Action: "challenge"}}},
		{"zero_max_requests", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 0, Action: "challenge"}}},
		{"status_code_low", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, StatusCodes: []int{99}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
		{"status_code_high", []HumanPathRule{{ID: "r1", PathPrefixes: []string{"/"}, StatusCodes: []int{700}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := pathRuleHandler("site-val", tc.rules)
			if err := h.Provision(caddy.Context{}); err == nil {
				t.Fatal("畸形路径规则必须被 Provision 拒绝")
			}
		})
	}

	// 合法配置通过（含小写方法归一与空 methods=全部方法）。
	h := pathRuleHandler("site-val", []HumanPathRule{
		{ID: "ok1", PathPrefixes: []string{"/api"}, Methods: []string{"get"}, WindowSec: 10, MaxRequests: 5, Action: "queue"},
		{ID: "ok2", PathPrefixes: []string{"/"}, StatusCodes: []int{429, 500}, WindowSec: 10, MaxRequests: 5, Action: "reject"},
	})
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("合法路径规则不得被拒绝: %v", err)
	}

	// 上限 50 条：恰好 50 通过，51 拒绝。
	mk := func(n int) []HumanPathRule {
		rules := make([]HumanPathRule, n)
		for i := range rules {
			rules[i] = HumanPathRule{ID: "r" + itoa(i), PathPrefixes: []string{"/p"}, WindowSec: 10, MaxRequests: 5, Action: "challenge"}
		}
		return rules
	}
	if err := pathRuleHandler("site-cap", mk(50)).Provision(caddy.Context{}); err != nil {
		t.Fatalf("恰好 50 条必须通过: %v", err)
	}
	if err := pathRuleHandler("site-cap", mk(51)).Provision(caddy.Context{}); err == nil {
		t.Fatal("超过 50 条必须被拒绝")
	}
}

// Given status_codes 为空的路径规则（max_requests=2）。
// When 同一 IP 连续请求命中前缀与方法。
// Then 前 max_requests 次放行，窗口内请求数超过阈值的那次触发 challenge；
// 其他 IP / 其他路径独立不受影响；methods 过滤只统计命中方法。
func TestPathRule_countsAndTriggers(t *testing.T) {
	rule := HumanPathRule{ID: "hot", PathPrefixes: []string{"/api"}, WindowSec: 60, MaxRequests: 2, Action: "challenge"}
	h := pathRuleHandler("site-a", []HumanPathRule{rule})

	for i := range 2 {
		if _, called := serveReq(h, http.MethodGet, "/api/list", "203.0.113.10"); !called {
			t.Fatalf("第 %d 次请求不得触发（窗口内请求数未超过阈值）", i+1)
		}
	}
	rec, called := serveReq(h, http.MethodGet, "/api/list", "203.0.113.10")
	if called {
		t.Fatal("窗口内请求数超过 max_requests 的下一次请求必须触发（下游不得到达）")
	}
	if !strings.Contains(rec.Body.String(), "Security Check") {
		t.Fatalf("challenge 动作必须发挑战页: %s", rec.Body.String()[:min(200, len(rec.Body.String()))])
	}

	// 其他 IP 独立计数
	if _, called := serveReq(h, http.MethodGet, "/api/list", "203.0.113.11"); !called {
		t.Fatal("其他 IP 不得被同计数误伤")
	}
	// 前缀不命中不统计
	if _, called := serveReq(h, http.MethodGet, "/web/index", "203.0.113.10"); !called {
		t.Fatal("非命中路径不得触发")
	}

	// 方法过滤：methods=[POST]，GET 不计数
	postRule := HumanPathRule{ID: "post-only", PathPrefixes: []string{"/api"}, Methods: []string{"POST"}, WindowSec: 60, MaxRequests: 1, Action: "challenge"}
	h2 := pathRuleHandler("site-b", []HumanPathRule{postRule})
	for range 5 {
		if _, called := serveReq(h2, http.MethodGet, "/api/x", "203.0.113.12"); !called {
			t.Fatal("GET 不得计入 POST 规则的计数")
		}
	}
	if _, called := serveReq(h2, http.MethodPost, "/api/x", "203.0.113.12"); !called {
		t.Fatal("POST 第 1 次不得触发（count=1 未超过 max_requests=1）")
	}
	if _, called := serveReq(h2, http.MethodPost, "/api/x", "203.0.113.12"); called {
		t.Fatal("POST 第 2 次必须触发（count=2 超过 max_requests=1）")
	}
}

// Given status_codes=[500] 的路径规则（max_requests=2）。
// When 200 不计数；两个 500 达到阈值。
// Then 达到 max_requests 后的下一次命中请求触发。
func TestPathRule_statusCodeCounting(t *testing.T) {
	rule := HumanPathRule{ID: "err500", PathPrefixes: []string{"/"}, StatusCodes: []int{500}, WindowSec: 60, MaxRequests: 2, Action: "challenge"}
	h := pathRuleHandler("site-5xx", []HumanPathRule{rule})

	for range 2 {
		if _, called := serveReqNext(h, http.MethodGet, "/p", "203.0.113.20", okNext()); !called {
			t.Fatal("200 响应不得计入 status_codes 计数")
		}
	}
	if _, called := serveReqNext(h, http.MethodGet, "/p", "203.0.113.20", statusNext(500)); !called {
		t.Fatal("第 1 次 500 未达阈值，不得触发")
	}
	if _, called := serveReqNext(h, http.MethodGet, "/p", "203.0.113.20", statusNext(500)); !called {
		t.Fatal("第 2 次 500 恰好达到阈值，本次已放行（计数后置）")
	}
	if _, called := serveReqNext(h, http.MethodGet, "/p", "203.0.113.20", okNext()); called {
		t.Fatal("窗口内 500 次数达到 max_requests 后必须触发")
	}
}

// Given 触发后的动作分流。
// Then reject=429+Retry-After（取规则窗口）；queue=浏览器拿等待页/JSON 拿 429。
func TestPathRule_actionResponses(t *testing.T) {
	arm := func(rule HumanPathRule, ip string) *HumanHandler {
		h := pathRuleHandler("site-act", []HumanPathRule{rule})
		if _, called := serveReq(h, http.MethodGet, "/p", ip); !called {
			t.Fatalf("预热请求必须放行 rule=%s", rule.ID)
		}
		return h
	}

	// reject：429 + Retry-After=规则窗口
	h := arm(HumanPathRule{ID: "rj", PathPrefixes: []string{"/"}, WindowSec: 30, MaxRequests: 1, Action: "reject"}, "203.0.113.30")
	rec, called := serveReq(h, http.MethodGet, "/p", "203.0.113.30")
	if called || rec.Code != http.StatusTooManyRequests {
		t.Fatalf("reject 动作必须 429 且下游不得到达: code=%d called=%v", rec.Code, called)
	}
	if got := rec.Header().Get("Retry-After"); got != "30" {
		t.Fatalf("Retry-After=%q, want 30（规则窗口）", got)
	}

	// queue：浏览器 GET → 200 等待页（复用 queue 组件），JSON 客户端 → 429
	hq := arm(HumanPathRule{ID: "qu", PathPrefixes: []string{"/"}, WindowSec: 7, MaxRequests: 1, Action: "queue"}, "203.0.113.31")
	recQ, calledQ := serveReq(hq, http.MethodGet, "/p", "203.0.113.31")
	if calledQ || recQ.Code != http.StatusOK {
		t.Fatalf("queue 动作浏览器必须拿 200 等待页: code=%d called=%v", recQ.Code, calledQ)
	}
	if !strings.Contains(recQ.Body.String(), "lb-queue") {
		t.Fatal("queue 等待页必须复用现有 queue 组件（lb-queue）")
	}
	req := httptest.NewRequest(http.MethodGet, "/p", nil)
	req.RemoteAddr = "203.0.113.31:4444"
	req.Header.Set("Accept", "application/json")
	recJ := httptest.NewRecorder()
	_ = hq.ServeHTTP(recJ, req, okNext())
	if recJ.Code != http.StatusTooManyRequests || recJ.Header().Get("Retry-After") != "7" {
		t.Fatalf("queue 动作 JSON 客户端必须 429+Retry-After=7: code=%d ra=%q", recJ.Code, recJ.Header().Get("Retry-After"))
	}
}

// Given 豁免路径与有效通行 cookie。
// Then 两者均先于路径规则：命中豁免或持有效 cookie 的请求即使规则已到阈值也放行。
func TestPathRule_exemptAndCookiePriority(t *testing.T) {
	rule := HumanPathRule{ID: "all", PathPrefixes: []string{"/"}, WindowSec: 60, MaxRequests: 1, Action: "challenge"}
	h := pathRuleHandler("site-pri", []HumanPathRule{rule})
	h.ExemptPaths = []string{"/health"}

	// 预热：/x 一次放行（count=1，达到 max_requests，下一次触发）
	if _, called := serveReq(h, http.MethodGet, "/x", "203.0.113.40"); !called {
		t.Fatal("预热请求必须放行")
	}
	// 豁免路径最优先
	if _, called := serveReq(h, http.MethodGet, "/health/check", "203.0.113.40"); !called {
		t.Fatal("豁免路径必须先于路径规则放行")
	}
	// 有效通行 cookie 对路径规则的 challenge 同样有效
	ip, ua := "203.0.113.41", "pri-agent/1.0"
	value, _ := signCookie([]byte(h.Secret), ip, ua, 30*time.Minute, cookiePurposeChallenge)
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.RemoteAddr = ip + ":4444"
	req.Header.Set("User-Agent", ua)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: value})
	rec := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil || !called {
		t.Fatalf("有效通行 cookie 必须先于路径规则放行: err=%v called=%v", err, called)
	}
}

// Given CC 触发与路径规则同时命中。
// Then 路径规则在现有 CC 判定之后：CC 先触发并按 CC 动作响应（reject 429）。
func TestPathRule_afterCCTrigger(t *testing.T) {
	h := &HumanHandler{HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "pathrule-secret",
		CCEnabled: true, CCRPSLimit: 1, CCWindowSec: 10, CCTriggerAction: "reject",
		RuleID:      "site-cc",
		CCPathRules: []HumanPathRule{{ID: "pr", PathPrefixes: []string{"/"}, WindowSec: 60, MaxRequests: 1, Action: "challenge"}},
	}}
	// 预灌 CC 窗口（rps 语义：窗口计数 20 > rpsLimit 1 × 窗口秒 10）
	key := h.RuleID + "|" + "203.0.113.50"
	for range 20 {
		ccRecord(key, 10, false, "ua")
	}
	rec, called := serveReq(h, http.MethodGet, "/p", "203.0.113.50")
	if called || rec.Code != http.StatusTooManyRequests {
		t.Fatalf("CC 触发必须先于路径规则（reject=429）: code=%d called=%v", rec.Code, called)
	}
}

// Given 配置序列化（面板发射接缝）。
// Then JSON 键与契约逐字一致（键一经写出不得改）。
func TestHumanConfig_jsonContractKeys(t *testing.T) {
	raw, err := json.Marshal(HumanConfig{
		CCPathRules: []HumanPathRule{{
			ID: "r1", PathPrefixes: []string{"/api"}, Methods: []string{"GET"},
			WindowSec: 10, MaxRequests: 5, StatusCodes: []int{429}, Action: "queue",
		}},
		QueueConfig: HumanQueueConfig{MaxActive: 2, Capacity: 100, TTLMinutes: 30},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"cc_path_rules", "queue_config"} {
		if _, ok := out[key]; !ok {
			t.Fatalf("缺少契约键 %s: %s", key, raw)
		}
	}
	rules, _ := out["cc_path_rules"].([]any)
	rule, _ := rules[0].(map[string]any)
	for _, key := range []string{"id", "path_prefixes", "methods", "window_sec", "max_requests", "status_codes", "action"} {
		if _, ok := rule[key]; !ok {
			t.Fatalf("路径规则缺少契约键 %s: %s", key, raw)
		}
	}
	qc, _ := out["queue_config"].(map[string]any)
	for _, key := range []string{"max_active", "capacity", "ttl_minutes"} {
		if _, ok := qc[key]; !ok {
			t.Fatalf("等待室配置缺少契约键 %s: %s", key, raw)
		}
	}
}

// Given 触发统计与窗口过期。
// Then 触发计入 /lb/human/stats 的 cc_triggers["path:<id>"]；窗口推进后计数
// 重置不再触发。
func TestPathRule_triggerStatsAndWindow(t *testing.T) {
	frozen := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	saved := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = saved })

	before := 0.0
	if triggers, ok := ccTriggerStatsSnapshot(t)["cc_triggers"].(map[string]any); ok {
		before, _ = triggers["path:win"].(float64)
	}

	rule := HumanPathRule{ID: "win", PathPrefixes: []string{"/"}, WindowSec: 10, MaxRequests: 1, Action: "challenge"}
	h := pathRuleHandler("site-win", []HumanPathRule{rule})
	if _, called := serveReq(h, http.MethodGet, "/p", "203.0.113.60"); !called {
		t.Fatal("第 1 次请求必须放行")
	}
	if _, called := serveReq(h, http.MethodGet, "/p", "203.0.113.60"); called {
		t.Fatal("第 2 次请求必须触发")
	}
	triggers, ok := ccTriggerStatsSnapshot(t)["cc_triggers"].(map[string]any)
	if !ok {
		t.Fatal("stats 必须携带 cc_triggers 分布")
	}
	got, _ := triggers["path:win"].(float64)
	if int64(got) <= int64(before) {
		t.Fatalf("路径规则触发必须计入 cc_triggers[path:win]: got=%v before=%v", got, before)
	}

	// 窗口推进后计数重置：不再触发
	frozen = frozen.Add(11 * time.Second)
	if _, called := serveReq(h, http.MethodGet, "/p", "203.0.113.60"); !called {
		t.Fatal("窗口过期后必须重新放行")
	}
}
