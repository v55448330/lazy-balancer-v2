package handlers

// 连接监控快照窗口与真实请求测试事件归属的行为契约（Given/When/Then）。
//
// 1. lb_reqmon 在请求处理完成时写入 Ts：HTTP 快照拉取与解码期间刚完成的请求，
//    其 Ts 会略晚于拉取前采样的 now，不应被当作未来异常时钟丢弃；插件满 500 条封顶
//    下发且部分记录落在拉取窗口内时，截断标志必须仍为 true，未超 500 条时精确计数。
// 2. 真实请求安全测试：窗口内无关本机请求的拦截事件不得算到本次请求头上，
//    不得混入未勾选策略的命中或误报来源未生效；本次请求自身的拦截事件正常归属。

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func TestFetchReqMonSnapshot_GivenCompletionsDuringFetch_WhenReadSnapshot_ThenKeepsAllRowsAndCapFlag(t *testing.T) {
	clearNegativeCache := func() {
		reqMonMu.Lock()
		reqMonUnavailableAt = time.Time{}
		reqMonMu.Unlock()
	}
	clearNegativeCache()
	t.Cleanup(clearNegativeCache)

	makeServer := func(t *testing.T, entries []map[string]any) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"capacity": 50000, "entries": entries})
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	entryAt := func(ts int64) map[string]any {
		return map[string]any{
			"ts": ts, "client_ip": "203.0.113.20", "method": "GET",
			"proto": "HTTP/1.1", "scheme": "https", "host": "reqmon.test",
			"uri": "/index", "status": 200, "duration_ms": 1.0, "size": 10, "req_size": 10,
		}
	}

	t.Run("插件满500条且少量记录在拉取窗口内完成", func(t *testing.T) {
		clearNegativeCache()
		nowMs := time.Now().UnixMilli()
		entries := make([]map[string]any, 0, connectionsListMaxRows)
		for i := range connectionsListMaxRows - 5 {
			entries = append(entries, entryAt(nowMs-500-int64(i)))
		}
		for i := int64(1); i <= 5; i++ {
			entries = append(entries, entryAt(nowMs+i))
		}
		srv := makeServer(t, entries)
		out, ok, truncated := fetchReqMonSnapshot(srv.URL, time.UnixMilli(nowMs))
		if !ok {
			t.Fatalf("快照应可用: ok=%v", ok)
		}
		if len(out) != connectionsListMaxRows {
			t.Errorf("拉取期间刚完成的 5 条请求不应被丢弃: 实际行数=%d, 期望=%d", len(out), connectionsListMaxRows)
		}
		if !truncated {
			t.Errorf("插件按上限下发满 500 条且窗口内记录完整时截断标志不得消失: truncated=%v", truncated)
		}
	})

	t.Run("仅20条但全部在拉取窗口内完成时不误报截断", func(t *testing.T) {
		clearNegativeCache()
		nowMs := time.Now().UnixMilli()
		entries := make([]map[string]any, 0, 20)
		for i := range 20 {
			entries = append(entries, entryAt(nowMs+int64(i+1)))
		}
		srv := makeServer(t, entries)
		out, ok, truncated := fetchReqMonSnapshot(srv.URL, time.UnixMilli(nowMs))
		if !ok {
			t.Fatalf("快照应可用: ok=%v", ok)
		}
		if len(out) != 20 {
			t.Errorf("拉取窗口内完成的 20 条记录应全部保留: 实际行数=%d, 期望=20", len(out))
		}
		if truncated {
			t.Errorf("窗口内仅 20 条未触达 500 上限时截断标志应为 false: truncated=%v", truncated)
		}
		for i, row := range out {
			if row.Category != "active" {
				t.Errorf("第 %d 条刚完成请求应归入 active 桶: category=%s", i, row.Category)
			}
		}
	})
}

func TestFetchReqMonSnapshot_GivenNormalWindowRows_WhenReadSnapshot_ThenExactCountAndNoCap(t *testing.T) {
	reqMonMu.Lock()
	reqMonUnavailableAt = time.Time{}
	reqMonMu.Unlock()
	t.Cleanup(func() {
		reqMonMu.Lock()
		reqMonUnavailableAt = time.Time{}
		reqMonMu.Unlock()
	})

	nowMs := time.Now().UnixMilli()
	entries := make([]map[string]any, 0, 39)
	for i := range 37 {
		entries = append(entries, map[string]any{
			"ts": nowMs - 1000 - int64(i*50), "client_ip": "203.0.113.21", "method": "GET",
			"proto": "HTTP/1.1", "scheme": "https", "host": "reqmon.test",
			"uri": "/", "status": 200, "duration_ms": 1.0, "size": 1, "req_size": 1,
		})
	}
	for i := range 2 {
		entries = append(entries, map[string]any{
			"ts": nowMs - int64((2*time.Hour)/time.Millisecond) - int64(i), "client_ip": "203.0.113.22", "method": "GET",
			"proto": "HTTP/1.1", "scheme": "https", "host": "reqmon.test",
			"uri": "/old", "status": 200, "duration_ms": 1.0, "size": 1, "req_size": 1,
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"capacity": 50000, "entries": entries})
	}))
	defer srv.Close()

	out, ok, truncated := fetchReqMonSnapshot(srv.URL, time.UnixMilli(nowMs))
	if !ok || len(out) != 37 || truncated {
		t.Fatalf("正常窗口对照失败: ok=%v rows=%d wantRows=37 truncated=%v wantTrunc=false", ok, len(out), truncated)
	}
}

func TestSecurityReal_GivenConcurrentLocalBlockInWindow_WhenOwnRequestReturns200_ThenNotMarkedBlocked(t *testing.T) {
	g := newSiteTestEnv(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, uri, method, rule_triggered, rule_msg, action, event_type, transaction_id) VALUES ('r1', 2, '未勾选策略', '127.0.0.1', '/unrelated-local-9f2c', 'POST', '942100', 'other local probe blocked', 'blocked', 'waf', 'tx-noise-local-91')`); err != nil {
			t.Errorf("写入无关本机安全事件失败: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(up.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id='r1'`, port); err != nil {
		t.Fatal(err)
	}

	code, out, raw := postSiteTest(t, g, "/security/test/real", map[string]any{
		"rule_id": "r1", "policy_ids": []int{1}, "source_ip": "203.0.113.9",
		"request": map[string]any{"method": "GET", "uri": "/own-test-uri-7b31"},
	})
	if code != http.StatusOK {
		t.Fatalf("接口应返回 200: code=%d body=%s", code, raw)
	}
	httpObj, _ := out.Data["http"].(map[string]any)
	if httpObj["status_code"] != float64(http.StatusOK) {
		t.Fatalf("前提核对：本次测试请求 HTTP 状态应为 200: http=%v", out.Data["http"])
	}

	outcome, _ := out.Data["outcome"].(string)
	if outcome != "passed" && outcome != "inconclusive" {
		t.Errorf("本次请求本身未被拦截，窗口内无关本机拦截不得使其判为拦截/命中: outcome=%s body=%s", outcome, raw)
	}

	policies := siteTestPolicies(t, out)
	foundPolicy1 := false
	for _, p := range policies {
		pid, _ := p["policy_id"].(float64)
		status, _ := p["status"].(string)
		if pid == 1 {
			foundPolicy1 = true
			if status != "miss" {
				t.Errorf("已勾选策略 1 未被本次请求触发，状态应为 miss: status=%s", status)
			}
		} else if status == "hit" || status == "detected" {
			t.Errorf("未勾选策略不得混入本次命中: policy_id=%v status=%s", pid, status)
		}
	}
	if !foundPolicy1 {
		t.Errorf("已勾选策略 1 应出现在结果中: policies=%v", policies)
	}

	if v, ok := out.Data["source_effective"].(bool); ok && !v {
		t.Errorf("无关本机事件不得触发本次测试的来源未生效提示: source_effective=%v", v)
	}
	if events, ok := out.Data["events"].([]any); ok {
		for _, item := range events {
			m, _ := item.(map[string]any)
			if m["policy_id"] == float64(2) {
				t.Errorf("返回事件列表不得包含无关本机请求的未勾选策略事件: events=%v", events)
			}
		}
	}
}

func TestSecurityReal_GivenOwnRequestBlockedWithMatchingEvent_WhenTestRuns_ThenMarksSelectedPolicyHit(t *testing.T) {
	g := newSiteTestEnv(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, uri, method, rule_triggered, rule_msg, action, event_type, transaction_id) VALUES ('r1', 1, '站点防护', '203.0.113.9', '/own-blocked-uri-4c18', 'GET', '10001', 'own request blocked', 'blocked', 'waf', 'tx-own-blocked-42')`); err != nil {
			t.Errorf("写入本次请求安全事件失败: %v", err)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(up.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id='r1'`, port); err != nil {
		t.Fatal(err)
	}

	code, out, raw := postSiteTest(t, g, "/security/test/real", map[string]any{
		"rule_id": "r1", "policy_ids": []int{1}, "source_ip": "203.0.113.9",
		"request": map[string]any{"method": "GET", "uri": "/own-blocked-uri-4c18"},
	})
	if code != http.StatusOK || out.Data["outcome"] != "blocked" {
		t.Fatalf("本次请求真实被拦截时对照应判 blocked: code=%d body=%s", code, raw)
	}
	policies := siteTestPolicies(t, out)
	if len(policies) != 1 || policies[0]["policy_id"] != float64(1) || policies[0]["status"] != "hit" {
		t.Fatalf("自身拦截事件应归属已勾选策略 1 且状态 hit: policies=%v body=%s", policies, raw)
	}
}

func TestSecurityReal_GivenCleanWindow_WhenOwnRequestReturns200_ThenPassed(t *testing.T) {
	g := newSiteTestEnv(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	_, port, err := net.SplitHostPort(up.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id='r1'`, port); err != nil {
		t.Fatal(err)
	}

	code, out, raw := postSiteTest(t, g, "/security/test/real", map[string]any{
		"rule_id": "r1", "policy_ids": []int{1}, "source_ip": "203.0.113.9",
		"request": map[string]any{"method": "GET", "uri": "/clean-window-5d02"},
	})
	if code != http.StatusOK || out.Data["outcome"] != "passed" {
		t.Fatalf("干净窗口且 HTTP 200 时基线应为 passed: code=%d body=%s", code, raw)
	}
	policies := siteTestPolicies(t, out)
	if len(policies) != 1 || policies[0]["status"] != "miss" {
		t.Fatalf("无安全事件时策略 1 应为 miss: policies=%v", policies)
	}
}
