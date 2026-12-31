package lbhuman

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// 路径规则与等待室的 hosts 作用域过滤（写在 CC 策略行字段内，lb_human 原生按请求 Host 过滤执行）：
// hosts 为空 = 保持原有全站行为（兼容存量策略行）；非空 = 仅匹配集合内的站点域名（大小写不敏感、忽略端口）。

func serveHostReq(h *HumanHandler, method, host, uri, ip string) (*httptest.ResponseRecorder, bool) {
	req := httptest.NewRequest(method, uri, nil)
	req.Host = host
	req.RemoteAddr = ip + ":4444"
	w := httptest.NewRecorder()
	called := false
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		w.WriteHeader(http.StatusOK)
		return nil
	})
	_ = h.ServeHTTP(w, req, next)
	return w, called
}

func TestPathRule_HostsScopeSkipsNonMatchingHosts(t *testing.T) {
	rule := HumanPathRule{
		ID: "pathratelimit-1", PathPrefixes: []string{"/api/"}, WindowSec: 60, MaxRequests: 2, Action: "reject",
		Hosts: []string{"a.example.com"},
	}
	h := pathRuleHandler("lb_host_scope_a", []HumanPathRule{rule})

	// B 站 Host 连续 10 次请求同一规则路径：一次都不触发，全部穿透到上游。
	for i := range 10 {
		res, called := serveHostReq(h, "GET", "b.example.com", "/api/list", "203.0.113.50")
		if !called || res.Code != http.StatusOK {
			t.Fatalf("B host request %d must pass through untouched, called=%v code=%d body=%s", i, called, res.Code, res.Body.String())
		}
	}
	// B 站 Host（带非标准端口形态的大写 Host）同样不受影响
	res, called := serveHostReq(h, "GET", "B.Example.COM:8443", "/api/list", "203.0.113.50")
	if !called || res.Code != http.StatusOK {
		t.Fatalf("B host with port must pass through, called=%v code=%d", called, res.Code)
	}

	// A 站 Host（含带端口与大小写混合）前 2 次放行、第 3 次超阈值触发 reject（不再穿透 next）。
	ips := "198.51.100.60"
	res1, c1 := serveHostReq(h, "GET", "A.Example.com:8443", "/api/list", ips)
	res2, c2 := serveHostReq(h, "GET", "a.example.com", "/api/list", ips)
	res3, c3 := serveHostReq(h, "GET", "a.example.com", "/api/list", ips)
	if !c1 || !c2 || res1.Code != http.StatusOK || res2.Code != http.StatusOK {
		t.Fatalf("first 2 requests on A host must pass: c1=%v code1=%d c2=%v code2=%d", c1, res1.Code, c2, res2.Code)
	}
	if c3 || res3.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request on A host must trigger reject (429 without next), got called=%v code=%d", c3, res3.Code)
	}
}

func TestQueueConfig_HostsScopeSkipsNonMatchingHosts(t *testing.T) {
	h := &HumanHandler{HumanConfig{
		Mode: "auto", Type: "slider", TTLMinutes: 30, Secret: "queue-host-scope-secret",
		CCEnabled: false, RuleID: "lb_queue_host_scope",
		QueueConfig: HumanQueueConfig{MaxActive: 1, Capacity: 5, TTLMinutes: 5, Hosts: []string{"q.example.com"}},
	}}

	// B 站 Host（不在 hosts 内）即使 MaxActive=1 也直接放行、不进入等待室判定。
	for i := range 5 {
		_, called := serveHostReq(h, "GET", "other.example.com", "/page", fmt.Sprintf("203.0.113.%d", i+1))
		if !called {
			t.Fatalf("B host request %d must bypass waiting room and reach next", i)
		}
	}

	// A 站 q.example.com 第一个来源准入穿透，第二个不同来源在名额已满时进入排队/拒绝（不穿透到上游）。
	_, cA1 := serveHostReq(h, "GET", "q.example.com", "/page", "198.51.100.11")
	if !cA1 {
		t.Fatalf("first visitor on enabled host must be admitted within capacity")
	}
	resA2, cA2 := serveHostReq(h, "GET", "q.example.com", "/page", "198.51.100.12")
	if cA2 {
		t.Fatalf("second concurrent visitor on q.example.com must be held by waiting room, not passed to next")
	}
	// GET 排队请求返回排队页 HTML（不穿透到上游 next，cA2==false 已证），响应体非空。
	if resA2.Body.Len() == 0 {
		t.Fatalf("queued request must receive waiting-room HTML body, got empty body")
	}
}
