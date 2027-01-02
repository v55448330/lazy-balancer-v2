package lbhuman

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Given 下游以 Caddy 标准 HandlerError（含包装）或普通错误终结请求。
// When lb_human 放行到下游并在响应后统计。
// Then CC Status4xx 与路径规则 status_codes 均按统一终态计数：
// 已写状态优先；未写状态时 HandlerError 取 StatusCode、普通错误归 500；200 不计 4xx。
func TestServeHTTP_handlerErrorStatusFeedsCCAndPathRules(t *testing.T) {
	cases := []struct {
		name       string
		next       caddyhttp.HandlerFunc
		want4xx    int
		wantRule   map[string]int
		wantRecErr bool
	}{
		{
			name: "direct HandlerError 403",
			next: func(w http.ResponseWriter, r *http.Request) error {
				return caddyhttp.HandlerError{StatusCode: http.StatusForbidden, Err: errors.New("waf blocked")}
			},
			want4xx: 1, wantRule: map[string]int{"r403": 1}, wantRecErr: true,
		},
		{
			name: "wrapped HandlerError 404",
			next: func(w http.ResponseWriter, r *http.Request) error {
				return fmt.Errorf("waf middleware: %w", caddyhttp.HandlerError{StatusCode: http.StatusNotFound, Err: errors.New("not found")})
			},
			want4xx: 1, wantRule: map[string]int{"r404": 1}, wantRecErr: true,
		},
		{
			name: "plain error defaults to 500 not 4xx",
			next: func(w http.ResponseWriter, r *http.Request) error {
				return errors.New("upstream failure")
			},
			want4xx: 0, wantRule: map[string]int{"r500": 1}, wantRecErr: true,
		},
		{
			name: "normal 200 not counted as 4xx",
			next: func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusOK)
				return nil
			},
			want4xx: 0, wantRule: map[string]int{},
		},
		{
			name: "already written status takes precedence over returned error",
			next: func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusBadRequest)
				return caddyhttp.HandlerError{StatusCode: http.StatusForbidden, Err: errors.New("late error")}
			},
			want4xx: 1, wantRule: map[string]int{}, wantRecErr: true,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			siteRuleID := fmt.Sprintf("he-site-%d", i)
			ip := fmt.Sprintf("198.51.100.%d", 10+i)
			h := pathRuleHandler(siteRuleID, []HumanPathRule{
				{ID: "r403", PathPrefixes: []string{"/"}, StatusCodes: []int{403}, WindowSec: 60, MaxRequests: 100, Action: "reject"},
				{ID: "r404", PathPrefixes: []string{"/"}, StatusCodes: []int{404}, WindowSec: 60, MaxRequests: 100, Action: "reject"},
				{ID: "r500", PathPrefixes: []string{"/"}, StatusCodes: []int{500}, WindowSec: 60, MaxRequests: 100, Action: "reject"},
			})
			h.CCEnabled = true
			h.CCRPSLimit = 1000000
			h.CCWindowSec = 60

			req := httptest.NewRequest(http.MethodGet, "/probe", nil)
			req.RemoteAddr = ip + ":4444"
			err := h.ServeHTTP(httptest.NewRecorder(), req, tc.next)
			if (err != nil) != tc.wantRecErr {
				t.Fatalf("ServeHTTP err=%v, wantRecErr=%v", err, tc.wantRecErr)
			}
			st := ccPeek(h.RuleID+"|"+normalizeIP(ip), h.CCWindowSec)
			if st.Count != 1 || st.Status4xx != tc.want4xx {
				t.Fatalf("CC stats Count=%d Status4xx=%d, want Count=1 Status4xx=%d", st.Count, st.Status4xx, tc.want4xx)
			}
			for _, rid := range []string{"r403", "r404", "r500"} {
				got := ccPeek(pathRuleCounterKey(h.RuleID, rid, ip), 60).Count
				want := tc.wantRule[rid]
				if got != want {
					t.Fatalf("path rule %s count=%d, want %d", rid, got, want)
				}
			}
		})
	}
}

// Given 开启 4xx 次数阈值（5）的 CC 防护，下游以 HandlerError 403 拦截扫描请求。
// When 同一来源 IP 连续触发 5 次 HandlerError 403。
// Then 第 6 次请求被 4xx_count 阈值拦截（不再放行到下游）。
func TestServeHTTP_handlerError403TriggersCC4xxCount(t *testing.T) {
	h := &HumanHandler{HumanConfig: HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "he-count-secret",
		RuleID: "he-count-site", CCEnabled: true, CCRPSLimit: 1000000,
		CCWindowSec: 60, CC4xxCount: 5, CCMinRequests: 20,
	}}
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/login", nil)
		req.RemoteAddr = "203.0.113.200:1234"
		called := false
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			called = true
			return caddyhttp.HandlerError{StatusCode: http.StatusForbidden, Err: errors.New("waf 403")}
		})
		_ = h.ServeHTTP(httptest.NewRecorder(), req, next)
		if !called {
			t.Fatalf("第 %d 次 403 未达阈值 5，应放行下游", i)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	req.RemoteAddr = "203.0.113.200:1234"
	req.Header.Set("Accept", "text/html")
	called := false
	_ = h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if called {
		t.Fatal("累计 5 次 HandlerError 403 后必须触发 4xx_count 挑战，不得放行下游")
	}
}

// Given ttl_minutes(60) 大于 roomGCIdle(10m) 的等待室，2 个会话占满 max_active=2 且有 1 个排队项。
// When lastSeen 超过 roomGCIdle 未刷新、执行房间 GC。
// Then 房间与名额账目保留，新访客不重复准入；会话与队列全部过期后 GC 回收房间。
func TestWaitRoom_gcRetainsRoomWithActiveSessionsAndQueue(t *testing.T) {
	resetWaitRoomsForTest(t)
	frozen := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	saved := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() {
		timeNow = saved
		resetWaitRoomsForTest(t)
	})

	const ruleID = "wr-gc-keep"
	h := waitRoomHandler(ruleID, HumanQueueConfig{MaxActive: 2, Capacity: 5, TTLMinutes: 60})
	if err := h.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	for _, ip := range []string{"203.0.113.1", "203.0.113.2"} {
		if _, called := serveReq(h, http.MethodGet, "/p", ip); !called {
			t.Fatalf("名额内访客 %s 必须直接准入", ip)
		}
	}
	if _, called := serveReq(h, http.MethodGet, "/p", "203.0.113.3"); called {
		t.Fatal("名额已满，第 3 个访客应排队而非直接准入")
	}

	// 11 分钟内无 roomFor 刷新（老访客持 cookie 直通、无排队轮询刷新到房间）：
	// 直接把排队条目的 lastPoll 推进到当前时刻以模拟仍在线的排队者（不刷新 lastSeen）。
	frozen = frozen.Add(roomGCIdle + time.Minute)
	waitRoomsMu.Lock()
	rm := waitRooms[ruleID]
	waitRoomsMu.Unlock()
	if rm == nil {
		t.Fatal("GC 前房间必须存在")
	}
	rm.mu.Lock()
	lastSeenBefore := rm.lastSeen
	for i := range rm.queue {
		rm.queue[i].lastPoll = frozen.Unix()
	}
	rm.mu.Unlock()
	if frozen.Sub(lastSeenBefore) <= roomGCIdle {
		t.Fatalf("测试前置：lastSeen 闲置应超过 roomGCIdle，实际 %v", frozen.Sub(lastSeenBefore))
	}

	gcWaitRooms()

	waitRoomsMu.Lock()
	after := waitRooms[ruleID]
	waitRoomsMu.Unlock()
	if after == nil {
		t.Fatal("仍有未过期准入会话与在线队列项的房间不得被 GC 删除")
	}
	if got := len(roomSessions(t, ruleID)); got != 2 {
		t.Fatalf("GC 后有效会话数=%d, want 2", got)
	}
	after.mu.Lock()
	queueLen := len(after.queue)
	after.mu.Unlock()
	if queueLen != 1 {
		t.Fatalf("GC 后排队项=%d, want 1", queueLen)
	}

	// 名额账目保留：新访客 D 不得被当作空房间准入。
	if _, called := serveReq(h, http.MethodGet, "/p", "203.0.113.4"); called {
		t.Fatal("原会话未过期时，新访客不得因房间被清空而重复准入")
	}
	if got := len(roomSessions(t, ruleID)); got != 2 {
		t.Fatalf("新访客到达后有效会话数应仍为 2，实际 %d", got)
	}

	// 会话 TTL 60m 全部到期（累计推进至 t0+61m），队列条目也早过活跃窗：GC 正常回收空房间。
	frozen = frozen.Add(50 * time.Minute)
	gcWaitRooms()
	waitRoomsMu.Lock()
	_, stillThere := waitRooms[ruleID]
	waitRoomsMu.Unlock()
	if stillThere {
		t.Fatal("会话与队列全部过期且闲置超时后，空房间应被 GC 回收")
	}
}
