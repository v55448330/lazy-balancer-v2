package lbhuman

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestBuildHostScopeSet_Matcher 验证预编译主机作用域集合的精确、通配与空集合语义。
func TestBuildHostScopeSet_Matcher(t *testing.T) {
	var nilSet *hostScopeSet
	if !nilSet.allows("anything.example.com:443") {
		t.Fatal("nil hostScopeSet must allow all hosts")
	}
	set := buildHostScopeSet([]string{"Shop-A.com", "*.cdn.example.com"})
	if set == nil {
		t.Fatal("non-empty hosts must build non-nil set")
	}
	for _, h := range []string{"shop-a.com", "shop-a.com:8443", "SHOP-A.COM.", "img.cdn.example.com", "a.b.cdn.example.com:443"} {
		if !set.allows(h) {
			t.Fatalf("expected host %q allowed", h)
		}
	}
	for _, h := range []string{"cdn.example.com", "evilshop-a.com", "shop-a.com.evil.com", ""} {
		if set.allows(h) {
			t.Fatalf("expected host %q rejected", h)
		}
	}
	if buildHostScopeSet(nil) != nil || buildHostScopeSet([]string{"  "}) != nil {
		t.Fatal("empty/whitespace hosts must yield nil scope set (all allowed)")
	}
}

// TestWaitRoom_HostSessionIsolation 验证同一条 CC 策略行（同 ruleID）跨站共用等待室时：
// 会话表与排队索引按 Host 隔离，A 站的准入名额与会话不会被 B 站同 IP 同 UA 请求冒用。
func TestWaitRoom_HostSessionIsolation(t *testing.T) {
	waitRoomsMu.Lock()
	oldRooms := waitRooms
	waitRooms = map[string]*siteRoom{}
	waitRoomsMu.Unlock()
	t.Cleanup(func() {
		waitRoomsMu.Lock()
		waitRooms = oldRooms
		waitRoomsMu.Unlock()
	})

	h := &HumanHandler{
		HumanConfig: HumanConfig{
			RuleID: "shared-cc-policy-1",
			Secret: "test-secret",
			QueueConfig: HumanQueueConfig{
				MaxActive:  1,
				Capacity:   4,
				TTLMinutes: 5,
			},
		},
	}
	// 1. A 站首个访客直接准入（占满 max_active=1）
	reqA := httptest.NewRequest(http.MethodGet, "https://a.example.com/app", nil)
	reqA.Header.Set("User-Agent", "Mozilla/5.0 test")
	outA := h.roomDecide(roomFor(h.RuleID, h.QueueConfig), reqA, "10.0.0.1")
	if outA.decision != roomAdmitted {
		t.Fatalf("first A request should be admitted, got %d", outA.decision)
	}

	// 2. B 站同一客户端（同 IP 同 UA）请求：A 的会话不得让 B 免排队直通——B 因 maxActive 满员而入队
	reqB := httptest.NewRequest(http.MethodGet, "https://b.example.com/app", nil)
	reqB.Header.Set("User-Agent", "Mozilla/5.0 test")
	outB := h.roomDecide(roomFor(h.RuleID, h.QueueConfig), reqB, "10.0.0.1")
	if outB.decision == roomAdmitted {
		t.Fatal("B host request reused A host session and bypassed queue; want isolated per host")
	}

	// 3. A 站同一客户端重复访问仍命中 A 自己的会话（不受 B 入队影响）
	outA2 := h.roomDecide(roomFor(h.RuleID, h.QueueConfig), reqA, "10.0.0.1")
	if outA2.decision != roomAdmitted {
		t.Fatalf("A repeat request should keep its own session, got %d", outA2.decision)
	}
}
