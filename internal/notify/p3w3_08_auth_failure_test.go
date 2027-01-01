package notify

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// 正常对照：现有「用户|IP」联合键窗口计数与终态绕过语义保持正确。
func TestP3w3_08AuthFailureJointKeyBehaviorControl(t *testing.T) {
	resetAuthFailureDebounceForTest(t)

	for i := range 4 {
		if !authFailureDebounced("alice", "203.0.113.1", "密码错误") {
			t.Fatalf("第 %d 次未达阈值应去抖", i)
		}
	}
	if authFailureDebounced("alice", "203.0.113.1", "密码错误") {
		t.Fatal("第 5 次达阈值应放行")
	}
	if !authFailureDebounced("alice", "203.0.113.1", "密码错误") {
		t.Fatal("达阈值后窗口内应继续静默")
	}
	if authFailureDebounced("alice", "203.0.113.1", "账户已锁定") {
		t.Fatal("终态锁定原因应绕过窗口去抖")
	}
}

// 目标：订阅浮层说明必须与 username|ip 联合键计数口径一致，不再写「同一账号或 IP」，
// 并写明 10 分钟窗口 5 次阈值与窗口内只发一次。
func TestP3w3_08AuthCatalogDescriptionsMatchDebounceScope(t *testing.T) {
	for _, id := range []string{"auth.login_failed", "auth.mfa_verify_failed"} {
		desc := catalogDescription(id)
		compact := strings.Join(strings.Fields(desc), "")
		if strings.Contains(compact, "同一账号或IP") || strings.Contains(compact, "账号或IP") {
			t.Errorf("%s 说明仍把账号与 IP 写成 OR 关系（与联合键计数相反）：%q", id, desc)
		}
		if !strings.Contains(compact, "同一账号") ||
			(!strings.Contains(compact, "同一来源IP") && !strings.Contains(compact, "同一IP")) {
			t.Errorf("%s 说明未写明「同一账号同一来源 IP」计数维度：%q", id, desc)
		}
		if !strings.Contains(compact, "10分钟") || !strings.Contains(compact, "5次") {
			t.Errorf("%s 说明未写明 10 分钟窗口 5 次阈值：%q", id, desc)
		}
		if !strings.Contains(compact, "一次") {
			t.Errorf("%s 说明未注明窗口内只提醒一次：%q", id, desc)
		}
	}
}

// 目标：去抖表已积压大量未过期键时，新失败写入不得每次都在全局锁内全表扫描清理。
func TestP3w3_08AuthFailureInsertDoesNotFullScanLargeMap(t *testing.T) {
	resetAuthFailureDebounceForTest(t)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	authFailureNow = func() time.Time { return now }

	const seeded = 100000
	authFailureMu.Lock()
	for i := range seeded {
		authFailureSeen[fmt.Sprintf("seed-user-%d|seed-ip-%d", i, i)] = &authFailureState{first: now, count: 1}
	}
	authFailureMu.Unlock()

	start := time.Now()
	const freshInserts = 1000
	for i := range freshInserts {
		if !authFailureDebounced("fresh-user", fmt.Sprintf("198.18.%d.%d", i/256, i%256), "密码错误") {
			t.Fatalf("单次新失败不应放行通知")
		}
	}
	elapsed := time.Since(start)
	t.Logf("1000 inserts over %d unexpired keys took %v", seeded, elapsed)
	if elapsed > 600*time.Millisecond {
		t.Fatalf("1000 次新键写入在 %d 个未过期键上耗时 %v（>600ms），存在每次写入全表扫描的 O(n²) 开销", seeded, elapsed)
	}
}

// 目标：去抖表除时间窗外还应有键数硬上界兜底，窗口内海量不同「用户|IP」键不能无限堆积。
func TestP3w3_08AuthFailureSeenCapacityBounded(t *testing.T) {
	resetAuthFailureDebounceForTest(t)

	const distinctKeys = 20000
	for i := range distinctKeys {
		authFailureDebounced(fmt.Sprintf("user-%d", i), "203.0.113.9", "密码错误")
	}
	authFailureMu.Lock()
	size := len(authFailureSeen)
	authFailureMu.Unlock()
	if size >= distinctKeys {
		t.Fatalf("写入 %d 个窗口内不同用户|IP 键后 map 长度=%d，缺少键数容量上界兜底", distinctKeys, size)
	}
}
