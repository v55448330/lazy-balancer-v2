package handlers

// 日报测试发送代管视角：管理员 ?user_id=B 落 B 名下（与规则测试同口径）；
// 非管理员恒本人（?user_id 仅对管理员生效），畸形值 400 且零落库。

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

func TestNotificationDailyTest_adminProxyAndSelfGate(t *testing.T) {
	h := newBackupTestHandlers(t)
	admin := newNotificationTestRouter(h, 1, "admin")
	user := newNotificationTestRouter(h, 7, "user")

	// 管理员代管 user 7：日报测试行落 user 7 名下（is_test=1）
	status, out := doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id=7", "")
	if status != http.StatusOK || out["message_key"] != "notify.dailyReportTestQueued" {
		t.Fatalf("admin 代测 status=%d body=%v", status, out)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=7 AND event_type=? AND is_test=1`, notify.EvtDailyReport).Scan(&n); err != nil || n != 1 {
		t.Fatalf("代测后 user 7 日报测试行 n=%d err=%v, want 1", n, err)
	}
	// 用户动作审计由中间件统一记录（Generic 映射，exactly-once）——测试路由
	// 不装审计中间件，handler 侧零审计写入即契约本身（双条绊线在 services 守卫）。
	var audited int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&audited); err != nil || audited != 0 {
		t.Fatalf("handler 直接写了审计 %d 条（Generic 路由双条风险）", audited)
	}

	// 非管理员带 ?user_id：参数对其不生效，恒测本人（零他人落库）
	status, out = doNotifyRequest(t, user, http.MethodPost, "/notification/daily/test?user_id=8", "")
	if status != http.StatusOK || out["message_key"] != "notify.dailyReportTestQueued" {
		t.Fatalf("非管理员带 user_id 日报测试 status=%d body=%v, want 200", status, out)
	}
	var n8 int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=8`).Scan(&n8); err != nil || n8 != 0 {
		t.Fatalf("非管理员带 user_id 落了 user 8 行 n=%d err=%v, want 0", n8, err)
	}

	// 缺省只测本人
	status, out = doNotifyRequest(t, user, http.MethodPost, "/notification/daily/test", "")
	if status != http.StatusOK || out["message_key"] != "notify.dailyReportTestQueued" {
		t.Fatalf("本人日报测试 status=%d body=%v", status, out)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=7 AND event_type=? AND is_test=1`, notify.EvtDailyReport).Scan(&n); err != nil || n != 3 {
		t.Fatalf("user 7 日报测试行 n=%d err=%v, want 3（代测 1 + 本人 2）", n, err)
	}

	// 畸形 user_id 400（写端点不得静默忽略）且零落库
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id=7x", "")
	if status != http.StatusBadRequest || out["message_key"] != "common.malformedRequest" {
		t.Fatalf("畸形 user_id status=%d body=%v, want 400 common.malformedRequest", status, out)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=1 AND event_type=? AND is_test=1`, notify.EvtDailyReport).Scan(&n); err != nil || n != 0 {
		t.Fatalf("畸形 user_id 落了 user 1 行 n=%d err=%v, want 0", n, err)
	}
}

// 代管目标为停用账号：入队前即拒（与规则测试同口径回 502
// notify.deliveryAccountDisabled），不得落一条注定 dead 的投递行再报「已加入
// 队列」。限流按操作者计：管理员轮换目标用户不得绕过测试频率上限。
func TestNotificationDailyTest_disabledTargetRejectedAndOperatorRateLimit(t *testing.T) {
	h := newBackupTestHandlers(t)
	seed := func(id int64, name string, enabled int) {
		if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (?,?,'x','user',?)
			ON CONFLICT(id) DO UPDATE SET is_enabled=excluded.is_enabled`, id, name, enabled); err != nil {
			t.Fatal(err)
		}
	}
	seed(7, "u7", 1)
	seed(9, "u9", 0)
	services.ResetNotifyActionWindowForTest()
	t.Cleanup(services.ResetNotifyActionWindowForTest)
	admin := newNotificationTestRouter(h, 1, "admin")

	status, out := doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id=9", "")
	if status != http.StatusBadGateway || out["message_key"] != "notify.deliveryAccountDisabled" {
		t.Fatalf("代测停用账号 status=%d body=%v, want 502 notify.deliveryAccountDisabled", status, out)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=9`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("停用账号代测落了投递行 n=%d err=%v, want 0（入队前即拒）", n, err)
	}

	// 轮换目标用户：每个目标都远未达限，操作者自身的额度用尽后必须 429
	// （上面那次停用目标请求已占操作者 1 次额度，限流段单独起一个窗口）
	services.ResetNotifyActionWindowForTest()
	targets := []string{"7", "1"}
	for i := range notifyTestRateLimit {
		status, _ = doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id="+targets[i%2], "")
		if status == http.StatusTooManyRequests {
			t.Fatalf("窗口内第 %d 次就被限流（操作者额度应未用尽）", i+1)
		}
	}
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id=7", "")
	if status != http.StatusTooManyRequests || out["message_key"] != "notify.testRateLimited" {
		t.Fatalf("轮换目标后的第 %d 次 status=%d body=%v, want 429 notify.testRateLimited（限流按操作者计）", notifyTestRateLimit+1, status, out)
	}
}
