package handlers

// 删除用户的通知面连带清理：通道 / 订阅 / 日报配置随删除事务移除，投递流水
// 保留（安全事件留痕，不是可再触达的凭据面）。日报配置残留会让此后每个日报槽
// 继续为已删账号渲染投递（投递侧按 notification_daily 选人且不 JOIN users）。

import (
	"context"
	"net/http"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

func TestDeleteUser_cleansNotificationChannelsAndSubscriptions(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedUserAuditTest(t, 1, "admin", "admin", true)
	seedUserAuditTest(t, 2, "target", "user", true)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id,type,name,target) VALUES (2,'webhook','ops','{"url":"https://example.test/hook"}');
		INSERT INTO notification_subscriptions (user_id,event_type,min_level) VALUES (2,'cert.failed','critical');
		INSERT INTO notification_deliveries (user_id,event_type,title,created_at) VALUES (2,'cert.failed','历史投递','2026-11-20 10:00:00');
		INSERT INTO notification_daily (user_id, config) VALUES (2, '{"enabled":true,"send_time":"10:30","items":["requests"]}')`); err != nil {
		t.Fatalf("seed notification rows: %v", err)
	}

	response := serveUserMutation(h, http.MethodDelete, "/users/2", "", 1, h.DeleteUser)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	// 日报配置必须随用户一并移除：残留行会让此后每个日报槽继续为已删账号渲染
	// 投递（通道已随删清理 → 落一条用户列空白的 dead「无启用的通知通道」行，
	// 污染投递记录与成功率）。
	var channels, subscriptions, deliveries, daily int
	if err := db.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM notification_channels WHERE user_id=2),
		(SELECT COUNT(*) FROM notification_subscriptions WHERE user_id=2),
		(SELECT COUNT(*) FROM notification_deliveries WHERE user_id=2),
		(SELECT COUNT(*) FROM notification_daily WHERE user_id=2)`).Scan(&channels, &subscriptions, &deliveries, &daily); err != nil {
		t.Fatal(err)
	}
	if channels != 0 || subscriptions != 0 || daily != 0 {
		t.Fatalf("after delete channels=%d subscriptions=%d daily=%d, want 0/0/0（已删账号不得继续收通知）", channels, subscriptions, daily)
	}
	if deliveries != 1 {
		t.Fatalf("deliveries=%d, want 1（安全事件留痕保留，非可再触达凭据面）", deliveries)
	}
	// 端到端：已删账号的日报槽消失，下一轮全员日报不再为其产生投递行。
	slots, err := notify.AllDailySendTimes()
	if err != nil {
		t.Fatalf("daily send times: %v", err)
	}
	for _, slot := range slots {
		if slot == "10:30" {
			t.Fatalf("已删账号的日报槽 10:30 仍在排程集合内")
		}
	}
	if _, err := notify.DeliverDailyForAll(context.Background(), time.Now()); err != nil {
		t.Fatalf("deliver daily: %v", err)
	}
	var ghost int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=2 AND event_type=? AND is_test=0`, notify.EvtDailyReport).Scan(&ghost); err != nil {
		t.Fatal(err)
	}
	if ghost != 0 {
		t.Fatalf("已删账号仍产生日报投递行 %d 条", ghost)
	}
}
