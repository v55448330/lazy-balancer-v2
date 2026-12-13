package handlers

// 通道测试行（event_type=channel.test）禁止重发：REST 重发端点回 409
// notify.channelTestNotResendable、行保持原状不广播；普通事件失败行重发不受影响。

import (
	"fmt"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestResendNotificationDelivery_channelTestRowsRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	// 失败态通道测试行（RecordChannelTestDelivery 形态：is_test=1、带通道结果行）
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, is_test, created_at)
		VALUES (7, 'channel.test', 'info', '【测试】通道「w」', '通道连通性测试消息', 'failed', 1, 1, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	testID, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO notification_delivery_channels
		(delivery_id, user_id, channel_id, channel_name, channel_type, event_type, status, created_at)
		VALUES (?, 7, 3, 'w', 'webhook', 'channel.test', 'failed', datetime('now'))`, testID); err != nil {
		t.Fatal(err)
	}
	// 普通事件失败行（回归形状）
	ownFailed := notifySeedDelivery(t, 7, "failed", "正常投递正文")

	r := newNotificationTestRouter(h, 7, "user")

	status, out := doNotifyRequest(t, r, http.MethodPost, fmt.Sprintf("/notification/deliveries/%d/resend", testID), "")
	if status != http.StatusConflict || out["message_key"] != "notify.channelTestNotResendable" {
		t.Fatalf("通道测试行重发 status=%d body=%v, want 409 notify.channelTestNotResendable", status, out)
	}
	var st string
	if err := db.DB.QueryRow(`SELECT status FROM notification_deliveries WHERE id=?`, testID).Scan(&st); err != nil || st != "failed" {
		t.Fatalf("通道测试行 status=%q err=%v, want failed 原状（不进队列、不广播）", st, err)
	}

	// 普通事件失败行重发不受影响
	status, out = doNotifyRequest(t, r, http.MethodPost, fmt.Sprintf("/notification/deliveries/%d/resend", ownFailed), "")
	if status != http.StatusOK || out["message_key"] != "notify.resendAccepted" {
		t.Fatalf("普通行重发 status=%d body=%v, want 200 notify.resendAccepted", status, out)
	}
	if err := db.DB.QueryRow(`SELECT status FROM notification_deliveries WHERE id=?`, ownFailed).Scan(&st); err != nil || st != "pending" {
		t.Fatalf("普通行重发后 status=%q err=%v, want pending", st, err)
	}
}
