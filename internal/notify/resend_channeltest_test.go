package notify

// 通道测试行禁止重发广播：channel.test 行是通道「测试」的手动即时外发留痕
// （RecordChannelTestDelivery 落行），把失败测试行重置回 pending 会让投递循环
// 把同一条测试再广播到全部订阅通道——测试不是可补投的消息。底层 ResendDelivery
// 与 REST 重发端点同门拒绝（端点 409，底层拒绝重置）。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestResendDelivery_rejectsChannelTestRows(t *testing.T) {
	newNotifyTestDB(t)
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, created_at)
		VALUES (7, 'channel.test', 'info', '【测试】通道「w」', '正文', 'failed', 1, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When 对失败态通道测试行请求重发
	found, reset, err := ResendDelivery(id, false)
	// Then 拒绝重置（拒绝不是错误：found=true、reset=false、err=nil）
	if err != nil {
		t.Fatalf("ResendDelivery err=%v, want nil（拒绝不是错误）", err)
	}
	if !found || reset {
		t.Fatalf("found=%v reset=%v, want true/false（通道测试行不可重发）", found, reset)
	}
	var status string
	if err := db.DB.QueryRow(`SELECT status FROM notification_deliveries WHERE id=?`, id).Scan(&status); err != nil || status != "failed" {
		t.Fatalf("重发后 status=%q err=%v, want failed 原状（不进投递队列、不广播）", status, err)
	}

	// 回归形状：普通事件失败行重发不受影响
	res2, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, created_at)
		VALUES (7, 'cert.failed', 'critical', '证书签发失败', '正文', 'failed', 2, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := res2.LastInsertId()
	found, reset, err = ResendDelivery(id2, false)
	if err != nil || !found || !reset {
		t.Fatalf("普通行重发 found=%v reset=%v err=%v, want true/true/nil", found, reset, err)
	}
	if st, _ := deliveryStatus(t, id2); st != "pending" {
		t.Fatalf("普通行重发后 status=%q, want pending", st)
	}
}
