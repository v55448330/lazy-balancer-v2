package notify

// failed_only 重发的通道过滤（retry_channel_ids）读失败必须 fail-closed。
//
// 旧行为：deliveryRetryChannelIDs 以 `_ =` 吞掉读错误 → 零值 = 「无过滤」→
// 「仅重发失败通道」被放大成「全部订阅通道重发」，已成功的通道重复收到同一条
// 消息。与通道 / 订阅读失败同处置：推进状态（attempts+1、错误留痕）并返回，
// 不发送。
//
// 失败注入（R-14）：真实机制——投递行按 pending 取出之后，过滤列被带外移除
// （其余表完好），单条查询失败而批扫描不受影响。

import (
	"context"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestDeliverOne_retryFilterReadFailureFailsClosed(t *testing.T) {
	newNotifyTestDB(t)
	srv, hits := countingWebhook(t)
	target := func(path string) string { return `{"url":"` + srv.URL + path + `"}` }
	// Given 用户 7 两个 webhook 通道；pending 行带过滤 [402]（仅重发 402）。
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(401, 7, 'webhook', 'a', ?, 1), (402, 7, 'webhook', 'b', ?, 1)`, target("/401"), target("/402")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_deliveries (id, user_id, event_type, level, title, body, status, retry_channel_ids, created_at)
		VALUES (9001, 7, 'cert.failed', 'critical', 't', 'b', 'pending', '[402]', '2026-12-03 13:00:00')`); err != nil {
		t.Fatal(err)
	}

	// When 过滤列不可读。
	if _, err := db.DB.Exec(`ALTER TABLE notification_deliveries DROP COLUMN retry_channel_ids`); err != nil {
		t.Fatalf("注入失败（过滤列无法移除，测试机制需随 schema 调整）: %v", err)
	}
	deliverOne(context.Background(), 9001, 7, Message{EventType: "cert.failed", Level: "critical", Title: "t", Body: "b"})

	// Then 零发送；行推进到 attempts=1、错误留痕、仍 pending；无通道结果行。
	if got := hits.Load(); got != 0 {
		t.Fatalf("过滤读失败仍发送了 %d 次（fail-open：仅失败通道的重发被放大成全通道）, want 0", got)
	}
	var status string
	var attempts int
	var errText string
	if err := db.DB.QueryRow(`SELECT status, attempts, COALESCE(error,'') FROM notification_deliveries WHERE id=9001`).Scan(&status, &attempts, &errText); err != nil {
		t.Fatal(err)
	}
	if status != "pending" || attempts != 1 {
		t.Fatalf("status=%s attempts=%d, want pending/1（读失败推进状态）", status, attempts)
	}
	if !strings.Contains(errText, "重发通道过滤查询失败") {
		t.Fatalf("error=%q, want 含「重发通道过滤查询失败」", errText)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_delivery_channels WHERE delivery_id=9001`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("通道结果行=%d, want 0（未发送不得落结果）", n)
	}
}

// 对照：过滤列可读时「仅失败通道」语义不变——只发 402，不发 401。
func TestDeliverOne_retryFilterReadableSendsOnlyFailedChannels(t *testing.T) {
	newNotifyTestDB(t)
	srv, hits := countingWebhook(t)
	target := func(path string) string { return `{"url":"` + srv.URL + path + `"}` }
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(401, 7, 'webhook', 'a', ?, 1), (402, 7, 'webhook', 'b', ?, 1)`, target("/401"), target("/402")); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_deliveries (id, user_id, event_type, level, title, body, status, retry_channel_ids, created_at)
		VALUES (9002, 7, 'cert.failed', 'critical', 't', 'b', 'pending', '[402]', '2026-12-03 13:00:00')`); err != nil {
		t.Fatal(err)
	}
	deliverOne(context.Background(), 9002, 7, Message{EventType: "cert.failed", Level: "critical", Title: "t", Body: "b"})
	if got := hits.Load(); got != 1 {
		t.Fatalf("仅失败通道重发应命中 1 次，got %d", got)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_delivery_channels WHERE delivery_id=9002 AND channel_id=401`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("已成功通道 401 被重发（结果行=%d）, want 0", n)
	}
}
