package notify

// 停用订阅对已排队投递的发送前拦截钉测。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func p3w321SeedSubDelivery(t *testing.T, enabled int, channelIDs, retryIDs string, hits *atomic.Int32) int64 {
	t.Helper()
	newNotifyTestDB(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	targetJSON, _ := json.Marshal(map[string]string{"url": srv.URL})
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (9, 'sub-user', 'admin', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES (77, 9, 'webhook', 'hook', ?, 1)`, string(targetJSON))
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, channel_ids, enabled) VALUES (9, 'cert.failed', '', ?, ?)`, channelIDs, enabled)
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, retry_channel_ids, created_at)
		VALUES (9, 'cert.failed', 'critical', '证书失败', '正文', 'pending', 0, ?, datetime('now'))`, retryIDs)
	if err != nil {
		t.Fatalf("seed pending delivery: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// 目标：enabled=0 的订阅在投递执行时刻拦下关闭前排队的 pending 行，标 dead、清重发过滤、不写外发请求。
func TestDisabledSubscriptionStopsQueuedDelivery(t *testing.T) {
	for _, tc := range []struct {
		name       string
		channelIDs string
		retryIDs   string
	}{
		{name: "选定通道非空", channelIDs: "[77]", retryIDs: ""},
		{name: "默认全通道", channelIDs: "", retryIDs: "[77]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			id := p3w321SeedSubDelivery(t, 0, tc.channelIDs, tc.retryIDs, &hits)
			deliverOne(context.Background(), id, 9, Message{
				EventType: "cert.failed", Level: "critical", Title: "证书失败", Body: "正文",
			})

			var status, errMsg, errKey, retryFilter string
			if err := db.DB.QueryRow(`SELECT status, COALESCE(error,''), COALESCE(error_key,''), COALESCE(retry_channel_ids,'') FROM notification_deliveries WHERE id=?`, id).
				Scan(&status, &errMsg, &errKey, &retryFilter); err != nil {
				t.Fatalf("读取投递结果失败: %v", err)
			}
			if status != "dead" || hits.Load() != 0 || retryFilter != "" ||
				!strings.Contains(errMsg, "停用") || errMsg == "无启用的通知通道" || errKey == "" || errKey == reasonKeyRuleNoChannels {
				t.Fatalf("停用订阅的排队投递未被正确终止: status=%s 外发请求数=%d error=%q error_key=%q retry_filter=%q；want status=dead、外发 0、重发过滤清空、独立「订阅已停用」原因键",
					status, hits.Load(), errMsg, errKey, retryFilter)
			}
		})
	}
}

// 对照：enabled=1 且通道启用的订阅照常外发并落 sent。
func TestEnabledSubscriptionDeliversQueuedMessage(t *testing.T) {
	var hits atomic.Int32
	id := p3w321SeedSubDelivery(t, 1, "[77]", "", &hits)
	deliverOne(context.Background(), id, 9, Message{
		EventType: "cert.failed", Level: "critical", Title: "证书失败", Body: "正文",
	})
	status, errMsg := deliveryStatus(t, id)
	if status != "sent" || hits.Load() != 1 {
		t.Fatalf("启用订阅正常投递异常: status=%s hits=%d err=%q, want status=sent 且外发 1 次", status, hits.Load(), errMsg)
	}
}
