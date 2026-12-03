package notify

// 投递读失败语义回归门：
//   - 订阅读失败 fail-closed：显式 '[]'（不投递）与仅选定部分通道的
//     用户在订阅表读失败时零发送——旧实现吞掉读错误 → 零值=「全部启用通道」
//     fail-open，把不订阅/部分订阅的用户放大成全通道投递；
//   - dispatch 路径读失败 fail-closed：不落 pending 行、不触发 MCP 推送 hook、
//     打 WARN（与 subscribersFor 失败同口径）；
//   - 通道/订阅读失败推进状态：pending 行 attempts+1、错误留痕、
//     sent_at 不写；连续读失败达上限转 dead（可手工重发）——旧实现行永驻
//     pending、批扫描每 tick 重扫同批头部且无法重发。
// 失败注入（R-14）：全部用真实机制（DROP TABLE / 重建缺列表），不改标志位。

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// waitFor 轮询等待异步副作用（hook goroutine）至终态。
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待超时: %s", what)
}

// countingWebhook 命中计数假 webhook（原子计数：sendToChannels 并发发送）。
// 返回服务与计数器（计数器由服务端闭包递增，调用方直接读它）。
func countingWebhook(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

// ---- deliverOne 订阅读失败 fail-closed -----------------------

func TestDeliverOne_subscriptionReadFailureFailsClosed(t *testing.T) {
	newNotifyTestDB(t)
	// 各通道 target 加路径后缀：schema 有 UNIQUE(user_id, type, target)。
	srv, hits := countingWebhook(t)
	target := func(path string) string { return `{"url":"` + srv.URL + path + `"}` }
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(401, 7, 'webhook', 'a', ?, 1), (402, 7, 'webhook', 'b', ?, 1),
		(403, 8, 'webhook', 'c', ?, 1), (404, 8, 'webhook', 'd', ?, 1)`,
		target("/401"), target("/402"), target("/403"), target("/404")); err != nil {
		t.Fatal(err)
	}
	// user 7：显式 '[]'（不投递）；user 8：仅选定 403（部分选定）。
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level, channel_ids) VALUES
		(7, 'cert.failed', 'info', '[]'), (8, 'cert.failed', 'info', '[403]')`); err != nil {
		t.Fatal(err)
	}
	res7, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at) VALUES (7, 'cert.failed', 'critical', 't7', 'b', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id7, _ := res7.LastInsertId()
	res8, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at) VALUES (8, 'cert.failed', 'critical', 't8', 'b', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id8, _ := res8.LastInsertId()

	// 真实读失败：订阅表整表删除（SQLite 无 SELECT 触发器，无法只让单用户
	// 读失败；DROP 正中 deliverOne 的订阅读取路径——目标即此路径）。
	if _, err := db.DB.Exec(`DROP TABLE notification_subscriptions`); err != nil {
		t.Fatal(err)
	}

	// Given 显式空选与部分选定用户，订阅表读失败；When 派发；Then 零发送。
	deliverOne(context.Background(), id7, 7, Message{EventType: "cert.failed", Level: "critical", Title: "t7", Body: "b"})
	deliverOne(context.Background(), id8, 8, Message{EventType: "cert.failed", Level: "critical", Title: "t8", Body: "b"})
	if got := hits.Load(); got != 0 {
		t.Fatalf("订阅表读失败仍发送了 %d 次（fail-open），want 0", got)
	}
	for _, tc := range []struct {
		id  int64
		uid int64
	}{{id7, 7}, {id8, 8}} {
		var status, errMsg string
		var attempts int
		var sentAt sql.NullString
		if err := db.DB.QueryRow(`SELECT status, COALESCE(error,''), attempts, sent_at FROM notification_deliveries WHERE id=?`, tc.id).Scan(&status, &errMsg, &attempts, &sentAt); err != nil {
			t.Fatal(err)
		}
		if status != "pending" {
			t.Fatalf("user %d 读失败后 status=%s, want pending（状态必须推进，不得永驻）", tc.uid, status)
		}
		if attempts != 1 {
			t.Fatalf("user %d attempts=%d, want 1", tc.uid, attempts)
		}
		if !strings.Contains(errMsg, "订阅查询失败") {
			t.Fatalf("user %d error=%q, want 含「订阅查询失败」", tc.uid, errMsg)
		}
		if sentAt.Valid {
			t.Fatalf("user %d 读失败行不得写 sent_at（失败语义）", tc.uid)
		}
	}
}

// ---- dispatch 订阅选择读失败 fail-closed ---------------------

func TestDispatch_selectionReadFailureSkipsPendingAndHook(t *testing.T) {
	database := newNotifyTestDB(t)
	var hookHits atomic.Int32
	RegisterPushHook(func(int64, Message) { hookHits.Add(1) })
	t.Cleanup(func() { RegisterPushHook(nil) })
	if _, err := database.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES (601, 7, 'webhook', 'a', '{"url":"http://127.0.0.1:1/nope"}', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level) VALUES (7, 'cert.failed', 'info')`); err != nil {
		t.Fatal(err)
	}
	evt := func(title string) Event {
		return Event{Type: EvtCertFailed, Level: LevelCritical, Title: title, Body: "b", Time: time.Now().UTC()}
	}

	// 对照（表完好）：dispatch 正常落 pending 并触发推送 hook（harness 有效性）。
	dispatch(evt("t1"))
	waitFor(t, "对照轮 hook 触发", func() bool { return hookHits.Load() >= 1 })
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE event_type='cert.failed'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("对照 dispatch 应落 1 行 pending, got %d", n)
	}

	// 只破坏 selections 读路径：重建缺 channel_ids/channel_templates 列的订阅表
	// （subscribersFor 只读 user_id/min_level/enabled 仍成功——失败被精确隔离在
	// subscriptionChannelSelectionsFor 的查询上，真实机制而非标志位）。
	if _, err := database.Exec(`DROP TABLE notification_subscriptions`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`CREATE TABLE notification_subscriptions (user_id INTEGER NOT NULL, event_type TEXT NOT NULL, min_level TEXT NOT NULL DEFAULT 'info', enabled INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (user_id, event_type))`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level) VALUES (7, 'cert.failed', 'info')`); err != nil {
		t.Fatal(err)
	}

	// 捕获 WARN（bus.go dispatch 直接 log.Printf）。
	var mu sync.Mutex
	var buf bytes.Buffer
	log.SetOutput(&lockedBuffer{mu: &mu, buf: &buf})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	dispatch(evt("t2"))

	// Then：不落 pending 行、不触发 hook、打 WARN。
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hookHits.Load() > 1 {
			t.Fatalf("订阅读失败仍触发了 MCP 推送 hook（hits=%d）", hookHits.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if hookHits.Load() != 1 {
		t.Fatalf("hook 命中 %d 次, want 1（仅对照轮）", hookHits.Load())
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE event_type='cert.failed' AND title='t2'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("订阅读失败仍落了 %d 行 pending（fail-open）, want 0", n)
	}
	mu.Lock()
	logged := buf.String()
	mu.Unlock()
	if !strings.Contains(logged, "查询订阅通道选择失败") {
		t.Fatalf("未打 WARN 日志: %q", logged)
	}
}

// ---- 通道读失败推进状态 --------------------------------------

func TestDeliverOne_channelReadFailureAdvancesState(t *testing.T) {
	newNotifyTestDB(t)
	srv, hits := countingWebhook(t)
	target := func(path string) string { return `{"url":"` + srv.URL + path + `"}` }
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(701, 7, 'webhook', 'a', ?, 1), (702, 8, 'webhook', 'b', ?, 1)`,
		target("/701"), target("/702")); err != nil {
		t.Fatal(err)
	}
	res8, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at) VALUES (8, 'cert.failed', 'critical', 'c8', 'b', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id8, _ := res8.LastInsertId()
	res7, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at) VALUES (7, 'cert.failed', 'critical', 'c7', 'b', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id7, _ := res7.LastInsertId()

	// 对照（通道表完好）：user 8 照常发送收口 sent。
	deliverOne(context.Background(), id8, 8, Message{EventType: "cert.failed", Level: "critical", Title: "c8", Body: "b"})
	if got := hits.Load(); got != 1 {
		t.Fatalf("对照行应照常发送 1 次, got %d", got)
	}
	if status, _ := deliveryStatus(t, id8); status != "sent" {
		t.Fatalf("对照行 status=%s, want sent", status)
	}

	// 真实读失败：通道表整表删除（SQLite 无 SELECT 触发器，无法按用户隔离；
	// 对照观测已在删除前完成）。
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatal(err)
	}
	deliverOne(context.Background(), id7, 7, Message{EventType: "cert.failed", Level: "critical", Title: "c7", Body: "b"})
	if got := hits.Load(); got != 1 {
		t.Fatalf("读失败后仍发送了 %d 次, want 1（仅对照轮）", got)
	}
	var status, errMsg string
	var attempts int
	var sentAt sql.NullString
	if err := db.DB.QueryRow(`SELECT status, COALESCE(error,''), attempts, sent_at FROM notification_deliveries WHERE id=?`, id7).Scan(&status, &errMsg, &attempts, &sentAt); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("读失败后 status=%s, want pending（下一 tick 自然重试）", status)
	}
	if attempts != 1 {
		t.Fatalf("attempts=%d, want 1（读失败必须推进尝试计数）", attempts)
	}
	if !strings.Contains(errMsg, "通道查询失败") {
		t.Fatalf("error=%q, want 含「通道查询失败」", errMsg)
	}
	if sentAt.Valid {
		t.Fatal("读失败行不得写 sent_at（失败语义，与 markDelivery failed/dead 口径一致）")
	}
}

// ---- 连续读失败达上限转 dead，可手工重发 ---------------------

func TestDeliverOne_channelReadFailureCapTurnsDeadThenResend(t *testing.T) {
	newNotifyTestDB(t)
	// 30 轮读失败各打一条 WARN（runtime 日志回退），丢弃输出保持测试输出可读。
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatal(err)
	}
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at) VALUES (7, 'cert.failed', 'critical', 'cap', 'b', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// 30 = deliveryReadFailureCap（10s tick × 30 ≈ 5 分钟转 dead 的钉值；字面量
	// 使本文件在实现前可编译，改小时本测更早转 dead 通过、改大则此测红——
	// 契约「连续 30 次读失败必须已转 dead」被正向钉住）。
	const capAttempts = 30
	for range capAttempts {
		deliverOne(context.Background(), id, 7, Message{EventType: "cert.failed", Level: "critical", Title: "cap", Body: "b"})
	}
	var status, errMsg string
	var attempts int
	if err := db.DB.QueryRow(`SELECT status, COALESCE(error,''), attempts FROM notification_deliveries WHERE id=?`, id).Scan(&status, &errMsg, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "dead" {
		t.Fatalf("连续 %d 次读失败 status=%s, want dead（持续读失败转 dead 留痕）", capAttempts, status)
	}
	if attempts != capAttempts {
		t.Fatalf("attempts=%d, want %d", attempts, capAttempts)
	}
	if !strings.Contains(errMsg, "连续失败") {
		t.Fatalf("error=%q, want 含「连续失败」", errMsg)
	}

	// dead 行可手工重发（旧缺陷：读失败行永驻 pending，ResendDelivery 409）。
	found, reset, err := ResendDelivery(id, false)
	if err != nil || !found || !reset {
		t.Fatalf("ResendDelivery=(%v,%v,%v), want (true,true,nil)", found, reset, err)
	}
	if status, _ := deliveryStatus(t, id); status != "pending" {
		t.Fatalf("重发后 status=%s, want pending", status)
	}
}
