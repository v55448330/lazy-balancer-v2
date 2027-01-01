package notify

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// TestResendDeliveryFailedOnlyKeepsPartialWhenStillFailing 验证部分成功投递在
// 「仅重发失败通道」后失败通道仍未恢复时的状态与后续重发契约。
func TestResendDeliveryFailedOnlyKeepsPartialWhenStillFailing(t *testing.T) {
	// Given 一条 A(101) 已成功、B(102) 返回 500 失败的 partial 投递
	newNotifyTestDB(t)
	var failCode atomic.Int32
	failCode.Store(http.StatusInternalServerError)
	var okHits atomic.Int32
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(failCode.Load()))
	}))
	defer failSrv.Close()

	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (7, 'u7', 'admin', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(101, 7, 'webhook', 'ok', ?, 1), (102, 7, 'webhook', 'fail', ?, 1)`,
		fmt.Sprintf(`{"url":%q}`, okSrv.URL), fmt.Sprintf(`{"url":%q}`, failSrv.URL))
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at)
		VALUES (7, 'cert.failed', 'critical', '证书失败', '正文', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	msg := Message{EventType: "cert.failed", Level: "critical", Title: "证书失败", Body: "正文"}

	deliverOne(context.Background(), id, 7, msg)
	if st, _ := deliveryStatus(t, id); st != "partial" {
		t.Fatalf("precondition: initial status=%s, want partial", st)
	}
	var sentAtBefore sql.NullString
	if err := db.DB.QueryRow(`SELECT sent_at FROM notification_deliveries WHERE id=?`, id).Scan(&sentAtBefore); err != nil {
		t.Fatal(err)
	}
	if !sentAtBefore.Valid || sentAtBefore.String == "" {
		t.Fatalf("precondition: partial delivery should record sent_at, got %+v", sentAtBefore)
	}
	if got := okHits.Load(); got != 1 {
		t.Fatalf("precondition: ok channel hits=%d, want 1", got)
	}

	// When 第一次「仅重发失败通道」且 B 依然失败
	found, reset, err := ResendDelivery(id, true)
	if err != nil || !found || !reset {
		t.Fatalf("first ResendDelivery = (%v,%v,%v), want found/reset true", found, reset, err)
	}
	deliverOne(context.Background(), id, 7, msg)

	// Then A 不再被重发、sent_at 保留、整体仍为 partial（不得退化为 failed）
	if got := okHits.Load(); got != 1 {
		t.Errorf("after first failed_only retry: ok channel A hit %d times total, want still 1 (A must not be resent)", got)
	}
	if st, _ := deliveryStatus(t, id); st != "partial" {
		t.Errorf("after first failed_only retry with B still failing: status=%q, want partial (must not downgrade to failed)", st)
	}
	var sentAtAfter sql.NullString
	if err := db.DB.QueryRow(`SELECT sent_at FROM notification_deliveries WHERE id=?`, id).Scan(&sentAtAfter); err != nil {
		t.Fatal(err)
	}
	if !sentAtAfter.Valid || sentAtAfter.String == "" {
		t.Errorf("after first failed_only retry: sent_at was cleared (%+v), want original delivery time preserved", sentAtAfter)
	}
	var latestA, latestB string
	_ = db.DB.QueryRow(`SELECT status FROM notification_delivery_channels WHERE delivery_id=? AND channel_id=101 ORDER BY id DESC LIMIT 1`, id).Scan(&latestA)
	_ = db.DB.QueryRow(`SELECT status FROM notification_delivery_channels WHERE delivery_id=? AND channel_id=102 ORDER BY id DESC LIMIT 1`, id).Scan(&latestB)
	if latestA != "sent" || latestB != "failed" {
		t.Errorf("latest per-channel results A=%q B=%q, want sent/failed", latestA, latestB)
	}

	// When 用户随后再次点重发（failed_only=true）并派发，B 仍失败
	_, reset2, err := ResendDelivery(id, true)
	if err != nil || !reset2 {
		t.Fatalf("second ResendDelivery = (%v,%v), want reset=true", reset2, err)
	}
	var retryFilter string
	_ = db.DB.QueryRow(`SELECT COALESCE(retry_channel_ids,'') FROM notification_deliveries WHERE id=?`, id).Scan(&retryFilter)
	deliverOne(context.Background(), id, 7, msg)

	// Then 重发目标仍只含失败通道 B，A 依旧零额外请求，状态与送达时间不退化
	if retryFilter != "[102]" {
		t.Errorf("second resend retry_channel_ids=%q, want [102] (only failed channel, not reset to full resend)", retryFilter)
	}
	if got := okHits.Load(); got != 1 {
		t.Errorf("after second resend: ok channel A total hits=%d, want still 1 (no duplicate push to A)", got)
	}
	if st, _ := deliveryStatus(t, id); st != "partial" {
		t.Errorf("after second failed_only retry: status=%q, want partial", st)
	}
	if err := db.DB.QueryRow(`SELECT sent_at FROM notification_deliveries WHERE id=?`, id).Scan(&sentAtAfter); err != nil || !sentAtAfter.Valid || sentAtAfter.String == "" {
		t.Errorf("after second failed_only retry: sent_at lost (%+v, err=%v)", sentAtAfter, err)
	}
}

// TestDeliverOneAllChannelsFailedMarksFailed 边界对照：首次全量投递所有通道都失败时正常判 failed。
func TestDeliverOneAllChannelsFailedMarksFailed(t *testing.T) {
	// Given 两个 webhook 通道均返回 500 的用户与一行新投递
	newNotifyTestDB(t)
	var badHits atomic.Int32
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer badSrv.Close()
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (8, 'u8', 'admin', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(201, 8, 'webhook', 'bad1', ?, 1), (202, 8, 'webhook', 'bad2', ?, 1)`,
		fmt.Sprintf(`{"url":%q}`, badSrv.URL+"/a"), fmt.Sprintf(`{"url":%q}`, badSrv.URL+"/b"))
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, created_at)
		VALUES (8, 'cert.failed', 'critical', '全部失败', '正文', 'pending', 0, datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When 全量投递（无重发过滤）
	deliverOne(context.Background(), id, 8, Message{EventType: "cert.failed", Level: "critical", Title: "全部失败", Body: "正文"})

	// Then 状态为 failed 且 sent_at 为空
	if st, _ := deliveryStatus(t, id); st != "failed" {
		t.Fatalf("all channels failed status=%q, want failed", st)
	}
	var sentAtValid bool
	_ = db.DB.QueryRow(`SELECT sent_at IS NOT NULL FROM notification_deliveries WHERE id=?`, id).Scan(&sentAtValid)
	if sentAtValid {
		t.Fatalf("all-failed delivery must have NULL sent_at")
	}
	if badHits.Load() == 0 {
		t.Fatalf("webhook endpoints must actually be attempted, badHits=0")
	}
}

// newDailyChannelTestDB 在日报三库夹具上补齐订阅与分通道结果表。
func newDailyChannelTestDB(t *testing.T) {
	t.Helper()
	newDailyTestDBs(t)
	mustExec(t, db.DB, `CREATE TABLE notification_subscriptions (
		user_id INTEGER NOT NULL, event_type TEXT NOT NULL, min_level TEXT NOT NULL DEFAULT 'info',
		body_template TEXT NOT NULL DEFAULT '', channel_ids TEXT NOT NULL DEFAULT '',
		channel_templates TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
		PRIMARY KEY (user_id, event_type))`)
	mustExec(t, db.DB, `CREATE TABLE notification_delivery_channels (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		delivery_id INTEGER NOT NULL, user_id INTEGER NOT NULL, channel_id INTEGER NOT NULL,
		channel_name TEXT NOT NULL DEFAULT '', channel_type TEXT NOT NULL, event_type TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'sent', error TEXT DEFAULT '', duration_ms INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL)`)
}

// TestDeliverDailyForAllExplicitEmptySkipsDelivery 日报卡全不选接收通道时不落投递行。
func TestDeliverDailyForAllExplicitEmptySkipsDelivery(t *testing.T) {
	// Given 用户有其它启用通道，但每日摘要规则显式保存了空通道选择 channel_ids='[]'
	newDailyChannelTestDB(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	uid := int64(42)
	mustExec(t, db.DB, `INSERT INTO users (id, username, is_enabled) VALUES (?, 'daily-empty-user', 1)`, uid)
	mustExec(t, db.DB, `INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (4201, ?, 'webhook', 'event-hook', ?, 1)`, uid, fmt.Sprintf(`{"url":%q}`, srv.URL))
	mustExec(t, db.DB, `INSERT INTO notification_daily (user_id, config) VALUES (?, '{"enabled":true,"send_time":"09:00"}')`, uid)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, enabled)
		VALUES (?, ?, '[]', 1)`, uid, EvtDailyReport)

	oldCollector := dailyDataCollector
	dailyDataCollector = func(context.Context, time.Time) (DailyData, error) {
		return DailyData{Date: "2026-12-31", Requests: 10}, nil
	}
	t.Cleanup(func() { dailyDataCollector = oldCollector })

	// When 触发全员日报生成，并让投递守护消费任何被落库的 pending 行
	rendered, err := DeliverDailyForAll(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("DeliverDailyForAll err: %v", err)
	}
	batch, err := pendingDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range batch {
		deliverOne(context.Background(), d.ID, d.UserID, Message{EventType: d.EventType, Level: d.Level, Title: d.Title, Body: d.Body, Node: d.Node})
	}

	// Then 不生成日报投递行（无 dead/失败垃圾行），rendered=0，也不外发
	var rowCount int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=? AND event_type=?`, uid, EvtDailyReport).Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	var deadOrFailed int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=? AND event_type=? AND status IN ('dead','failed')`, uid, EvtDailyReport).Scan(&deadOrFailed)
	if rendered != 0 || rowCount != 0 || deadOrFailed != 0 || hits.Load() != 0 {
		t.Fatalf("explicit empty daily channel selection must skip generation: rendered=%d total_rows=%d dead_or_failed_rows=%d webhook_hits=%d, want all 0",
			rendered, rowCount, deadOrFailed, hits.Load())
	}
}

// TestDeliverDailyForAllSelectedChannelsStillDelivers 对照与选定子集边界：
// 勾选至少一个可用通道时正常生成并只投递勾选通道；选定的通道后续全部停用时不落注定失败的行。
func TestDeliverDailyForAllSelectedChannelsStillDelivers(t *testing.T) {
	// Given 用户有两个启用 webhook 通道 A/B，日报只勾选 A
	newDailyChannelTestDB(t)
	var hitsA, hitsB atomic.Int32
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvA.Close()
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvB.Close()

	uid := int64(43)
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (?, 'daily-sub-user', 'admin', 1)`, uid)
	mustExec(t, db.DB, `INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(4301, ?, 'webhook', 'chA', ?, 1), (4302, ?, 'webhook', 'chB', ?, 1)`,
		uid, fmt.Sprintf(`{"url":%q}`, srvA.URL), uid, fmt.Sprintf(`{"url":%q}`, srvB.URL))
	mustExec(t, db.DB, `INSERT INTO notification_daily (user_id, config) VALUES (?, '{"enabled":true,"send_time":"09:00"}')`, uid)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, channel_ids, enabled)
		VALUES (?, ?, '[4301]', 1)`, uid, EvtDailyReport)

	oldCollector := dailyDataCollector
	dailyDataCollector = func(context.Context, time.Time) (DailyData, error) {
		return DailyData{Date: "2026-12-31", Requests: 10}, nil
	}
	t.Cleanup(func() { dailyDataCollector = oldCollector })

	// When 触发全员日报并派发
	rendered, err := DeliverDailyForAll(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	batch, err := pendingDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range batch {
		deliverOne(context.Background(), d.ID, d.UserID, Message{EventType: d.EventType, Level: d.Level, Title: d.Title, Body: d.Body, Node: d.Node})
	}

	// Then 生成 1 行且投递成功，只发勾选的 A，不发未勾选的 B
	if rendered != 1 || len(batch) != 1 {
		t.Fatalf("selected channel case rendered=%d batch=%d, want 1/1", rendered, len(batch))
	}
	var rowID int64
	var status string
	if err := db.DB.QueryRow(`SELECT id, status FROM notification_deliveries WHERE user_id=? AND event_type=?`, uid, EvtDailyReport).Scan(&rowID, &status); err != nil {
		t.Fatalf("expected one daily delivery row: %v", err)
	}
	if status != "sent" || hitsA.Load() != 1 || hitsB.Load() != 0 {
		t.Fatalf("selected channel delivery status=%s hitsA=%d hitsB=%d, want sent/1/0", status, hitsA.Load(), hitsB.Load())
	}

	// Given 该用户把勾选的 4301 停用（4302 仍启用但未勾选）
	mustExec(t, db.DB, `UPDATE notification_channels SET enabled=0 WHERE id=4301`)

	// When 再次触发全员日报
	renderedDisabled, err := DeliverDailyForAll(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	batchDisabled, err := pendingDeliveries(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range batchDisabled {
		deliverOne(context.Background(), d.ID, d.UserID, Message{EventType: d.EventType, Level: d.Level, Title: d.Title, Body: d.Body, Node: d.Node})
	}

	// Then 不为该用户新增注定 dead 的投递行
	var rowsAfterDisabled int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=? AND event_type=?`, uid, EvtDailyReport).Scan(&rowsAfterDisabled)
	if renderedDisabled != 0 || rowsAfterDisabled != 1 {
		t.Fatalf("all selected channels disabled must not create delivery rows: rendered=%d total_rows_for_user=%d, want rendered=0 and still 1 row total",
			renderedDisabled, rowsAfterDisabled)
	}
}
