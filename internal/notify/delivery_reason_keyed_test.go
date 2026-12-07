package notify

// 投递行原因键化：发送前终止原因是一组封闭集合，落库时写「稳定键 + 槽位参数」
// （error_key / error_params）与中文母本（error）。前端按键用界面语言渲染（英文界面
// 不再出现后端中文）；母本逐字不变（日志、检索与无键历史行回落的口径）。发送器产出
// 的分通道错误仍是原文（无键）。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
)

// keyedReasonRow 投递行原因三列（键/参数为 SQL NULL 时 hasKey=false、params=nil）。
type keyedReasonRow struct {
	status string
	text   string
	key    string
	params []string
	hasKey bool
}

func readKeyedReason(t *testing.T, id int64) keyedReasonRow {
	t.Helper()
	var row keyedReasonRow
	var key, params sql.NullString
	if err := db.DB.QueryRow(`SELECT status, COALESCE(error,''), error_key, error_params FROM notification_deliveries WHERE id=?`, id).
		Scan(&row.status, &row.text, &key, &params); err != nil {
		t.Fatalf("read delivery %d: %v", id, err)
	}
	row.hasKey, row.key = key.Valid, key.String
	if params.Valid && params.String != "" {
		if err := json.Unmarshal([]byte(params.String), &row.params); err != nil {
			t.Fatalf("delivery %d error_params 不是 JSON 字符串数组: %q (%v)", id, params.String, err)
		}
	}
	return row
}

// wantKeyedReason 断言投递行的状态、母本、键与槽位参数；params 省略=无参数（SQL NULL）。
func wantKeyedReason(t *testing.T, id int64, status, key, text string, params ...string) {
	t.Helper()
	got := readKeyedReason(t, id)
	if got.status != status || got.text != text || !got.hasKey || got.key != key {
		t.Fatalf("delivery %d status=%s error=%q key=%q, want %s/%q/%q", id, got.status, got.text, got.key, status, text, key)
	}
	if len(params) == 0 {
		if got.params != nil {
			t.Fatalf("delivery %d error_params=%v, want NULL（无参数）", id, got.params)
		}
		return
	}
	if len(got.params) != len(params) {
		t.Fatalf("delivery %d error_params=%v, want %v", id, got.params, params)
	}
	for i := range params {
		if got.params[i] != params[i] {
			t.Fatalf("delivery %d error_params=%v, want %v", id, got.params, params)
		}
	}
}

// insertPendingDelivery 落一条 pending 投递行（可带 failed_only 重发过滤）。
func insertPendingDelivery(t *testing.T, userID int64, retryFilter string) int64 {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, retry_channel_ids, created_at)
		VALUES (?, ?, 'warn', '用户状态变更', '正文', 'pending', 0, ?, datetime('now'))`, userID, EvtUserStatusChanged, retryFilter)
	if err != nil {
		t.Fatalf("insert pending delivery: %v", err)
	}
	id, _ := res.LastInsertId()
	return id
}

func TestDeliveryReasonKeys_registeredWithUnchangedWording(t *testing.T) {
	// 封闭集合逐键登记；母本与键化前的文案逐字相同（用户看到的文字不变，只是多了键）。
	cases := []struct{ key, zh string }{
		{"notify.deliveryAccountDisabled", "账号已停用，暂停投递"},
		{"notify.deliveryRuleNoChannels", "规则未选择接收通道（不投递）"},
		{"notify.deliveryRetryChannelsUnavailable", "重发通道均不可用（已删除或停用）"},
		{"notify.deliveryNoEnabledChannels", "无启用的通知通道"},
		{"notify.deliveryExpired", "超过 7 天未投递（已过期）"},
		{"notify.deliveryRetryFilterLookupFailed", "重发通道过滤查询失败: %s"},
		{"notify.deliveryRetryFilterLookupExhausted", "重发通道过滤查询失败: %s（连续失败 %s 次）"},
		{"notify.deliveryChannelLookupFailed", "通道查询失败: %s"},
		{"notify.deliveryChannelLookupExhausted", "通道查询失败: %s（连续失败 %s 次）"},
		{"notify.deliverySubscriptionLookupFailed", "订阅查询失败: %s"},
		{"notify.deliverySubscriptionLookupExhausted", "订阅查询失败: %s（连续失败 %s 次）"},
	}
	for _, tc := range cases {
		if got := i18n.T(tc.key); got != tc.zh {
			t.Errorf("词条 %s 母本=%q, want %q（未登记或措辞漂移）", tc.key, got, tc.zh)
		}
	}
	// 账号停用原因单源：错误值（规则测试回执）与投递行落库的是同一条词条。
	if ErrAccountDisabled.Error() != "账号已停用，暂停投递" || ErrAccountDisabled.Error() != i18n.T("notify.deliveryAccountDisabled") {
		t.Fatalf("ErrAccountDisabled=%q, want 与词条 notify.deliveryAccountDisabled 同文", ErrAccountDisabled.Error())
	}
}

func TestDeliverOne_terminatedReasonIsKeyed(t *testing.T) {
	newNotifyTestDB(t)
	seedAccountStatusFixture(t) // user 1 启用+通道；user 2 停用+通道
	// user 4：启用账号，通道全部停用。
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (4,'carol','user',1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(4, 'webhook', 'carol-hook', '{"url":"http://127.0.0.1:1/d"}', 0)`)
	// user 5：启用账号，规则显式不选通道（channel_ids='[]'）。
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (5,'dave','user',1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(5, 'webhook', 'dave-hook', '{"url":"http://127.0.0.1:1/e"}', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, channel_ids) VALUES (5, ?, '[]')`, EvtUserStatusChanged)

	// Given 四种发送前终止形状各一条 pending 行
	shapes := []struct {
		name   string
		userID int64
		retry  string
		key    string
		text   string
	}{
		{"账号停用", 2, "", "notify.deliveryAccountDisabled", "账号已停用，暂停投递"},
		{"启用账号无通道", 4, "", "notify.deliveryNoEnabledChannels", "无启用的通知通道"},
		{"规则未选通道", 5, "", "notify.deliveryRuleNoChannels", "规则未选择接收通道（不投递）"},
		{"重发通道均不可用", 1, "[999]", "notify.deliveryRetryChannelsUnavailable", "重发通道均不可用（已删除或停用）"},
	}
	ids := make([]int64, len(shapes))
	for i, s := range shapes {
		ids[i] = insertPendingDelivery(t, s.userID, s.retry)
	}

	// When 派发循环处理
	for i, s := range shapes {
		deliverOne(context.Background(), ids[i], s.userID, Message{EventType: EvtUserStatusChanged, Level: "warn", Title: "用户状态变更", Body: "正文"})
	}

	// Then 原因母本不变并带稳定键
	for i, s := range shapes {
		wantKeyedReason(t, ids[i], "dead", s.key, s.text)
	}
}

func TestMarkDeliveryReadFailure_isKeyed(t *testing.T) {
	newNotifyTestDB(t)

	lookups := []struct {
		name       string
		failure    deliveryLookupFailure
		pendingKey string
		exhausted  string
		text       string
	}{
		{"重发过滤", lookupFailureRetryFilter, "notify.deliveryRetryFilterLookupFailed", "notify.deliveryRetryFilterLookupExhausted", "重发通道过滤查询失败: x"},
		{"通道", lookupFailureChannels, "notify.deliveryChannelLookupFailed", "notify.deliveryChannelLookupExhausted", "通道查询失败: x"},
		{"订阅", lookupFailureSubscription, "notify.deliverySubscriptionLookupFailed", "notify.deliverySubscriptionLookupExhausted", "订阅查询失败: x"},
	}
	for _, tc := range lookups {
		// Given 一条 pending 行；When 读失败一次
		id := insertPendingDelivery(t, 7, "")
		markDeliveryReadFailure(id, tc.failure, errors.New("x"))

		// Then 未达上限保持 pending，原因带键与底层错误参数
		wantKeyedReason(t, id, "pending", tc.pendingKey, tc.text, "x")

		// When 累计达到上限（10s tick × 30）
		mustExec(t, db.DB, `UPDATE notification_deliveries SET attempts=? WHERE id=?`, deliveryReadFailureCap-1, id)
		markDeliveryReadFailure(id, tc.failure, errors.New("x"))

		// Then 转 dead，原因标注连续失败次数（母本与键化前逐字相同）
		wantKeyedReason(t, id, "dead", tc.exhausted,
			tc.text+"（连续失败 "+strconv.Itoa(deliveryReadFailureCap)+" 次）", "x", strconv.Itoa(deliveryReadFailureCap))
	}
}

func TestRequeueStalePending_expiredReasonIsKeyed(t *testing.T) {
	newNotifyTestDB(t)

	// Given 一条超过 7 天的 pending 行
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, created_at)
		VALUES (7, ?, 'warn', '用户状态变更', '正文', 'pending', 0, datetime('now', '-8 days'))`, EvtUserStatusChanged)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When 启动兜底清理
	requeueStalePending()

	// Then 判 dead，原因带键
	wantKeyedReason(t, id, "dead", "notify.deliveryExpired", "超过 7 天未投递（已过期）")
}

func TestResendDelivery_clearsReasonKey(t *testing.T) {
	newNotifyTestDB(t)

	// Given 一条带键化原因（含参数）的 dead 行
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, error, error_key, error_params, created_at)
		VALUES (7, ?, 'warn', '用户状态变更', '正文', 'dead', 30, '通道查询失败: db locked（连续失败 30 次）', 'notify.deliveryChannelLookupExhausted', '["db locked","30"]', datetime('now'))`, EvtUserStatusChanged)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When 手工重发把行重置回 pending
	found, reset, err := ResendDelivery(id, false)
	if err != nil || !found || !reset {
		t.Fatalf("ResendDelivery found=%v reset=%v err=%v", found, reset, err)
	}

	// Then 原因三列一并清空（残留旧键会让前端按旧键渲染出与当前状态不符的句子）
	got := readKeyedReason(t, id)
	if got.status != "pending" || got.text != "" || got.hasKey || got.params != nil {
		t.Fatalf("重发后 status=%s error=%q key=%q params=%v, want pending/空/NULL/NULL", got.status, got.text, got.key, got.params)
	}
}

func TestMarkDelivery_rawReasonClearsStaleKey(t *testing.T) {
	newNotifyTestDB(t)

	// Given 一条带键化原因的行
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, error, error_key, created_at)
		VALUES (7, ?, 'warn', '用户状态变更', '正文', 'pending', 0, '账号已停用，暂停投递', 'notify.deliveryAccountDisabled', datetime('now'))`, EvtUserStatusChanged)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When 以无键原文（发送器错误拼接）更新状态
	markDelivery(id, "failed", true, "webhook 请求失败: x")

	// Then 键与参数显式清空，不留上一轮旧键
	got := readKeyedReason(t, id)
	if got.status != "failed" || got.text != "webhook 请求失败: x" || got.hasKey || got.params != nil {
		t.Fatalf("status=%s error=%q key=%q params=%v, want failed/原文/NULL/NULL", got.status, got.text, got.key, got.params)
	}
}
