package handlers

// 投递记录的可见性与原因键化（2026-12-07 用户裁定：管理员可以看到其他人投递错误原文）：
//   - 非属主非管理员：错误脱敏为占位，占位以稳定键下发（前端按界面语言渲染）；
//   - 管理员（含非属主视角）：错误原文可见；正文截断脱敏不变；
//   - 键化原因（error_key / error_params）原样下发，无键历史行回落原文。

import (
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
)

// seedCrossOwnerFailedDelivery 落一行 user 8 的失败投递：主行与分通道错误都带
// webhook 地址里的密钥（错误原文的典型敏感形态）。
func seedCrossOwnerFailedDelivery(t *testing.T) int64 {
	t.Helper()
	secret := "https://hooks.example.com/T0K3N-SECRET"
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, error, created_at)
		VALUES (8, 'cert.failed', 'critical', '证书签发失败', '正文', 'failed', 1, ?, datetime('now'))`, "webhook 请求失败: "+secret)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO notification_delivery_channels
		(delivery_id, user_id, channel_id, channel_name, channel_type, event_type, status, error, created_at)
		VALUES (?, 8, 1, '运维群', 'webhook', 'cert.failed', 'failed', ?, datetime('now'))`, id, "webhook 返回非 2xx status=500 body=远端响应 "+secret); err != nil {
		t.Fatal(err)
	}
	return id
}

// soleDeliveryRow 取投递列表的唯一一行。
func soleDeliveryRow(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	rows, _ := out["data"].(map[string]any)["deliveries"].([]any)
	if len(rows) != 1 {
		t.Fatalf("deliveries 行数=%d, want 1", len(rows))
	}
	return rows[0].(map[string]any)
}

func TestNotificationDeliveries_adminSeesCrossOwnerErrorText(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedCrossOwnerFailedDelivery(t)

	// When 管理员（非属主）查看全平台投递记录
	r := newAudit156NotifyRouter(h, 1, "admin")
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/deliveries", "")
	if status != http.StatusOK {
		t.Fatalf("GET status=%d", status)
	}
	row := soleDeliveryRow(t, out)

	// Then 主行与分通道的错误原文可见（排障需要：地址、状态码、远端响应）
	if msg, _ := row["error"].(string); !strings.Contains(msg, "T0K3N-SECRET") {
		t.Fatalf("管理员未看到他人投递的错误原文: %q", msg)
	}
	chs := row["channels"].([]any)
	if len(chs) != 1 {
		t.Fatalf("channels 行数=%d", len(chs))
	}
	if msg, _ := chs[0].(map[string]any)["error"].(string); !strings.Contains(msg, "T0K3N-SECRET") {
		t.Fatalf("管理员未看到他人分通道的错误原文: %q", msg)
	}
}

func TestNotificationDeliveries_crossOwnerMaskIsKeyed(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedCrossOwnerFailedDelivery(t)

	// When 非属主非管理员查看
	r := newAudit156NotifyRouter(h, 7, "user")
	_, out := doNotifyRequest(t, r, http.MethodGet, "/notification/deliveries", "")
	row := soleDeliveryRow(t, out)

	// Then 主行与分通道错误都是占位，占位以稳定键下发（英文界面不出现中文）
	if got := row["error"]; got != "（错误详情仅属主可见）" {
		t.Fatalf("跨属主 error=%v, want 占位", got)
	}
	if got := row["error_key"]; got != "notify.deliveryErrorMasked" {
		t.Fatalf("跨属主 error_key=%v, want notify.deliveryErrorMasked", got)
	}
	chs := row["channels"].([]any)
	if len(chs) != 1 {
		t.Fatalf("channels 行数=%d", len(chs))
	}
	ch := chs[0].(map[string]any)
	if got := ch["error"]; got != "（错误详情仅属主可见）" {
		t.Fatalf("跨属主分通道 error=%v, want 占位", got)
	}
	if got := ch["error_key"]; got != "notify.deliveryErrorMasked" {
		t.Fatalf("跨属主分通道 error_key=%v, want notify.deliveryErrorMasked", got)
	}

	// 属主：原文可见；发送器原文没有键（error_key 为空串，不得是 null）
	own := newAudit156NotifyRouter(h, 8, "user")
	_, out = doNotifyRequest(t, own, http.MethodGet, "/notification/deliveries", "")
	row = soleDeliveryRow(t, out)
	if msg, _ := row["error"].(string); !strings.Contains(msg, "T0K3N-SECRET") {
		t.Fatalf("属主 error 被误脱敏: %q", msg)
	}
	if got, ok := row["error_key"].(string); !ok || got != "" {
		t.Fatalf("无键原文 error_key=%#v, want 空串", row["error_key"])
	}
}

func TestNotificationDeliveries_returnsKeyedReason(t *testing.T) {
	h := newBackupTestHandlers(t)
	// 三种形态：无参数键化原因 / 带参数键化原因 / 无键历史行（发送器原文）。
	rows := []struct {
		userID int64
		title  string
		err    string
		key    any
		params any
	}{
		{8, "t-账号停用", "账号已停用，暂停投递", "notify.deliveryAccountDisabled", nil},
		{8, "t-读失败", "通道查询失败: db locked（连续失败 30 次）", "notify.deliveryChannelLookupExhausted", `["db locked","30"]`},
		{9, "t-历史行", "webhook 请求失败: x", nil, nil},
	}
	ids := map[string]int64{}
	for _, row := range rows {
		res, err := db.DB.Exec(`INSERT INTO notification_deliveries
			(user_id, event_type, level, title, body, status, attempts, error, error_key, error_params, created_at)
			VALUES (?, 'cert.failed', 'critical', ?, '正文', 'dead', 1, ?, ?, ?, datetime('now'))`,
			row.userID, row.title, row.err, row.key, row.params)
		if err != nil {
			t.Fatalf("seed %s: %v", row.title, err)
		}
		ids[row.title], _ = res.LastInsertId()
	}

	// When 属主查看
	r := newAudit156NotifyRouter(h, 8, "user")
	_, out := doNotifyRequest(t, r, http.MethodGet, "/notification/deliveries", "")
	list, _ := out["data"].(map[string]any)["deliveries"].([]any)
	if len(list) != 3 {
		t.Fatalf("deliveries 行数=%d, want 3", len(list))
	}
	byTitle := map[string]map[string]any{}
	for _, item := range list {
		m := item.(map[string]any)
		byTitle[m["title"].(string)] = m
	}

	// Then 键与参数原样下发；无参数/无键时是空串与空数组（不得是 null）
	keyed := byTitle["t-账号停用"]
	if keyed["error_key"] != "notify.deliveryAccountDisabled" {
		t.Fatalf("error_key=%v", keyed["error_key"])
	}
	if params, ok := keyed["error_params"].([]any); !ok || len(params) != 0 {
		t.Fatalf("无参数 error_params=%#v, want []", keyed["error_params"])
	}
	withParams := byTitle["t-读失败"]
	if withParams["error_key"] != "notify.deliveryChannelLookupExhausted" {
		t.Fatalf("error_key=%v", withParams["error_key"])
	}
	if params, ok := withParams["error_params"].([]any); !ok || len(params) != 2 || params[0] != "db locked" || params[1] != "30" {
		t.Fatalf("error_params=%#v, want [db locked 30]", withParams["error_params"])
	}
	legacy := byTitle["t-历史行"]
	// user 9 的行对 viewer 8 是跨属主：脱敏占位带键
	if legacy["error_key"] != "notify.deliveryErrorMasked" || legacy["error"] != "（错误详情仅属主可见）" {
		t.Fatalf("跨属主键化行 error=%v error_key=%v, want 占位+占位键", legacy["error"], legacy["error_key"])
	}

	// 非属主且非管理员查看同一批行：带键带参数的原因整体换成占位——键与参数都不留
	// （只换键不换参数时，参数里的底层错误原文仍会外泄）。
	other := newAudit156NotifyRouter(h, 7, "user")
	_, out = doNotifyRequest(t, other, http.MethodGet, "/notification/deliveries", "")
	list, _ = out["data"].(map[string]any)["deliveries"].([]any)
	if len(list) != 3 {
		t.Fatalf("非属主视角 deliveries 行数=%d, want 3", len(list))
	}
	for _, item := range list {
		m := item.(map[string]any)
		if m["error_key"] != "notify.deliveryErrorMasked" || m["error"] != "（错误详情仅属主可见）" {
			t.Fatalf("非属主视角 title=%v error=%v error_key=%v, want 占位+占位键", m["title"], m["error"], m["error_key"])
		}
		if params, ok := m["error_params"].([]any); !ok || len(params) != 0 {
			t.Fatalf("非属主视角 title=%v error_params=%#v, want []", m["title"], m["error_params"])
		}
	}
}

func TestNotificationRuleTest_disabledAccountReceiptIsKeyed(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled)
		VALUES (7, 'disabled-owner', 'x', 'user', 0)`); err != nil {
		t.Fatal(err)
	}

	// When 管理员代管停用账号点规则「测试」
	r := newNotificationSemanticsRouter(h, 1, "admin")
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+certGroupID(t)+"/test?user_id=7", "")

	// Then 回执以稳定键说明原因（英文界面不出现中文），不再把原因当参数塞进通用失败模板
	if status != http.StatusBadGateway {
		t.Fatalf("status=%d body=%v, want 502", status, out)
	}
	if out["message_key"] != "notify.deliveryAccountDisabled" {
		t.Fatalf("message_key=%v (message=%v), want notify.deliveryAccountDisabled", out["message_key"], out["message"])
	}
}

// 分通道结果表没有键列：通道失败原因就是该投递行的键化原因（文本逐字相同，如全部
// 通道都没带机器人凭据）时，分通道结果带上投递行的键——前端按界面语言渲染分通道
// 原因。混合失败（投递行原文是多段拼接）时通道结果保持无键、回落原文。
func TestNotificationDeliveries_channelResultInheritsRowReasonKey(t *testing.T) {
	h := newBackupTestHandlers(t)
	keyed := i18n.T("notify.qqBotUnbound")
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, is_test, error, error_key, error_params, created_at)
		VALUES (8, 'channel.test', 'info', '【测试】通道「未绑定QQ」', '通道连通性测试消息', 'failed', 1, 1, ?, 'notify.qqBotUnbound', NULL, datetime('now'))`, keyed)
	if err != nil {
		t.Fatal(err)
	}
	keyedID, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO notification_delivery_channels
		(delivery_id, user_id, channel_id, channel_name, channel_type, event_type, status, error, created_at)
		VALUES (?, 8, 5, '未绑定QQ', 'qq', 'channel.test', 'failed', ?, datetime('now'))`, keyedID, keyed); err != nil {
		t.Fatal(err)
	}
	res, err = db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, error, error_key, created_at)
		VALUES (8, 'cert.failed', 'critical', '证书签发失败', '正文', 'failed', 1, ?, NULL, datetime('now'))`, "部分通道失败: qq: "+keyed+"; webhook: dial tcp timeout")
	if err != nil {
		t.Fatal(err)
	}
	mixedID, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO notification_delivery_channels
		(delivery_id, user_id, channel_id, channel_name, channel_type, event_type, status, error, created_at) VALUES
		(?, 8, 5, '未绑定QQ', 'qq', 'cert.failed', 'failed', ?, datetime('now')),
		(?, 8, 6, '运维群', 'webhook', 'cert.failed', 'failed', 'dial tcp timeout', datetime('now'))`, mixedID, keyed, mixedID); err != nil {
		t.Fatal(err)
	}

	// When 管理员查看投递记录（按 id 倒序：混合失败行在前，全因同一键的行在后）
	r := newAudit156NotifyRouter(h, 1, "admin")
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/deliveries", "")
	if status != http.StatusOK {
		t.Fatalf("GET status=%d", status)
	}
	rows, _ := out["data"].(map[string]any)["deliveries"].([]any)
	if len(rows) != 2 {
		t.Fatalf("deliveries 行数=%d, want 2", len(rows))
	}
	// Then 全部通道同因：分通道结果带投递行的键
	keyedRow := rows[1].(map[string]any)
	if keyedRow["error_key"] != "notify.qqBotUnbound" {
		t.Fatalf("主行 error_key=%v, want notify.qqBotUnbound", keyedRow["error_key"])
	}
	keyedChs := keyedRow["channels"].([]any)
	if len(keyedChs) != 1 {
		t.Fatalf("全因同一键的行 channels=%d, want 1", len(keyedChs))
	}
	if got := keyedChs[0].(map[string]any)["error_key"]; got != "notify.qqBotUnbound" {
		t.Fatalf("分通道结果 error_key=%v, want 继承主行的 notify.qqBotUnbound", got)
	}
	// And 混合失败：分通道结果保持无键
	for i, ch := range rows[0].(map[string]any)["channels"].([]any) {
		if got := ch.(map[string]any)["error_key"]; got != "" {
			t.Errorf("混合失败的第 %d 条分通道结果 error_key=%v, want 空（回落原文）", i, got)
		}
	}
}
