package handlers

// 日报测试发送（POST /notification/daily/test）的存储读/配置解析失败口径：
// 与规则测试一致走 500 稳定键且不向客户端回传底层 SQL / 解析错误原文；
// 停用账号拒绝与正常入队仍保持既有 502 / 200 契约。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func seedDailyTestUsers(t *testing.T) {
	t.Helper()
	for _, u := range []struct {
		id      int64
		enabled int
	}{{7, 1}, {9, 0}} {
		if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (?,?,'x','user',?)
			ON CONFLICT(id) DO UPDATE SET is_enabled=excluded.is_enabled`, u.id, fmt.Sprintf("p3w3daily%d", u.id), u.enabled); err != nil {
			t.Fatal(err)
		}
	}
}

func assertDailyStoreReadFailure(t *testing.T, status int, out map[string]any) {
	t.Helper()
	if status != http.StatusInternalServerError {
		t.Errorf("存储/配置读失败 status=%d, want 500（body=%v）", status, out)
	}
	key, _ := out["message_key"].(string)
	if key == "" || key == "notify.dailyReportSendFailed" {
		t.Errorf("message_key=%q, want 存储读失败专用稳定键（非通用发送失败键）", key)
	}
	if params, ok := out["message_params"].([]any); ok && len(params) > 0 {
		t.Errorf("存储读失败不得携带原文 message_params=%v", params)
	}
	rendered := fmt.Sprint(out)
	for _, leak := range []string{"no such table", "SQL logic error", "SQLITE", "invalid character", "notify store read failed", "读取日报配置失败", "日报配置解析失败"} {
		if strings.Contains(rendered, leak) {
			t.Errorf("响应回传了底层存储/解析错误细节 %q: %s", leak, rendered)
		}
	}
}

func TestP3W3DailyTestStoreReadFailuresReturnKeyed500(t *testing.T) {
	t.Run("账号可投递查询存储失败", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedDailyTestUsers(t)
		r := newNotificationTestRouter(h, 7, "user")
		if _, err := db.DB.Exec(`DROP TABLE users`); err != nil {
			t.Fatal(err)
		}
		status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/daily/test", "")
		assertDailyStoreReadFailure(t, status, out)
	})

	t.Run("日报配置表读失败", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedDailyTestUsers(t)
		r := newNotificationTestRouter(h, 7, "user")
		if _, err := db.DB.Exec(`DROP TABLE notification_daily`); err != nil {
			t.Fatal(err)
		}
		status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/daily/test", "")
		assertDailyStoreReadFailure(t, status, out)
	})

	t.Run("存量日报配置JSON损坏", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedDailyTestUsers(t)
		r := newNotificationTestRouter(h, 7, "user")
		if _, err := db.DB.Exec(`INSERT INTO notification_daily (user_id, config) VALUES (7, '{broken-json')
			ON CONFLICT(user_id) DO UPDATE SET config=excluded.config`); err != nil {
			t.Fatal(err)
		}
		status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/daily/test", "")
		assertDailyStoreReadFailure(t, status, out)
	})
}

// 正常对照：正常用户日报测试仍 200 入队；停用账号仍 502 稳定键拒绝。
func TestP3W3DailyTestNormalAndDisabledControl(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedDailyTestUsers(t)
	services.ResetNotifyActionWindowForTest()
	admin := newNotificationTestRouter(h, 1, "admin")

	status, out := doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id=7", "")
	if status != http.StatusOK || out["message_key"] != "notify.dailyReportTestQueued" {
		t.Fatalf("正常日报测试 status=%d body=%v, want 200 notify.dailyReportTestQueued", status, out)
	}

	services.ResetNotifyActionWindowForTest()
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/daily/test?user_id=9", "")
	if status != http.StatusBadGateway || out["message_key"] != "notify.deliveryAccountDisabled" {
		t.Fatalf("停用账号日报测试 status=%d body=%v, want 502 notify.deliveryAccountDisabled", status, out)
	}
}
