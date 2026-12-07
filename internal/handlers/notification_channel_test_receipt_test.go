package handlers

// 通道测试失败回执（属主与管理员代测同口径）：502 信封回 notify.testMessageSendFailed
// 并带原始发送错误。管理员代测他人通道同样回原文——管理员在投递记录里本就能读到同一
// 条错误（2026-12-07 用户裁定：管理员可以看到其他人投递错误原文），回执单独脱敏没有
// 意义（2026-12-01 的回执脱敏按同一裁定撤掉）。

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func TestNotificationChannel_failedTestReceiptReturnsRawSendError(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	const secretURL = `{"url":"http://127.0.0.1:9/hook?token=SECRET-TOKEN-123"}` // webhook 通道 target=JSON（url 字段）
	// Given：用户 7 的 webhook 通道（本机 9 端口无服务 → 连接被拒，发送必失败且快）。
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (7, 'webhook', '他人钩子', ?, 1)`, secretURL)
	if err != nil {
		t.Fatalf("seed channel: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	newRouter := func(uid int64, role string) *gin.Engine {
		gin.SetMode(gin.TestMode)
		h := &Handlers{}
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uid)
			c.Set("role", role)
			c.Set("username", "tester")
			c.Next()
		})
		r.POST("/notification/channels/:id/test", h.TestNotificationChannel)
		r.GET("/notification/deliveries", h.ListNotificationDeliveries)
		return r
	}
	doTest := func(t *testing.T, r *gin.Engine) (int, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/notification/channels/"+strconv.FormatInt(id, 10)+"/test", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// 属主本人测试：502 + 原始错误（含自己的通道地址）。
	status, body := doTest(t, newRouter(7, "user"))
	if status != http.StatusBadGateway || !strings.Contains(body, `"message_key":"notify.testMessageSendFailed"`) || !strings.Contains(body, "SECRET-TOKEN-123") {
		t.Fatalf("属主自测 status=%d body=%s, want 502 + notify.testMessageSendFailed + 原始错误", status, body)
	}

	// 管理员代测他人通道：回执同口径（502 + 同一键 + 原始错误），不再脱敏。
	admin := newRouter(1, "admin")
	status, body = doTest(t, admin)
	if status != http.StatusBadGateway || !strings.Contains(body, `"message_key":"notify.testMessageSendFailed"`) || !strings.Contains(body, "SECRET-TOKEN-123") {
		t.Fatalf("管理员代测 status=%d body=%s, want 502 + notify.testMessageSendFailed + 原始错误", status, body)
	}

	// 回执与投递记录口径一致：这两次测试落的结果行里是同一条错误原文，管理员可读。
	_, out := doNotifyRequest(t, admin, http.MethodGet, "/notification/deliveries", "")
	rows, _ := out["data"].(map[string]any)["deliveries"].([]any)
	if len(rows) != 2 {
		t.Fatalf("测试落库的投递行数=%d, want 2（属主一次 + 管理员一次）", len(rows))
	}
	rawSeen := 0
	for _, item := range rows {
		chs, _ := item.(map[string]any)["channels"].([]any)
		for _, ch := range chs {
			if msg, _ := ch.(map[string]any)["error"].(string); strings.Contains(msg, "SECRET-TOKEN-123") {
				rawSeen++
			}
		}
	}
	if rawSeen != 2 {
		t.Fatalf("管理员在投递记录里读到的原文错误行数=%d, want 2", rawSeen)
	}
}
