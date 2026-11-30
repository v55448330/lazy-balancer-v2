package handlers

// 管理员代测他人通道的失败回执脱敏契约（文件头纪律：通道目标对非属主脱敏）。
// 管理员测试非本人通道且发送失败时，502 信封不得把原始发送错误（含完整
// webhook URL/token、对端响应体）回给管理员——改用稳定键
// notify.testMessageSendFailedRedacted（不带原始错误参数，前端按词条渲染）。
// 通道属主本人测试仍回 notify.testMessageSendFailed + 原始错误（排障需要，
// 目标本就是自己的）。

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func TestNotificationChannel_adminTestingOthersChannel_redactsSendError(t *testing.T) {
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

	// When/Then（对照锚）：属主本人测试 → 502 + 原始错误（含自己的 URL）。
	status, body := doTest(t, newRouter(7, "user"))
	if status != http.StatusBadGateway || !strings.Contains(body, `"message_key":"notify.testMessageSendFailed"`) || !strings.Contains(body, "SECRET-TOKEN-123") {
		t.Fatalf("属主自测 status=%d body=%s, want 502 + notify.testMessageSendFailed + 原始错误", status, body)
	}

	// When/Then（目标）：管理员代测 → 502 + 脱敏稳定键，正文不含原始 URL/token。
	status, body = doTest(t, newRouter(1, "admin"))
	if status != http.StatusBadGateway {
		t.Fatalf("管理员代测 status=%d body=%s, want 502", status, body)
	}
	if !strings.Contains(body, `"message_key":"notify.testMessageSendFailedRedacted"`) {
		t.Errorf("管理员代测失败回执 message_key 应为 notify.testMessageSendFailedRedacted: %s", body)
	}
	if strings.Contains(body, "SECRET-TOKEN-123") || strings.Contains(body, "127.0.0.1:9") {
		t.Errorf("管理员代测失败回执泄露了非属主通道目标/原始错误: %s", body)
	}
}
