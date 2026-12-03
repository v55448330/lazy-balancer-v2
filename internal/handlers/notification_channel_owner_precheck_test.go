package handlers

// 通知通道/投递属主预检的分判契约：预检查询 Scan 出错时必须区分「行不存在」
// （sql.ErrNoRows→404 稳定键）与「DB 故障」（忙/锁/关停/表缺失→500 键化错误
// + 运行日志留痕）。此前四处一律 404 且零日志——DB 忙时属主操作被伪装成
// 「资源不存在」，且排障无线索（口径对齐 notification_rules.go 与 mfa.go
// 的既有 ErrNoRows 分判）。

import (
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func newNotificationOwnerPrecheckRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	r.DELETE("/notification/channels/:id", h.DeleteNotificationChannel)
	r.POST("/notification/channels/:id/test", h.TestNotificationChannel)
	r.POST("/notification/deliveries/:id/resend", h.ResendNotificationDelivery)
	return r
}

// Given：notification_channels 表被整体移除（真实 DB 故障，非行缺失）。
// When：管理员对通道做更新/删除/测试。
// Then：三端点都返回 500 + 通道域读失败稳定键（而非 404 channelNotFound），
// 且底层原因（no such table）进运行日志。
func TestNotificationChannelOwnerPrecheck_dbFailureReturns500WithKeyedLog(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatalf("drop notification_channels: %v", err)
	}

	var logs strings.Builder
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	r := newNotificationOwnerPrecheckRouter(h, 1, "admin")
	for _, tc := range []struct {
		name, method, path, body string
	}{
		{"update", http.MethodPut, "/notification/channels/5", `{}`},
		{"delete", http.MethodDelete, "/notification/channels/5", ""},
		{"test", http.MethodPost, "/notification/channels/5/test", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			status, out := doNotifyRequest(t, r, tc.method, tc.path, tc.body)

			// Then：DB 故障必须 500 + 读失败键（不得伪装成「不存在」）。
			if status != http.StatusInternalServerError {
				t.Fatalf("%s DB 故障 status=%d body=%v, want 500", tc.name, status, out)
			}
			if out["message_key"] != "notify.channelListQueryFailed" {
				t.Fatalf("%s message_key=%v, want notify.channelListQueryFailed", tc.name, out["message_key"])
			}
			if !strings.Contains(logs.String(), "notification_channels") {
				t.Fatalf("%s 500 未留痕底层原因（运行日志无可归因线索）: %q", tc.name, logs.String())
			}
		})
	}
}

// Given：notification_deliveries 表被整体移除。
// When：管理员重发投递（空 body=全量重发形态）。
// Then：500 + notify.deliveryReadFailed（而非 404 deliveryNotFound），底层原因留痕。
func TestResendNotificationDelivery_dbFailureReturns500WithKeyedLog(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`DROP TABLE notification_deliveries`); err != nil {
		t.Fatalf("drop notification_deliveries: %v", err)
	}

	var logs strings.Builder
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	r := newNotificationOwnerPrecheckRouter(h, 1, "admin")
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/deliveries/9/resend", "")

	if status != http.StatusInternalServerError {
		t.Fatalf("DB 故障 status=%d body=%v, want 500", status, out)
	}
	if out["message_key"] != "notify.deliveryReadFailed" {
		t.Fatalf("message_key=%v, want notify.deliveryReadFailed", out["message_key"])
	}
	if !strings.Contains(logs.String(), "notification_deliveries") {
		t.Fatalf("500 未留痕底层原因（运行日志无可归因线索）: %q", logs.String())
	}
}

// 回归形状：行存在但非属主仍 403（管理员路径既有测试已钉；此处钉普通用户
// 越权三端点），确保 500 分判分支不会吞掉属主判定。
func TestNotificationChannelOwnerPrecheck_nonOwnerStill403(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (1, 7, 'webhook', '他人通道', '{"url":"https://hooks.example.com/x"}', 1)`); err != nil {
		t.Fatalf("seed channel: %v", err)
	}

	r := newNotificationOwnerPrecheckRouter(h, 8, "user")
	for _, tc := range []struct {
		name, method, path, body, wantKey string
	}{
		{"update", http.MethodPut, "/notification/channels/1", `{}`, "notify.canOnlyManageOwnChannel"},
		{"delete", http.MethodDelete, "/notification/channels/1", "", "notify.canOnlyManageOwnChannel"},
		{"test", http.MethodPost, "/notification/channels/1/test", `{}`, "notify.canOnlyTestOwnChannel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, out := doNotifyRequest(t, r, tc.method, tc.path, tc.body)
			if status != http.StatusForbidden || out["message_key"] != tc.wantKey {
				t.Fatalf("%s 非属主 status=%d key=%v, want 403/%s", tc.name, status, out["message_key"], tc.wantKey)
			}
		})
	}
}
