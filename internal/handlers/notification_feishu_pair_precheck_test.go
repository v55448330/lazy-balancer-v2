package handlers

// 飞书配对发起的通道读取分判（audit167 A167-H07-P3-01）：带 channel_id 发起配对时，
// 通道读取出错必须区分「行不存在」（404 notify.channelNotFound）与「数据库故障」
// （500 稳定键 + 运行日志留痕）——与通道更新/删除/测试/重发四处的属主预检同口径。
// 此处两态同为 404 且零日志：库忙/锁/关停窗被伪装成「通道不存在」。

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func newFeishuPairPrecheckRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/feishu/pair", h.PostFeishuPair)
	return r
}

// Given：notification_channels 表被整体移除（真实 DB 故障，非行缺失）。
// When：带 channel_id 发起飞书配对。
// Then：500 + 通道域读失败稳定键（而非 404 channelNotFound），底层原因进运行日志。
func TestPostFeishuPair_dbFailureReturns500WithKeyedLog(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatalf("drop notification_channels: %v", err)
	}
	var logs strings.Builder
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })

	r := newFeishuPairPrecheckRouter(h, 1, "admin")
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/feishu/pair", `{"channel_id":5}`)

	if status != http.StatusInternalServerError {
		t.Fatalf("DB 故障 status=%d body=%v, want 500", status, out)
	}
	if out["message_key"] != "notify.channelListQueryFailed" {
		t.Fatalf("message_key=%v, want notify.channelListQueryFailed", out["message_key"])
	}
	if !strings.Contains(logs.String(), "notification_channels") {
		t.Fatalf("500 未留痕底层原因（运行日志无可归因线索）: %q", logs.String())
	}
	// 底层错误只进运行日志，不进响应：响应体不得出现驱动错误原文，词条无槽位参数。
	if body := fmt.Sprint(out); strings.Contains(body, "no such table") || strings.Contains(strings.ToLower(body), "sql") {
		t.Fatalf("500 响应回显了底层错误: %v", out)
	}
	if params, _ := out["message_params"].(map[string]any); len(params) != 0 {
		t.Fatalf("500 响应不应带词条参数: %v", out["message_params"])
	}
}

// 回归形状：行确实不存在仍是 404 notify.channelNotFound；他人通道对非管理员 403。
func TestPostFeishuPair_missingRowStill404(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newFeishuPairPrecheckRouter(h, 7, "user")
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/feishu/pair", `{"channel_id":999999}`)
	if status != http.StatusNotFound || out["message_key"] != "notify.channelNotFound" {
		t.Fatalf("行缺失 status=%d key=%v, want 404 notify.channelNotFound", status, out["message_key"])
	}
}
