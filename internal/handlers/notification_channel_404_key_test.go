package handlers

// 通知通道 404 稳定键契约：更新/删除/测试三个端点对不存在的通道返回
// 404 时必须用通道域稳定键 notify.channelNotFound——现在落的是安全策略域的
// security.policyNotFound，前端按 key 映射的文案会指向「策略不存在」，
// 与操作对象（通知通道）不符。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// 目标：三个端点对不存在通道的 404 响应 message_key 均为 notify.channelNotFound。
func TestNotificationChannel_missingChannel404UsesChannelKey(t *testing.T) {
	// Given：空库（无任何通知通道行）+ 已注册路由的管理员请求上下文。
	setupSecurityPolicyTestDB(t)
	h := &Handlers{}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", int64(7))
		c.Set("role", "admin")
		c.Set("username", "tester")
		c.Next()
	})
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	r.DELETE("/notification/channels/:id", h.DeleteNotificationChannel)
	r.POST("/notification/channels/:id/test", h.TestNotificationChannel)

	for _, tc := range []struct {
		name, method, path, body string
	}{
		{"update", http.MethodPut, "/notification/channels/999999", `{}`},
		{"delete", http.MethodDelete, "/notification/channels/999999", ""},
		{"test", http.MethodPost, "/notification/channels/999999/test", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// When：请求不存在的通道。
			var req *http.Request
			if tc.body != "" {
				req = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
			} else {
				req = httptest.NewRequest(tc.method, tc.path, nil)
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			// Then：404 + 通道域稳定键。
			var out map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatalf("decode %s 响应: %v body=%s", tc.name, err, rec.Body.String())
			}
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s 不存在通道 status=%d body=%s, want 404", tc.name, rec.Code, rec.Body.String())
			}
			if out["message_key"] != "notify.channelNotFound" {
				t.Fatalf("%s 不存在通道 message_key=%v, want notify.channelNotFound（不得借用 security.policyNotFound）", tc.name, out["message_key"])
			}
		})
	}
}
