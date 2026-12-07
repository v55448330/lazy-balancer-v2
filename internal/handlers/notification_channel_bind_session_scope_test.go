package handlers

// 通知通道创建 × 绑定会话作用域契约：
// 创建 webhook/email 通道不得清除用户进行中的绑定会话（扫码进行到一半时
// 顺手加一个 webhook，绑定流程不得被静默打断）；创建 qq/wx_clawbot 通道
// 保持现状——保存后清除本用户绑定会话（绑定完成落库=会话使命结束）。

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/notify"
)

// newChannelBindSessionRouter 通道创建 + 绑定会话轮询测试路由（登录用户 uid）。
func newChannelBindSessionRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.GET("/notification/bind-session", h.GetBindSession)
	return r
}

// pollBindPhase 轮询指定用户绑定会话 phase。
func pollBindPhase(t *testing.T, r *gin.Engine, typ, scannerID, botKey string) string {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodGet,
		"/notification/bind-session?type="+typ+"&scanner_id="+scannerID+"&bot_key="+botKey, "")
	if status != http.StatusOK {
		t.Fatalf("轮询绑定会话 status=%d body=%v", status, out)
	}
	data, ok := out["data"].(map[string]any)
	if !ok {
		t.Fatalf("轮询响应缺 data: %v", out)
	}
	return data["phase"].(string)
}

// startBindSession 登记一个进行中的 QQ 绑定会话并断言其可轮询到。
func startBindSession(t *testing.T, uid int64, r *gin.Engine) {
	t.Helper()
	notify.StartBindSessionWithCred(uid, "qq", "scan-fix", "bot-fix", "")
	if phase := pollBindPhase(t, r, "qq", "scan-fix", "bot-fix"); phase != "awaiting_message" {
		t.Fatalf("前置失败：绑定会话 phase=%q, want awaiting_message", phase)
	}
}

// 目标：本人创建 webhook 通道（与 QQ 绑定会话类型无关）后，
// 进行中的绑定会话必须仍是 awaiting_message。
func TestNotificationChannel_createWebhookKeepsInProgressBindSession(t *testing.T) {
	const uid int64 = 7
	t.Cleanup(func() { notify.ClearBindSessionsByUser(uid) })
	h := newBackupTestHandlers(t)
	r := newChannelBindSessionRouter(h, uid, "user")
	// Given：本用户有进行中的 QQ 绑定会话。
	startBindSession(t, uid, r)

	// When：本人创建 webhook 通道。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/channels",
		`{"type":"webhook","name":"hook-7","target":"{\"url\":\"https://example.com/hook\"}"}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("创建 webhook 通道 status=%d body=%v", status, out)
	}

	// Then：绑定会话不受影响。
	if phase := pollBindPhase(t, r, "qq", "scan-fix", "bot-fix"); phase != "awaiting_message" {
		t.Fatalf("创建 webhook 通道后绑定会话 phase=%q, want awaiting_message（不得清除进行中的会话）", phase)
	}
}

// 对照：本人创建 qq 通道（绑定会话对应类型）保持现状——保存后清除会话
// （幂等复用/新建均可，phase 变 idle）。
func TestNotificationChannel_createQQChannelClearsInProgressBindSession(t *testing.T) {
	const uid int64 = 8
	t.Cleanup(func() { notify.ClearBindSessionsByUser(uid) })
	h := newBackupTestHandlers(t)
	r := newChannelBindSessionRouter(h, uid, "user")
	// Given：本用户有进行中的 QQ 绑定会话。
	startBindSession(t, uid, r)
	// 2026-12-07 起 QQ 通道必须带本人绑定的机器人：绑定已完成（内存里有记录）才建得出通道
	setOwnQQBind(t, uid, qqBoundCred{AppID: "bot-fix", Secret: "sec-fix", OpenID: "bound-openid"})

	// When：本人创建 qq 通道。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/channels",
		`{"type":"qq","name":"q8","target":"{\"openid\":\"bound-openid\"}"}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("创建 qq 通道 status=%d body=%v", status, out)
	}

	// Then：会话被清（phase=idle，现状保持）。
	if phase := pollBindPhase(t, r, "qq", "scan-fix", "bot-fix"); phase != "idle" {
		t.Fatalf("创建 qq 通道后绑定会话 phase=%q, want idle（现状：机器人通道保存即清会话）", phase)
	}
}
