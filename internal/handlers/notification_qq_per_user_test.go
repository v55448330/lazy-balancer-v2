package handlers

// QQ 绑定/通道按用户（原 notification_wx_per_user_test.go 的 QQ 用例随微信下线迁移至此）：
// 绑定会话只能挂在本人绑定得到的机器人上；管理员显式提交的成对凭据以提交为准；
// 没带凭据的存量行在本人绑定后保存时补齐凭据（幂等复用）。

import (
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// qqPerUserID 用例专属账号段（与别的用例不共用，防进程级绑定记录串扰）。
const qqPerUserID = int64(9301)

// seedNotifyUser 建一个测试账号（role = user / admin）。
func seedNotifyUser(t *testing.T, id int64, role string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (?, ?, 'x', ?, 1)`,
		id, "notify-u"+strconv.FormatInt(id, 10), role); err != nil {
		t.Fatalf("seed user %d: %v", id, err)
	}
}

// newNotifyRouter 绑定会话与通道端点（登录用户 uid，指定角色）。
func newNotifyRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/bind-session", h.PostBindSession)
	r.GET("/notification/bind-session", h.GetBindSession)
	r.DELETE("/notification/bind-session", h.DeleteBindSession)
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	return r
}

// setOwnQQBinds 同时给多个用户模拟「本人刚扫码绑定」的内存记录（用完还原）。
func setOwnQQBinds(t *testing.T, binds map[int64]qqBoundCred) {
	t.Helper()
	qqTaskMu.Lock()
	old := qqBoundByUser
	qqBoundByUser = binds
	qqTaskMu.Unlock()
	t.Cleanup(func() {
		qqTaskMu.Lock()
		qqBoundByUser = old
		qqTaskMu.Unlock()
	})
}

func notifyData(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	data, _ := out["data"].(map[string]any)
	if data == nil {
		t.Fatalf("响应缺 data: %v", out)
	}
	return data
}

// QQ 绑定会话同样只能挂在本人绑定得到的机器人上：拿别人的 appid 发起 → 拒。
func TestBindSession_qqMustMatchOwnBoundBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, qqPerUserID, "user")
	seedNotifyUser(t, qqPerUserID+1, "user")
	a := newNotifyRouter(h, qqPerUserID, "user")
	b := newNotifyRouter(h, qqPerUserID+1, "user")
	setOwnQQBinds(t, map[int64]qqBoundCred{
		qqPerUserID:     {AppID: "APP_A", Secret: "SEC_A", OpenID: "o-a"},
		qqPerUserID + 1: {AppID: "APP_B", Secret: "SEC_B", OpenID: "o-b"},
	})
	body := `{"type":"qq","scanner_id":"o-a","bot_key":"APP_A"}`

	// When/Then B 自己绑定的是另一只机器人，却用 A 的 appid 发起 → 拒
	if status, out := doNotifyRequest(t, b, http.MethodPost, "/notification/bind-session", body); status != http.StatusBadRequest || out["message_key"] != "notify.bindSessionBotNotOwn" {
		t.Fatalf("B 用 A 的 appid 发起 status=%d key=%v, want 400 notify.bindSessionBotNotOwn", status, out["message_key"])
	}
	// And A 自己发起 → 进入待发送绑定测试
	if status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", body); status != http.StatusOK {
		t.Fatalf("A 自己发起 status=%d body=%v, want 200", status, out)
	}
}

// 管理员显式提交了成对的 QQ 凭据：以提交为准，不被本人同 openid 的绑定记录覆盖。
func TestCreateNotificationChannel_qqExplicitCredentialsAreKept(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, qqPerUserID+2, "admin")
	admin := newNotifyRouter(h, qqPerUserID+2, "admin")
	setOwnQQBind(t, qqPerUserID+2, qqBoundCred{AppID: "APP_BOUND", Secret: "SEC_BOUND", OpenID: "o-same"})

	status, out := doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("qq", "explicit", map[string]string{"openid": "o-same", "appid": "APP_EXPLICIT", "secret": "SEC_EXPLICIT"}))
	if status != http.StatusOK {
		t.Fatalf("显式提交 QQ 凭据 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["appid"] != "APP_EXPLICIT" || got["secret"] != "SEC_EXPLICIT" {
		t.Fatalf("显式提交的 QQ 凭据被绑定记录覆盖: %v", got)
	}
}

// 没带机器人凭据的存量行（迁移时全局凭据还没配置）：本人绑定后用同一 openid 保存，
// 命中的就是这一行 → 把这次补出的凭据落进行里（幂等复用），行从此能发出去，而不是
// 回个 reused 却让行继续发不出去。
func TestCreateNotificationChannel_qqSaveUpgradesCredentiallessRow(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, qqPerUserID+3, "user")
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'qq', 'legacy-qq', '{"openid":"o-up"}', 1)`, qqPerUserID+3); err != nil {
		t.Fatal(err)
	}
	var qqRow int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, qqPerUserID+3).Scan(&qqRow); err != nil {
		t.Fatal(err)
	}
	q := newNotifyRouter(h, qqPerUserID+3, "user")

	// When 本人绑定后用同一 openid 保存
	setOwnQQBind(t, qqPerUserID+3, qqBoundCred{AppID: "APP_OWN", Secret: "SEC_OWN", OpenID: "o-up"})
	status, out := doNotifyRequest(t, q, http.MethodPost, "/notification/channels", channelBody("qq", "legacy-qq-again", map[string]string{"openid": "o-up"}))
	if status != http.StatusOK || notifyData(t, out)["reused"] != true {
		t.Fatalf("QQ 同 openid 保存 status=%d body=%v, want 200 reused", status, out)
	}
	if got := storedChannelTarget(t, qqRow); got["appid"] != "APP_OWN" || got["secret"] != "SEC_OWN" {
		t.Fatalf("QQ 存量行没有补上凭据: %v", got)
	}
}
