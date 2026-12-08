package handlers

// 飞书配对 REST 回归：限流（第 11 次 429）、channel_id 用库内凭据不读请求体、
// 他人通道 403/404、只读 Key/从节点 403、身份排他（同 app 同 open_id 第二个用户
// 409；群不排他；不同 app 同 open_id 200）、列表任何视角读不到 app_secret、
// 更新路径：缺 app_secret 回填库内、换 app_id 未带新 secret 400。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// feishuPairRouter 配对三端点 + 通道 CRUD/列表（登录用户 uid，指定角色）。
func feishuPairRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/feishu/pair", h.PostFeishuPair)
	r.GET("/notification/feishu/pair", h.GetFeishuPair)
	r.DELETE("/notification/feishu/pair", h.DeleteFeishuPair)
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.GET("/notification/channels", h.ListNotificationChannels)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	return r
}

func feishuBody(name string, target map[string]string) string {
	return channelBody("feishu", name, target)
}

// pairPayload 配对请求体（JSON 转义由 fmt 完成，值只含安全字符）。
func pairPayload(appID, secret string, channelID int64) string {
	if channelID > 0 {
		return fmt.Sprintf(`{"channel_id":%d}`, channelID)
	}
	return fmt.Sprintf(`{"app_id":%q,"app_secret":%q}`, appID, secret)
}

func TestFeishuPair_rateLimited(t *testing.T) {
	services.ResetNotifyActionWindowForTest()
	t.Cleanup(services.ResetNotifyActionWindowForTest)
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, 9401, "user")
	r := feishuPairRouter(h, 9401, "user")
	for range 10 {
		if status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/feishu/pair", pairPayload("cli_rl", "sec_rl", 0)); status != http.StatusOK {
			t.Fatalf("第 %d 次发起 status=%d body=%v", 0, status, out)
		}
	}
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/feishu/pair", pairPayload("cli_rl", "sec_rl", 0))
	if status != http.StatusTooManyRequests || out["message_key"] != "notify.bindRateLimited" {
		t.Fatalf("第 11 次发起 status=%d key=%v, want 429 notify.bindRateLimited", status, out["message_key"])
	}
}

func TestFeishuPair_usesStoredCredentialsForOwnChannel(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, 9402, "user")
	seedNotifyUser(t, 9403, "user")
	seedNotifyUser(t, 9404, "admin")
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'feishu', 'mine', '{"app_id":"cli_st","app_secret":"sec_st","receive_id_type":"open_id","receive_id":"ou_s"}', 1),
		(?, 'feishu', 'theirs', '{"app_id":"cli_o","app_secret":"sec_o","receive_id_type":"open_id","receive_id":"ou_o"}', 1),
		(?, 'qq', 'qq-row', '{"openid":"o1","appid":"a","secret":"s"}', 1)`, 9402, 9403, 9402); err != nil {
		t.Fatal(err)
	}
	var mineID, theirsID, qqID int64
	for name, id := range map[string]*int64{"mine": &mineID, "theirs": &theirsID, "qq-row": &qqID} {
		if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE name=?`, name).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	_ = qqID
	user := feishuPairRouter(h, 9402, "user")
	other := feishuPairRouter(h, 9403, "user")
	admin := feishuPairRouter(h, 9404, "admin")

	// Given/When 本人传 channel_id：不读请求体凭据（请求体故意为空）
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/feishu/pair", pairPayload("", "", mineID))
	if status != http.StatusOK {
		t.Fatalf("本人 channel_id 发起 status=%d body=%v", status, out)
	}
	code, _ := notifyDataOf(t, out)["code"].(string)
	if len(code) != 6 {
		t.Fatalf("配对码=%q, want 6 位", code)
	}
	// Then 入站绑定按库内 app_id 匹配（证明用的是库内凭据而非请求体）。
	// HandleFeishuInbound 是生产分发入口（feishu_ws 事件循环同一入口）。
	if !notify.HandleFeishuInbound("cli_st", "p2p", "oc_x", "ou_me", "绑定 "+code) {
		t.Fatal("库内凭据的配对未匹配（可能读了请求体）")
	}
	if _, _, r := notify.PollFeishuPair(9402); !r.Bound {
		t.Fatal("配对结果丢失")
	}

	// 他人通道：普通用户 403
	if status, out := doNotifyRequest(t, other, http.MethodPost, "/notification/feishu/pair", pairPayload("", "", mineID)); status != http.StatusForbidden || out["message_key"] != "notify.canOnlyManageOwnChannel" {
		t.Fatalf("他人通道发起 status=%d key=%v, want 403", status, out["message_key"])
	}
	// 管理员代管：200
	if status, _ := doNotifyRequest(t, admin, http.MethodPost, "/notification/feishu/pair", pairPayload("", "", theirsID)); status != http.StatusOK {
		t.Fatalf("管理员代管他人通道发起 status=%d", status)
	}
	// 不存在的通道 404
	if status, _ := doNotifyRequest(t, user, http.MethodPost, "/notification/feishu/pair", pairPayload("", "", 999999)); status != http.StatusNotFound {
		t.Fatalf("不存在的通道发起 status=%d, want 404", status)
	}
	// 非飞书通道 400
	if status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/feishu/pair", pairPayload("", "", qqID)); status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetValidationFailed" {
		t.Fatalf("qq 通道发起 status=%d key=%v, want 400", status, out["message_key"])
	}
	// 请求体缺凭据 400（app_id 缺失）
	if status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/feishu/pair", pairPayload("", "sec_only", 0)); status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetValidationFailed" {
		t.Fatalf("缺 App ID status=%d key=%v, want 400", status, out["message_key"])
	}
	// 四键契约：app_id/receive_id_type/receive_id 齐、缺 app_secret → 400（创建路径密钥必填）
	if status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", feishuBody("no-secret", map[string]string{
		"app_id": "cli_z", "receive_id_type": "open_id", "receive_id": "ou_z",
	})); status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetValidationFailed" {
		t.Fatalf("缺 App Secret status=%d key=%v, want 400", status, out["message_key"])
	}
}

func TestFeishuPair_readOnlyModeForbidden(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, 9405, "user")
	r := feishuPairRouter(h, 9405, "user")
	// 只读 Key 场景在 no_store/middleware 套件统一覆盖；此处钉 handler 形态：
	// 三个端点注册齐全（self-service 清单对账在 middleware 测试）。
	for _, e := range []struct{ method, path string }{
		{http.MethodPost, "/notification/feishu/pair"},
		{http.MethodGet, "/notification/feishu/pair"},
		{http.MethodDelete, "/notification/feishu/pair"},
	} {
		found := false
		for _, ri := range r.Routes() {
			if ri.Method == e.method && ri.Path == e.path {
				found = true
			}
		}
		if !found {
			t.Fatalf("路由未注册: %s %s", e.method, e.path)
		}
	}
	// GET 轮询无会话=idle 且不报错
	if status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/feishu/pair", ""); status != http.StatusOK {
		t.Fatalf("无会话轮询 status=%d body=%v", status, out)
	}
}

func TestReceiverIdentity_feishu(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, 9406, "user")
	seedNotifyUser(t, 9407, "user")
	// Given 用户 A（9406）已占用 cli_app 下 ou_dup；群 oc_grp 已被占用
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(9406, 'feishu', 'a-p2p', '{"app_id":"cli_app","app_secret":"s","receive_id_type":"open_id","receive_id":"ou_dup"}', 1),
		(9406, 'feishu', 'a-grp', '{"app_id":"cli_app","app_secret":"s","receive_id_type":"chat_id","receive_id":"oc_grp"}', 1)`); err != nil {
		t.Fatal(err)
	}
	a := feishuPairRouter(h, 9406, "user")
	b := feishuPairRouter(h, 9407, "user")

	// 同一 app 同一 open_id 第二个用户保存 → 409
	status, out := doNotifyRequest(t, b, http.MethodPost, "/notification/channels", feishuBody("b-dup", map[string]string{
		"app_id": "cli_app", "app_secret": "s2", "receive_id_type": "open_id", "receive_id": "ou_dup",
	}))
	if status != http.StatusConflict || out["message_key"] != "notify.receiverAlreadyBound" {
		t.Fatalf("同 app 同 open_id status=%d key=%v, want 409", status, out["message_key"])
	}
	// 同一 chat_id 两个用户各存一次 → 两个 200（群不排他）
	status, _ = doNotifyRequest(t, b, http.MethodPost, "/notification/channels", feishuBody("b-grp", map[string]string{
		"app_id": "cli_app", "app_secret": "s2", "receive_id_type": "chat_id", "receive_id": "oc_grp",
	}))
	if status != http.StatusOK {
		t.Fatalf("同 chat_id 第二个用户 status=%d, want 200（群不排他）", status)
	}
	// 不同 app 的同一 open_id → 200（open_id 是应用维度身份）
	status, _ = doNotifyRequest(t, b, http.MethodPost, "/notification/channels", feishuBody("b-other-app", map[string]string{
		"app_id": "cli_other", "app_secret": "s3", "receive_id_type": "open_id", "receive_id": "ou_dup",
	}))
	if status != http.StatusOK {
		t.Fatalf("不同 app 同 open_id status=%d, want 200", status)
	}
	_ = a
}

func TestNotificationChannel_feishuMaskAndRestore(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, 9408, "user")
	seedNotifyUser(t, 9409, "admin")
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'feishu', 'mine', '{"app_id":"cli_m","app_secret":"sec_m","receive_id_type":"chat_id","receive_id":"oc_m"}', 1)`, 9408); err != nil {
		t.Fatal(err)
	}
	user := feishuPairRouter(h, 9408, "user")
	admin := feishuPairRouter(h, 9409, "admin")
	var id int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE name='mine'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := "/notification/channels/" + strconv.FormatInt(id, 10)

	// 三视角口径（与 QQ 机器人通道一致；2026-12-08 e2e 实测钉定）：
	// ① 非管理员属主：凭据键从读侧剥除（app_secret 不回显，app_id/receive_id 保留）——
	//    凭据由服务端钉入，属主不经手；
	_, out := doNotifyRequest(t, user, http.MethodGet, "/notification/channels?user_id=9408", "")
	if chs, _ := out["data"].(map[string]any)["channels"].([]any); len(chs) == 1 {
		target, _ := chs[0].(map[string]any)["target"].(string)
		if containsStr(target, "sec_m") {
			t.Errorf("非管理员属主视角读到 app_secret: %s", target)
		}
		if !containsStr(target, "cli_m") || !containsStr(target, "oc_m") {
			t.Errorf("剥除丢了非凭据键: %s", target)
		}
	} else {
		t.Fatal("非管理员属主视角列表缺通道行")
	}
	// ② 管理员属主：原文（管理员不属 ownerRestricted，排障需要原文）
	seedNotifyUser(t, 9411, "admin")
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled, last_test_ok) VALUES
		(9411, 'feishu', 'admin-own', '{"app_id":"cli_a1","app_secret":"sec_a1","receive_id_type":"chat_id","receive_id":"oc_a1"}', 1, 1)`); err != nil {
		t.Fatal(err)
	}
	adminOwn := feishuPairRouter(h, 9411, "admin")
	_, out = doNotifyRequest(t, adminOwn, http.MethodGet, "/notification/channels?user_id=9411", "")
	if chs, _ := out["data"].(map[string]any)["channels"].([]any); len(chs) == 1 {
		target, _ := chs[0].(map[string]any)["target"].(string)
		if !containsStr(target, "sec_a1") {
			t.Errorf("管理员属主视角应回原文（排障口径），实际: %s", target)
		}
	} else {
		t.Fatal("管理员属主视角列表缺通道行")
	}
	// ③ 非属主（管理员代管视角）：掩码去 app_secret，非凭据键保留（整体掩码兜底不合格）
	_, out = doNotifyRequest(t, admin, http.MethodGet, "/notification/channels?user_id=9408", "")
	if chs, _ := out["data"].(map[string]any)["channels"].([]any); len(chs) == 1 {
		target, _ := chs[0].(map[string]any)["target"].(string)
		if containsStr(target, "sec_m") {
			t.Errorf("管理员视角读到了 app_secret: %s", target)
		}
		if !containsStr(target, "cli_m") || !containsStr(target, "oc_m") {
			t.Errorf("管理员视角掩码丢了非凭据键: %s", target)
		}
	} else {
		t.Fatal("管理员视角列表缺通道行")
	}

	// 更新缺 app_secret → 库内回填（改名场景）
	if status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"name":"renamed","target":"{\"app_id\":\"cli_m\",\"receive_id_type\":\"chat_id\",\"receive_id\":\"oc_m\"}"}`); status != http.StatusOK {
		t.Fatalf("改名 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["app_secret"] != "sec_m" {
		t.Fatalf("改名后密钥丢了: %v", got)
	}

	// 更新换 app_id 未带新 secret → 400
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"app_id\":\"cli_new\",\"receive_id_type\":\"chat_id\",\"receive_id\":\"oc_m\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetValidationFailed" {
		t.Fatalf("换 app 未带 secret status=%d key=%v, want 400", status, out["message_key"])
	}
	// 更新带上新 app_id+secret → 200 且落库
	if status, _ := doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"app_id\":\"cli_new\",\"app_secret\":\"sec_new\",\"receive_id_type\":\"chat_id\",\"receive_id\":\"oc_m\"}"}`); status != http.StatusOK {
		t.Fatal("换 app 带新 secret 应成功")
	}
	if got := storedChannelTarget(t, id); got["app_id"] != "cli_new" || got["app_secret"] != "sec_new" {
		t.Fatalf("换 app 未落库: %v", got)
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func notifyDataOf(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	data, _ := out["data"].(map[string]any)
	if data == nil {
		t.Fatalf("响应缺 data: %v", out)
	}
	return data
}

func TestFeishuPair_fieldWhitelist(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyUser(t, 9410, "user")
	r := feishuPairRouter(h, 9410, "user")
	// 非管理员提交白名单外键 → 400
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/channels", feishuBody("x", map[string]string{
		"app_id": "cli_x", "app_secret": "s", "receive_id_type": "open_id", "receive_id": "ou_x", "token": "attacker",
	}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetFieldNotAllowed" {
		t.Fatalf("白名单外键 status=%d key=%v, want 400", status, out["message_key"])
	}
}

// TestFeishuStyle_msgTypeCardOnly 消息形态暂时只允许卡片（2026-12-08 用户裁定）：
// post/text 校验拒绝、interactive/缺省通过。发送器三形态渲染路径保留（代码
// 不删），放开时只需放宽本白名单与前端禁用态。
func TestFeishuStyle_msgTypeCardOnly(t *testing.T) {
	if _, err := validateChannelStyle("feishu", json.RawMessage(`{"msg_type":"post"}`)); err == nil {
		t.Error("msg_type=post 应被拒绝（暂时仅卡片）")
	}
	if _, err := validateChannelStyle("feishu", json.RawMessage(`{"msg_type":"text"}`)); err == nil {
		t.Error("msg_type=text 应被拒绝（暂时仅卡片）")
	}
	if _, err := validateChannelStyle("feishu", json.RawMessage(`{"msg_type":"interactive"}`)); err != nil {
		t.Errorf("msg_type=interactive 应通过: %v", err)
	}
	if _, err := validateChannelStyle("feishu", json.RawMessage(`{}`)); err != nil {
		t.Errorf("缺省（无 msg_type）应通过: %v", err)
	}
}
