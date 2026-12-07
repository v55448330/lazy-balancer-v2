package handlers

// 通知通道对非管理员放开前的加固（2026-12-07 方案）：webhook 目标必须解析到公网
// （属主为非管理员时）、机器人通道不接受非管理员提交的凭据键、通道数上限、测试与
// 重发按用户限流、已送达的投递不可重发。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

const (
	hardeningAdminID = int64(700)
	hardeningUserID  = int64(701)
	hardeningUser2ID = int64(702)
)

// newChannelHardeningRouter 通道加固相关端点（登录用户 uid，指定角色）。含微信扫码登录
// 两个端点：保存微信通道一律要带本人扫码登录的机器人，通道用例靠它铺夹具。
func newChannelHardeningRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/wx/qr/start", h.StartWxQRLogin)
	r.GET("/notification/wx/qr/status", h.GetWxQRStatus)
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.GET("/notification/channels", h.ListNotificationChannels)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	r.POST("/notification/channels/:id/test", h.TestNotificationChannel)
	r.POST("/notification/deliveries/:id/resend", h.ResendNotificationDelivery)
	r.POST("/notification/rules/:id/test", h.TestNotificationRule)
	r.POST("/notification/daily/test", h.TestNotificationDaily)
	return r
}

func seedHardeningUsers(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES
		(?,'hard-admin','x','admin',1),(?,'hard-user','x','user',1),(?,'hard-user2','x','user',1)`,
		hardeningAdminID, hardeningUserID, hardeningUser2ID); err != nil {
		t.Fatalf("seed users: %v", err)
	}
}

func channelBody(typ, name string, target map[string]string) string {
	rawTarget, _ := json.Marshal(target)
	b, _ := json.Marshal(map[string]string{"type": typ, "name": name, "target": string(rawTarget)})
	return string(b)
}

func channelCountForUser(t *testing.T, userID int64) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels WHERE user_id=?`, userID).Scan(&n); err != nil {
		t.Fatalf("count channels: %v", err)
	}
	return n
}

// createdChannelID 取建通道响应里的 id。
func createdChannelID(t *testing.T, out map[string]any) int64 {
	t.Helper()
	data, _ := out["data"].(map[string]any)
	id, _ := data["id"].(float64)
	if id == 0 {
		t.Fatalf("建通道响应缺 id: %v", out)
	}
	return int64(id)
}

func storedChannelTarget(t *testing.T, id int64) map[string]any {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatalf("read channel: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("target 不是 JSON: %q", raw)
	}
	return m
}

func TestCreateNotificationChannel_nonAdminWebhookTargetMustBePublic(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	admin := newChannelHardeningRouter(h, hardeningAdminID, "admin")

	// When 非管理员逐个提交非公网目标（含本机 Caddy 管理接口与云元数据地址）
	for _, url := range []string{
		"http://127.0.0.1:2019/load", "http://10.0.0.1/hook", "http://192.168.1.1/hook",
		"http://169.254.169.254/latest", "http://[::1]:9/hook", "http://100.100.100.200/x",
	} {
		status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("webhook", "loop", map[string]string{"url": url}))
		if status != http.StatusBadRequest || out["message_key"] != "notify.webhookTargetNotAllowed" {
			t.Errorf("%s: status=%d key=%v, want 400 notify.webhookTargetNotAllowed", url, status, out["message_key"])
		}
	}

	// Then 一行都没落库
	if got := channelCountForUser(t, hardeningUserID); got != 0 {
		t.Fatalf("非公网目标落库 %d 行, want 0", got)
	}

	// 公网地址放行
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("webhook", "public", map[string]string{"url": "http://93.184.216.34/hook"}))
	if status != http.StatusOK {
		t.Fatalf("公网目标 status=%d body=%v, want 200", status, out)
	}

	// 回归形状：管理员属主的内网通道不受限（内网 webhook 是合法用法）
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("webhook", "admin-loop", map[string]string{"url": "http://127.0.0.1:2019/load"}))
	if status != http.StatusOK {
		t.Fatalf("管理员内网目标 status=%d body=%v, want 200", status, out)
	}
}

func TestUpdateNotificationChannel_webhookTargetRuleFollowsOwner(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	admin := newChannelHardeningRouter(h, hardeningAdminID, "admin")
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("webhook", "mine", map[string]string{"url": "http://93.184.216.34/hook"}))
	if status != http.StatusOK {
		t.Fatalf("前置建通道 status=%d body=%v", status, out)
	}
	id := createdChannelID(t, out)
	loop := `{"target":"{\"url\":\"http://127.0.0.1:2019/load\"}"}`

	// When/Then 非管理员属主把目标改成回环地址 → 拒
	status, out = doNotifyRequest(t, user, http.MethodPut, fmt.Sprintf("/notification/channels/%d", id), loop)
	if status != http.StatusBadRequest || out["message_key"] != "notify.webhookTargetNotAllowed" {
		t.Fatalf("属主改回环目标 status=%d key=%v, want 400 notify.webhookTargetNotAllowed", status, out["message_key"])
	}
	// 管理员代管把非管理员属主的通道改成回环地址 → 同样拒绝（按属主算）
	status, out = doNotifyRequest(t, admin, http.MethodPut, fmt.Sprintf("/notification/channels/%d", id), loop)
	if status != http.StatusBadRequest || out["message_key"] != "notify.webhookTargetNotAllowed" {
		t.Fatalf("管理员代管改他人通道为回环 status=%d key=%v, want 400 notify.webhookTargetNotAllowed", status, out["message_key"])
	}
	if got := storedChannelTarget(t, id)["url"]; got != "http://93.184.216.34/hook" {
		t.Fatalf("被拒的更新落库了: %v", got)
	}

	// 回归形状：管理员自己名下的通道改成回环地址 → 允许
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("webhook", "admin-own", map[string]string{"url": "http://93.184.216.35/hook"}))
	if status != http.StatusOK {
		t.Fatalf("前置管理员建通道 status=%d body=%v", status, out)
	}
	adminID := createdChannelID(t, out)
	status, out = doNotifyRequest(t, admin, http.MethodPut, fmt.Sprintf("/notification/channels/%d", adminID), loop)
	if status != http.StatusOK {
		t.Fatalf("管理员改自己的通道为回环 status=%d body=%v, want 200", status, out)
	}
}

func TestNotificationChannel_nonAdminCannotSupplyBotCredentials(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	// 全局 QQ 机器人凭据已配置：非管理员保存时不得把它钉进通道
	if err := notify.SaveQQBotCredentials("global-app", "global-sec"); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	t.Cleanup(func() { _ = notify.ClearQQBotCredentials() })
	// 全局微信登录凭据同样已配置：非管理员保存时不得回退到它（2026-12-08 裁定）
	if err := notify.SetSettings(map[string]string{
		notify.KeyWxBotCred: `{"token":"global-wx","baseUrl":"http://wx","accountId":"global-wx-bot","userId":"global-wx-user"}`,
	}); err != nil {
		t.Fatalf("set global wx cred: %v", err)
	}
	t.Cleanup(func() { _ = notify.SetSettings(map[string]string{notify.KeyWxBotCred: ""}) })
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	admin := newChannelHardeningRouter(h, hardeningAdminID, "admin")

	// When/Then 非管理员提交凭据键 → 拒（不回显值）
	for _, c := range []struct {
		typ    string
		target map[string]string
	}{
		{"qq", map[string]string{"openid": "o1", "appid": "attacker-app", "secret": "attacker-sec"}},
		{"wx_clawbot", map[string]string{"receiver": "r1", "token": "attacker-token"}},
		{"wx_clawbot", map[string]string{"receiver": "r1", "baseurl": "http://127.0.0.1:9"}},
		{"wx_clawbot", map[string]string{"receiver": "r1", "account_id": "a", "user_id": "u"}},
		// 发送侧按结构体标签解码凭据（JSON 键不区分大小写）：大小写变体同样是凭据键
		{"qq", map[string]string{"openid": "o1", "AppID": "attacker-app", "Secret": "attacker-sec"}},
		{"wx_clawbot", map[string]string{"receiver": "r1", "Token": "attacker-token"}},
		{"wx_clawbot", map[string]string{"receiver": "r1", "BaseURL": "http://127.0.0.1:9", "AccountID": "attacker-a"}},
		// 白名单：非管理员只能提交接收者键，其余键（哪怕不是已知凭据键）一律拒
		{"wx_clawbot", map[string]string{"receiver": "r1", "note": "attacker-note"}},
	} {
		status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody(c.typ, "bot", c.target))
		if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetFieldNotAllowed" {
			t.Errorf("%s %v: status=%d key=%v, want 400 notify.channelTargetFieldNotAllowed", c.typ, c.target, status, out["message_key"])
		}
		if body, _ := json.Marshal(out); strings.Contains(string(body), "attacker-") {
			t.Errorf("%s %v: 回执回显了凭据值: %s", c.typ, c.target, body)
		}
	}
	if got := channelCountForUser(t, hardeningUserID); got != 0 {
		t.Fatalf("带凭据键的通道落库 %d 行, want 0", got)
	}

	// 非管理员只给接收者且本人已扫码绑定 → 保存成功；钉的是本人绑定的机器人，不是全局
	// （2026-12-07 裁定：QQ 通道一律带属主自己绑定的机器人）
	setOwnQQBind(t, hardeningUserID, qqBoundCred{AppID: "own-app", Secret: "own-sec", OpenID: "o1"})
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "my-qq", map[string]string{"openid": "o1"}))
	if status != http.StatusOK {
		t.Fatalf("非管理员建 QQ 通道 status=%d body=%v", status, out)
	}
	qqTarget := storedChannelTarget(t, createdChannelID(t, out))
	if len(qqTarget) != 3 || qqTarget["openid"] != "o1" || qqTarget["appid"] != "own-app" || qqTarget["secret"] != "own-sec" {
		t.Fatalf("非管理员 QQ 通道目标=%v, want 接收者 + 本人绑定的机器人凭据", qqTarget)
	}
	// 微信同理（2026-12-08 裁定）：只给接收者、本人没扫码 → 提示先扫码，不钉全局
	status, out = doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "my-wx", map[string]string{"receiver": "r1"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("非管理员没扫码建微信通道 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}

	// 管理员没有本人绑定、也没提交凭据 → 不再钉全局，提示先扫码（裁定同上）
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("qq", "admin-qq", map[string]string{"openid": "o2"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.qqBindRequired" {
		t.Fatalf("管理员未绑定 status=%d key=%v, want 400 notify.qqBindRequired", status, out["message_key"])
	}
}

func TestListNotificationChannels_hidesBotCredentialsFromNonAdmin(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	// Given 非管理员名下两条带凭据的机器人通道（管理员替其建的存量形态）
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'qq', 'legacy-qq', '{"openid":"o9","appid":"global-app","secret":"global-sec"}', 1),
		(?, 'wx_clawbot', 'legacy-wx', '{"receiver":"r9","token":"tk","baseurl":"http://x","account_id":"a","user_id":"u"}', 1)`, hardeningUserID, hardeningUserID); err != nil {
		t.Fatal(err)
	}
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	admin := newChannelHardeningRouter(h, hardeningAdminID, "admin")

	// When 非管理员（属主本人）查看
	_, out := doNotifyRequest(t, user, http.MethodGet, "/notification/channels", "")
	channels, _ := out["data"].(map[string]any)["channels"].([]any)
	if len(channels) != 2 {
		t.Fatalf("非管理员可见通道数=%d, want 2", len(channels))
	}
	for _, raw := range channels {
		target, _ := raw.(map[string]any)["target"].(string)
		for _, secret := range []string{"global-sec", "global-app", `"token"`, `"tk"`, `"baseurl"`, `"account_id"`, `"user_id"`, `"appid"`, `"secret"`} {
			if strings.Contains(target, secret) {
				t.Errorf("非管理员读到了凭据键 %s: %s", secret, target)
			}
		}
		if !strings.Contains(target, "o9") && !strings.Contains(target, "r9") {
			t.Errorf("接收者被一并抹掉: %s", target)
		}
	}

	// 回归形状：管理员（非属主）视角口径不变——仍是既有的整体首尾脱敏，凭据读不走
	_, out = doNotifyRequest(t, admin, http.MethodGet, "/notification/channels?user_id=701", "")
	channels, _ = out["data"].(map[string]any)["channels"].([]any)
	if len(channels) != 2 {
		t.Fatalf("管理员可见通道数=%d, want 2", len(channels))
	}
	for _, raw := range channels {
		row := raw.(map[string]any)
		var stored string
		if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE id=?`, int64(row["id"].(float64))).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		target, _ := row["target"].(string)
		if target != maskEdges(stored) || row["target_masked"] != true {
			t.Errorf("管理员视角 %v target=%q masked=%v, want 既有的整体首尾脱敏 %q", row["type"], target, row["target_masked"], maskEdges(stored))
		}
	}
}

func TestUpdateNotificationChannel_keepsStoredBotCredentialsForNonAdminOwner(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	// Given 非管理员名下一条带凭据的存量通道（管理员替他建的形态），此前测试通过
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled, last_test_ok) VALUES (?, 'qq', 'legacy-qq', ?, 1, 1)`,
		hardeningUserID, `{"openid":"o9","appid":"global-app","secret":"global-sec"}`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	admin := newChannelHardeningRouter(h, hardeningAdminID, "admin")

	// When/Then 属主改接收者：新 openid 必须来自本人绑定（2026-12-07 裁定）——没有绑定
	// 就拒并提示先扫码；旧机器人的凭据不会配到新 openid 上
	path := fmt.Sprintf("/notification/channels/%d", id)
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"openid\":\"o-new\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.qqBindRequired" {
		t.Fatalf("改成未绑定的 openid status=%d key=%v, want 400 notify.qqBindRequired", status, out["message_key"])
	}
	// 有本人绑定 → 保存，钉的是本人绑定的机器人（不是库内旧的那对）
	setOwnQQBind(t, hardeningUserID, qqBoundCred{AppID: "own-app", Secret: "own-sec", OpenID: "o-new"})
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"openid\":\"o-new\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("属主改接收者 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["openid"] != "o-new" || got["appid"] != "own-app" || got["secret"] != "own-sec" {
		t.Fatalf("改接收者后未用本人绑定的机器人: %v", got)
	}
	// 目标变更会清掉测试结论（既有口径）；下面验证「改名不算目标变更」前先把结论置为通过
	if _, err := db.DB.Exec(`UPDATE notification_channels SET last_test_ok=1 WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}

	// 属主只改名字（target 原样回写去掉凭据后的串）→ 目标逐字节不变，测试结论不被清
	var before string
	if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE id=?`, id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	status, out = doNotifyRequest(t, user, http.MethodPut, fmt.Sprintf("/notification/channels/%d", id), `{"name":"renamed","target":"{\"openid\":\"o-new\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("属主改名 status=%d body=%v", status, out)
	}
	var after string
	var testOK int
	if err := db.DB.QueryRow(`SELECT target, last_test_ok FROM notification_channels WHERE id=?`, id).Scan(&after, &testOK); err != nil {
		t.Fatal(err)
	}
	if after != before || testOK != 1 {
		t.Fatalf("改名被当成目标变更: target %q→%q last_test_ok=%d, want 不变且 1", before, after, testOK)
	}

	// 属主自己提交凭据键 → 拒，库内不变
	status, out = doNotifyRequest(t, user, http.MethodPut, fmt.Sprintf("/notification/channels/%d", id), `{"target":"{\"openid\":\"o-new\",\"secret\":\"mine\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetFieldNotAllowed" {
		t.Fatalf("属主提交凭据键 status=%d key=%v, want 400 notify.channelTargetFieldNotAllowed", status, out["message_key"])
	}
	if got := storedChannelTarget(t, id)["secret"]; got != "own-sec" {
		t.Fatalf("被拒的更新落库了: %v", got)
	}

	// 回归形状：管理员替属主换凭据 → 以提交为准
	status, out = doNotifyRequest(t, admin, http.MethodPut, fmt.Sprintf("/notification/channels/%d", id), `{"target":"{\"openid\":\"o-new\",\"appid\":\"bot-b\",\"secret\":\"sec-b\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("管理员替属主换凭据 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["appid"] != "bot-b" || got["secret"] != "sec-b" {
		t.Fatalf("管理员提交的凭据未生效: %v", got)
	}
}

func TestCreateNotificationChannel_capsChannelsPerUser(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	for i := range maxChannelsPerUser {
		if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'email', ?, ?, 1)`,
			hardeningUser2ID, fmt.Sprintf("cap-%d", i), fmt.Sprintf(`{"email":"cap%d@example.com"}`, i)); err != nil {
			t.Fatal(err)
		}
	}
	user2 := newChannelHardeningRouter(h, hardeningUser2ID, "user")
	user1 := newChannelHardeningRouter(h, hardeningUserID, "user")

	// When 第 maxChannelsPerUser+1 条
	status, out := doNotifyRequest(t, user2, http.MethodPost, "/notification/channels", channelBody("webhook", "over", map[string]string{"url": "http://93.184.216.34/hook"}))
	// Then 拒，带上限值
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelLimitReached" {
		t.Fatalf("超限 status=%d key=%v, want 400 notify.channelLimitReached", status, out["message_key"])
	}
	if params, _ := out["message_params"].([]any); len(params) != 1 || params[0] != fmt.Sprint(maxChannelsPerUser) {
		t.Fatalf("message_params=%v, want [%d]", out["message_params"], maxChannelsPerUser)
	}
	// 回归形状：别的用户不受影响
	status, out = doNotifyRequest(t, user1, http.MethodPost, "/notification/channels", channelBody("webhook", "other", map[string]string{"url": "http://93.184.216.34/hook"}))
	if status != http.StatusOK {
		t.Fatalf("另一用户建通道 status=%d body=%v, want 200", status, out)
	}
}

func TestNotificationTestEndpoints_sharePerUserRateLimit(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	services.ResetNotifyActionWindowForTest()
	t.Cleanup(services.ResetNotifyActionWindowForTest)
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	user2 := newChannelHardeningRouter(h, hardeningUser2ID, "user")
	ruleTest := "/notification/rules/" + certGroupID(t) + "/test"

	// Given 窗口内已用满（规则测试只入队、不外发）
	for i := range notifyTestRateLimit {
		status, out := doNotifyRequest(t, user, http.MethodPost, ruleTest, "")
		if status == http.StatusTooManyRequests {
			t.Fatalf("窗口内第 %d 次就被限流: %v", i+1, out)
		}
	}

	// Then 第 notifyTestRateLimit+1 次 → 429；同一桶的通道测试、日报测试同样 429（不再外发）
	for _, probe := range []struct{ name, method, path, body string }{
		{"规则测试", http.MethodPost, ruleTest, ""},
		{"通道测试", http.MethodPost, "/notification/channels/999999/test", "{}"},
		{"日报测试", http.MethodPost, "/notification/daily/test", ""},
	} {
		status, out := doNotifyRequest(t, user, probe.method, probe.path, probe.body)
		if status != http.StatusTooManyRequests || out["message_key"] != "notify.testRateLimited" {
			t.Errorf("%s status=%d key=%v, want 429 notify.testRateLimited", probe.name, status, out["message_key"])
		}
	}

	// 回归形状：另一用户不受影响
	status, out := doNotifyRequest(t, user2, http.MethodPost, ruleTest, "")
	if status == http.StatusTooManyRequests {
		t.Fatalf("另一用户被牵连限流: %v", out)
	}
}

func TestResendNotificationDelivery_sentIsNotResendableAndRateLimited(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	services.ResetNotifyActionWindowForTest()
	t.Cleanup(services.ResetNotifyActionWindowForTest)
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	resend := func(id int64) (int, map[string]any) {
		return doNotifyRequest(t, user, http.MethodPost, fmt.Sprintf("/notification/deliveries/%d/resend", id), "")
	}

	// 已送达的投递没有重发语义
	sentID := seedSemanticsDelivery(t, hardeningUserID, "sent", 0)
	status, out := resend(sentID)
	if status != http.StatusConflict || out["message_key"] != "notify.deliveryNotResendable" {
		t.Fatalf("sent 行重发 status=%d key=%v, want 409 notify.deliveryNotResendable", status, out["message_key"])
	}

	// Given 窗口内已重发 notifyResendRateLimit 条失败行
	for i := range notifyResendRateLimit {
		status, out := resend(seedSemanticsDelivery(t, hardeningUserID, "failed", 0))
		if status != http.StatusOK {
			t.Fatalf("窗口内第 %d 次重发 status=%d body=%v", i+1, status, out)
		}
	}
	// Then 第 notifyResendRateLimit+1 次 → 429
	status, out = resend(seedSemanticsDelivery(t, hardeningUserID, "failed", 0))
	if status != http.StatusTooManyRequests || out["message_key"] != "notify.resendRateLimited" {
		t.Fatalf("超限重发 status=%d key=%v, want 429 notify.resendRateLimited", status, out["message_key"])
	}
}

// newQQBindRoleRouter QQ 绑定码两个端点（登录用户 uid，指定角色）。
func newQQBindRoleRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.POST("/notification/qq/bind-code", h.PostQQBindCode)
	r.GET("/notification/qq/bind-code", h.GetQQBindCode)
	return r
}

func TestQQBind_nonAdminBindDoesNotBecomeGlobalBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	env := setupQQBindMock(t)
	env.appID, env.secret, env.openid = "OWN-APP", "OWN-SEC", "o-scanner"
	t.Cleanup(func() { _ = notify.ClearQQBotCredentials() })
	if _, _, ok := notify.QQBotCredentialsPair(); ok {
		t.Fatal("前置：全局 QQ 机器人凭据应未配置")
	}
	user := newQQBindRoleRouter(h, hardeningUserID, "user")
	admin := newQQBindRoleRouter(h, hardeningAdminID, "admin")
	bind := func(r *gin.Engine, who string) {
		t.Helper()
		if status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/qq/bind-code", ""); status != http.StatusOK {
			t.Fatalf("%s 取绑定码 status=%d body=%v", who, status, out)
		}
		status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/qq/bind-code", "")
		if status != http.StatusOK || out["data"].(map[string]any)["bound"] != true {
			t.Fatalf("%s 轮询绑定 status=%d body=%v, want bound", who, status, out)
		}
	}

	// When 非管理员完成一次扫码绑定（签发的机器人归扫码人）
	bind(user, "非管理员")
	// Then 他的机器人没有成为全局机器人（入站 WS 鉴权单源与全局回退凭据都不得被非管理员定义）
	if appID, _, ok := notify.QQBotCredentialsPair(); ok {
		t.Fatalf("非管理员的绑定写进了全局机器人凭据: appid=%s", appID)
	}

	// 回归形状：管理员的绑定照旧可以定全局
	bind(admin, "管理员")
	if appID, _, ok := notify.QQBotCredentialsPair(); !ok || appID != "OWN-APP" {
		t.Fatalf("管理员的绑定未写入全局凭据: ok=%v appid=%q", ok, appID)
	}
}

func TestCreateNotificationChannel_nonAdminQQPinsOnlyOwnBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	if err := notify.SaveQQBotCredentials("global-app", "global-sec"); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	t.Cleanup(func() { _ = notify.ClearQQBotCredentials() })
	// Given 用户本人刚扫码绑定了一个机器人（openid 归属这个机器人，不是全局那个）
	qqTaskMu.Lock()
	oldBound := qqBoundByUser
	qqBoundByUser = map[int64]qqBoundCred{hardeningUserID: {AppID: "own-app", Secret: "own-sec", OpenID: "o-own"}}
	qqTaskMu.Unlock()
	t.Cleanup(func() {
		qqTaskMu.Lock()
		qqBoundByUser = oldBound
		qqTaskMu.Unlock()
	})
	user := newChannelHardeningRouter(h, hardeningUserID, "user")

	// When/Then 保存本人绑定的 openid → 钉的是本人绑定的机器人（openid 是机器人维度的标识，
	// 必须由签发它的机器人发送），不是全局
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "my-qq", map[string]string{"openid": "o-own"}))
	if status != http.StatusOK {
		t.Fatalf("建 QQ 通道 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["appid"] != "own-app" || got["secret"] != "own-sec" || got["openid"] != "o-own" {
		t.Fatalf("未钉本人绑定的机器人: %v", got)
	}

	// openid 与本人绑定对不上、本人名下也没有同一 openid 的通道 → 提示先扫码，绝不回退全局
	// （2026-12-07 裁定：QQ 通道一律带属主自己绑定的机器人）
	status, out = doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "other-qq", map[string]string{"openid": "o-other"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.qqBindRequired" {
		t.Fatalf("openid 对不上 status=%d key=%v, want 400 notify.qqBindRequired", status, out["message_key"])
	}
	if got := channelCountForUser(t, hardeningUserID); got != 1 {
		t.Fatalf("未绑定的 openid 落库了: %d 行, want 1", got)
	}
}

func TestQQBindCode_rateLimitedPerUser(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	setupQQBindMock(t)
	services.ResetNotifyActionWindowForTest()
	user := newQQBindRoleRouter(h, hardeningUserID, "user")
	user2 := newQQBindRoleRouter(h, hardeningUser2ID, "user")

	// Given 窗口内已取满（每次取码都会外呼 QQ 的建码接口）
	for i := range notifyBindRateLimit {
		if status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/qq/bind-code", ""); status != http.StatusOK {
			t.Fatalf("窗口内第 %d 次取码 status=%d body=%v", i+1, status, out)
		}
	}
	// Then 第 notifyBindRateLimit+1 次 → 429；另一用户不受影响
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/qq/bind-code", "")
	if status != http.StatusTooManyRequests || out["message_key"] != "notify.bindRateLimited" {
		t.Fatalf("超限取码 status=%d key=%v, want 429 notify.bindRateLimited", status, out["message_key"])
	}
	if status, out := doNotifyRequest(t, user2, http.MethodPost, "/notification/qq/bind-code", ""); status == http.StatusTooManyRequests {
		t.Fatalf("另一用户被牵连限流: %v", out)
	}
}

func TestBotChannelCredentialKeys_receiverOnlyAndCaseInsensitive(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	// Given 非管理员名下一条带「大小写变体」凭据键的存量通道（管理员经接口替他建的形态）
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'wx_clawbot', 'legacy-wx', ?, 1)`,
		hardeningUserID, `{"receiver":"r9","Token":"tk","BaseURL":"http://x","AccountID":"a","UserID":"u"}`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	path := fmt.Sprintf("/notification/channels/%d", id)

	// When/Then 属主查看 → 变体键的键名与值都不出现，接收者保留
	_, out := doNotifyRequest(t, user, http.MethodGet, "/notification/channels", "")
	channels, _ := out["data"].(map[string]any)["channels"].([]any)
	if len(channels) != 1 {
		t.Fatalf("属主可见通道数=%d, want 1", len(channels))
	}
	target, _ := channels[0].(map[string]any)["target"].(string)
	for _, leak := range []string{"tk", "http://x", "Token", "token", "BaseURL", "baseurl", "AccountID", "UserID", "account_id"} {
		if strings.Contains(target, leak) {
			t.Errorf("属主读到了凭据 %q: %s", leak, target)
		}
	}
	if !strings.Contains(target, "r9") {
		t.Errorf("接收者被一并抹掉: %s", target)
	}

	// 属主只改名、回写的接收者不变（不带凭据键）→ 库内变体键的凭据原样保留
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"name":"renamed","target":"{\"receiver\":\"r9\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("属主改名 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["receiver"] != "r9" || got["Token"] != "tk" || got["BaseURL"] != "http://x" {
		t.Fatalf("改名后库内凭据丢了: %v", got)
	}

	// 属主改接收者（回写不带凭据键）→ 拒：库内凭据不得被带到别的接收者身上，行不变
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"receiver\":\"r-new\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("属主改接收者 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := storedChannelTarget(t, id); got["receiver"] != "r9" || got["Token"] != "tk" {
		t.Fatalf("被拒的改接收者落库了: %v", got)
	}

	// 属主自己提交凭据键（含变体写法）→ 拒，库内不变
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"receiver\":\"r-x\",\"tOkEn\":\"mine\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetFieldNotAllowed" {
		t.Fatalf("属主提交变体凭据键 status=%d key=%v, want 400 notify.channelTargetFieldNotAllowed", status, out["message_key"])
	}
	if got := storedChannelTarget(t, id); got["receiver"] != "r9" || got["Token"] != "tk" {
		t.Fatalf("被拒的更新落库了: %v", got)
	}
}

// newBindSessionRoleRouter 绑定会话三个端点（登录用户 uid，指定角色）。
func newBindSessionRoleRouter(h *Handlers, uid int64, role string) *gin.Engine {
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
	return r
}

func TestBindSession_cannotStealAnotherUsersSessionAndIsRateLimited(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	// 绑定会话按属主隔离：两人绑定了同一个 QQ 身份（同一 appid + openid——一个 QQ 绑了
	// 两个面板账号），会话键因此相同；后来的一方不得覆盖先到的那次。
	setOwnQQBinds(t, map[int64]qqBoundCred{
		hardeningUserID:  {AppID: "a166f4-bot", Secret: "s", OpenID: "a166f4-victim"},
		hardeningUser2ID: {AppID: "a166f4-bot", Secret: "s", OpenID: "a166f4-victim"},
	})
	victim := newBindSessionRoleRouter(h, hardeningUserID, "user")
	attacker := newBindSessionRoleRouter(h, hardeningUser2ID, "user")
	body := `{"type":"qq","scanner_id":"a166f4-victim","bot_key":"a166f4-bot"}`
	poll := "/notification/bind-session?type=qq&scanner_id=a166f4-victim&bot_key=a166f4-bot"

	// Given 受害者有一个进行中的绑定会话
	if status, out := doNotifyRequest(t, victim, http.MethodPost, "/notification/bind-session", body); status != http.StatusOK {
		t.Fatalf("受害者发起绑定会话 status=%d body=%v", status, out)
	}
	// When/Then 另一个用户用同样的三元组发起 → 拒，不得覆盖
	status, out := doNotifyRequest(t, attacker, http.MethodPost, "/notification/bind-session", body)
	if status != http.StatusConflict || out["message_key"] != "notify.bindSessionTaken" {
		t.Fatalf("他人覆盖绑定会话 status=%d key=%v, want 409 notify.bindSessionTaken", status, out["message_key"])
	}
	_, out = doNotifyRequest(t, victim, http.MethodGet, poll, "")
	if phase, _ := out["data"].(map[string]any)["phase"].(string); phase != "awaiting_message" {
		t.Fatalf("受害者的会话被动了: phase=%q", phase)
	}
	_, out = doNotifyRequest(t, attacker, http.MethodGet, poll, "")
	if phase, _ := out["data"].(map[string]any)["phase"].(string); phase != "idle" {
		t.Fatalf("攻击者拿到了受害者的会话: phase=%q", phase)
	}
	// 受害者自己重走流程仍然可以
	if status, out := doNotifyRequest(t, victim, http.MethodPost, "/notification/bind-session", body); status != http.StatusOK {
		t.Fatalf("属主重新发起 status=%d body=%v", status, out)
	}
	// 取消：属主 200；他人取消是 no-op（也是 200），不改动受害者的会话
	if status, out := doNotifyRequest(t, attacker, http.MethodDelete, poll, ""); status != http.StatusOK {
		t.Fatalf("他人取消 status=%d body=%v, want 200（no-op）", status, out)
	}
	_, out = doNotifyRequest(t, victim, http.MethodGet, poll, "")
	if phase, _ := out["data"].(map[string]any)["phase"].(string); phase != "awaiting_message" {
		t.Fatalf("他人取消动了受害者的会话: phase=%q", phase)
	}
	if status, out := doNotifyRequest(t, victim, http.MethodDelete, poll, ""); status != http.StatusOK {
		t.Fatalf("属主取消 status=%d body=%v", status, out)
	}

	// 发起绑定会话按用户限流：每次新增一个保留 10 分钟的内存条目并唤醒一次对账。
	// 发起会话要求扫码者就是本人绑定记录里的 openid：每一轮换一条绑定记录。
	own := `{"type":"qq","scanner_id":"a166f4-own-%d","bot_key":"a166f4-bot"}`
	// 攻击者在本测试开头已经发起过 1 次（那次被拒，但额度照占）：这里再发 limit-1 次
	for i := range notifyBindSessionRateLimit - 1 {
		qqTaskMu.Lock()
		qqBoundByUser[hardeningUser2ID] = qqBoundCred{AppID: "a166f4-bot", Secret: "s", OpenID: fmt.Sprintf("a166f4-own-%d", i)}
		qqTaskMu.Unlock()
		if status, out := doNotifyRequest(t, attacker, http.MethodPost, "/notification/bind-session", fmt.Sprintf(own, i)); status != http.StatusOK {
			t.Fatalf("窗口内第 %d 次发起 status=%d body=%v", i+1, status, out)
		}
	}
	status, out = doNotifyRequest(t, attacker, http.MethodPost, "/notification/bind-session", fmt.Sprintf(own, 99))
	if status != http.StatusTooManyRequests || out["message_key"] != "notify.bindRateLimited" {
		t.Fatalf("超限发起绑定会话 status=%d key=%v, want 429 notify.bindRateLimited", status, out["message_key"])
	}
}

func TestQQBindCode_pollIsRateLimitedOnlyWhenItCallsOut(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	setupQQBindMock(t)
	user := newQQBindRoleRouter(h, hardeningUserID, "user")
	// 同包前序用例可能给该用户留下未过期的绑定任务（包级内存 map）：从「无任务」起算
	qqTaskMu.Lock()
	oldTasks := qqTaskByUser
	qqTaskByUser = map[int64]*notify.BindTask{}
	qqTaskMu.Unlock()
	t.Cleanup(func() {
		qqTaskMu.Lock()
		qqTaskByUser = oldTasks
		qqTaskMu.Unlock()
	})

	// 没有进行中的绑定任务：轮询不外呼，不计入限流
	for i := range 200 {
		if status, out := doNotifyRequest(t, user, http.MethodGet, "/notification/qq/bind-code", ""); status != http.StatusOK {
			t.Fatalf("无任务轮询第 %d 次 status=%d body=%v", i+1, status, out)
		}
	}
	// 桩只要拿到 32 字节密钥就立刻回「已完成」，任务会被第一次轮询消费掉；这里直接放
	// 一个密钥长度不对的任务，让桩一直回「进行中」——每次轮询都外呼、都占额度。
	qqTaskMu.Lock()
	qqTaskByUser[hardeningUserID] = &notify.BindTask{Key: make([]byte, 8), TaskID: "TASK_PENDING", CreatedAt: time.Now()}
	qqTaskMu.Unlock()
	for i := range notifyQQPollRateLimit {
		if status, out := doNotifyRequest(t, user, http.MethodGet, "/notification/qq/bind-code", ""); status != http.StatusOK {
			t.Fatalf("窗口内第 %d 次轮询 status=%d body=%v", i+1, status, out)
		}
	}
	status, out := doNotifyRequest(t, user, http.MethodGet, "/notification/qq/bind-code", "")
	if status != http.StatusTooManyRequests || out["message_key"] != "notify.bindRateLimited" {
		t.Fatalf("超限轮询 status=%d key=%v, want 429 notify.bindRateLimited", status, out["message_key"])
	}
}
