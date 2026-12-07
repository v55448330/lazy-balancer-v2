package handlers

// 机器人统一（批 A，2026-12-07 用户裁定）：QQ 通道一律带属主自己绑定的机器人，保存不再
// 回退钉全局；一个接收身份只属一个用户，冲突回 409 并写明是谁。

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

// setOwnQQBind 模拟「本人刚扫码绑定」的内存记录（生产由取码轮询完成时写入；重启即丢）。
func setOwnQQBind(t *testing.T, uid int64, cred qqBoundCred) {
	t.Helper()
	qqTaskMu.Lock()
	old := qqBoundByUser
	qqBoundByUser = map[int64]qqBoundCred{uid: cred}
	qqTaskMu.Unlock()
	t.Cleanup(func() {
		qqTaskMu.Lock()
		qqBoundByUser = old
		qqTaskMu.Unlock()
	})
}

func seedGlobalQQBot(t *testing.T) {
	t.Helper()
	if err := notify.SaveQQBotCredentials("global-app", "global-sec"); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	t.Cleanup(func() { _ = notify.ClearQQBotCredentials() })
}

// storedChannelName 读通道名（断言被拒的更新没有留下「名字已改」的半更新行）。
func storedChannelName(t *testing.T, id int64) string {
	t.Helper()
	var name string
	if err := db.DB.QueryRow(`SELECT name FROM notification_channels WHERE id=?`, id).Scan(&name); err != nil {
		t.Fatalf("read channel name %d: %v", id, err)
	}
	return name
}

func TestCreateNotificationChannel_qqRequiresOwnBoundBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	seedGlobalQQBot(t)
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	admin := newChannelHardeningRouter(h, hardeningAdminID, "admin")

	// When/Then 没有本人扫码绑定 → 拒并提示先扫码（不钉全局）
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "unbound", map[string]string{"openid": "o-new"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.qqBindRequired" {
		t.Fatalf("未绑定的 openid status=%d key=%v, want 400 notify.qqBindRequired", status, out["message_key"])
	}
	if got := channelCountForUser(t, hardeningUserID); got != 0 {
		t.Fatalf("未绑定的 QQ 通道落库 %d 行, want 0", got)
	}
	// 管理员同样：没绑定也没提交凭据 → 拒（此前会钉全局）
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("qq", "admin-unbound", map[string]string{"openid": "o-admin"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.qqBindRequired" {
		t.Fatalf("管理员未绑定 status=%d key=%v, want 400 notify.qqBindRequired", status, out["message_key"])
	}

	// 回归形状：管理员显式提交凭据 → 按提交保存
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("qq", "admin-explicit", map[string]string{"openid": "o-admin", "appid": "a-app", "secret": "a-sec"}))
	if status != http.StatusOK {
		t.Fatalf("管理员显式提交凭据 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["appid"] != "a-app" || got["secret"] != "a-sec" {
		t.Fatalf("管理员提交的凭据未按提交保存: %v", got)
	}

	// 回归形状：非管理员有本人扫码绑定 → 钉的是本人的
	setOwnQQBind(t, hardeningUserID, qqBoundCred{AppID: "own-app", Secret: "own-sec", OpenID: "o-own"})
	status, out = doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "own", map[string]string{"openid": "o-own"}))
	if status != http.StatusOK {
		t.Fatalf("本人绑定后保存 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["appid"] != "own-app" || got["secret"] != "own-sec" {
		t.Fatalf("未钉本人绑定的机器人: %v", got)
	}
}

func TestCreateNotificationChannel_qqReusesOwnChannelCredentialsWhenBindRecordIsGone(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	seedGlobalQQBot(t)
	// Given 属主名下已有一条带凭据的 QQ 通道（上次绑定后保存的），内存里的绑定记录已随重启丢失
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'qq', 'own', '{"openid":"o-same","appid":"own-app","secret":"own-sec"}', 1)`, hardeningUserID)
	if err != nil {
		t.Fatal(err)
	}
	existingID, _ := res.LastInsertId()
	user := newChannelHardeningRouter(h, hardeningUserID, "user")

	// When 没重新扫码，再保存同一 openid
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "own-again", map[string]string{"openid": "o-same"}))
	// Then 复用本人那条通道的凭据并落到同一条行（幂等复用）——既不是 400，也不是全局凭据
	if status != http.StatusOK {
		t.Fatalf("同一 openid 再保存 status=%d body=%v, want 200（幂等复用）", status, out)
	}
	id := createdChannelID(t, out)
	if id != existingID {
		t.Fatalf("落到了另一条行 id=%d, want 复用 id=%d", id, existingID)
	}
	if got := storedChannelTarget(t, id); got["appid"] != "own-app" || got["secret"] != "own-sec" {
		t.Fatalf("凭据不是本人那条通道的: %v", got)
	}
}

func TestUpdateNotificationChannel_qqUnboundOpenidIsRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	seedGlobalQQBot(t)
	// Given 非管理员名下一条带本人凭据的 QQ 通道；内存里没有绑定记录
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'qq', 'own', '{"openid":"o-old","appid":"own-app","secret":"own-sec"}', 1)`, hardeningUserID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	path := "/notification/channels/" + strconv.FormatInt(id, 10)
	user := newChannelHardeningRouter(h, hardeningUserID, "user")

	// When/Then 属主把接收者改成一个没绑定的 openid → 拒，库内不变
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"openid\":\"o-other\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.qqBindRequired" {
		t.Fatalf("改成未绑定的 openid status=%d key=%v, want 400 notify.qqBindRequired", status, out["message_key"])
	}
	if got := storedChannelTarget(t, id); got["openid"] != "o-old" || got["appid"] != "own-app" {
		t.Fatalf("被拒的更新落库了: %v", got)
	}

	// 回归形状：原样回写原 openid（不带凭据键）→ 保留库内凭据
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"name":"renamed","target":"{\"openid\":\"o-old\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("改名 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["openid"] != "o-old" || got["appid"] != "own-app" {
		t.Fatalf("改名后库内凭据丢了: %v", got)
	}
}

func TestReceiverIdentity_oneIdentityBelongsToOneUser(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	// 2026-12-08 起微信通道一律带属主自己扫码登录的机器人（复用只认同一接收者）：这些
	// 用例只关心身份冲突，每个微信用例保存前先让保存的人扫一次码。
	env := setupWxQRMock(t)
	seedWxUser(t, wxIdSave, "user")
	seedGlobalQQBot(t)
	// Given 另一个用户（显示名「李四」）已占了几个身份，其中一个微信通道已停用（裁定：停用仍占用）
	if _, err := db.DB.Exec(`UPDATE users SET display_name='李四' WHERE id=?`, hardeningUser2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'qq', 'other-qq', '{"openid":"o1","appid":"botA","secret":"s"}', 1),
		(?, 'wx_clawbot', 'other-wx-disabled', '{"receiver":"wxid-x@im.wechat","token":"tk"}', 0),
		(?, 'wx_clawbot', 'other-wx-group', '{"receiver":"1234567890@chatroom","token":"tk"}', 1),
		(?, 'wx_clawbot', 'other-wx-unknown-form', '{"receiver":"bare-id","token":"tk"}', 1)`,
		hardeningUser2ID, hardeningUser2ID, hardeningUser2ID, hardeningUser2ID); err != nil {
		t.Fatal(err)
	}
	user := newChannelHardeningRouter(h, wxIdSave, "user")

	// 本人绑定签出的恰好是同一只机器人下的同一 openid
	setOwnQQBind(t, wxIdSave, qqBoundCred{AppID: "botA", Secret: "s2", OpenID: "o1"})
	cases := []struct {
		name       string
		chanName   string
		typ        string
		target     map[string]string
		wantStatus int
	}{
		{"QQ：同一只机器人下的同一 openid", "mine-qq", "qq", map[string]string{"openid": "o1"}, http.StatusConflict},
		{"微信个人接收者（对方已停用）", "mine-wx-person", "wx_clawbot", map[string]string{"receiver": "wxid-x@im.wechat"}, http.StatusConflict},
		{"微信群不排他", "mine-wx-group", "wx_clawbot", map[string]string{"receiver": "1234567890@chatroom"}, http.StatusOK},
		{"对不上已知形态的接收者按个人排他", "mine-wx-unknown", "wx_clawbot", map[string]string{"receiver": "bare-id"}, http.StatusConflict},
	}
	for _, c := range cases {
		if c.typ == "wx_clawbot" {
			wxScanAndConfirm(t, env, user, "B_IDENTITY", "wx-id@im.wechat")
		}
		status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody(c.typ, c.chanName, c.target))
		if status != c.wantStatus {
			t.Errorf("%s: status=%d body=%v, want %d", c.name, status, out, c.wantStatus)
			continue
		}
		if c.wantStatus == http.StatusConflict {
			if out["message_key"] != "notify.receiverAlreadyBound" {
				t.Errorf("%s: key=%v, want notify.receiverAlreadyBound", c.name, out["message_key"])
			}
			if params, _ := out["message_params"].([]any); len(params) != 1 || params[0] != "李四" {
				t.Errorf("%s: message_params=%v, want [李四]", c.name, out["message_params"])
			}
		}
	}

	// 另一只机器人下的同一 openid 字符串不是同一个身份
	setOwnQQBind(t, wxIdSave, qqBoundCred{AppID: "botB", Secret: "s3", OpenID: "o1"})
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("qq", "other-bot", map[string]string{"openid": "o1"}))
	if status != http.StatusOK {
		t.Fatalf("另一只机器人下的同一 openid status=%d body=%v, want 200", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["appid"] != "botB" {
		t.Fatalf("落库凭据不对: %v", got)
	}
}

// 身份冲突只在身份变化时查：只改名、只换令牌都不查（否则存量重复的行连名字都改不了）；
// 改成别人占用的接收者 → 409。换接收者只能走「重新绑定」，普通编辑直接拒。
func TestUpdateNotificationChannel_identityConflictCheckedOnlyWhenIdentityChanges(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	seedWxUser(t, wxConflictA, "user")
	// Given 存量重复：两个用户各有一条接收者相同的微信通道（裁定：存量不动）
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'dup-mine', '{"receiver":"dup@im.wechat","token":"tk1"}', 1),
		(?, 'wx_clawbot', 'dup-other', '{"receiver":"dup@im.wechat","token":"tk2"}', 1),
		(?, 'wx_clawbot', 'taken', '{"receiver":"taken@im.wechat","token":"tk3"}', 1)`, wxConflictA, hardeningUser2ID, hardeningUser2ID); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE name='dup-mine'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	path := "/notification/channels/" + strconv.FormatInt(id, 10)
	user := newWxPerUserRouter(h, wxConflictA, "user")
	t.Cleanup(func() { notify.WxConsumeScan(wxConflictA) })

	// When/Then 只改名字、接收者不变 → 不查冲突（否则存量重复的行连名字都改不了）
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"name":"renamed","target":"{\"receiver\":\"dup@im.wechat\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("只改名 status=%d body=%v, want 200", status, out)
	}
	// 普通编辑把接收者改成别人占用的 → 按换接收者拒（库内凭据不得被带到别的接收者身上）
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"receiver\":\"taken@im.wechat\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("普通编辑改接收者 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	// 重新绑定改成另一个已被对方占用的个人接收者 → 409
	env := setupWxQRMock(t)
	wxScanAndConfirm(t, env, user, "B_TAKEN", "wx-taken@im.wechat")
	wxConfirmBindSession(t, wxConflictA, "wx-taken@im.wechat", "B_TAKEN")
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"receiver\":\"taken@im.wechat\"}","rebind":true}`)
	if status != http.StatusConflict || out["message_key"] != "notify.receiverAlreadyBound" {
		t.Fatalf("重绑改成他人占用的接收者 status=%d key=%v, want 409 notify.receiverAlreadyBound", status, out["message_key"])
	}
}

// 更新成与自己另一条通道内容相同：拦成明确的 400。此前 UPDATE 直接撞
// UNIQUE(user_id,type,target) 回 500；QQ 是经「复用本人同 openid 通道凭据」补齐
// 后与另一条逐字节相同，其它类型是直接改成相同内容。
func TestUpdateNotificationChannel_targetSameAsOwnOtherChannelIsRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	seedGlobalQQBot(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'qq', 'qq-a', '{"openid":"o1","appid":"own-app","secret":"own-sec"}', 1),
		(?, 'qq', 'qq-b', '{"openid":"o2","appid":"own-app","secret":"own-sec"}', 1),
		(?, 'email', 'mail-a', '{"email":"a@example.com"}', 1),
		(?, 'email', 'mail-b', '{"email":"b@example.com"}', 1)`,
		hardeningUserID, hardeningUserID, hardeningUserID, hardeningUserID); err != nil {
		t.Fatal(err)
	}
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	channelID := func(name string) int64 {
		t.Helper()
		var id int64
		if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE name=?`, name).Scan(&id); err != nil {
			t.Fatalf("read channel %s: %v", name, err)
		}
		return id
	}
	qqB, mailB := channelID("qq-b"), channelID("mail-b")

	// QQ：本人绑定的是 o1，把 qq-b 的接收者改成 o1 → 补齐凭据后与 qq-a 相同
	setOwnQQBind(t, hardeningUserID, qqBoundCred{AppID: "own-app", Secret: "own-sec", OpenID: "o1"})
	path := "/notification/channels/" + strconv.FormatInt(qqB, 10)
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"name":"renamed","target":"{\"openid\":\"o1\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetSameAsOwnChannel" {
		t.Fatalf("QQ 改成与自己另一条相同 status=%d key=%v, want 400 notify.channelTargetSameAsOwnChannel", status, out["message_key"])
	}
	if got := storedChannelTarget(t, qqB); got["openid"] != "o2" {
		t.Fatalf("被拒的 QQ 更新落库了: %v", got)
	}
	// 同一请求里的改名一并回滚
	if got := storedChannelName(t, qqB); got != "qq-b" {
		t.Fatalf("被拒的更新仍改了名: %q", got)
	}

	// 邮件：直接改成与自己另一条相同的收件邮箱
	path = "/notification/channels/" + strconv.FormatInt(mailB, 10)
	status, out = doNotifyRequest(t, user, http.MethodPut, path, `{"target":"{\"email\":\"a@example.com\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.channelTargetSameAsOwnChannel" {
		t.Fatalf("邮件改成与自己另一条相同 status=%d key=%v, want 400 notify.channelTargetSameAsOwnChannel", status, out["message_key"])
	}
	if got := storedChannelTarget(t, mailB); got["email"] != "b@example.com" {
		t.Fatalf("被拒的邮件更新落库了: %v", got)
	}
}

// 更新路径的 QQ 身份冲突：同一只机器人下的同一 openid 已被别人占用 → 409，行不变。
func TestUpdateNotificationChannel_qqIdentityHeldByOtherUserIsRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	seedGlobalQQBot(t)
	if _, err := db.DB.Exec(`UPDATE users SET display_name='李四' WHERE id=?`, hardeningUser2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'qq', 'other-qq', '{"openid":"o1","appid":"botA","secret":"s"}', 1),
		(?, 'qq', 'mine-qq', '{"openid":"o-mine","appid":"own-app","secret":"own-sec"}', 1)`, hardeningUser2ID, hardeningUserID); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE name='mine-qq'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	// 本人新绑定的恰好是机器人 botA 下的 o1
	setOwnQQBind(t, hardeningUserID, qqBoundCred{AppID: "botA", Secret: "s2", OpenID: "o1"})
	path := "/notification/channels/" + strconv.FormatInt(id, 10)
	status, out := doNotifyRequest(t, user, http.MethodPut, path, `{"name":"renamed","target":"{\"openid\":\"o1\"}"}`)
	if status != http.StatusConflict || out["message_key"] != "notify.receiverAlreadyBound" {
		t.Fatalf("改成他人占用的 QQ 身份 status=%d key=%v, want 409 notify.receiverAlreadyBound", status, out["message_key"])
	}
	if params, _ := out["message_params"].([]any); len(params) != 1 || params[0] != "李四" {
		t.Errorf("message_params=%v, want [李四]", out["message_params"])
	}
	if got := storedChannelTarget(t, id); got["openid"] != "o-mine" {
		t.Fatalf("被拒的更新落库了: %v", got)
	}
	// 同一请求里的改名一并回滚
	if got := storedChannelName(t, id); got != "mine-qq" {
		t.Fatalf("被拒的更新仍改了名: %q", got)
	}
}

// 多个用户同时保存同一个微信接收者：只放一个进来。判定与写入在同一个写事务里
// （BEGIN IMMEDIATE 即取写锁），后到的一方等前者提交后再判定。每轮 8 个请求抢同
// 一个接收者、连抢 5 轮：两个请求几乎不重叠时「查后插」也碰不出重复，所以要凑够
// 并发才测得出判定与写入之间的窗口。
func TestReceiverIdentity_concurrentSavesOfSameIdentityAdmitOne(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	env := setupWxQRMock(t)
	const racers, rounds = 8, 5
	routers := make([]*gin.Engine, 0, racers)
	for i := range racers {
		uid := int64(710 + i)
		if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (?, ?, 'x', 'user', 1)`,
			uid, "racer-"+strconv.FormatInt(uid, 10)); err != nil {
			t.Fatal(err)
		}
		routers = append(routers, newChannelHardeningRouter(h, uid, "user"))
	}
	type outcome struct {
		status int
		body   string
	}
	for round := range rounds {
		// 每人这一轮都重新扫码：上一轮保存成功的那个人，待钉凭据已被消费
		for i, r := range routers {
			wxScanAndConfirm(t, env, r, "B_RACE_"+strconv.Itoa(i), "race-u"+strconv.Itoa(i)+"@im.wechat")
		}
		receiver := "race-" + strconv.Itoa(round) + "@im.wechat"
		body := channelBody("wx_clawbot", "race", map[string]string{"receiver": receiver})
		start := make(chan struct{})
		results := make(chan outcome, racers)
		for _, r := range routers {
			go func() {
				<-start
				req := httptest.NewRequest(http.MethodPost, "/notification/channels", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req)
				results <- outcome{status: rec.Code, body: rec.Body.String()}
			}()
		}
		close(start)
		var ok, conflict, other int
		for range racers {
			r := <-results
			switch {
			case r.status == http.StatusOK:
				ok++
			case r.status == http.StatusConflict && strings.Contains(r.body, "notify.receiverAlreadyBound"):
				conflict++
			default:
				other++
				t.Errorf("第 %d 轮：并发保存出现第三种结果 status=%d body=%s", round, r.status, r.body)
			}
		}
		if ok != 1 || conflict != racers-1 || other != 0 {
			t.Errorf("第 %d 轮：成功 %d / 409 %d / 其它 %d, want 1/%d/0", round, ok, conflict, other, racers-1)
		}
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels WHERE type='wx_clawbot' AND target LIKE ?`, `%"receiver":"`+receiver+`"%`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("第 %d 轮：同一接收者落库 %d 行, want 1", round, n)
		}
	}
}

// 身份判定读库失败：拒绝保存（fail-closed），不是当作没人占用放过去。
func TestCreateNotificationChannel_identityLookupFailureIsRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	env := setupWxQRMock(t)
	seedWxUser(t, wxIdLookup, "user")
	// 判定要读 users.display_name：把这一列改名，让查询报错
	if _, err := db.DB.Exec(`ALTER TABLE users RENAME COLUMN display_name TO display_name_unavailable`); err != nil {
		t.Fatal(err)
	}
	user := newChannelHardeningRouter(h, wxIdLookup, "user")
	wxScanAndConfirm(t, env, user, "B_LOOKUP", "wx-lookup@im.wechat")
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "wx", map[string]string{"receiver": "x@im.wechat"}))
	if status != http.StatusInternalServerError || out["message_key"] != "notify.channelListQueryFailed" {
		t.Fatalf("判定读库失败 status=%d key=%v, want 500 notify.channelListQueryFailed", status, out["message_key"])
	}
	// 这次保存的通道不得落库
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels WHERE user_id=? AND name='wx'`, wxIdLookup).Scan(&n); err != nil || n != 0 {
		t.Fatalf("读库失败时仍落库 %d 行, want 0 (err=%v)", n, err)
	}
}

// 409 提示里对方的称呼：显示名 → 用户名 → #id；昵称里的换行等控制字符压成单行。
func TestReceiverIdentity_conflictParamFallbackAndSanitize(t *testing.T) {
	for _, c := range []struct {
		name    string
		uid     int64
		display string
		want    string
	}{
		{"显示名原样", 9, "李四", "李四"},
		{"换行、制表与首尾空白压成单行", 9, " 李\n四\t ", "李 四"},
		{"只有控制字符退回 #id", 9, "\n\t", "#9"},
		{"空串退回 #id", 9, "", "#9"},
		{"双向控制符压掉", 9, "李\u202e四", "李 四"},
		{"零宽空格压掉", 9, "李\u200b四", "李 四"},
		{"纯零宽昵称退回 #id", 9, "\u200b\u2060", "#9"},
		{"零宽连接符保留（emoji 序列）", 9, "👨\u200d👩", "👨\u200d👩"},
	} {
		if got := conflictParamName(c.uid, c.display); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// 端到端：没设置显示名用用户名；带换行的显示名压成单行
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	env := setupWxQRMock(t)
	seedWxUser(t, wxIdParam, "user")
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'other-wx-1', '{"receiver":"p1@im.wechat","token":"tk"}', 1),
		(?, 'wx_clawbot', 'other-wx-2', '{"receiver":"p2@im.wechat","token":"tk"}', 1)`, hardeningUser2ID, hardeningUser2ID); err != nil {
		t.Fatal(err)
	}
	user := newChannelHardeningRouter(h, wxIdParam, "user")
	wxScanAndConfirm(t, env, user, "B_PARAM", "wx-param@im.wechat")
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "wx-1", map[string]string{"receiver": "p1@im.wechat"}))
	if status != http.StatusConflict {
		t.Fatalf("对方没设显示名 status=%d body=%v, want 409", status, out)
	}
	if params, _ := out["message_params"].([]any); len(params) != 1 || params[0] != "hard-user2" {
		t.Errorf("没设显示名 message_params=%v, want [hard-user2]", out["message_params"])
	}
	if _, err := db.DB.Exec(`UPDATE users SET display_name=? WHERE id=?`, "李\n四", hardeningUser2ID); err != nil {
		t.Fatal(err)
	}
	wxScanAndConfirm(t, env, user, "B_PARAM", "wx-param@im.wechat")
	status, out = doNotifyRequest(t, user, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "wx-2", map[string]string{"receiver": "p2@im.wechat"}))
	if status != http.StatusConflict {
		t.Fatalf("显示名带换行 status=%d body=%v, want 409", status, out)
	}
	if params, _ := out["message_params"].([]any); len(params) != 1 || params[0] != "李 四" {
		t.Errorf("带换行的显示名 message_params=%v, want [李 四]", out["message_params"])
	}
}

// 通道没带机器人凭据时测试回执带稳定键：502 信封直接回 notify.qqBotUnbound，不把它
// 当发送器原文塞进 notify.testMessageSendFailed 的参数（英文界面按词条渲染）。
func TestNotificationChannel_unboundQQReceiptIsKeyed(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'qq', 'legacy-qq', '{"openid":"o1"}', 1)`, hardeningUserID)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	user := newChannelHardeningRouter(h, hardeningUserID, "user")
	status, out := doNotifyRequest(t, user, http.MethodPost, "/notification/channels/"+strconv.FormatInt(id, 10)+"/test", `{}`)
	if status != http.StatusBadGateway || out["message_key"] != "notify.qqBotUnbound" {
		t.Fatalf("未绑定机器人的通道测试 status=%d key=%v, want 502 notify.qqBotUnbound", status, out["message_key"])
	}
	// 测试留痕的投递记录同样带键：主行落原因与 error_key，列表接口把键带给分通道结果
	// （英文界面里展开行的原因按词条渲染，不是中文母本）。
	var text string
	var key sql.NullString
	if err := db.DB.QueryRow(`SELECT COALESCE(error,''), error_key FROM notification_deliveries WHERE user_id=? ORDER BY id DESC LIMIT 1`, hardeningUserID).Scan(&text, &key); err != nil {
		t.Fatal(err)
	}
	if !key.Valid || key.String != "notify.qqBotUnbound" || text != out["message"] {
		t.Fatalf("测试留痕主行 error=%q key=%v, want 回执原文 + notify.qqBotUnbound", text, key.String)
	}
	status, out = doNotifyRequest(t, newAudit156NotifyRouter(h, hardeningUserID, "user"), http.MethodGet, "/notification/deliveries", "")
	if status != http.StatusOK {
		t.Fatalf("GET deliveries status=%d body=%v", status, out)
	}
	row := soleDeliveryRow(t, out)
	if row["error_key"] != "notify.qqBotUnbound" {
		t.Fatalf("列表主行 error_key=%v, want notify.qqBotUnbound", row["error_key"])
	}
	if chs := row["channels"].([]any); len(chs) != 1 || chs[0].(map[string]any)["error_key"] != "notify.qqBotUnbound" {
		t.Fatalf("列表分通道结果=%v, want 1 条且带 notify.qqBotUnbound", row["channels"])
	}
}
