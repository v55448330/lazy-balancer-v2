package handlers

// 微信机器人按用户（批 B，2026-12-08 用户裁定）REST 层：扫码登录会话与凭据按用户隔离，
// 非管理员可自助扫码；保存通道一律带本人扫码登录的机器人（与 QQ 同规则）；绑定会话
// 只能挂在本人扫码得到的机器人上；产码与轮询按用户限流。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// 微信按用户用例的专属账号（91xx 段，别的用例不用）：notify 里的扫码会话/待钉凭据是
// 进程级状态（会话 5 分钟、待钉凭据 10 分钟才过期），每个用例必须用自己的账号——
// 共用账号会被上一个用例留下的待钉凭据污染（「没扫码」的用例实际带着别人的扫码）。
const (
	wxScanA, wxScanB                = int64(9171), int64(9172)              // 扫码会话归属
	wxSaveA, wxSaveB, wxSaveAdm     = int64(9174), int64(9175), int64(9176) // 保存规则
	wxEditA, wxEditB                = int64(9178), int64(9179)              // 改接收者
	wxBindA, wxBindB                = int64(9181), int64(9182)              // 微信绑定会话归属
	wxLimitA, wxLimitB              = int64(9184), int64(9185)              // 限流
	wxRebindA, wxRebindB            = int64(9187), int64(9188)              // 重绑换机器人
	wxExplicitAdm, wxExplicitQAdm   = int64(9189), int64(9190)              // 显式凭据优先
	wxUpgA, wxUpgQ                  = int64(9191), int64(9192)              // 无凭据存量行补齐
	wxBindQA, wxBindQB              = int64(9194), int64(9195)              // QQ 绑定会话归属
	wxPlainA                        = int64(9193)                           // 普通编辑不换机器人
	wxIdSave, wxIdLookup, wxIdParam = int64(9197), int64(9198), int64(9199) // 身份冲突用例的保存人
	wxMarkA, wxMarkB                = int64(9202), int64(9203)              // 重绑要显式标记
	wxLegacyA, wxLegacyB            = int64(9204), int64(9205)              // 接收者不变的重绑
	wxPropA, wxPropB                = int64(9206), int64(9209)              // 新令牌同步到同一机器人的其它行
	wxSameA                         = int64(9207)                           // 同接收者再存不另建行
	wxSessA                         = int64(9208)                           // 绑定会话字段上限
	wxLegacyOther                   = int64(9210)                           // 名下有存量行的别的属主
	wxConflictA                     = int64(9211)                           // 重绑改成他人占用的接收者
)

// wxQRMockEnv 假 iLink 扫码端点：二维码令牌按发起顺序编号（QR1、QR2…），确认凭据
// 按令牌登记，没登记的令牌回 wait。
type wxQRMockEnv struct {
	mu      sync.Mutex
	issued  int
	answers map[string]string
	server  *httptest.Server
}

func setupWxQRMock(t *testing.T) *wxQRMockEnv {
	t.Helper()
	env := &wxQRMockEnv{answers: map[string]string{}}
	env.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			env.mu.Lock()
			env.issued++
			qr := fmt.Sprintf("QR%d", env.issued)
			env.mu.Unlock()
			fmt.Fprintf(w, `{"qrcode":%q,"qrcode_img_content":"img-%s"}`, qr, qr)
		case "/ilink/bot/get_qrcode_status":
			env.mu.Lock()
			answer := env.answers[r.URL.Query().Get("qrcode")]
			env.mu.Unlock()
			if answer == "" {
				answer = `{"status":"wait"}`
			}
			_, _ = w.Write([]byte(answer))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oldCode, oldStatus := notify.WxQRCodeURL, notify.WxQRStatusURL
	notify.WxQRCodeURL = env.server.URL + "/ilink/bot/get_bot_qrcode"
	notify.WxQRStatusURL = env.server.URL + "/ilink/bot/get_qrcode_status"
	t.Cleanup(func() {
		notify.WxQRCodeURL, notify.WxQRStatusURL = oldCode, oldStatus
		env.server.Close()
	})
	return env
}

// confirm 让某个二维码令牌的下一次状态轮询返回「已确认」及这份凭据。
func (e *wxQRMockEnv) confirm(qr, botID, userID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.answers[qr] = fmt.Sprintf(`{"status":"confirmed","bot_token":"T_%s","ilink_bot_id":%q,"ilink_user_id":%q,"baseurl":"http://%s"}`, botID, botID, userID, botID)
}

// seedWxUser 建一个测试账号（role = user / admin）。
func seedWxUser(t *testing.T, id int64, role string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (?, ?, 'x', ?, 1)`,
		id, "wx-u"+strconv.FormatInt(id, 10), role); err != nil {
		t.Fatalf("seed user %d: %v", id, err)
	}
}

// newWxPerUserRouter 微信扫码登录、向导判据、绑定会话与通道端点（登录用户 uid，指定角色）。
func newWxPerUserRouter(h *Handlers, uid int64, role string) *gin.Engine {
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
	r.GET("/notification/wx/bind-state", h.GetWxBindState)
	r.POST("/notification/bind-session", h.PostBindSession)
	r.GET("/notification/bind-session", h.GetBindSession)
	r.DELETE("/notification/bind-session", h.DeleteBindSession)
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	return r
}

func responseData(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	data, _ := out["data"].(map[string]any)
	if data == nil {
		t.Fatalf("响应缺 data: %v", out)
	}
	return data
}

// wxScanAndConfirm 用户走一遍扫码确认（产码→轮询到 confirmed），并核对响应里是本人的
// 扫码者与机器人。
func wxScanAndConfirm(t *testing.T, env *wxQRMockEnv, r *gin.Engine, botID, userID string) {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/wx/qr/start", "")
	if status != http.StatusOK {
		t.Fatalf("产码 status=%d body=%v", status, out)
	}
	img, _ := responseData(t, out)["qr_content"].(string)
	if !strings.HasPrefix(img, "img-") {
		t.Fatalf("产码响应缺二维码: %v", out)
	}
	env.confirm(strings.TrimPrefix(img, "img-"), botID, userID)
	status, out = doNotifyRequest(t, r, http.MethodGet, "/notification/wx/qr/status", "")
	data := responseData(t, out)
	if status != http.StatusOK || data["status"] != "confirmed" || data["confirmed"] != true {
		t.Fatalf("扫码未确认 status=%d body=%v", status, out)
	}
	if data["scanner_id"] != userID || data["bot_key"] != botID {
		t.Fatalf("确认响应的扫码身份 = (%v, %v), want (%s, %s)", data["scanner_id"], data["bot_key"], userID, botID)
	}
}

func wxBindState(t *testing.T, r *gin.Engine) map[string]any {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/wx/bind-state", "")
	if status != http.StatusOK {
		t.Fatalf("bind-state status=%d body=%v", status, out)
	}
	return responseData(t, out)
}

// 扫码会话属于发起它的用户：别人轮询得到 idle，向导判据里看不到对方的机器人和接收者；
// 非管理员扫码确认不写全局登录凭据。
func TestWxQRLogin_sessionBelongsToTheUserWhoStartedIt(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxScanA, "user")
	seedWxUser(t, wxScanB, "user")
	env := setupWxQRMock(t)
	a := newWxPerUserRouter(h, wxScanA, "user")
	b := newWxPerUserRouter(h, wxScanB, "user")

	// Given 非管理员 A 发起扫码，二维码随后被扫码确认
	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/wx/qr/start", "")
	if status != http.StatusOK {
		t.Fatalf("非管理员产码 status=%d body=%v", status, out)
	}
	img, _ := responseData(t, out)["qr_content"].(string)
	env.confirm(strings.TrimPrefix(img, "img-"), "B_A", "wx_a@im.wechat")

	// When B 轮询自己的扫码状态
	status, out = doNotifyRequest(t, b, http.MethodGet, "/notification/wx/qr/status", "")
	data := responseData(t, out)
	// Then 得到 idle：看不到 A 的会话，也拿不到 A 的确认
	if status != http.StatusOK || data["status"] != "idle" || data["confirmed"] == true {
		t.Fatalf("B 轮询 status=%d data=%v, want 200 idle 未确认", status, data)
	}
	// And B 的向导判据里没有 A 的机器人，也没有 A 的接收者
	if state := wxBindState(t, b); state["bot_ready"] != false || state["receiver"] != "" {
		t.Fatalf("B 的向导判据 = %v, want 未就绪且无接收者", state)
	}

	// When A 轮询
	status, out = doNotifyRequest(t, a, http.MethodGet, "/notification/wx/qr/status", "")
	data = responseData(t, out)
	// Then 确认，并拿到本人的扫码者与机器人
	if status != http.StatusOK || data["status"] != "confirmed" || data["confirmed"] != true {
		t.Fatalf("A 轮询 status=%d data=%v, want 200 confirmed", status, data)
	}
	if data["scanner_id"] != "wx_a@im.wechat" || data["bot_key"] != "B_A" {
		t.Fatalf("A 的扫码身份 = (%v, %v)", data["scanner_id"], data["bot_key"])
	}
	// And 非管理员扫码不写全局登录凭据
	if notify.WxBotConfigured() {
		t.Error("非管理员扫码确认写了全局登录凭据")
	}
	// And A 的向导判据：已就绪，接收者=本人
	if state := wxBindState(t, a); state["bot_ready"] != true || state["receiver"] != "wx_a@im.wechat" {
		t.Fatalf("A 的向导判据 = %v, want 已就绪且接收者为本人", state)
	}
}

// 保存微信通道一律带本人扫码登录的机器人：没扫码 → 拒并提示先扫码（不钉全局，管理员
// 一样）；扫码后钉的是本人这次扫码的机器人；别的接收者不复用本人名下的机器人（每个
// 接收者保存前都要扫码）；别人的机器人和全局登录凭据都不算本人的。
func TestCreateNotificationChannel_wxRequiresOwnScannedBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxSaveA, "user")
	seedWxUser(t, wxSaveB, "user")
	seedWxUser(t, wxSaveAdm, "admin")
	env := setupWxQRMock(t)
	if err := notify.SetSettings(map[string]string{
		notify.KeyWxBotCred: `{"token":"TG","baseUrl":"http://g","accountId":"BG","userId":"UG"}`,
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = notify.SetSettings(map[string]string{notify.KeyWxBotCred: ""}) })
	a := newWxPerUserRouter(h, wxSaveA, "user")
	b := newWxPerUserRouter(h, wxSaveB, "user")
	admin := newWxPerUserRouter(h, wxSaveAdm, "admin")

	// When/Then 没扫码 → 拒并提示先扫码（全局登录凭据在也不钉）
	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "unbound", map[string]string{"receiver": "friend@im.wechat"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("未扫码保存 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := channelCountForUser(t, wxSaveA); got != 0 {
		t.Fatalf("未扫码的微信通道落库 %d 行, want 0", got)
	}
	// 管理员同样：没扫码也没提交凭据 → 拒（此前会钉全局）
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "admin-unbound", map[string]string{"receiver": "wx_admin@im.wechat"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("管理员未扫码保存 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}

	// 回归形状：管理员显式提交登录凭据 → 按提交保存
	status, out = doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "admin-explicit", map[string]string{"receiver": "wx_admin@im.wechat", "token": "TA", "account_id": "BA"}))
	if status != http.StatusOK {
		t.Fatalf("管理员显式提交凭据 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["token"] != "TA" || got["account_id"] != "BA" {
		t.Fatalf("管理员提交的凭据未按提交保存: %v", got)
	}

	// Given A 扫码确认，而接收者 taken@im.wechat 已被别人占用
	wxScanAndConfirm(t, env, a, "B_A", "wx_a@im.wechat")
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'wx_clawbot', 'taken', '{"receiver":"taken@im.wechat","token":"tk-taken"}', 1)`, wxSaveAdm); err != nil {
		t.Fatal(err)
	}

	// When A 的第一次保存被身份冲突拒了
	status, out = doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "clash", map[string]string{"receiver": "taken@im.wechat"}))
	// Then 409，这次扫码还在（不必重新扫码）：向导判据仍给出本人扫码者
	if status != http.StatusConflict || out["message_key"] != "notify.receiverAlreadyBound" {
		t.Fatalf("接收者被占用 status=%d key=%v, want 409 notify.receiverAlreadyBound", status, out["message_key"])
	}
	if state := wxBindState(t, a); state["receiver"] != "wx_a@im.wechat" {
		t.Fatalf("被拒的保存消费了扫码凭据: %v", state)
	}

	// When A 改用别的接收者保存 → 钉的是 A 这次扫码的机器人
	status, out = doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "own", map[string]string{"receiver": "wx_a@im.wechat"}))
	if status != http.StatusOK {
		t.Fatalf("扫码后保存 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["token"] != "T_B_A" || got["account_id"] != "B_A" || got["user_id"] != "wx_a@im.wechat" {
		t.Fatalf("未钉本人扫码的机器人: %v", got)
	}
	// And 保存成功才消费待钉凭据：向导判据不再回填这次扫码者
	if state := wxBindState(t, a); state["receiver"] != "" {
		t.Fatalf("保存成功后待钉凭据仍在: %v", state)
	}
	// And 再存一个别的接收者 → 拒：待钉凭据已消费，名下也没有同接收者的通道（复用只认
	// 同一接收者，与 QQ 的「同一 openid」同规则；新接收者一律重新扫码）
	status, out = doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "own-2", map[string]string{"receiver": "friend@im.wechat"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("换接收者再存 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	// And 同一接收者再存（重启后内存里没有扫码记录）→ 复用本人那条通道，幂等返回
	status, out = doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "own-again", map[string]string{"receiver": "wx_a@im.wechat"}))
	if status != http.StatusOK || responseData(t, out)["reused"] != true {
		t.Fatalf("同接收者再存 status=%d body=%v, want 200 reused", status, out)
	}

	// And B 没有自己的机器人 → 仍被拒（A 的和全局的都不算 B 的）
	status, out = doNotifyRequest(t, b, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "b", map[string]string{"receiver": "wx_b@im.wechat"}))
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("B 保存 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := channelCountForUser(t, wxSaveB); got != 0 {
		t.Fatalf("B 的微信通道落库 %d 行, want 0", got)
	}
}

// 普通编辑不换机器人也不换接收者：同一接收者的改名、启停带回库内凭据；接收者变了就必须
// 走「重新绑定」（与 QQ「接收者变了不带回库内凭据」同规则）——库内的机器人不得被一次
// 普通保存带到别的接收者身上。没有机器人的用户改存量通道 → 拒，行不变。
func TestUpdateNotificationChannel_wxReceiverChangeNeedsRescan(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxEditA, "user")
	seedWxUser(t, wxEditB, "user")
	setupWxQRMock(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'a', '{"receiver":"old-a","token":"T_A","account_id":"B_A"}', 1),
		(?, 'wx_clawbot', 'b', '{"receiver":"old-b"}', 1)`, wxEditA, wxEditB); err != nil {
		t.Fatal(err)
	}
	var idA, idB int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxEditA).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxEditB).Scan(&idB); err != nil {
		t.Fatal(err)
	}
	a := newWxPerUserRouter(h, wxEditA, "user")
	b := newWxPerUserRouter(h, wxEditB, "user")

	// When A 只是改名（提交里原样带回接收者）
	path := "/notification/channels/" + strconv.FormatInt(idA, 10)
	status, out := doNotifyRequest(t, a, http.MethodPut, path, `{"name":"renamed","target":"{\"receiver\":\"old-a\"}"}`)
	// Then 机器人凭据还是 A 自己的那份
	if status != http.StatusOK {
		t.Fatalf("A 改名 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, idA); got["receiver"] != "old-a" || got["token"] != "T_A" || got["account_id"] != "B_A" {
		t.Fatalf("改名后凭据丢了: %v", got)
	}

	// When A 在普通保存里把接收者改成别的（没有走重新绑定）
	status, out = doNotifyRequest(t, a, http.MethodPut, path, `{"target":"{\"receiver\":\"new-a\"}"}`)
	// Then 拒：库内机器人不得被带到别的接收者身上；行不变
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("A 普通保存改接收者 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := storedChannelTarget(t, idA); got["receiver"] != "old-a" || got["token"] != "T_A" {
		t.Fatalf("被拒的改接收者落库了: %v", got)
	}

	// When B（没有机器人）改自己那条存量通道的接收者
	path = "/notification/channels/" + strconv.FormatInt(idB, 10)
	status, out = doNotifyRequest(t, b, http.MethodPut, path, `{"target":"{\"receiver\":\"new-b\"}"}`)
	// Then 拒，行不变
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("B 改接收者 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := storedChannelTarget(t, idB); got["receiver"] != "old-b" || got["token"] != nil {
		t.Fatalf("被拒的更新落库了: %v", got)
	}
}

// 绑定会话只能挂在本人扫码得到的机器人上：拿别人的扫码者与机器人发起 → 拒。
func TestBindSession_wxMustMatchOwnScan(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxBindA, "user")
	seedWxUser(t, wxBindB, "user")
	env := setupWxQRMock(t)
	a := newWxPerUserRouter(h, wxBindA, "user")
	b := newWxPerUserRouter(h, wxBindB, "user")
	wxScanAndConfirm(t, env, a, "B_A", "wx_a@im.wechat")
	body := `{"type":"wx_clawbot","scanner_id":"wx_a@im.wechat","bot_key":"B_A"}`

	// When B 用 A 的扫码者与机器人发起绑定会话
	status, out := doNotifyRequest(t, b, http.MethodPost, "/notification/bind-session", body)
	// Then 拒：那不是 B 扫出来的机器人
	if status != http.StatusBadRequest || out["message_key"] != "notify.bindSessionBotNotOwn" {
		t.Fatalf("B 用 A 的扫码身份发起 status=%d key=%v, want 400 notify.bindSessionBotNotOwn", status, out["message_key"])
	}

	// And A 自己发起 → 进入待发送绑定测试
	status, out = doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", body)
	if status != http.StatusOK {
		t.Fatalf("A 自己发起 status=%d body=%v", status, out)
	}
	if got := responseData(t, out)["phase"]; got != "awaiting_message" {
		t.Fatalf("A 发起后 phase=%v, want awaiting_message", got)
	}
}

// 产码 10 次/分钟、轮询 60 次/分钟，按用户计；没有进行中会话的轮询不外呼，不计数。
func TestWxQRLogin_startAndPollAreRateLimitedPerUser(t *testing.T) {
	services.ResetNotifyActionWindowForTest()
	t.Cleanup(services.ResetNotifyActionWindowForTest)
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxLimitA, "user")
	seedWxUser(t, wxLimitB, "user")
	setupWxQRMock(t)
	a := newWxPerUserRouter(h, wxLimitA, "user")
	b := newWxPerUserRouter(h, wxLimitB, "user")

	// 发起：10 次都放行，第 11 次限流
	for i := range 10 {
		if status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/wx/qr/start", ""); status != http.StatusOK {
			t.Fatalf("第 %d 次产码 status=%d body=%v", i+1, status, out)
		}
	}
	if status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/wx/qr/start", ""); status != http.StatusTooManyRequests || out["message_key"] != "notify.bindRateLimited" {
		t.Fatalf("第 11 次产码 status=%d key=%v, want 429 notify.bindRateLimited", status, out["message_key"])
	}

	// 轮询：有进行中的会话，每次都外呼——60 次放行，第 61 次限流
	for i := range 60 {
		if status, out := doNotifyRequest(t, a, http.MethodGet, "/notification/wx/qr/status", ""); status != http.StatusOK {
			t.Fatalf("第 %d 次轮询 status=%d body=%v", i+1, status, out)
		}
	}
	if status, out := doNotifyRequest(t, a, http.MethodGet, "/notification/wx/qr/status", ""); status != http.StatusTooManyRequests || out["message_key"] != "notify.bindRateLimited" {
		t.Fatalf("第 61 次轮询 status=%d key=%v, want 429 notify.bindRateLimited", status, out["message_key"])
	}

	// And 限流按用户计，且没有会话的轮询不计数：B 没发起过扫码，轮询 70 次都得到 idle
	for i := range 70 {
		status, out := doNotifyRequest(t, b, http.MethodGet, "/notification/wx/qr/status", "")
		if status != http.StatusOK || responseData(t, out)["status"] != "idle" {
			t.Fatalf("B 第 %d 次轮询 status=%d body=%v, want 200 idle", i+1, status, out)
		}
	}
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

// wxConfirmBindSession 模拟弹框注册绑定会话后收到入站「绑定测试」（前端在会话确认后
// 才保存通道）。
func wxConfirmBindSession(t *testing.T, uid int64, scannerID, botKey string) {
	t.Helper()
	if !notify.StartBindSessionWithCred(uid, "wx_clawbot", scannerID, botKey, "") {
		t.Fatalf("注册绑定会话失败（uid=%d）", uid)
	}
	if !notify.ConfirmBindSessionByInbound("wx_clawbot", scannerID, botKey, scannerID, "") {
		t.Fatal("绑定会话未被执行「绑定测试」确认")
	}
	t.Cleanup(func() { notify.ClearBindSessionsByUser(uid) })
}

// 重新绑定换机器人：行里已带旧机器人的凭据，属主重新扫码后保存（提交里只有接收者）→
// 钉进的是这次扫码的机器人，保存成功才消费待钉凭据。同一个微信重新登录（同一个机器人、
// 新令牌）同理——否则登录态一旦过期就只能删通道重建。
func TestUpdateNotificationChannel_wxRebindPinsTheNewlyScannedBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxRebindA, "user")
	seedWxUser(t, wxRebindB, "user")
	env := setupWxQRMock(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'old-bot', '{"receiver":"old-a@im.wechat","token":"T_OLD","account_id":"B_OLD","baseurl":"http://old"}', 1),
		(?, 'wx_clawbot', 'same-bot', '{"receiver":"old-b@im.wechat","token":"T_EXPIRED","account_id":"B_SAME","baseurl":"http://same"}', 1)`,
		wxRebindA, wxRebindB); err != nil {
		t.Fatal(err)
	}
	var idA, idB int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxRebindA).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxRebindB).Scan(&idB); err != nil {
		t.Fatal(err)
	}
	a := newWxPerUserRouter(h, wxRebindA, "user")
	b := newWxPerUserRouter(h, wxRebindB, "user")
	put := func(id int64, body string) (int, map[string]any) {
		t.Helper()
		return doNotifyRequest(t, a, http.MethodPut, "/notification/channels/"+strconv.FormatInt(id, 10), body)
	}

	// When A 的机器人登录态过期，重新扫码得到另一只机器人并保存
	wxScanAndConfirm(t, env, a, "B_NEW", "wx_a@im.wechat")
	wxConfirmBindSession(t, wxRebindA, "wx_a@im.wechat", "B_NEW")
	status, out := put(idA, `{"target":"{\"receiver\":\"wx_a@im.wechat\"}","rebind":true}`)
	// Then 落库的是新机器人
	if status != http.StatusOK {
		t.Fatalf("重绑保存 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, idA); got["token"] != "T_B_NEW" || got["account_id"] != "B_NEW" || got["receiver"] != "wx_a@im.wechat" {
		t.Fatalf("重绑后仍是旧机器人: %v", got)
	}
	// And 保存成功才消费待钉凭据
	if state := wxBindState(t, a); state["receiver"] != "" {
		t.Fatalf("重绑保存后待钉凭据仍在: %v", state)
	}

	// When B 用同一个微信重新登录（同一个机器人、新令牌）并保存
	wxScanAndConfirm(t, env, b, "B_SAME", "wx_b@im.wechat")
	wxConfirmBindSession(t, wxRebindB, "wx_b@im.wechat", "B_SAME")
	status, out = doNotifyRequest(t, b, http.MethodPut, "/notification/channels/"+strconv.FormatInt(idB, 10), `{"target":"{\"receiver\":\"wx_b@im.wechat\"}","rebind":true}`)
	// Then 行里的令牌换成新的
	if status != http.StatusOK {
		t.Fatalf("同号重登保存 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, idB); got["token"] != "T_B_SAME" || got["account_id"] != "B_SAME" {
		t.Fatalf("同号重登后仍是过期令牌: %v", got)
	}
}

// 管理员属主显式提交了与库内不同的登录凭据 → 以提交为准；普通编辑原样带回库内凭据
// 不算显式提交（接收者不变时凭据保留）；普通编辑改接收者一律拒——管理员也不例外，
// 库内凭据不得被带到别的接收者身上。
func TestUpdateNotificationChannel_wxAdminExplicitDifferentCredentialsWin(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxExplicitAdm, "admin")
	setupWxQRMock(t)
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'adm', '{"receiver":"r@im.wechat","token":"T_STORED","account_id":"B_STORED"}', 1)`, wxExplicitAdm)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	path := "/notification/channels/" + strconv.FormatInt(id, 10)
	admin := newWxPerUserRouter(h, wxExplicitAdm, "admin")

	// When/Then 显式提交不同的凭据 → 以提交为准
	status, out := doNotifyRequest(t, admin, http.MethodPut, path, `{"target":"{\"receiver\":\"r@im.wechat\",\"token\":\"T_EXPLICIT\",\"account_id\":\"B_EXPLICIT\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("显式提交凭据 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["token"] != "T_EXPLICIT" || got["account_id"] != "B_EXPLICIT" {
		t.Fatalf("显式提交的凭据未按提交保存: %v", got)
	}
	// And 普通编辑原样带回库内凭据、接收者不变 → 不算显式提交
	status, out = doNotifyRequest(t, admin, http.MethodPut, path, `{"target":"{\"receiver\":\"r@im.wechat\",\"token\":\"T_EXPLICIT\",\"account_id\":\"B_EXPLICIT\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("原样带回库内凭据的普通编辑 status=%d body=%v", status, out)
	}
	// And 只提交接收者（不变）→ 库内凭据保留
	status, out = doNotifyRequest(t, admin, http.MethodPut, path, `{"target":"{\"receiver\":\"r@im.wechat\"}"}`)
	if status != http.StatusOK {
		t.Fatalf("只提交接收者 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["token"] != "T_EXPLICIT" || got["receiver"] != "r@im.wechat" {
		t.Fatalf("普通编辑后库内凭据丢了: %v", got)
	}
	// And 普通编辑改接收者 → 拒，行不变
	status, out = doNotifyRequest(t, admin, http.MethodPut, path, `{"target":"{\"receiver\":\"r3@im.wechat\"}"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("管理员普通编辑改接收者 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := storedChannelTarget(t, id); got["receiver"] != "r@im.wechat" || got["token"] != "T_EXPLICIT" {
		t.Fatalf("被拒的改接收者落库了: %v", got)
	}
}

// 没带机器人凭据的存量行（迁移时全局凭据还没配置）：扫码后用同一接收者保存，命中的
// 就是这一行 → 把这次补出的凭据落进行里（幂等复用），行从此能发出去，而不是回个
// reused 却让行继续发不出去。
func TestCreateNotificationChannel_botSaveUpgradesCredentiallessRow(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxUpgA, "user")
	seedWxUser(t, wxUpgQ, "user")
	env := setupWxQRMock(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'legacy-wx', '{"receiver":"me@im.wechat"}', 1),
		(?, 'qq', 'legacy-qq', '{"openid":"o-up"}', 1)`, wxUpgA, wxUpgQ); err != nil {
		t.Fatal(err)
	}
	var wxRow, qqRow int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxUpgA).Scan(&wxRow); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxUpgQ).Scan(&qqRow); err != nil {
		t.Fatal(err)
	}
	a := newWxPerUserRouter(h, wxUpgA, "user")
	q := newWxPerUserRouter(h, wxUpgQ, "user")

	// When 微信：扫码后用同一接收者保存
	wxScanAndConfirm(t, env, a, "B_UP", "wx_up@im.wechat")
	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "legacy-wx-again", map[string]string{"receiver": "me@im.wechat"}))
	// Then 幂等复用那一行，且行里有了这次扫码的机器人
	if status != http.StatusOK || responseData(t, out)["reused"] != true {
		t.Fatalf("同接收者保存 status=%d body=%v, want 200 reused", status, out)
	}
	if got := storedChannelTarget(t, wxRow); got["token"] != "T_B_UP" || got["receiver"] != "me@im.wechat" {
		t.Fatalf("存量行没有补上凭据: %v", got)
	}

	// When QQ：本人绑定后用同一 openid 保存
	setOwnQQBind(t, wxUpgQ, qqBoundCred{AppID: "APP_OWN", Secret: "SEC_OWN", OpenID: "o-up"})
	status, out = doNotifyRequest(t, q, http.MethodPost, "/notification/channels", channelBody("qq", "legacy-qq-again", map[string]string{"openid": "o-up"}))
	if status != http.StatusOK || responseData(t, out)["reused"] != true {
		t.Fatalf("QQ 同 openid 保存 status=%d body=%v, want 200 reused", status, out)
	}
	if got := storedChannelTarget(t, qqRow); got["appid"] != "APP_OWN" || got["secret"] != "SEC_OWN" {
		t.Fatalf("QQ 存量行没有补上凭据: %v", got)
	}
}

// 管理员显式提交了成对的 QQ 凭据：以提交为准，不被本人同 openid 的绑定记录覆盖。
func TestCreateNotificationChannel_qqExplicitCredentialsAreKept(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxExplicitQAdm, "admin")
	admin := newWxPerUserRouter(h, wxExplicitQAdm, "admin")
	setOwnQQBind(t, wxExplicitQAdm, qqBoundCred{AppID: "APP_BOUND", Secret: "SEC_BOUND", OpenID: "o-same"})

	status, out := doNotifyRequest(t, admin, http.MethodPost, "/notification/channels", channelBody("qq", "explicit", map[string]string{"openid": "o-same", "appid": "APP_EXPLICIT", "secret": "SEC_EXPLICIT"}))
	if status != http.StatusOK {
		t.Fatalf("显式提交 QQ 凭据 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, createdChannelID(t, out)); got["appid"] != "APP_EXPLICIT" || got["secret"] != "SEC_EXPLICIT" {
		t.Fatalf("显式提交的 QQ 凭据被绑定记录覆盖: %v", got)
	}
}

// QQ 绑定会话同样只能挂在本人绑定得到的机器人上：拿别人的 appid 发起 → 拒。
func TestBindSession_qqMustMatchOwnBoundBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxBindQA, "user")
	seedWxUser(t, wxBindQB, "user")
	a := newWxPerUserRouter(h, wxBindQA, "user")
	b := newWxPerUserRouter(h, wxBindQB, "user")
	setOwnQQBinds(t, map[int64]qqBoundCred{
		wxBindQA: {AppID: "APP_A", Secret: "SEC_A", OpenID: "o-a"},
		wxBindQB: {AppID: "APP_B", Secret: "SEC_B", OpenID: "o-b"},
	})
	body := `{"type":"qq","scanner_id":"o-a","bot_key":"APP_A"}`

	// When/Then B 自己绑定的是另一只机器人，却用 A 的 appid 发起 → 拒
	if status, out := doNotifyRequest(t, b, http.MethodPost, "/notification/bind-session", body); status != http.StatusBadRequest || out["message_key"] != "notify.bindSessionBotNotOwn" {
		t.Fatalf("B 用 A 的 appid 发起 status=%d key=%v, want 400 notify.bindSessionBotNotOwn", status, out["message_key"])
	}
	// And A 自己发起 → 进入待发送绑定测试
	if status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", body); status != http.StatusOK {
		t.Fatalf("A 自己发起 status=%d body=%v", status, out)
	}
}

// 普通编辑不换机器人：属主有一个扫到一半、还没保存的扫码时，只改名、原样带回接收者
// 的保存不得把那个扫码钉进现有通道（前端编辑保存总会带回 target）。
func TestUpdateNotificationChannel_plainEditIgnoresUnsavedScan(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxPlainA, "user")
	env := setupWxQRMock(t)
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'mine', '{"receiver":"mine@im.wechat","token":"T_STORED","account_id":"B_STORED"}', 1)`, wxPlainA)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	a := newWxPerUserRouter(h, wxPlainA, "user")

	// Given 属主刚扫了一个新机器人的码（为新建通道），还没保存
	wxScanAndConfirm(t, env, a, "B_UNSAVED", "wx_unsaved@im.wechat")

	// When 他只是给现有通道改名（保存体原样带回接收者）
	status, out := doNotifyRequest(t, a, http.MethodPut, "/notification/channels/"+strconv.FormatInt(id, 10), `{"name":"renamed","target":"{\"receiver\":\"mine@im.wechat\"}"}`)
	// Then 库内机器人不变
	if status != http.StatusOK {
		t.Fatalf("改名 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, id); got["token"] != "T_STORED" || got["account_id"] != "B_STORED" {
		t.Fatalf("普通编辑换掉了机器人: %v", got)
	}
	// And 那个没保存的扫码还在（随后的新建通道仍用它）
	if state := wxBindState(t, a); state["receiver"] != "wx_unsaved@im.wechat" {
		t.Fatalf("普通编辑消费了没保存的扫码: %v", state)
	}
}

// 重绑要显式声明：普通保存（没有 rebind 标记）即使属主有一个已确认、没保存的扫码，也不换
// 机器人、不消费待钉凭据——用户扫完码直接离开（后退 / 刷新 / 取消请求失败）后，服务端会
// 留着「已确认会话 + 待钉凭据」，不能让之后的任意一次编辑把它钉进别的通道。
func TestUpdateNotificationChannel_wxRebindNeedsExplicitMarker(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxMarkA, "user")
	seedWxUser(t, wxMarkB, "user")
	env := setupWxQRMock(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'mine', '{"receiver":"mine@im.wechat","token":"T_STORED","account_id":"B_STORED"}', 1),
		(?, 'wx_clawbot', 'theirs', '{"receiver":"theirs@im.wechat","token":"T_KEEP","account_id":"B_KEEP"}', 1)`, wxMarkA, wxMarkB); err != nil {
		t.Fatal(err)
	}
	var idA, idB int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxMarkA).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxMarkB).Scan(&idB); err != nil {
		t.Fatal(err)
	}
	a := newWxPerUserRouter(h, wxMarkA, "user")
	b := newWxPerUserRouter(h, wxMarkB, "user")
	pathA := "/notification/channels/" + strconv.FormatInt(idA, 10)
	pathB := "/notification/channels/" + strconv.FormatInt(idB, 10)

	// Given A 扫码并在绑定会话里收到确认，然后没保存就离开了
	wxScanAndConfirm(t, env, a, "B_UNSAVED", "wx_unsaved@im.wechat")
	wxConfirmBindSession(t, wxMarkA, "wx_unsaved@im.wechat", "B_UNSAVED")
	// When A 对自己的通道做普通保存（改名，原样带回接收者，没有重绑标记）
	status, out := doNotifyRequest(t, a, http.MethodPut, pathA, `{"name":"renamed","target":"{\"receiver\":\"mine@im.wechat\"}"}`)
	// Then 机器人不变
	if status != http.StatusOK {
		t.Fatalf("普通保存 status=%d body=%v", status, out)
	}
	if got := storedChannelTarget(t, idA); got["token"] != "T_STORED" || got["account_id"] != "B_STORED" {
		t.Fatalf("普通保存换掉了机器人: %v", got)
	}
	// And 那次没保存的扫码还在（没被消费）
	if state := wxBindState(t, a); state["receiver"] != "wx_unsaved@im.wechat" {
		t.Fatalf("普通保存消费了没保存的扫码: %v", state)
	}

	// When 保存体带了重绑标记，但属主没有已确认的扫码（B 只扫了码，会话没确认）
	wxScanAndConfirm(t, env, b, "B_B", "wx_b@im.wechat")
	status, out = doNotifyRequest(t, b, http.MethodPut, pathB, `{"target":"{\"receiver\":\"wx_b@im.wechat\"}","rebind":true}`)
	// Then 拒，行不变（不能静默按普通编辑落库）
	if status != http.StatusBadRequest || out["message_key"] != "notify.wxBindRequired" {
		t.Fatalf("没有已确认扫码的重绑 status=%d key=%v, want 400 notify.wxBindRequired", status, out["message_key"])
	}
	if got := storedChannelTarget(t, idB); got["token"] != "T_KEEP" {
		t.Fatalf("被拒的重绑落库了: %v", got)
	}
}

// 接收者不变的重绑（只换机器人 / 令牌）不走身份占用判定：存量里跨用户重复的接收者
// （裁定不动的行）也要能换令牌，否则这些行永远发不出、删掉重建又 409。
func TestUpdateNotificationChannel_wxRebindSameReceiverSkipsConflictCheck(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxLegacyA, "user")
	seedWxUser(t, wxLegacyB, "user")
	env := setupWxQRMock(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'legacy-a', '{"receiver":"dup@im.wechat","token":"T_OLD","account_id":"B_OLD"}', 1),
		(?, 'wx_clawbot', 'legacy-b', '{"receiver":"dup@im.wechat","token":"tk","account_id":"B_OTHER"}', 1)`, wxLegacyA, wxLegacyB); err != nil {
		t.Fatal(err)
	}
	var idA int64
	if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=?`, wxLegacyA).Scan(&idA); err != nil {
		t.Fatal(err)
	}
	a := newWxPerUserRouter(h, wxLegacyA, "user")

	// When A 重新扫码换令牌，接收者没变
	wxScanAndConfirm(t, env, a, "B_NEW", "dup@im.wechat")
	wxConfirmBindSession(t, wxLegacyA, "dup@im.wechat", "B_NEW")
	status, out := doNotifyRequest(t, a, http.MethodPut, "/notification/channels/"+strconv.FormatInt(idA, 10), `{"target":"{\"receiver\":\"dup@im.wechat\"}","rebind":true}`)
	// Then 落库的是新令牌，而不是被身份占用拦成 409
	if status != http.StatusOK {
		t.Fatalf("接收者不变的重绑 status=%d body=%v, want 200", status, out)
	}
	if got := storedChannelTarget(t, idA); got["token"] != "T_B_NEW" || got["receiver"] != "dup@im.wechat" {
		t.Fatalf("重绑后令牌没换: %v", got)
	}
}

// seedWxSiblingRows 给属主铺三条微信通道：a、a2 钉着同一机器人 B_SAME 的旧令牌，c 钉着
// 另一只机器人 B_OTHER。返回三条行的 id。
func seedWxSiblingRows(t *testing.T, uid int64) (idA, idA2, idC int64) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'a', '{"receiver":"a@im.wechat","token":"T_OLD","account_id":"B_SAME","baseurl":"http://old"}', 1),
		(?, 'wx_clawbot', 'a2', '{"receiver":"a2@im.wechat","token":"T_OLD","account_id":"B_SAME","baseurl":"http://old"}', 1),
		(?, 'wx_clawbot', 'c', '{"receiver":"c@im.wechat","token":"T_OTHER","account_id":"B_OTHER","baseurl":"http://other"}', 1)`, uid, uid, uid); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]*int64{"a": &idA, "a2": &idA2, "c": &idC} {
		if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE user_id=? AND name=?`, uid, name).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	return idA, idA2, idC
}

// assertWxSiblingRowsUpgraded 同一机器人的 a、a2 都换上新令牌且接收者不变；别的机器人的 c 不动。
func assertWxSiblingRowsUpgraded(t *testing.T, idA, idA2, idC int64) {
	t.Helper()
	for label, id := range map[string]int64{"a": idA, "a2": idA2} {
		if got := storedChannelTarget(t, id); got["token"] != "T_B_SAME" || got["baseurl"] != "http://B_SAME" {
			t.Errorf("同一机器人的行 %s 没换上新令牌: %v", label, got)
		}
	}
	if got := storedChannelTarget(t, idA); got["receiver"] != "a@im.wechat" {
		t.Errorf("同步令牌时改了接收者: %v", got)
	}
	if got := storedChannelTarget(t, idC); got["token"] != "T_OTHER" {
		t.Errorf("别的机器人的行被动了: %v", got)
	}
}

// 一次扫码拿到某个机器人的新令牌并保存后：属主名下钉着同一机器人旧令牌的其它微信通道
// 一并换上新令牌（重新登录后旧令牌即失效；不换的话这些行继续用旧令牌发、卡片却显示
// 在线）。新建通道与重绑既有通道两条保存路径都如此。
func TestBotChannelSave_wxFreshScanUpdatesSiblingRows(t *testing.T) {
	t.Run("新建通道时", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedWxUser(t, wxPropA, "user")
		env := setupWxQRMock(t)
		idA, idA2, idC := seedWxSiblingRows(t, wxPropA)
		a := newWxPerUserRouter(h, wxPropA, "user")

		// Given 属主重新扫码，拿到同一机器人的新令牌，并用它新建一条通道
		wxScanAndConfirm(t, env, a, "B_SAME", "wx_p@im.wechat")
		status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "b", map[string]string{"receiver": "b@im.wechat"}))
		if status != http.StatusOK {
			t.Fatalf("新建 status=%d body=%v", status, out)
		}
		if got := storedChannelTarget(t, createdChannelID(t, out)); got["token"] != "T_B_SAME" {
			t.Fatalf("新通道没钉本次扫码的令牌: %v", got)
		}
		assertWxSiblingRowsUpgraded(t, idA, idA2, idC)
	})
	t.Run("重绑既有通道时", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedWxUser(t, wxPropB, "user")
		env := setupWxQRMock(t)
		idA, idA2, idC := seedWxSiblingRows(t, wxPropB)
		a := newWxPerUserRouter(h, wxPropB, "user")

		// Given 属主重新扫码，绑定会话收到确认
		wxScanAndConfirm(t, env, a, "B_SAME", "wx_p@im.wechat")
		wxConfirmBindSession(t, wxPropB, "wx_p@im.wechat", "B_SAME")
		status, out := doNotifyRequest(t, a, http.MethodPut, "/notification/channels/"+strconv.FormatInt(idA, 10), `{"target":"{\"receiver\":\"a@im.wechat\"}","rebind":true}`)
		if status != http.StatusOK {
			t.Fatalf("重绑 status=%d body=%v", status, out)
		}
		assertWxSiblingRowsUpgraded(t, idA, idA2, idC)
	})
}

// 行里已带旧令牌时，用同一接收者再次扫码保存：不另建行（旧令牌失效时旧行每次投递失败、
// 仍有效时同一条通知重复送达），把新令牌落进那一行并按幂等复用返回。
func TestCreateNotificationChannel_wxSameReceiverNewScanUpgradesExistingRow(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxSameA, "user")
	env := setupWxQRMock(t)
	res, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'me', '{"receiver":"me@im.wechat","token":"T_OLD","account_id":"B_OLD","baseurl":"http://old"}', 1)`, wxSameA)
	if err != nil {
		t.Fatal(err)
	}
	existingID, _ := res.LastInsertId()
	a := newWxPerUserRouter(h, wxSameA, "user")

	// When 属主用同一个微信重新扫码，再用同一接收者保存
	wxScanAndConfirm(t, env, a, "B_NEW", "me@im.wechat")
	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "again", map[string]string{"receiver": "me@im.wechat"}))
	// Then 幂等复用那一行，行里换成新令牌，不另建行
	if status != http.StatusOK || responseData(t, out)["reused"] != true {
		t.Fatalf("同接收者再存 status=%d body=%v, want 200 reused", status, out)
	}
	if got := createdChannelID(t, out); got != existingID {
		t.Fatalf("另建了一行 id=%d, want 复用 id=%d", got, existingID)
	}
	if got := storedChannelTarget(t, existingID); got["token"] != "T_B_NEW" || got["account_id"] != "B_NEW" || got["receiver"] != "me@im.wechat" {
		t.Fatalf("那一行没有换上新令牌: %v", got)
	}
	if got := channelCountForUser(t, wxSameA); got != 1 {
		t.Fatalf("同一接收者的通道数 = %d, want 1", got)
	}
}

// 绑定会话的字段有长度上限：会话条目在内存里留到过期，不能被超长串撑爆。
func TestBindSession_rejectsOversizedFields(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxSessA, "user")
	setOwnQQBind(t, wxSessA, qqBoundCred{AppID: "APP_A", Secret: "s", OpenID: "o-a"})
	a := newWxPerUserRouter(h, wxSessA, "user")

	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", `{"type":"qq","scanner_id":"`+strings.Repeat("x", 200)+`","bot_key":"APP_A"}`)
	if status != http.StatusBadRequest || out["message_key"] != "common.malformedRequest" {
		t.Fatalf("超长字段 status=%d key=%v, want 400 common.malformedRequest", status, out["message_key"])
	}
}

// QQ 的扫码者必须是本人绑定记录里的 openid：内容与长度都由绑定记录兜住。
func TestBindSession_qqScannerMustBeOwnBoundOpenid(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxSessA, "user")
	setOwnQQBind(t, wxSessA, qqBoundCred{AppID: "APP_SESS", Secret: "s", OpenID: "o-sess"})
	a := newWxPerUserRouter(h, wxSessA, "user")
	t.Cleanup(func() { notify.ClearBindSessionsByUser(wxSessA) })

	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", `{"type":"qq","scanner_id":"o-someone-else","bot_key":"APP_SESS"}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.bindSessionBotNotOwn" {
		t.Fatalf("扫码者不是本人绑定的 openid status=%d key=%v, want 400 notify.bindSessionBotNotOwn", status, out["message_key"])
	}
	if status, out = doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", `{"type":"qq","scanner_id":"o-sess","bot_key":"APP_SESS"}`); status != http.StatusOK {
		t.Fatalf("本人绑定的 openid 发起 status=%d body=%v, want 200", status, out)
	}
}

// 绑定会话端点的请求体有独立的小上限：三个标识字段合计不过百余字节，超大请求体在
// 解析前就拒掉（全局请求体上限以 MB 计，任凭它就会把超大串读进内存再解析）。
func TestBindSession_rejectsOversizedBody(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxSessA, "user")
	a := newWxPerUserRouter(h, wxSessA, "user")

	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/bind-session", `{"type":"qq","scanner_id":"`+strings.Repeat("x", 64<<10)+`","bot_key":"APP_A"}`)
	if status != http.StatusRequestEntityTooLarge || out["message_key"] != "common.requestBodyTooLarge" {
		t.Fatalf("超大请求体 status=%d key=%v, want 413 common.requestBodyTooLarge", status, out["message_key"])
	}
}

// 一只机器人的登录令牌只有一个有效值：属主重新扫码保存后，库里已经带着这只机器人旧令牌的
// 通道行全部换上新令牌——不论那行在谁名下（存量行里钉着同一只机器人的，是启动迁移或
// 管理员代管带进去的）。只引用了机器人、没有令牌的行不因此得到凭据。
func TestBotChannelSave_wxFreshScanRefreshesEveryRowOfThatBot(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedWxUser(t, wxPropA, "user")
	seedWxUser(t, wxLegacyOther, "user")
	env := setupWxQRMock(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(?, 'wx_clawbot', 'mine-old', '{"receiver":"a@im.wechat","token":"T_OLD","account_id":"B_SAME","baseurl":"http://old"}', 1),
		(?, 'wx_clawbot', 'theirs-legacy', '{"receiver":"b@im.wechat","token":"T_OLD","account_id":"B_SAME","baseurl":"http://old"}', 1),
		(?, 'wx_clawbot', 'theirs-tokenless', '{"receiver":"c@im.wechat","account_id":"B_SAME"}', 1)`, wxPropA, wxLegacyOther, wxLegacyOther); err != nil {
		t.Fatal(err)
	}
	a := newWxPerUserRouter(h, wxPropA, "user")
	storedByName := func(name string) map[string]any {
		t.Helper()
		var id int64
		if err := db.DB.QueryRow(`SELECT id FROM notification_channels WHERE name=?`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return storedChannelTarget(t, id)
	}

	// When 属主重新扫码，并用它新建一条通道
	wxScanAndConfirm(t, env, a, "B_SAME", "wx_p@im.wechat")
	status, out := doNotifyRequest(t, a, http.MethodPost, "/notification/channels", channelBody("wx_clawbot", "fresh", map[string]string{"receiver": "new@im.wechat"}))
	if status != http.StatusOK {
		t.Fatalf("新建 status=%d body=%v", status, out)
	}
	// Then 属主自己的旧行与别人名下钉着同一只机器人的存量行都换上新令牌
	for _, name := range []string{"mine-old", "theirs-legacy"} {
		if got := storedByName(name); got["token"] != "T_B_SAME" || got["baseurl"] != "http://B_SAME" {
			t.Errorf("行 %s 没换上新令牌: %v", name, got)
		}
	}
	// And 只引用了机器人、没有令牌的行不因此得到凭据
	if got := storedByName("theirs-tokenless"); got["token"] != nil {
		t.Errorf("没有令牌的行被发了凭据: %v", got)
	}
}
