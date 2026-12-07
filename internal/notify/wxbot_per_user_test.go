package notify

// 微信机器人按用户（2026-12-08 裁定）：扫码登录会话、待钉凭据、入站捕获、机器人归属
// 全部按用户隔离；全局登录凭据不再用于发送（与 QQ 同规则）。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// wxFakeILink 假 iLink 扫码端点：二维码令牌按发起顺序编号（QR1、QR2…）；确认凭据
// 按令牌登记，没登记的令牌回 wait。
type wxFakeILink struct {
	mu        sync.Mutex
	issued    int
	confirmed map[string]string // 二维码令牌 → 确认响应 JSON
	srv       *httptest.Server
}

func newWxFakeILink(t *testing.T) *wxFakeILink {
	t.Helper()
	f := &wxFakeILink{confirmed: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			f.mu.Lock()
			f.issued++
			qr := fmt.Sprintf("QR%d", f.issued)
			f.mu.Unlock()
			fmt.Fprintf(w, `{"qrcode":%q,"qrcode_img_content":"img-%s"}`, qr, qr)
		case "/ilink/bot/get_qrcode_status":
			f.mu.Lock()
			resp := f.confirmed[r.URL.Query().Get("qrcode")]
			f.mu.Unlock()
			if resp == "" {
				resp = `{"status":"wait"}`
			}
			_, _ = w.Write([]byte(resp))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oldCode, oldStatus := WxQRCodeURL, WxQRStatusURL
	WxQRCodeURL, WxQRStatusURL = f.srv.URL+"/ilink/bot/get_bot_qrcode", f.srv.URL+"/ilink/bot/get_qrcode_status"
	t.Cleanup(func() {
		WxQRCodeURL, WxQRStatusURL = oldCode, oldStatus
		f.srv.Close()
	})
	return f
}

// confirm 让某个二维码令牌的下一次状态轮询返回「已确认」及这份凭据。
func (f *wxFakeILink) confirm(qr, botID, userID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmed[qr] = fmt.Sprintf(`{"status":"confirmed","bot_token":"T_%s","ilink_bot_id":%q,"ilink_user_id":%q,"baseurl":"http://%s"}`, botID, botID, userID, botID)
}

// wxScanAndConfirm 用户 uid 发起扫码并确认，返回二维码令牌。
func wxScanAndConfirm(t *testing.T, f *wxFakeILink, uid int64, admin bool, botID, userID string) string {
	t.Helper()
	img, err := WxQRLoginStart(context.Background(), uid, admin)
	if err != nil {
		t.Fatalf("用户 %d 产码失败: %v", uid, err)
	}
	qr := strings.TrimPrefix(img, "img-")
	f.confirm(qr, botID, userID)
	if _, ok, err := WxQRLoginPoll(context.Background(), uid, ""); err != nil || !ok {
		t.Fatalf("用户 %d 扫码未确认: confirmed=%v err=%v", uid, ok, err)
	}
	return qr
}

// seedWxChannel 给用户 uid 播一条微信通道。
func seedWxChannel(t *testing.T, uid int64, target string) {
	t.Helper()
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (?, 'wx_clawbot', 'wx', ?, 1)`, uid, target)
}

// 扫码会话按用户隔离：别人发起或确认自己的扫码，不影响我的会话；没有会话的用户
// 轮询得到 idle，看不到别人的二维码状态。
func TestWxLoginSession_isolatedPerUser(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)
	ctx := context.Background()

	// Given 用户 7、用户 8 各自发起扫码
	if _, err := WxQRLoginStart(ctx, 7, false); err != nil {
		t.Fatalf("用户 7 产码失败: %v", err)
	}
	if _, err := WxQRLoginStart(ctx, 8, false); err != nil {
		t.Fatalf("用户 8 产码失败: %v", err)
	}
	// And 只有用户 7 的二维码被扫码确认
	fake.confirm("QR1", "B7", "U7")

	// When 用户 8 先轮询
	status, confirmed, err := WxQRLoginPoll(ctx, 8, "")
	// Then 仍是等待扫码，拿不到用户 7 的确认
	if err != nil || confirmed || status != "wait" {
		t.Fatalf("用户 8 轮询 = (%s, %v, %v)，want (wait, false, nil)", status, confirmed, err)
	}
	// When 用户 7 轮询
	if status, confirmed, err := WxQRLoginPoll(ctx, 7, ""); err != nil || !confirmed || status != "confirmed" {
		t.Fatalf("用户 7 轮询 = (%s, %v, %v)，want (confirmed, true, nil)", status, confirmed, err)
	}
	// Then 用户 7 的会话已结束，用户 8 的仍在进行
	if WxQRLoginActiveFor(7) {
		t.Error("用户 7 确认后会话应结束")
	}
	if !WxQRLoginActiveFor(8) {
		t.Error("用户 8 的会话不应受用户 7 确认影响")
	}
	// And 没有会话的用户轮询得到 idle
	if status, confirmed, err := WxQRLoginPoll(ctx, 9, ""); err != nil || confirmed || status != "idle" {
		t.Fatalf("无会话用户轮询 = (%s, %v, %v)，want (idle, false, nil)", status, confirmed, err)
	}
}

// 扫码确认后的凭据只属于扫码的人：默认接收者、扫码身份、可钉进的通道都按用户取；
// 别人钉不到这份凭据。
func TestWxLoginConfirm_credentialsBelongToScannerOnly(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)
	const target = `{"receiver":"friend@im.wechat"}`

	// Given 用户 7 扫码确认
	wxScanAndConfirm(t, fake, 7, false, "B7", "U7")

	// Then 待钉凭据的扫码者与机器人只对用户 7 可见
	if got := WxDefaultReceiver(7); got != "U7" {
		t.Errorf("用户 7 默认接收者 = %q, want U7", got)
	}
	if got := WxDefaultReceiver(8); got != "" {
		t.Errorf("用户 8 不应看到用户 7 的扫码者, got %q", got)
	}
	if scanner, bot := WxScanIdentity(7); scanner != "U7" || bot != "B7" {
		t.Errorf("用户 7 扫码身份 = (%s, %s), want (U7, B7)", scanner, bot)
	}
	if scanner, bot := WxScanIdentity(8); scanner != "" || bot != "" {
		t.Errorf("用户 8 扫码身份 = (%s, %s), want 空", scanner, bot)
	}
	// And 用户 8 保存通道钉不到用户 7 的凭据
	if got := WxPinChannelTarget(8, target); got != target {
		t.Errorf("用户 8 钉进了别人的凭据: %s", got)
	}
	// And 用户 7 钉进通道的是本人这份凭据；钉住本身不消费——保存被别的校验拒了还能再存
	pinned := WxPinChannelTarget(7, target)
	if !strings.Contains(pinned, `"token":"T_B7"`) || !strings.Contains(pinned, `"account_id":"B7"`) || !strings.Contains(pinned, `"user_id":"U7"`) {
		t.Errorf("用户 7 钉住结果缺本人凭据: %s", pinned)
	}
	if got := WxDefaultReceiver(7); got != "U7" {
		t.Errorf("钉住动作消费了待钉凭据, got %q", got)
	}

	// When 通道保存成功
	WxConsumeScan(7)
	// Then 待钉凭据消费掉：再钉不带回这份凭据，扫码身份也为空
	if got := WxPinChannelTarget(7, target); got != target {
		t.Errorf("保存成功后待钉凭据应已消费, got %s", got)
	}
	if scanner, bot := WxScanIdentity(7); scanner != "" || bot != "" {
		t.Errorf("保存成功后扫码身份 = (%s, %s), want 空", scanner, bot)
	}
}

// 非管理员扫码不写全局登录凭据；管理员在全局未配置时扫码才落全局（首 bot 兼容口径）。
func TestWxLoginConfirm_onlyAdminFirstLoginWritesGlobal(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)

	// When 非管理员扫码确认，全局未配置
	wxScanAndConfirm(t, fake, 7, false, "B7", "U7")
	// Then 全局仍未配置
	if WxBotConfigured() {
		t.Error("非管理员扫码写了全局登录凭据")
	}

	// When 管理员扫码确认，全局仍未配置
	wxScanAndConfirm(t, fake, 1, true, "B1", "U1")
	// Then 全局落管理员的这一份
	cred, ok := loadWxBotCred()
	if !ok || cred.Token != "T_B1" {
		t.Errorf("管理员首登后全局 = (%+v, %v), want T_B1", cred, ok)
	}

	// When 管理员已有全局凭据时再扫一次
	wxScanAndConfirm(t, fake, 1, true, "B2", "U2")
	// Then 全局不被覆盖
	if cred, ok := loadWxBotCred(); !ok || cred.Token != "T_B1" {
		t.Errorf("二登覆盖了全局: (%+v, %v), want T_B1", cred, ok)
	}
}

// 通道没带登录凭据时，「测试」同样在任何请求发出之前按未绑定机器人失败（带稳定键），
// 不回退全局登录凭据。
func TestWxSenderTestWithoutTokenIsUnbound(t *testing.T) {
	newNotifyConnectorDB(t)
	m := setupWxSendMock(t)
	seedWxGlobalCred(t, "T_GLOBAL", m.server.URL)

	err := wxSender{}.Test(context.Background(), `{"receiver":"r2"}`)
	if !errors.Is(err, errWxBotUnbound) {
		t.Fatalf("没带凭据的通道测试 err = %v, want notify.wxBotUnbound", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.auths) != 0 {
		t.Errorf("没带凭据的通道不应发出请求, got %v", m.auths)
	}
}

// 同一个机器人换了令牌（同一个微信重新登录）：枚举取最新的令牌——通道行晚于全局首登、
// 待钉凭据是刚扫的。不替换的话，过期的旧令牌一直排在前面，worker 永远等不到「凭据
// 变更」，重新扫码救不回来。
func TestWxEnumerateBots_sameBotTakesTheNewestToken(t *testing.T) {
	newNotifyConnectorDB(t)
	seedWxCred(t, wxBotCred{Token: "T_GLOBAL_OLD", BaseURL: "http://g", AccountID: "B_SAME", UserID: "U"})
	seedWxChannel(t, 7, `{"receiver":"r","token":"T_CHANNEL","account_id":"B_SAME"}`)
	wxCtxMu.Lock()
	wxPinsByUser[8] = &wxUserPin{Cred: wxBotCred{Token: "T_PIN_NEWEST", BaseURL: "http://p", AccountID: "B_SAME"}, At: time.Now()}
	wxCtxMu.Unlock()

	bots := wxEnumerateBots()
	if len(bots) != 1 || bots[0].Token != "T_PIN_NEWEST" {
		t.Fatalf("枚举 = %+v, want 唯一的 B_SAME 取待钉的新令牌", bots)
	}
	WxConsumeScan(8)
	if bots = wxEnumerateBots(); len(bots) != 1 || bots[0].Token != "T_CHANNEL" {
		t.Fatalf("待钉凭据消费后枚举 = %+v, want 取通道行里比全局新的令牌", bots)
	}
}

// 用户重新发起扫码后，旧二维码在途的那次轮询才返回「已确认」：不得把被放弃的那个机器人
// 记成待钉凭据，也不向客户端报确认——会话已经换了。
func TestWxQRLoginPoll_lateConfirmOfReplacedSessionIsIgnored(t *testing.T) {
	newNotifyConnectorDB(t)
	var mu sync.Mutex
	issued := 0
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			mu.Lock()
			issued++
			n := issued
			mu.Unlock()
			fmt.Fprintf(w, `{"qrcode":"QR%d","qrcode_img_content":"img-QR%d"}`, n, n)
		case "/ilink/bot/get_qrcode_status":
			if r.URL.Query().Get("qrcode") == "QR1" {
				// 旧码的状态请求先挂起，等测试放行才回「已确认」
				select {
				case arrived <- struct{}{}:
				default:
				}
				<-release
				_, _ = w.Write([]byte(`{"status":"confirmed","bot_token":"T_STALE","ilink_bot_id":"B_STALE","ilink_user_id":"U_STALE","baseurl":"http://stale"}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"wait"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oldCode, oldStatus := WxQRCodeURL, WxQRStatusURL
	WxQRCodeURL, WxQRStatusURL = srv.URL+"/ilink/bot/get_bot_qrcode", srv.URL+"/ilink/bot/get_qrcode_status"
	t.Cleanup(func() {
		WxQRCodeURL, WxQRStatusURL = oldCode, oldStatus
		srv.Close()
	})
	ctx := context.Background()

	// Given 用户 7（管理员，全局登录凭据未配置）发起扫码（QR1），那次状态轮询已经发出、还没返回
	if _, err := WxQRLoginStart(ctx, 7, true); err != nil {
		t.Fatalf("产码失败: %v", err)
	}
	type outcome struct {
		status    string
		confirmed bool
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		s, c, err := WxQRLoginPoll(ctx, 7, "")
		done <- outcome{s, c, err}
	}()
	<-arrived

	// When 用户刷新了二维码（QR2），旧码那次轮询随后才返回「已确认」
	if _, err := WxQRLoginStart(ctx, 7, false); err != nil {
		t.Fatalf("刷新产码失败: %v", err)
	}
	release <- struct{}{}

	// Then 旧码那次按 idle 收尾：不报确认，也不留下被放弃机器人的待钉凭据
	select {
	case o := <-done:
		if o.status != "idle" || o.confirmed || o.err != nil {
			t.Fatalf("旧码的迟到确认 = (%s, %v, %v), want (idle, false, nil)", o.status, o.confirmed, o.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("旧码那次轮询没有返回")
	}
	if scanner, bot := WxScanIdentity(7); scanner != "" || bot != "" {
		t.Errorf("被放弃的扫码成了待钉凭据: (%s, %s)", scanner, bot)
	}
	// And 新会话还在进行中
	if !WxQRLoginActiveFor(7) {
		t.Error("刷新后的扫码会话被旧码的迟到响应结束")
	}
	// And 被放弃的那次是管理员发起、全局未配置：它的迟到确认不得写进全局登录凭据
	if WxBotConfigured() {
		t.Error("被替换会话的迟到确认写了全局登录凭据")
	}
}

// 扫码确认落库期间会话被替换（用户刷新了二维码）：被放弃的那次是管理员首登，它的
// 凭据不得留在全局登录里。落库环节用凭据加密主密钥路径的测试接缝卡住，把这个窗口
// 撑开到可观测。
func TestWxQRLoginPoll_replacedDuringSaveLeavesNoGlobalLogin(t *testing.T) {
	newNotifyConnectorDB(t)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	var once sync.Once
	prev := secretKeyPath
	secretKeyPath = func() string {
		if armed.Load() {
			once.Do(func() {
				close(entered)
				<-proceed
			})
		}
		return prev()
	}
	t.Cleanup(func() { secretKeyPath = prev })
	var issued atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			n := issued.Add(1)
			fmt.Fprintf(w, `{"qrcode":"QR%d","qrcode_img_content":"img-QR%d"}`, n, n)
		case "/ilink/bot/get_qrcode_status":
			<-release
			_, _ = w.Write([]byte(`{"status":"confirmed","bot_token":"T_STALE","ilink_bot_id":"B_STALE","ilink_user_id":"U_STALE","baseurl":"http://stale"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oldCode, oldStatus := WxQRCodeURL, WxQRStatusURL
	WxQRCodeURL, WxQRStatusURL = srv.URL+"/ilink/bot/get_bot_qrcode", srv.URL+"/ilink/bot/get_qrcode_status"
	t.Cleanup(func() {
		WxQRCodeURL, WxQRStatusURL = oldCode, oldStatus
		srv.Close()
	})
	ctx := context.Background()

	// Given 管理员（全局登录凭据未配置）发起扫码，状态轮询在途
	if _, err := WxQRLoginStart(ctx, 7, true); err != nil {
		t.Fatalf("产码失败: %v", err)
	}
	type outcome struct {
		status    string
		confirmed bool
		err       error
	}
	done := make(chan outcome, 1)
	go func() {
		s, c, err := WxQRLoginPoll(ctx, 7, "")
		done <- outcome{s, c, err}
	}()

	// When 微信回「已确认」，落库刚起步时用户刷新了二维码
	armed.Store(true)
	close(release)
	<-entered
	if _, err := WxQRLoginStart(ctx, 7, false); err != nil {
		t.Fatalf("刷新产码失败: %v", err)
	}
	close(proceed)

	// Then 旧码那次按 idle 收尾，全局登录凭据没有被它写入，也没留下待钉凭据
	select {
	case o := <-done:
		if o.status != "idle" || o.confirmed || o.err != nil {
			t.Fatalf("旧码的迟到确认 = (%s, %v, %v), want (idle, false, nil)", o.status, o.confirmed, o.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("旧码那次轮询没有返回")
	}
	if WxBotConfigured() {
		t.Error("被替换会话的迟到确认写了全局登录凭据")
	}
	if scanner, bot := WxScanIdentity(7); scanner != "" || bot != "" {
		t.Errorf("被放弃的扫码成了待钉凭据: (%s, %s)", scanner, bot)
	}
}

// 重新发起扫码只清掉自己的旧待钉凭据，别人的不受影响。
func TestWxQRLoginStart_clearsOnlyOwnPendingCredentials(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)

	// Given 用户 7、用户 8 都已扫码确认
	wxScanAndConfirm(t, fake, 7, false, "B7", "U7")
	wxScanAndConfirm(t, fake, 8, false, "B8", "U8")

	// When 用户 7 重新发起扫码
	if _, err := WxQRLoginStart(context.Background(), 7, false); err != nil {
		t.Fatalf("用户 7 重新产码失败: %v", err)
	}

	// Then 用户 7 的旧待钉凭据清空，用户 8 的还在
	if got := WxDefaultReceiver(7); got != "" {
		t.Errorf("重新扫码后旧待钉凭据应清空, got %q", got)
	}
	if got := WxDefaultReceiver(8); got != "U8" {
		t.Errorf("用户 8 的待钉凭据被别人重新扫码清掉, got %q", got)
	}
}

// 入站接收者捕获按机器人归属：只有机器人主人的通道向导能领到；领取即清。
func TestWxTakePendingReceiver_onlyBotOwnerReceives(t *testing.T) {
	newNotifyConnectorDB(t)
	// Given 用户 7、用户 8 的通道各钉一个机器人
	seedWxChannel(t, 7, `{"receiver":"r7","token":"T7","account_id":"B7"}`)
	seedWxChannel(t, 8, `{"receiver":"r8","token":"T8","account_id":"B8"}`)

	// When 用户 8 的机器人收到一条私聊
	noteWxInboundCapture("B8", "friend_of_8")

	// Then 用户 7 领不到
	if got := WxTakePendingReceiver(7, 3*time.Minute); got != "" {
		t.Errorf("用户 7 领到了别人机器人的入站接收者: %q", got)
	}
	// And 机器人主人领得到，且只领一次
	if got := WxTakePendingReceiver(8, 3*time.Minute); got != "friend_of_8" {
		t.Errorf("用户 8 领取 = %q, want friend_of_8", got)
	}
	if got := WxTakePendingReceiver(8, 3*time.Minute); got != "" {
		t.Errorf("入站接收者应领取即清, got %q", got)
	}
}

// 待钉凭据的机器人也算本人的机器人：刚扫码、还没保存通道就能领它的入站接收者。
func TestWxTakePendingReceiver_freshlyScannedBotIsOwn(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)
	wxScanAndConfirm(t, fake, 9, false, "B9", "U9")

	noteWxInboundCapture("B9", "friend_of_9")
	if got := WxTakePendingReceiver(9, 3*time.Minute); got != "friend_of_9" {
		t.Errorf("用户 9 领取 = %q, want friend_of_9", got)
	}
}

// 全局登录凭据的机器人不属于没有通道的用户：他的向导领不到它的入站接收者。
func TestWxTakePendingReceiver_globalBotIsNotEveryones(t *testing.T) {
	newNotifyConnectorDB(t)
	seedWxGlobalCred(t, "TG", "http://g") // account_id = AG

	noteWxInboundCapture("AG", "friend_of_admin")
	if got := WxTakePendingReceiver(7, 3*time.Minute); got != "" {
		t.Errorf("没有微信机器人的用户领到了全局机器人的入站接收者: %q", got)
	}
}

// 「机器人已登录」按用户算：全局凭据和别人的通道都不算本人的。
func TestWxBotLoggedIn_isPerUser(t *testing.T) {
	newNotifyConnectorDB(t)
	// Given 全局凭据已配置，用户 8 有带凭据的通道，用户 7 什么都没有
	seedWxGlobalCred(t, "TG", "http://g")
	seedWxChannel(t, 8, `{"receiver":"r8","token":"T8","account_id":"B8"}`)

	if WxBotLoggedIn(7) {
		t.Error("用户 7 没有微信机器人，不应算已登录")
	}
	if !WxBotLoggedIn(8) {
		t.Error("用户 8 有带凭据的通道，应算已登录")
	}
}

// 微信发送不再回退全局登录凭据：通道没带凭据时在任何请求发出之前失败，并带稳定键。
func TestWxSendWithoutPinnedToken_failsWithoutGlobalFallback(t *testing.T) {
	newNotifyConnectorDB(t)
	m := setupWxSendMock(t)
	seedWxGlobalCred(t, "T_GLOBAL", m.server.URL)

	err := SendWxText(context.Background(), `{"receiver":"r2"}`, "hi")
	if !errors.Is(err, errWxBotUnbound) {
		t.Fatalf("无凭据通道发送 err = %v, want notify.wxBotUnbound", err)
	}
	if got := SendFailureKey(err); got != "notify.wxBotUnbound" {
		t.Errorf("稳定键 = %q, want notify.wxBotUnbound", got)
	}
	// And 没有任何请求发到微信
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.auths) != 0 {
		t.Errorf("无凭据通道不应发出请求, got %v", m.auths)
	}
}

// 存量迁移：靠全局回退发送的微信通道在启动时一次性钉入当前全局凭据；已带凭据的
// 行、解析不了的行不动；再跑一次不改写任何行。
func TestPinLegacyWxChannels_pinsGlobalCredentialsOnce(t *testing.T) {
	newNotifyConnectorDB(t)
	seedWxGlobalCred(t, "TG", "http://g") // account_id = AG, user_id = UG
	const pinned = `{"receiver":"ra","token":"TA","account_id":"BA"}`
	seedWxChannel(t, 1, pinned)
	seedWxChannel(t, 7, `{"receiver":"rb"}`)
	seedWxChannel(t, 7, `{"receiver":"rc","account_id":""}`)
	seedWxChannel(t, 7, `not json`)

	// When 启动迁移
	if n := pinLegacyWxChannels(context.Background()); n != 2 {
		t.Errorf("首次迁移改写行数 = %d, want 2", n)
	}
	rows, err := db.DB.Query(`SELECT target FROM notification_channels WHERE type='wx_clawbot' ORDER BY id`)
	if err != nil {
		t.Fatalf("查询通道: %v", err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) == nil {
			got = append(got, raw)
		}
	}
	wantTargets := []string{
		pinned,
		`{"account_id":"AG","baseurl":"http://g","receiver":"rb","token":"TG","user_id":"UG"}`,
		`{"account_id":"AG","baseurl":"http://g","receiver":"rc","token":"TG","user_id":"UG"}`,
		`not json`,
	}
	if len(got) != len(wantTargets) {
		t.Fatalf("通道行数 = %d, want %d: %v", len(got), len(wantTargets), got)
	}
	for i := range wantTargets {
		if got[i] != wantTargets[i] {
			t.Errorf("通道 %d = %s, want %s", i, got[i], wantTargets[i])
		}
	}
	// And 再跑一次不改写任何行
	if n := pinLegacyWxChannels(context.Background()); n != 0 {
		t.Errorf("重复迁移改写行数 = %d, want 0", n)
	}
}

// 全局登录凭据未配置时迁移无从钉入，存量行原样保留。
func TestPinLegacyWxChannels_noGlobalLeavesRowsUntouched(t *testing.T) {
	newNotifyConnectorDB(t)
	seedWxChannel(t, 7, `{"receiver":"rb"}`)

	if n := pinLegacyWxChannels(context.Background()); n != 0 {
		t.Errorf("全局未配置时迁移改写行数 = %d, want 0", n)
	}
	var raw string
	if err := db.DB.QueryRow(`SELECT target FROM notification_channels`).Scan(&raw); err != nil || raw != `{"receiver":"rb"}` {
		t.Errorf("存量行被改写: %q (err=%v)", raw, err)
	}
}
