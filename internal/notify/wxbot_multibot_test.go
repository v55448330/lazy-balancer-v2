package notify

// 微信多机器人凭据回归（对称 QQ 根因）：①第二次扫码登录不覆盖全局登录态
// （入站长轮询仍首 bot），新凭据经通道 target 钉住；②出站用 target 的
// token/baseurl，没带凭据的 target 不回退全局（2026-12-08 裁定）；③「绑定测试」
// 确认弹框会话（建通道交保存路径）。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// wxMockILink mock iLink sendmessage（记录出站 Authorization）。
type wxMockILink struct {
	mu     sync.Mutex
	auths  []string
	server *httptest.Server
}

func setupWxSendMock(t *testing.T) *wxMockILink {
	t.Helper()
	m := &wxMockILink{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ilink/bot/sendmessage" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		m.mu.Lock()
		m.auths = append(m.auths, r.Header.Get("Authorization"))
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ret":0}`))
	}))
	t.Cleanup(m.server.Close)
	return m
}

func seedWxGlobalCred(t *testing.T, token, baseURL string) {
	t.Helper()
	raw, _ := json.Marshal(wxBotCred{Token: token, BaseURL: baseURL, AccountID: "AG", UserID: "UG"})
	if err := SetSettings(map[string]string{KeyWxBotCred: string(raw)}); err != nil {
		t.Fatalf("写入全局登录态失败: %v", err)
	}
	t.Cleanup(func() { _ = SetSettings(map[string]string{KeyWxBotCred: ""}) })
}

// 出站凭据钉住：target 带 token/baseurl 用第二 bot；没带凭据的 target 不回退全局，
// 在任何请求发出之前失败并带稳定键。
func TestWxSendUsesTargetPinnedCredentials(t *testing.T) {
	newNotifyConnectorDB(t)
	m := setupWxSendMock(t)
	seedWxGlobalCred(t, "T_GLOBAL", m.server.URL)
	cacheWxContextToken("B2", "r1", "ctx-1")
	ctx := context.Background()
	// When 第二 bot target 出站
	if err := SendWxText(ctx, `{"receiver":"r1","token":"T_B","baseurl":"`+m.server.URL+`","account_id":"B2","user_id":"U2"}`, "hi"); err != nil {
		t.Fatalf("target 凭据出站失败: %v", err)
	}
	// When 没带凭据的 target 出站（全局登录凭据已配置）
	err := SendWxText(ctx, `{"receiver":"r2"}`, "hi")
	if !errors.Is(err, errWxBotUnbound) {
		t.Fatalf("没带凭据的 target 应按未绑定机器人失败, err = %v", err)
	}
	if got := SendFailureKey(err); got != "notify.wxBotUnbound" {
		t.Errorf("稳定键 = %q, want notify.wxBotUnbound", got)
	}
	// Then 只发出了第二 bot token 的那一次请求
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.auths) != 1 || m.auths[0] != "Bearer T_B" {
		t.Errorf("出站 Authorization=%v, want [Bearer T_B]", m.auths)
	}
}

// 第二次扫码登录：全局登录态不被覆盖、首 bot 会话态（游标/context_token）
// 不被清空；新凭据经 WxPinChannelTarget 钉入通道 target。
func TestWxQRSecondLoginKeepsGlobal(t *testing.T) {
	newNotifyConnectorDB(t)
	var qrN int
	qrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ilink/bot/get_bot_qrcode":
			qrN++
			fmt.Fprintf(w, `{"qrcode":"QR%d","qrcode_img_content":"img"}`, qrN)
		case "/ilink/bot/get_qrcode_status":
			switch r.URL.Query().Get("qrcode") {
			case "QR1":
				_, _ = w.Write([]byte(`{"status":"confirmed","bot_token":"T1","ilink_bot_id":"B1","ilink_user_id":"U1","baseurl":"http://first"}`))
			case "QR2":
				_, _ = w.Write([]byte(`{"status":"confirmed","bot_token":"T2","ilink_bot_id":"B2","ilink_user_id":"U2","baseurl":"http://second"}`))
			default:
				_, _ = w.Write([]byte(`{"status":"wait"}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	oldCode, oldStatus := WxQRCodeURL, WxQRStatusURL
	WxQRCodeURL, WxQRStatusURL = qrSrv.URL+"/ilink/bot/get_bot_qrcode", qrSrv.URL+"/ilink/bot/get_qrcode_status"
	t.Cleanup(func() {
		WxQRCodeURL, WxQRStatusURL = oldCode, oldStatus
		qrSrv.Close()
		wxCtxMu.Lock()
		wxLoginSessions = map[int64]*wxLoginSession{}
		wxPinsByUser = map[int64]*wxUserPin{}
		wxContextTokens = map[string]map[string]string{}
		wxUpdatesBufs = map[string]string{}
		wxInboundByBot = map[string]wxInboundCapture{}
		wxCtxMu.Unlock()
	})
	ctx := context.Background()

	// Given 首 bot 扫码登录 → 落全局
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatalf("首次产码失败: %v", err)
	}
	if _, confirmed, err := WxQRLoginPoll(ctx, 1, ""); err != nil || !confirmed {
		t.Fatalf("首次登录未确认: confirmed=%v err=%v", confirmed, err)
	}
	if cred, ok := loadWxBotCred(); !ok || cred.Token != "T1" {
		t.Fatalf("首登全局=%+v ok=%v, want T1", cred, ok)
	}
	// 首 bot 已建立的会话态
	cacheWxContextToken("B1", "r1", "ctx-1")
	wxCtxMu.Lock()
	wxUpdatesBufs["B1"] = "cursor"
	wxCtxMu.Unlock()

	// When 第二 bot 扫码登录
	if _, err := WxQRLoginStart(ctx, 1, true); err != nil {
		t.Fatalf("二次产码失败: %v", err)
	}
	if _, confirmed, err := WxQRLoginPoll(ctx, 1, ""); err != nil || !confirmed {
		t.Fatalf("二次登录未确认: confirmed=%v err=%v", confirmed, err)
	}
	// Then 全局仍是首 bot（长轮询不掉线），会话态不被清空
	if cred, ok := loadWxBotCred(); !ok || cred.Token != "T1" {
		t.Errorf("二登覆盖全局: %+v ok=%v, want T1", cred, ok)
	}
	if wxContextTokenFor("B1", "r1") != "ctx-1" {
		t.Error("二登清空了首 bot 的 context_token 缓存")
	}
	wxCtxMu.Lock()
	buf := wxUpdatesBufs["B1"]
	wxCtxMu.Unlock()
	if buf != "cursor" {
		t.Error("二登清空了首 bot 的 getupdates 游标")
	}
	// Then 新凭据经通道 target 钉住
	pinned := WxPinChannelTarget(1, `{"receiver":"r9"}`)
	var tm map[string]any
	if err := json.Unmarshal([]byte(pinned), &tm); err != nil {
		t.Fatalf("钉住 target 非 JSON: %v", err)
	}
	if tm["receiver"] != "r9" || tm["token"] != "T2" || tm["baseurl"] != "http://second" || tm["account_id"] != "B2" || tm["user_id"] != "U2" {
		t.Errorf("钉住 target=%s, want 第二 bot 凭据", pinned)
	}
	// 已带凭据的 target 原样保留
	if got := WxPinChannelTarget(1, `{"receiver":"r9","token":"TX"}`); got != `{"receiver":"r9","token":"TX"}` {
		t.Errorf("已钉住 target 被改写: %s", got)
	}
	// 通道保存成功后消费待钉凭据；之后没有待钉凭据时不再回退全局（2026-12-08 裁定：
	// 微信通道一律带属主自己扫码登录的机器人）
	WxConsumeScan(1)
	if got := WxPinChannelTarget(1, `{"receiver":"r8"}`); got != `{"receiver":"r8"}` {
		t.Errorf("无待钉凭据时 target 被改写（不得回退全局）: %s", got)
	}
	// 全局亦无 → 原样返回（发送侧 fail-loud）
	_ = SetSettings(map[string]string{KeyWxBotCred: ""})
	if got := WxPinChannelTarget(1, `{"receiver":"r7"}`); got != `{"receiver":"r7"}` {
		t.Errorf("无凭据时 target 被改写: %s", got)
	}
}

// 微信「绑定测试」：确认弹框注册的会话（捕获 receiver/context_token），被动
// 回执用会话 token；入站不建通道（旧「绑定 <验证码>」自动建通道已移除）。
func TestWxBindTestMessageConfirmsSession(t *testing.T) {
	newNotifyConnectorDB(t)
	m := setupWxSendMock(t)
	clearBindSessions()
	t.Cleanup(clearBindSessions)
	cred := wxBotCred{Token: "T_S", BaseURL: m.server.URL, AccountID: "B_S", UserID: "U_S"}
	StartBindSession(7, "wx_clawbot", "wx9", "B_S")
	var in wxInMsg
	if err := json.Unmarshal([]byte(`{"from_user_id":"wx9","context_token":"ctx-9","item_list":[{"type":1,"text_item":{"text":"绑定测试"}}]}`), &in); err != nil {
		t.Fatal(err)
	}
	// When 入站「绑定测试」
	handleWxInbound(context.Background(), cred, in)
	// Then 会话 confirmed + receiver/context_token 捕获
	phase, receiver := PollBindSession(7, "wx_clawbot", "wx9", "B_S")
	if phase != "confirmed" || receiver != "wx9" {
		t.Fatalf("确认后 phase=%q receiver=%q, want confirmed/wx9", phase, receiver)
	}
	bindSessionMu.Lock()
	ctxTok := bindSessions[bindSessionKey("wx_clawbot", "wx9", "B_S")].ContextToken
	bindSessionMu.Unlock()
	if ctxTok != "ctx-9" {
		t.Errorf("会话 context_token=%q, want ctx-9", ctxTok)
	}
	// Then 入站不建通道（建通道交弹框保存路径）
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels`).Scan(&n); err != nil || n != 0 {
		t.Errorf("入站绑定测试不应建通道: n=%d err=%v", n, err)
	}
	// Then 被动回执用会话 token
	m.mu.Lock()
	if len(m.auths) != 1 || m.auths[0] != "Bearer T_S" {
		t.Errorf("绑定回执 Authorization=%v, want [Bearer T_S]", m.auths)
	}
	m.mu.Unlock()
	// When 重复「绑定测试」→幂等不重复回执
	handleWxInbound(context.Background(), cred, in)
	// When 旧「绑定 <验证码>」形态→不建通道/不回执（不向后兼容）
	var old wxInMsg
	if err := json.Unmarshal([]byte(`{"from_user_id":"wx9","context_token":"ctx-9","item_list":[{"type":1,"text_item":{"text":"绑定 CODE8"}}]}`), &old); err != nil {
		t.Fatal(err)
	}
	handleWxInbound(context.Background(), cred, old)
	m.mu.Lock()
	nReply := len(m.auths)
	m.mu.Unlock()
	if nReply != 1 {
		t.Errorf("重复/旧形态指令回执数=%d, want 1（幂等+旧指令已移除）", nReply)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels`).Scan(&n); err != nil || n != 0 {
		t.Errorf("旧绑定指令不应建通道: n=%d err=%v", n, err)
	}
}
