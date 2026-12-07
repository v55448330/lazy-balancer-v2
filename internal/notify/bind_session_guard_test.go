package notify

// 绑定会话的所有权与全局待钉凭据（通道与绑定放开给非管理员后补的防护）。

import (
	"testing"
	"time"
)

func resetBindSessionsForTest(t *testing.T) {
	t.Helper()
	bindSessionMu.Lock()
	old := bindSessions
	bindSessions = map[string]*BindSession{}
	bindSessionMu.Unlock()
	t.Cleanup(func() {
		bindSessionMu.Lock()
		bindSessions = old
		bindSessionMu.Unlock()
	})
}

func TestBindSession_startRefusesToStealAnotherUsersSession(t *testing.T) {
	resetBindSessionsForTest(t)

	// Given 用户 7 有一个进行中的绑定会话（键 = 类型|扫码者|机器人，三元组全由请求方提供）
	if !StartBindSessionWithCred(7, "qq", "scan-victim", "bot-x", "sec-x") {
		t.Fatal("首次发起应成功")
	}
	// When/Then 另一个用户用同样的三元组发起 → 不覆盖
	if StartBindSessionWithCred(8, "qq", "scan-victim", "bot-x", "sec-attacker") {
		t.Fatal("另一用户覆盖了进行中的会话")
	}
	if phase, _ := PollBindSession(7, "qq", "scan-victim", "bot-x"); phase != "awaiting_message" {
		t.Fatalf("受害者的会话被动了: phase=%q", phase)
	}
	if phase, _ := PollBindSession(8, "qq", "scan-victim", "bot-x"); phase != "idle" {
		t.Fatalf("攻击者拿到了受害者的会话: phase=%q", phase)
	}
	// 回归形状：属主自己重走流程仍然可以
	if !StartBindSessionWithCred(7, "qq", "scan-victim", "bot-x", "sec-victim") {
		t.Fatal("属主重新发起应成功")
	}
	bindSessionMu.Lock()
	secret := bindSessions[bindSessionKey("qq", "scan-victim", "bot-x")].BotSecret
	bindSessionMu.Unlock()
	if secret != "sec-victim" {
		t.Fatalf("属主重新发起后凭据=%q, want sec-victim", secret)
	}
}

// wxBotEnumerated 某机器人当前是否被 supervisor 枚举到。
func wxBotEnumerated(botKey string) bool {
	for _, b := range wxEnumerateBots() {
		if wxCredKey(b) == botKey {
			return true
		}
	}
	return false
}

// 待钉凭据按用户记：取消会话只清得掉会话属主自己的那一份。别人用同一个机器人键
// 建会话再取消，清不掉机器人主人的待钉凭据。
func TestBindSession_abortClearsOnlySessionOwnersPendingWxPin(t *testing.T) {
	newNotifyConnectorDB(t)
	resetBindSessionsForTest(t)
	// Given 用户 7 刚扫码确认了一个机器人，并发起了它的绑定会话
	wxCtxMu.Lock()
	wxPinsByUser[7] = &wxUserPin{Cred: wxBotCred{AccountID: "B7", Token: "tk7", BaseURL: "http://x", UserID: "wx7"}, At: time.Now()}
	wxCtxMu.Unlock()
	t.Cleanup(func() {
		wxCtxMu.Lock()
		delete(wxPinsByUser, 7)
		wxCtxMu.Unlock()
	})
	if !StartBindSessionWithCred(7, "wx_clawbot", "wx7", "B7", "") {
		t.Fatal("属主发起应成功")
	}

	// When 用户 8 用同一个机器人键建会话再取消
	if !StartBindSessionWithCred(8, "wx_clawbot", "wx8", "B7", "") {
		t.Fatal("他人发起应成功")
	}
	AbortBindSession(8, "wx_clawbot", "wx8", "B7")

	// Then 用户 7 的待钉凭据与枚举不受影响
	if scanner, bot := WxScanIdentity(7); scanner != "wx7" || bot != "B7" {
		t.Fatalf("他人取消会话清掉了属主的待钉凭据: (%s, %s)", scanner, bot)
	}
	if !wxBotEnumerated("B7") {
		t.Fatal("他人取消会话后属主的机器人不再被枚举")
	}

	// When 属主取消自己的会话
	AbortBindSession(7, "wx_clawbot", "wx7", "B7")
	// Then 待钉凭据清掉，幽灵 bot 不再枚举（防未保存通道的 bot 被建连）
	if scanner, bot := WxScanIdentity(7); scanner != "" || bot != "" {
		t.Errorf("属主取消会话后待钉凭据仍在: (%s, %s)", scanner, bot)
	}
	if wxBotEnumerated("B7") {
		t.Error("属主取消会话后幽灵 bot 仍被枚举")
	}
}
