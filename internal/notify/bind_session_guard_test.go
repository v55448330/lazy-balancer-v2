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

func TestBindSession_nonAdminAbortKeepsPendingWxPin(t *testing.T) {
	resetBindSessionsForTest(t)
	wxCtxMu.Lock()
	oldPin, oldAt := wxConfirmedPin, wxConfirmedPinAt
	wxConfirmedPin, wxConfirmedPinAt = &wxBotCred{AccountID: "B_PIN", Token: "tk", BaseURL: "http://x"}, time.Now()
	wxCtxMu.Unlock()
	t.Cleanup(func() {
		wxCtxMu.Lock()
		wxConfirmedPin, wxConfirmedPinAt = oldPin, oldAt
		wxCtxMu.Unlock()
	})

	// When/Then 非管理员建一个 bot_key 指向待钉账号的会话再取消 → 待钉凭据不得被清
	if !StartBindSessionWithCred(8, "wx_clawbot", "wxU", "B_PIN", "") {
		t.Fatal("发起应成功")
	}
	AbortBindSession(8, false, "wx_clawbot", "wxU", "B_PIN")
	wxCtxMu.Lock()
	kept := wxConfirmedPin != nil
	wxCtxMu.Unlock()
	if !kept {
		t.Fatal("非管理员取消会话清掉了全局待钉微信凭据")
	}

	// 回归形状：管理员取消自己的会话 → 照旧清匹配的待钉凭据（防幽灵入站连接）
	if !StartBindSessionWithCred(7, "wx_clawbot", "wxU2", "B_PIN", "") {
		t.Fatal("管理员发起应成功")
	}
	AbortBindSession(7, true, "wx_clawbot", "wxU2", "B_PIN")
	wxCtxMu.Lock()
	cleared := wxConfirmedPin == nil
	wxCtxMu.Unlock()
	if !cleared {
		t.Fatal("管理员取消会话后待钉凭据仍在")
	}
}
