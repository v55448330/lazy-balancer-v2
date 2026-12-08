package notify

// 绑定会话的所有权防护（通道与绑定放开给非管理员后补的防护）。

import (
	"testing"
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
