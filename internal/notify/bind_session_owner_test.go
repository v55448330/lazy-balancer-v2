package notify

import (
	"strings"
	"testing"
	"time"
)

// 绑定会话按属主隔离：轮询/中止都带发起用户 ID，他人持同一
// (type, scanner_id, bot_key) 既看不到 phase/receiver，也不能中止会话。
func TestBindSession_pollAndAbortAreOwnerScoped(t *testing.T) {
	const owner, other int64 = 41, 42
	t.Cleanup(func() {
		ClearBindSessionsByUser(owner)
		ClearBindSessionsByUser(other)
	})
	StartBindSessionWithCred(owner, "qq", "scan-owner", "bot-owner", "secret")

	if phase, _ := PollBindSession(owner, "qq", "scan-owner", "bot-owner"); phase != "awaiting_message" {
		t.Fatalf("属主轮询 phase=%q, want awaiting_message", phase)
	}
	if phase, receiver := PollBindSession(other, "qq", "scan-owner", "bot-owner"); phase != "idle" || receiver != "" {
		t.Fatalf("他人轮询不得看到会话: phase=%q receiver=%q", phase, receiver)
	}
	AbortBindSession(other, "qq", "scan-owner", "bot-owner")
	if phase, _ := PollBindSession(owner, "qq", "scan-owner", "bot-owner"); phase != "awaiting_message" {
		t.Fatalf("他人中止不得删除会话: phase=%q", phase)
	}
	AbortBindSession(owner, "qq", "scan-owner", "bot-owner")
	if phase, _ := PollBindSession(owner, "qq", "scan-owner", "bot-owner"); phase != "idle" {
		t.Fatalf("属主中止后 phase=%q, want idle", phase)
	}
}

// 连接态只随本人的会话返回：会话标识（类型|扫码者|机器人）不构成访问凭据——他人持
// 同一三元组不得借轮询探知这个机器人此刻是否在线；没有本人的会话时也不给。
func TestBindSession_linkStateOnlyWithOwnSession(t *testing.T) {
	newNotifyConnectorDB(t)
	const owner, other int64 = 43, 44
	t.Cleanup(func() {
		ClearBindSessionsByUser(owner)
		ClearBindSessionsByUser(other)
	})
	// Given 机器人 B_LINK 在线，属主在它上面有一个进行中的绑定会话
	wxLinks.register("B_LINK").set(true, "")
	StartBindSessionWithCred(owner, "wx_clawbot", "scan-owner", "B_LINK", "")

	// Then 属主轮询拿得到连接态
	if phase, _, connected := PollBindSessionView(owner, "wx_clawbot", "scan-owner", "B_LINK"); phase != "awaiting_message" || !connected {
		t.Fatalf("属主轮询 = (%s, %v), want awaiting_message 且已连接", phase, connected)
	}
	// And 他人持同一三元组：看不到会话，也拿不到连接态
	if phase, _, connected := PollBindSessionView(other, "wx_clawbot", "scan-owner", "B_LINK"); phase != "idle" || connected {
		t.Fatalf("他人轮询 = (%s, %v), want idle 且不给连接态", phase, connected)
	}
	// And 属主对一个没有自己会话的机器人轮询：同样拿不到连接态
	if _, _, connected := PollBindSessionView(owner, "wx_clawbot", "no-such-session", "B_LINK"); connected {
		t.Fatal("没有本人的会话时不得透露机器人在线态")
	}
}

// 「重新绑定」正在用的机器人 = 本人待钉的扫码凭据 + 它上面已收到「绑定测试」确认的绑定
// 会话；缺任一条件（含待钉凭据已过期）返回没有。更新通道只在这种情况下钉这次扫码的
// 机器人——否则一个扫到一半没保存的扫码，会在用户只是改名时悄悄换掉现有通道的机器人。
func TestWxConfirmedScan_requiresPinAndConfirmedSession(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)
	t.Cleanup(func() {
		ClearBindSessionsByUser(7)
		WxConsumeScan(7)
	})

	// 只有扫码、没有绑定会话 → 没有
	wxScanAndConfirm(t, fake, 7, false, "B7", "wx7")
	if _, ok := WxConfirmedScan(7); ok {
		t.Fatal("没有绑定会话时不应有可钉的扫码")
	}
	// 绑定会话还没确认 → 没有
	if !StartBindSessionWithCred(7, "wx_clawbot", "wx7", "B7", "") {
		t.Fatal("注册绑定会话失败")
	}
	if _, ok := WxConfirmedScan(7); ok {
		t.Fatal("会话未确认时不应有可钉的扫码")
	}
	// 收到「绑定测试」确认 → 就是这个机器人
	if !ConfirmBindSessionByInbound("wx_clawbot", "wx7", "B7", "wx7", "") {
		t.Fatal("绑定会话未被执行「绑定测试」确认")
	}
	if cred, ok := WxConfirmedScan(7); !ok || cred.AccountID != "B7" {
		t.Fatalf("会话确认后 = (%+v, %v), want B7", cred, ok)
	}
	// 待钉凭据过了保留期 → 没有（会话确认过也作废，保存须回「请先扫码」而不是静默不换）
	wxCtxMu.Lock()
	wxPinsByUser[7].At = time.Now().Add(-time.Hour)
	wxCtxMu.Unlock()
	if _, ok := WxConfirmedScan(7); ok {
		t.Fatal("待钉凭据过期后不应再有可钉的扫码")
	}
	// 属主重新扫码 → 又有了；别人问 → 没有（那是别人的扫码与会话）
	wxScanAndConfirm(t, fake, 7, false, "B7", "wx7")
	if _, ok := WxConfirmedScan(7); !ok {
		t.Fatal("重新扫码后应重新有可钉的扫码")
	}
	if _, ok := WxConfirmedScan(8); ok {
		t.Fatal("他人不得看到别人的重绑机器人")
	}
}

// 发起绑定会话时顺带清掉过期会话：会话条目留在内存里到过期为止，只靠日清理的话一次
// 扫码后的残留会留满一天，条目数只受限流约束。
func TestStartBindSession_prunesStaleSessions(t *testing.T) {
	resetBindSessionsForTest(t)
	StartBindSessionWithCred(41, "qq", "scan-stale", "bot-stale", "s")
	bindSessionMu.Lock()
	for _, s := range bindSessions {
		if s.UserID == 41 {
			s.UpdatedAt = time.Now().Add(-time.Hour)
		}
	}
	bindSessionMu.Unlock()

	// When 另一个用户发起会话
	if !StartBindSessionWithCred(42, "qq", "scan-fresh", "bot-fresh", "s") {
		t.Fatal("新会话发起失败")
	}
	// Then 过期的那条被清掉，新会话还在
	if phase, _ := PollBindSession(41, "qq", "scan-stale", "bot-stale"); phase != "idle" {
		t.Fatalf("过期会话仍在: phase=%q, want idle", phase)
	}
	if phase, _ := PollBindSession(42, "qq", "scan-fresh", "bot-fresh"); phase != "awaiting_message" {
		t.Fatalf("新会话 phase=%q, want awaiting_message", phase)
	}
}

// 取消绑定时会话还没注册上（或已被别的轮询收尾）：本人名下匹配这个机器人的待钉凭据
// 照样清掉——否则扫码确认后直接关弹框，幽灵机器人还会被枚举建连到待钉凭据过期。
// 只清得到自己的：别人用同样的三元组取消，动不了这一份。
func TestAbortBindSession_clearsOwnPinEvenWithoutSession(t *testing.T) {
	newNotifyConnectorDB(t)
	resetBindSessionsForTest(t)
	fake := newWxFakeILink(t)

	// Given 用户 7 扫码确认了，绑定会话还没注册
	wxScanAndConfirm(t, fake, 7, false, "B7", "wx7")
	// When 别人用同样的三元组取消 → 清不掉 7 的
	AbortBindSession(8, "wx_clawbot", "wx7", "B7")
	if scanner, bot := WxScanIdentity(7); scanner != "wx7" || bot != "B7" {
		t.Fatalf("他人取消清掉了 7 的待钉凭据: (%s, %s)", scanner, bot)
	}
	// When 7 自己取消这个并不存在的会话
	AbortBindSession(7, "wx_clawbot", "wx7", "B7")
	// Then 待钉凭据清掉，机器人不再被枚举
	if scanner, bot := WxScanIdentity(7); scanner != "" || bot != "" {
		t.Fatalf("取消后待钉凭据仍在: (%s, %s)", scanner, bot)
	}
	if wxBotEnumerated("B7") {
		t.Error("取消后幽灵机器人仍被枚举")
	}
}

// 绑定会话的标识字段在源头就有长度上限（handler 之外的第二道）：超长的发起不注册，
// 也不留下任何条目。
func TestStartBindSession_rejectsOversizedFields(t *testing.T) {
	resetBindSessionsForTest(t)
	long := strings.Repeat("x", BindSessionFieldMax+1)
	if StartBindSessionWithCred(43, "qq", long, "bot", "s") {
		t.Fatal("超长扫码者不应注册会话")
	}
	if StartBindSessionWithCred(43, "qq", "scan", long, "s") {
		t.Fatal("超长机器人不应注册会话")
	}
	if StartBindSessionWithCred(43, "qq", "scan", "bot", strings.Repeat("s", 257)) {
		t.Fatal("超长 secret 不应注册会话")
	}
	for key := range bindSessions {
		if len(key) > 3+2*BindSessionFieldMax {
			t.Fatalf("超长字段的会话被注册了: 键长 %d", len(key))
		}
	}
	if phase, _ := PollBindSession(43, "qq", long, "bot"); phase != "idle" {
		t.Fatalf("超长字段的会话可轮询到: phase=%q", phase)
	}
}
