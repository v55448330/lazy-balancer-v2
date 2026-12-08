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
	qqLinks.register("B_LINK").set(true, "")
	StartBindSessionWithCred(owner, "qq", "scan-owner", "B_LINK", "secret")

	// Then 属主轮询拿得到连接态
	if phase, _, connected := PollBindSessionView(owner, "qq", "scan-owner", "B_LINK"); phase != "awaiting_message" || !connected {
		t.Fatalf("属主轮询 = (%s, %v), want awaiting_message 且已连接", phase, connected)
	}
	// And 他人持同一三元组：看不到会话，也拿不到连接态
	if phase, _, connected := PollBindSessionView(other, "qq", "scan-owner", "B_LINK"); phase != "idle" || connected {
		t.Fatalf("他人轮询 = (%s, %v), want idle 且不给连接态", phase, connected)
	}
	// And 属主对一个没有自己会话的机器人轮询：同样拿不到连接态
	if _, _, connected := PollBindSessionView(owner, "qq", "no-such-session", "B_LINK"); connected {
		t.Fatal("没有本人的会话时不得透露机器人在线态")
	}
}

// 发起绑定会话时顺带清掉过期会话：会话条目留在内存里到过期为止，只靠日清理的话一次
// 绑定后的残留会留满一天，条目数只受限流约束。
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
