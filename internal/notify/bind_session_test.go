package notify

// 绑定会话状态机回归（弹框统一流程）：注册→待发送→入站「绑定测试」确认→
// 幂等不重复回复；per-bot per-scanner 隔离（多通道共存）；品牌确认文案。

import (
	"strings"
	"testing"
)

func clearBindSessions() {
	bindSessionMu.Lock()
	bindSessions = map[string]*BindSession{}
	bindSessionMu.Unlock()
	// 排空残留唤醒：无 supervisor 消费时缓冲留存，会污染后续连接测试的对账时序。
	select {
	case <-qqWakeCh:
	default:
	}
}

func TestBindSessionFlow(t *testing.T) {
	clearBindSessions()
	t.Cleanup(clearBindSessions)
	// 注册会话→待发送
	StartBindSession(7, "qq", "scanner1", "botA")
	if phase, _ := PollBindSession(7, "qq", "scanner1", "botA"); phase != "awaiting_message" {
		t.Fatalf("注册后应 awaiting_message, got %q", phase)
	}
	// 入站「绑定测试」确认
	if !ConfirmBindSessionByInbound("qq", "scanner1", "botA", "scanner1") {
		t.Fatalf("活跃会话应被确认")
	}
	phase, receiver := PollBindSession(7, "qq", "scanner1", "botA")
	if phase != "confirmed" || receiver != "scanner1" {
		t.Errorf("确认后 phase=%q receiver=%q, want confirmed/scanner1", phase, receiver)
	}
	// 幂等：已确认不重复回复
	if ConfirmBindSessionByInbound("qq", "scanner1", "botA", "scanner1") {
		t.Errorf("已确认会话不应重复确认")
	}
}

func TestBindSessionIsolation(t *testing.T) {
	clearBindSessions()
	t.Cleanup(clearBindSessions)
	StartBindSession(7, "qq", "scanner1", "botA")
	// 不同 bot / 不同扫码者均不匹配
	if ConfirmBindSessionByInbound("qq", "scanner1", "botB", "scanner1") {
		t.Errorf("不同 bot 不应匹配")
	}
	if ConfirmBindSessionByInbound("qq", "scanner2", "botA", "scanner2") {
		t.Errorf("不同扫码者不应匹配")
	}
	if phase, _ := PollBindSession(7, "qq", "scanner1", "botA"); phase != "awaiting_message" {
		t.Errorf("原会话应仍待发送, got %q", phase)
	}
	// 无会话=idle
	if phase, _ := PollBindSession(7, "qq", "nobody", "botX"); phase != "idle" {
		t.Errorf("无会话应 idle, got %q", phase)
	}
}

func TestIsBindTestMessage(t *testing.T) {
	cases := map[string]bool{
		"绑定测试":      true,
		"  绑定测试  ":  true,
		"绑定 123456": false,
		"绑定":        false,
		"你好":        false,
		"":          false,
	}
	for text, want := range cases {
		if got := IsBindTestMessage(text); got != want {
			t.Errorf("IsBindTestMessage(%q)=%v, want %v", text, got, want)
		}
	}
}

func TestBindConfirmReplyBrand(t *testing.T) {
	reply := BindConfirmReply("QQ 机器人")
	// 无 branding 文件（测试库 DataDir 空）回退默认品牌名
	for _, want := range []string{"Lazy Balancer", "绑定成功", "通道：QQ 机器人", "通道连接正常", "消息可达", "配置有效"} {
		if !strings.Contains(reply, want) {
			t.Errorf("确认文案缺 %q: %q", want, reply)
		}
	}
	generic := BindConfirmReply()
	if !strings.Contains(generic, "通道：通知机器人") {
		t.Errorf("无通道参数回退文案异常: %q", generic)
	}
}

// 通道测试与绑定确认共用同一视觉结构（QQ/邮件两端文案层级一致）。
func TestChannelValidationMessagesShareShape(t *testing.T) {
	for _, channel := range []string{"QQ 机器人", "邮件"} {
		msg := testNotificationMessageFor(channel)
		if msg.Title != "通知通道验证成功" {
			t.Errorf("%s 测试消息标题=%q", channel, msg.Title)
		}
		if !strings.Contains(msg.Body, "通道："+channel) || !strings.Contains(msg.Body, "通道连接正常") {
			t.Errorf("%s 测试消息结构异常: %q", channel, msg.Body)
		}
	}
}

// 破「连接测试↔保存门控」死锁回归：supervisor 枚举须含待绑定凭据（QQ 会话携带
// secret），否则二登 bot 扫码后不建连（QQ 卡连接测试根因）。
func TestEnumerateIncludesPendingBindCreds(t *testing.T) {
	newNotifyConnectorDB(t)
	clearBindSessions()
	t.Cleanup(func() {
		clearBindSessions()
		// 排空残留唤醒（无 supervisor 消费时缓冲留存，污染后续连接测试对账时序）。
		select {
		case <-qqWakeCh:
		default:
		}
	})
	StartBindSessionWithCred(7, "qq", "scanner1", "APP_PENDING", "SEC_PENDING")
	foundQQ := false
	bots, err := qqEnumerateBots()
	if err != nil {
		t.Fatalf("枚举不应读失败: %v", err)
	}
	for _, b := range bots {
		if b.AppID == "APP_PENDING" && b.Secret == "SEC_PENDING" {
			foundQQ = true
		}
	}
	if !foundQQ {
		t.Errorf("qqEnumerateBots 应含待绑定凭据 APP_PENDING（破死锁）")
	}
}

// 取消绑定清理回归：AbortBindSession 删会话，qq 待绑定凭据不再枚举（防未保存
// 通道 bot 的幽灵入站连接）。
func TestAbortBindSessionClearsGhost(t *testing.T) {
	newNotifyConnectorDB(t)
	clearBindSessions()
	t.Cleanup(clearBindSessions)
	// qq：会话携带 secret→取消后不再枚举
	StartBindSessionWithCred(7, "qq", "oU", "APP_GHOST", "SEC_G")
	AbortBindSession(7, "qq", "oU", "APP_GHOST")
	for _, b := range PendingBindQQCreds() {
		if b.AppID == "APP_GHOST" {
			t.Errorf("取消后 qq 不应再枚举幽灵凭据")
		}
	}
}

// 重扫同 bot 回归：confirmed 会话的新 secret 覆盖通道钉住的陈旧 secret（防旧
// secret 掩蔽致鉴权 100016）。
func TestEnumerateFreshBindSecretOverridesStaleGlobal(t *testing.T) {
	newNotifyConnectorDB(t)
	clearBindSessions()
	t.Cleanup(clearBindSessions)
	seedQQBotChannel(t, "APP_SAME", "SECRET_OLD")
	StartBindSessionWithCred(7, "qq", "oSame", "APP_SAME", "SECRET_NEW")
	// 同名 appid 只在绑定会话确认后才允许覆盖通道钉住的凭据：未确认就覆盖会让
	// 在线 bot 被重建会话（扫码期间入站断流）。未确认形态见
	// TestPendingQQCredDoesNotOverrideExistingBotBeforeConfirm。
	bindSessionMu.Lock()
	for _, s := range bindSessions {
		s.Phase = "confirmed"
	}
	bindSessionMu.Unlock()
	bots, err := qqEnumerateBots()
	if err != nil {
		t.Fatalf("枚举不应读失败: %v", err)
	}
	if len(bots) == 0 || bots[0].AppID != "APP_SAME" {
		t.Fatalf("枚举首元素应为通道 bot APP_SAME, got %+v", bots)
	}
	if bots[0].Secret != "SECRET_NEW" {
		t.Errorf("重扫同 bot 应用新 secret SECRET_NEW, got %q", bots[0].Secret)
	}
}
