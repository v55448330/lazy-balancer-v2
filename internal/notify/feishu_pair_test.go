package notify

// 飞书配对码绑定回归：配对码按应用隔离（同码跨应用不匹配）、按类型绑定接收者
// （私聊=发送者本人 open_id、群聊=该群 chat_id）、领取即清、过期作废、入站文本
// 去 @ 占位符后匹配、同一应用累计 20 条合法但不匹配的绑定指令作废该应用全部
// 配对会话（另一应用不受影响）；feishuApps=启用通道凭据 ∪ 配对会话凭据（去重）。

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func clearFeishuPairs() {
	feishuPairMu.Lock()
	feishuPairSessions = map[int64]*feishuPairSession{}
	feishuBruteCounters = map[string]int{}
	feishuPairMu.Unlock()
	// 排空残留唤醒：无 supervisor 消费时缓冲留存，会污染后续测试的对账时序。
	select {
	case <-feishuWakeCh:
	default:
	}
}

func startPair(t *testing.T, uid int64, appID, secret string) string {
	t.Helper()
	code := StartFeishuPair(uid, appID, secret)
	if len(code) != 6 {
		t.Fatalf("配对码=%q, want 6 位数字", code)
	}
	return code
}

func TestFeishuPair_bindByCodeDirectMessage(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_a", "sec_a")

	// 私聊（p2p）发送：绑定发送者本人 open_id
	if !HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_sender", "绑定 "+code) {
		t.Fatal("合法配对码应被匹配")
	}
	hasTask, expired, r := PollFeishuPair(7)
	if !hasTask || expired || !r.Bound || r.ReceiveIDType != "open_id" || r.ReceiveID != "ou_sender" {
		t.Fatalf("poll = (%v,%v,%+v), want bound open_id/ou_sender", hasTask, expired, r)
	}
	// 领取即清：再轮询=无会话
	if hasTask, _, _ := PollFeishuPair(7); hasTask {
		t.Fatal("领取后应清会话")
	}
}

func TestFeishuPair_bindByCodeGroup(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_a", "sec_a")

	if !HandleFeishuInbound("cli_a", "group", "oc_group1", "ou_anyone", "绑定 "+code) {
		t.Fatal("群内发送的合法配对码应被匹配")
	}
	_, _, r := PollFeishuPair(7)
	if !r.Bound || r.ReceiveIDType != "chat_id" || r.ReceiveID != "oc_group1" {
		t.Fatalf("群聊绑定 = %+v, want chat_id/oc_group1", r)
	}
}

func TestFeishuPair_codeScopedToApp(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_a", "sec_a")

	// B 应用收到同码消息：不匹配 A 的会话，也不绑定
	if HandleFeishuInbound("cli_b", "p2p", "oc_chat", "ou_b", "绑定 "+code) {
		t.Fatal("同码跨应用不应匹配")
	}
	hasTask, _, r := PollFeishuPair(7)
	if !hasTask || r.Bound {
		t.Fatalf("A 的会话应仍未绑定: (%v, %+v)", hasTask, r)
	}
	// A 应用自己的消息仍能匹配
	if !HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_a", "绑定 "+code) {
		t.Fatal("本应用的配对码应被匹配")
	}
}

func TestFeishuPair_expired(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_a", "sec_a")
	// 把会话时间拨到保留期之外
	feishuPairMu.Lock()
	for _, s := range feishuPairSessions {
		s.CreatedAt = time.Now().Add(-feishuPairTTL - time.Minute)
	}
	feishuPairMu.Unlock()

	// 轮询：过期 → expired（会话被清）
	hasTask, expired, _ := PollFeishuPair(7)
	if hasTask || !expired {
		t.Fatalf("过期轮询 = (%v,%v), want (false,true)", hasTask, expired)
	}
	// 入站：过期码不再匹配任何会话
	if HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_sender", "绑定 "+code) {
		t.Fatal("过期会话不应被匹配")
	}
}

func TestFeishuPair_wrongText(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_a", "sec_a")
	for _, text := range []string{"绑定测试 " + code, "绑定 " + code + "5", "绑定 48392", "请绑定 " + code, "binding " + code} {
		if HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_sender", text) {
			t.Fatalf("非法指令 %q 不应匹配", text)
		}
	}
	if _, _, r := PollFeishuPair(7); r.Bound {
		t.Fatal("非法指令不得绑定")
	}
}

func TestFeishuInbound_stripsMentionPlaceholder(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	code := startPair(t, 7, "cli_a", "sec_a")
	// 群消息带 @机器人 占位符
	if !HandleFeishuInbound("cli_a", "group", "oc_g", "ou_x", "@_user_1 绑定 "+code) {
		t.Fatal("去 @ 占位符后应匹配")
	}
}

func TestFeishuPair_bruteForceGuard(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	startPair(t, 7, "cli_a", "sec_a")
	codeB := startPair(t, 8, "cli_b", "sec_b")
	if hasTask, _, _ := PollFeishuPair(7); !hasTask {
		t.Fatal("前置：A 的配对会话未注册")
	}

	// 同一应用累计 20 条格式合法但不匹配任何会话的指令 → 作废该应用全部会话
	for i := range 20 {
		if HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_attacker", "绑定 000000") {
			t.Fatalf("第 %d 条错码不应匹配", i+1)
		}
	}
	if hasTask, _, _ := PollFeishuPair(7); hasTask {
		t.Fatal("第 20 条错码后 A 应用的配对会话应被作废")
	}
	// 另一应用的会话不受影响
	if !HandleFeishuInbound("cli_b", "p2p", "oc_chat", "ou_b", "绑定 "+codeB) {
		t.Fatal("B 应用的会话不应被 A 的错码连坐")
	}
	if _, _, r := PollFeishuPair(8); !r.Bound {
		t.Fatal("B 应用的绑定结果丢失")
	}
	// 作废后重新发起的会话不再被旧计数连坐：一条错码只计数，不再立即作废
	codeA2 := startPair(t, 7, "cli_a", "sec_a")
	if HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_attacker", "绑定 000000") {
		t.Fatal("错码不应匹配")
	}
	if hasTask, _, _ := PollFeishuPair(7); !hasTask {
		t.Fatalf("作废后新会话不应被旧计数立即作废（code=%s）", codeA2)
	}
}

func TestFeishuApps_dedupAndScope(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'feishu', 'fs-on', '{"app_id":"cli_ch","app_secret":"sec_ch","receive_id_type":"open_id","receive_id":"ou_x"}', 1),
		(7, 'feishu', 'fs-off', '{"app_id":"cli_off","app_secret":"sec_off","receive_id_type":"chat_id","receive_id":"oc_x"}', 0),
		(7, 'qq', 'qq-row', '{"openid":"o1","appid":"a","secret":"s"}', 1)`); err != nil {
		t.Fatal(err)
	}
	// 未发起配对：只含启用中的 feishu 通道凭据（停用通道与 qq 不在集合）
	apps, err := feishuApps()
	if err != nil {
		t.Fatalf("健康库枚举不应报错: %v", err)
	}
	if len(apps) != 1 || apps[0].AppID != "cli_ch" {
		t.Fatalf("apps=%+v, want 仅启用中的 cli_ch", apps)
	}
	// 配对会话的凭据并入集合；同凭据去重
	startPair(t, 9, "cli_ch", "sec_ch") // 与通道相同 → 去重仍 1
	startPair(t, 10, "cli_pair", "sec_pair")
	apps, err = feishuApps()
	if err != nil {
		t.Fatalf("健康库枚举不应报错: %v", err)
	}
	if len(apps) != 2 {
		t.Fatalf("apps=%+v, want 2（通道与配对会话去重后）", apps)
	}
	found := map[string]bool{}
	for _, a := range apps {
		found[a.AppID] = true
	}
	if !found["cli_ch"] || !found["cli_pair"] {
		t.Fatalf("apps 缺凭据: %+v", apps)
	}
}

// 枚举成功的空名单仍是空名单：无启用通道、无配对会话时返回空集且不报错
// （读失败报错≠空名单报错，两者必须可区分——对账靠它决定保留还是回收）。
func TestFeishuApps_emptyRemainsEmpty(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	apps, err := feishuApps()
	if err != nil {
		t.Fatalf("空表枚举不应报错: %v", err)
	}
	if len(apps) != 0 {
		t.Fatalf("apps=%+v, want 空集", apps)
	}
}

// 读失败整体作为错误返回，不产生半份名单：枚举依赖的通道表整表删除（真实
// 读失败机制）时必须报错，不得静默把读失败当成空集——否则对账会把现有
// 长连接全部拆掉。
func TestFeishuApps_readFailureReturnsError(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatal(err)
	}
	apps, err := feishuApps()
	if err == nil {
		t.Fatalf("读失败应作为错误返回, got apps=%+v err=nil", apps)
	}
}

func TestFeishuPair_bindConfirmCardContent(t *testing.T) {
	msg := feishuBindConfirmMessage()
	content, err := feishuContent("interactive", msg, renderBotMessage("", msg, time.Unix(0, 0), ChannelTypeFeishu))
	if err != nil {
		t.Fatalf("构造确认卡片: %v", err)
	}
	var card struct {
		Header struct {
			Title struct {
				Content string `json:"content"`
			} `json:"title"`
		} `json:"header"`
		Body struct {
			Elements []struct {
				Content string `json:"content"`
			} `json:"elements"`
		} `json:"body"`
	}
	if json.Unmarshal([]byte(content), &card) != nil || len(card.Body.Elements) != 1 {
		t.Fatalf("确认卡片形态异常: %.200s", content)
	}
	if card.Header.Title.Content != "通知通道绑定成功" {
		t.Fatalf("卡片标题=%q", card.Header.Title.Content)
	}
	md := card.Body.Elements[0].Content
	for _, bad := range []string{"**【", "**✅", "**\n", "——", "【Lazy"} {
		if strings.Contains(md, bad) {
			t.Errorf("确认卡片正文残留 %q（标题/署名重复）: %q", bad, md)
		}
	}
	for _, need := range []string{"✅ 通道连接正常", "* **通道**：飞书", "* **说明**：已绑定通知机器人", "* **级别**： 信息", "* **发生时间**：1970-01-01"} {
		if !strings.Contains(md, need) {
			t.Errorf("确认卡片正文缺 %q: %q", need, md)
		}
	}
}

// TestFeishuPair_invalidCodeHints 格式合法但不匹配的「绑定 <码>」→ 给发送者回执
// 引导文案（2026-12-08 用户裁定：输入错误不能无提示）。防骚扰：同 app+接收者
// 60s 内只回一次；非绑定文本不触发。
func TestFeishuPair_invalidCodeHints(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	startPair(t, 7, "cli_a", "sec_a")

	var got []string
	old := feishuBindHintSink
	feishuBindHintSink = func(appID, recvType, recvID, secret string) {
		got = append(got, appID+"|"+recvType+"|"+recvID)
	}
	t.Cleanup(func() { feishuBindHintSink = old })

	// 错误码 → 私聊回执 open_id
	if HandleFeishuInbound("cli_a", "p2p", "", "ou_x", "绑定 000000") {
		t.Fatal("错误码不应绑定")
	}
	if len(got) != 1 || got[0] != "cli_a|open_id|ou_x" {
		t.Fatalf("错误码回执缺失/形态不对: %v", got)
	}
	// 60s 内重复错误码 → 不再回执（防骚扰）
	got = nil
	HandleFeishuInbound("cli_a", "p2p", "", "ou_x", "绑定 000001")
	if len(got) != 0 {
		t.Fatalf("限流窗内不应重复回执: %v", got)
	}
	// 非绑定文本 → 不回执
	HandleFeishuInbound("cli_a", "p2p", "", "ou_x", "你好")
	if len(got) != 0 {
		t.Fatalf("非绑定文本不应回执: %v", got)
	}
	// 正确码绑定成功 → 不回执（成功走确认回复）
	got = nil
	code := startPair(t, 8, "cli_a", "sec_a")
	if !HandleFeishuInbound("cli_a", "p2p", "", "ou_y", "绑定 "+code) {
		t.Fatal("正确码应绑定")
	}
	if len(got) != 0 {
		t.Fatalf("绑定成功不应触发错误回执: %v", got)
	}
	// 群聊错误码 → 回执到群 chat_id
	got = nil
	HandleFeishuInbound("cli_a", "group", "oc_g", "ou_z", "绑定 000002")
	if len(got) != 1 || got[0] != "cli_a|chat_id|oc_g" {
		t.Fatalf("群聊错误码回执形态不对: %v", got)
	}
}
