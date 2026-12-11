package notify

// 飞书应用机器人配对码绑定（feishu 替代 wx_clawbot）：面板是多用户系统，入站
// 事件里没有面板用户身份——配对码把飞书身份绑定到发起配对的面板用户。私聊发
// 「绑定 <码>」= 绑定发送者本人（open_id）；群里发 = 绑定该群（chat_id）。per-user
// 内存态，保留期 5 分钟，重启作废重新发起。防撞码：同一应用累计收到 20 条格式
// 合法但不匹配任何会话的绑定指令 → 作废该应用上的全部配对会话并清零计数（计数
// 在任一会话绑定成功后清零），避免 6 位码被逐位爆破；另一应用的会话不受影响。

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
)

// feishuPairTTL 配对码保留期：与 QQ 绑定窗口一致（5 分钟），过期需重新生成。
const feishuPairTTL = 5 * time.Minute

// feishuPairBruteLimit 同一应用连续收到这么多条「格式合法但不匹配」的绑定指令
// 即作废该应用的全部配对会话（6 位码空间 10^6，20 次试探不足以撞出正码，
// 但足以证明在猜码）。
const feishuPairBruteLimit = 20

// FeishuPairResult 配对轮询结果（handlers 配对接口的 data 形态）。
type FeishuPairResult struct {
	Bound         bool
	ReceiveIDType string
	ReceiveID     string
}

// feishuPairSession 一次配对会话（per-user 内存态）。
type feishuPairSession struct {
	UserID        int64
	AppID         string
	AppSecret     string
	Code          string
	Bound         bool
	ReceiveIDType string
	ReceiveID     string
	CreatedAt     time.Time
}

var (
	feishuPairMu        sync.Mutex
	feishuPairSessions  = map[int64]*feishuPairSession{}
	feishuBruteCounters = map[string]int{}
)

var (
	// feishuPairCmdRe 绑定指令形态：去掉 @ 占位符与首尾空白后必须精确匹配。关键字
	// 同时接受「绑定」与 Bind（英文界面给出的口令是 Bind <码>；大小写不敏感）。
	feishuPairCmdRe = regexp.MustCompile(`(?i)^(?:绑定|bind)\s*(\d{6})$`)
	// feishuMentionRe 群消息里 @机器人 的占位符（飞书 text 消息的 at 形态）。
	feishuMentionRe = regexp.MustCompile(`@_user_\d+`)
)

// WakeFeishuConnection 导出薄包装（handlers 保存路径唤醒对账；notify 之外唯一入口）。
func WakeFeishuConnection() { wakeFeishuConnection() }

// StartFeishuPair 发起配对：每用户一个会话，新发起替换旧的；返回 6 位数字码。
// 与同应用在用会话撞码时重抽（最多 8 次）。发起即唤醒连接对账，凭据对应的
// 长连接在秒级建好。
func StartFeishuPair(uid int64, appID, appSecret string) string {
	feishuPairMu.Lock()
	pruneFeishuPairsLocked(time.Now())
	code := feishuDrawCode()
	for attempt := 0; attempt < 8; attempt++ {
		clash := false
		for _, s := range feishuPairSessions {
			if s.AppID == appID && s.Code == code {
				clash = true
				break
			}
		}
		if !clash {
			break
		}
		code = feishuDrawCode()
	}
	feishuPairSessions[uid] = &feishuPairSession{
		UserID: uid, AppID: appID, AppSecret: appSecret, Code: code, CreatedAt: time.Now(),
	}
	feishuPairMu.Unlock()
	wakeFeishuConnection()
	return code
}

// PollFeishuPair 弹框轮询：无会话=hasTask=false；超期=清会话并回 expired；
// 已绑定=回结果并清会话（领取即清）。
func PollFeishuPair(uid int64) (hasTask, expired bool, r FeishuPairResult) {
	feishuPairMu.Lock()
	s := feishuPairSessions[uid]
	if s == nil {
		feishuPairMu.Unlock()
		return false, false, FeishuPairResult{}
	}
	if time.Since(s.CreatedAt) > feishuPairTTL {
		delete(feishuPairSessions, uid)
		feishuPairMu.Unlock()
		return false, true, FeishuPairResult{}
	}
	if s.Bound {
		r := FeishuPairResult{Bound: true, ReceiveIDType: s.ReceiveIDType, ReceiveID: s.ReceiveID}
		delete(feishuPairSessions, uid)
		feishuPairMu.Unlock()
		return true, false, r
	}
	feishuPairMu.Unlock()
	return true, false, FeishuPairResult{}
}

// ClearFeishuPair 弹框关闭/切类型/保存成功后清会话（防内存累积与幽灵绑定）。
func ClearFeishuPair(uid int64) {
	feishuPairMu.Lock()
	delete(feishuPairSessions, uid)
	feishuPairMu.Unlock()
}

// feishuApp 飞书应用凭据（长连接按应用建，一台面板多应用并存）。
type feishuApp struct {
	AppID     string
	AppSecret string
}

// feishuApps 长连接对账的凭据全集：启用中的 feishu 通道凭据 ∪ 未过期配对会话的
// 凭据，按 AppID+Secret 去重，ORDER BY id 稳定（库行在前、会话按 uid 升序在后）。
// 读失败（查询/迭代错误）整体作为错误返回——调用方不得把读失败当成空集，否则
// 对账会把现有长连接全部拆掉（入站断流）；枚举成功的空名单仍是空名单。
func feishuApps() ([]feishuApp, error) {
	seen := map[string]bool{}
	var out []feishuApp
	add := func(id, secret string) {
		if id == "" || secret == "" {
			return
		}
		key := id + "\x1f" + secret
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, feishuApp{AppID: id, AppSecret: secret})
	}
	if db.DB != nil {
		rows, err := db.DB.Query(`SELECT target FROM notification_channels WHERE type='feishu' AND enabled=1 ORDER BY id`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if rows.Scan(&raw) != nil {
				continue
			}
			var m struct {
				AppID     string `json:"app_id"`
				AppSecret string `json:"app_secret"`
			}
			_ = json.Unmarshal([]byte(raw), &m)
			add(m.AppID, m.AppSecret)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	feishuPairMu.Lock()
	uids := make([]int64, 0, len(feishuPairSessions))
	for uid := range feishuPairSessions {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	for _, uid := range uids {
		s := feishuPairSessions[uid]
		add(s.AppID, s.AppSecret)
	}
	feishuPairMu.Unlock()
	return out, nil
}

// HandleFeishuInbound 入站文本消息处理：匹配「绑定 <码>」→ 绑定接收者。返回是否
// 匹配了某个活跃会话（未匹配不报错——群聊里的普通消息与别人的绑定指令都到这里）。
// 绑定后向该接收者回一条品牌确认文案（发送失败只记日志，不影响绑定结果）。
func HandleFeishuInbound(appID, chatType, chatID, senderOpenID, text string) bool {
	trimmed := strings.TrimSpace(feishuMentionRe.ReplaceAllString(text, ""))
	m := feishuPairCmdRe.FindStringSubmatch(trimmed)
	if m == nil {
		return false
	}
	code := m[1]
	now := time.Now()
	feishuPairMu.Lock()
	pruneFeishuPairsLocked(now)
	// 同应用同码的活跃会话取 uid 最小的一条（StartFeishuPair 重抽保证正常不撞码）。
	var matchedUID int64 = -1
	uids := make([]int64, 0, len(feishuPairSessions))
	for uid := range feishuPairSessions {
		uids = append(uids, uid)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	for _, uid := range uids {
		s := feishuPairSessions[uid]
		if s.AppID == appID && s.Code == code && !s.Bound {
			matchedUID = uid
			break
		}
	}
	if matchedUID < 0 {
		// 防撞码计数（按应用）：格式合法但不匹配 → 累计；到阈值作废该应用全部
		// 会话并清零。绑定成功后清零（见下）。
		key := appKey(appID, sessionSecretOf(appID))
		feishuBruteCounters[key]++
		if feishuBruteCounters[key] >= feishuPairBruteLimit {
			voided := 0
			for uid, s := range feishuPairSessions {
				if s.AppID == appID {
					delete(feishuPairSessions, uid)
					voided++
				}
			}
			feishuBruteCounters[key] = 0
			if voided > 0 {
				taskLogWarn(context.Background(), "delivery", "飞书配对防撞码触发：应用 %s 累计 %d 条不匹配的绑定指令，已作废其上 %d 个配对会话", appID, feishuPairBruteLimit, voided)
			}
		}
		feishuPairMu.Unlock()
		// 错误码引导回执（2026-12-08 用户裁定：输入错误不能无提示）。私聊回发
		// 送者 open_id、群聊回群 chat_id；同 app+接收者 60s 内只回一次（防骚扰
		// 与限流）。异步发送：入站分发循环不得被外呼阻塞。
		if chatType == "p2p" || chatType == "group" {
			hintFeishuBindInvalid(appID, chatType, chatID, senderOpenID)
		}
		return false
	}
	s := feishuPairSessions[matchedUID]
	switch chatType {
	case "p2p":
		s.Bound, s.ReceiveIDType, s.ReceiveID = true, "open_id", senderOpenID
	case "group":
		s.Bound, s.ReceiveIDType, s.ReceiveID = true, "chat_id", chatID
	default:
		// 其它 chatType 忽略（不绑定也不计数——形态合法但不是单聊/群聊）。
		feishuPairMu.Unlock()
		return false
	}
	receiver := s.ReceiveID
	delete(feishuBruteCounters, appKey(appID, s.AppSecret))
	feishuPairMu.Unlock()

	// 确认回复（锁外）：内容与 QQ/邮件两端同一信息层级；发送失败只记日志。
	targetJSON, _ := json.Marshal(map[string]string{
		"app_id": s.AppID, "app_secret": s.AppSecret,
		"receive_id_type": s.ReceiveIDType, "receive_id": receiver,
	})
	msg := feishuBindConfirmMessage()
	if err := sendToChannel(context.Background(), ChannelTypeFeishu, string(targetJSON), msg); err != nil {
		taskLogWarn(context.Background(), "delivery", "飞书配对确认回复发送失败（receiver=%s）: %v", receiver, err)
	}
	return true
}

// feishuBindConfirmMessage 绑定成功确认卡片的消息构造（卡片头已承载标题，正文
// 只放验证信息层级——不再整段复用 BindConfirmReply 的「【品牌】标题+署名」文本，
// 否则卡片标题与正文首行重复、署名行进正文）。
func feishuBindConfirmMessage() Message {
	return Message{
		Level: string(LevelInfo),
		Title: "通知通道绑定成功",
		Body:  channelValidationBody("飞书", "已绑定通知机器人，将为您推送相关通知。"),
	}
}

// sessionSecretOf 取该应用任一在用会话的 secret（计数键与作废范围都按应用算；
// 没有会话时计数键不含 secret——同一应用不同会话共用一个键）。
//
// 调用方必须持有 feishuPairMu：表被发起/领取/取消/作废/过期清理在锁内改写，
// 无锁遍历会与写并发触发运行时 fatal（concurrent map iteration and map write）。
func sessionSecretOf(appID string) string {
	for _, s := range feishuPairSessions {
		if s.AppID == appID {
			return s.AppSecret
		}
	}
	return ""
}

func appKey(appID, secret string) string {
	return appID + "\x1f" + secret
}

// pruneFeishuPairsLocked 清理过期会话（调用方须持有 feishuPairMu）。
func pruneFeishuPairsLocked(now time.Time) {
	for uid, s := range feishuPairSessions {
		if now.Sub(s.CreatedAt) > feishuPairTTL {
			delete(feishuPairSessions, uid)
		}
	}
}

// feishuDrawCode 6 位数字配对码（crypto/rand；%06d 保留前导零）。
func feishuDrawCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		// 随机源不可用：时间兜底仍可用（非安全场景的可用性兜底，正常不可达）。
		return fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// ===== 错误码引导回执（2026-12-08 用户裁定：输入错误不能无提示） =====

// feishuBindHintSink 发送缝：测试注入捕获；生产实现异步走 feishuSender 纯文本。
var feishuBindHintSink = sendFeishuBindHint

// feishuBindHintInterval 同 app+接收者的错误码回执最小间隔（防骚扰/防限流）。
const feishuBindHintInterval = time.Minute

var (
	feishuHintMu   sync.Mutex
	feishuHintLast = map[string]time.Time{}
)

// hintFeishuBindInvalid 对「绑定 <码>」格式合法但不匹配的入站消息回执引导：
// 私聊回发送者 open_id、群聊回群 chat_id；限流窗外才发送。凭据取该应用任一
// 在用会话（sessionSecretOf）——无在用会话（全部过期/作废）时无从发送，静默。
func hintFeishuBindInvalid(appID, chatType, chatID, senderOpenID string) {
	recvType, recvID := "open_id", senderOpenID
	if chatType == "group" {
		recvType, recvID = "chat_id", chatID
	}
	k := appKey(appID, recvType+"\x1f"+recvID)
	now := time.Now()
	feishuHintMu.Lock()
	if now.Before(feishuHintLast[k]) {
		feishuHintMu.Unlock()
		return
	}
	feishuHintLast[k] = now.Add(feishuBindHintInterval)
	feishuHintMu.Unlock()
	// 读会话表须持 feishuPairMu（见 sessionSecretOf 注释）。
	feishuPairMu.Lock()
	secret := sessionSecretOf(appID)
	feishuPairMu.Unlock()
	if secret == "" {
		return
	}
	feishuBindHintSink(appID, recvType, recvID, secret)
}

// feishuBindInvalidHint 错误码引导文案（飞书机器人消息为固定中文，与绑定成功
// 确认回复同口径）。
func feishuBindInvalidHint() string {
	return "绑定码无效或已过期：请到面板通知中心的飞书通道弹框重新生成配对码，再向机器人发送「绑定 <新配对码>」（“绑定”二字 + 空格 + 6 位数字码）。"
}

// feishuHintSendTimeout 错误码回执外呼超时（与 lark 客户端超时同量级）。
const feishuHintSendTimeout = 15 * time.Second

// sendFeishuBindHint 生产发送实现：异步（入站分发循环不得被外呼阻塞），纯文本
// 形态（formatBotText 版式：标题+正文+署名）。
func sendFeishuBindHint(appID, recvType, recvID, secret string) {
	go sendFeishuBindHintText(appID, recvType, recvID, secret)
}

// sendFeishuBindHintText 生产发送实现：异步（入站分发循环不得被外呼阻塞），纯文本
// 形态（formatBotText 版式：标题+正文+署名）；bot 推送正文=固定中文（不在键化范围）。
func sendFeishuBindHintText(appID, recvType, recvID, secret string) {
	target, err := json.Marshal(map[string]string{
		"app_id": appID, "app_secret": secret,
		"receive_id_type": recvType, "receive_id": recvID,
		"msg_type": "text",
	})
	if err != nil {
		return
	}
	msg := Message{Level: string(LevelInfo), Title: "绑定提示", Body: feishuBindInvalidHint(), Time: time.Now()}
	ctx, cancel := context.WithTimeout(context.Background(), feishuHintSendTimeout)
	defer cancel()
	if err := (feishuSender{}).Send(ctx, string(target), msg); err != nil {
		log.Printf("WARN: 飞书绑定错误码回执发送失败（app=%s recv=%s）: %v", appID, recvID, err)
	}
}
