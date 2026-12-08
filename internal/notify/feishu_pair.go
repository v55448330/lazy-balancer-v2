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
	// feishuPairCmdRe 绑定指令形态：去掉 @ 占位符与首尾空白后必须精确匹配。
	feishuPairCmdRe = regexp.MustCompile(`^绑定\s*(\d{6})$`)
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
func feishuApps() []feishuApp {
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
		if err == nil {
			for rows.Next() {
				var raw string
				if rows.Scan(&raw) == nil {
					var m struct {
						AppID     string `json:"app_id"`
						AppSecret string `json:"app_secret"`
					}
					_ = json.Unmarshal([]byte(raw), &m)
					add(m.AppID, m.AppSecret)
				}
			}
			_ = rows.Close()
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
	return out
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
	msg := Message{Level: string(LevelInfo), Title: "通知通道绑定成功", Body: BindConfirmReply("飞书")}
	if err := sendToChannel(context.Background(), ChannelTypeFeishu, string(targetJSON), msg); err != nil {
		taskLogWarn(context.Background(), "delivery", "飞书配对确认回复发送失败（receiver=%s）: %v", receiver, err)
	}
	return true
}

// sessionSecretOf 取该应用任一在用会话的 secret（计数键与作废范围都按应用算；
// 没有会话时计数键不含 secret——同一应用不同会话共用一个键）。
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
