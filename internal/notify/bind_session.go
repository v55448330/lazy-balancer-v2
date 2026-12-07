package notify

// 绑定会话状态机（弹框引导统一流程：扫码→连接测试→待发送「绑定测试」→已确认
// →允许保存）。per-user 内存态，重启作废重新扫码。入站「绑定测试」匹配扫码者
// →confirmed+品牌确认回复；保存门控由弹框据 phase 决定（confirmed 前禁保存）。
// 旧「绑定 <验证码>」自动建通道指令已移除（不向后兼容，建通道统一交弹框保存）。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
)

// BindTestKeyword 绑定确认指令（用户在微信/QQ 内向机器人发送此文本完成绑定）。
const BindTestKeyword = "绑定测试"

// BindSession 一次弹框绑定会话。
type BindSession struct {
	UserID       int64
	Type         string // qq / wx_clawbot
	ScannerID    string // openid / wxid（扫码者）
	BotKey       string // appid / wx account_id
	BotSecret    string // QQ appSecret（待绑定凭据，supervisor 提前建连破保存门控死锁）
	Phase        string // awaiting_message / confirmed
	Receiver     string // 确认后捕获的接收者
	ContextToken string // wx 会话上下文
	UpdatedAt    time.Time
}

var (
	bindSessionMu sync.Mutex
	bindSessions  = map[string]*BindSession{} // key = type|scannerID|botKey
)

func bindSessionKey(typ, scannerID, botKey string) string {
	return typ + "|" + scannerID + "|" + botKey
}

// StartBindSession 弹框扫码确认后注册会话（待发送「绑定测试」）。
func StartBindSession(userID int64, typ, scannerID, botKey string) {
	StartBindSessionWithCred(userID, typ, scannerID, botKey, "")
}

// StartBindSessionWithCred 注册会话并携带 bot 凭据（QQ secret）。supervisor 枚举
// 待绑定凭据提前建连——否则「连接测试→发消息→确认→保存」与「保存才注册凭据」
// 互为前置形成死锁（二登 bot 卡连接测试根因）。wx 凭据经 wxConfirmedPin 枚举。
// 返回 false=未注册：同一会话键（类型|扫码者|机器人）正由另一个用户进行。键的
// 三元组全由请求方提供，不设属主检查就能用别人的扫码者与机器人覆盖他进行中的
// 会话（对方轮询得到 idle、取消无效）。
func StartBindSessionWithCred(userID int64, typ, scannerID, botKey, secret string) bool {
	if scannerID == "" {
		return false
	}
	key := bindSessionKey(typ, scannerID, botKey)
	bindSessionMu.Lock()
	if s := bindSessions[key]; s != nil && s.UserID != userID {
		bindSessionMu.Unlock()
		return false
	}
	bindSessions[key] = &BindSession{
		UserID: userID, Type: typ, ScannerID: scannerID, BotKey: botKey, BotSecret: secret,
		Phase: "awaiting_message", UpdatedAt: time.Now(),
	}
	bindSessionMu.Unlock()
	// 唤醒 supervisor 立即对账建连（不等周期）。
	if typ == "qq" {
		select {
		case qqWakeCh <- struct{}{}:
		default:
		}
	} else {
		wakeWxBotConnection()
	}
	return true
}

// pendingQQCred 待绑定 QQ 凭据 + 会话是否已确认（confirmed）。未确认只允许
// 追加新 appid（破连接测试死锁），不得覆盖同名全局/在线 bot 的凭据。
type pendingQQCred struct {
	cred      qqBotCred
	confirmed bool
}

// pendingBindQQCreds 活跃绑定会话携带的 QQ 待绑定凭据（枚举内部用，带 phase）。
func pendingBindQQCreds() []pendingQQCred {
	bindSessionMu.Lock()
	defer bindSessionMu.Unlock()
	var out []pendingQQCred
	for _, s := range bindSessions {
		if s.Type == "qq" && s.BotKey != "" && s.BotSecret != "" {
			out = append(out, pendingQQCred{
				cred:      qqBotCred{AppID: s.BotKey, Secret: s.BotSecret},
				confirmed: s.Phase == "confirmed",
			})
		}
	}
	return out
}

// PendingBindQQCreds 活跃绑定会话携带的 QQ 待绑定凭据（supervisor 枚举用）。
func PendingBindQQCreds() []qqBotCred {
	pending := pendingBindQQCreds()
	out := make([]qqBotCred, 0, len(pending))
	for _, p := range pending {
		out = append(out, p.cred)
	}
	return out
}

// PollBindSession 弹框轮询会话 phase（无会话/非属主=idle）。会话按属主隔离：
// (type, scanner_id, bot_key) 只是会话标识，不构成访问凭据——他人持有同一
// 三元组不得看到 phase/receiver。
func PollBindSession(userID int64, typ, scannerID, botKey string) (phase, receiver string) {
	bindSessionMu.Lock()
	defer bindSessionMu.Unlock()
	s := bindSessions[bindSessionKey(typ, scannerID, botKey)]
	if s == nil || s.UserID != userID {
		return "idle", ""
	}
	return s.Phase, s.Receiver
}

// ClearBindSessionsByUser 通道保存后清除该用户绑定会话（防内存累积）。
func ClearBindSessionsByUser(userID int64) {
	bindSessionMu.Lock()
	defer bindSessionMu.Unlock()
	for k, s := range bindSessions {
		if s.UserID == userID {
			delete(bindSessions, k)
		}
	}
}

// PruneBindSessions 清理超 maxAge 未更新的绑定会话（保留期兜底，防泄漏）。
func PruneBindSessions(maxAge time.Duration) int {
	bindSessionMu.Lock()
	cutoff := time.Now().Add(-maxAge)
	n := 0
	var expiredWxBots []string
	for k, s := range bindSessions {
		if s.UpdatedAt.Before(cutoff) {
			delete(bindSessions, k)
			n++
			if s.Type == "wx_clawbot" && s.BotKey != "" {
				expiredWxBots = append(expiredWxBots, s.BotKey)
			}
		}
	}
	bindSessionMu.Unlock()
	// 会话过期=绑定流程已放弃：匹配的待钉住凭据同步失效，否则 supervisor
	// 仍会枚举该 bot 建连（幽灵入站）；锁序 bindSessionMu→wxCtxMu 与
	// AbortBindSession 一致（先释放 bind 锁再取 wx 锁）。
	if len(expiredWxBots) > 0 {
		wxCtxMu.Lock()
		for _, botKey := range expiredWxBots {
			if wxConfirmedPin != nil && wxConfirmedPin.AccountID == botKey {
				wxConfirmedPin, wxConfirmedPinAt = nil, time.Time{}
			}
		}
		wxCtxMu.Unlock()
	}
	return n
}

// AbortBindSession 弹框取消时清理绑定会话+待绑定凭据，防「幽灵」入站连接
// （未保存通道的 bot 被 supervisor 枚举建连）。wx 清匹配 pin；qq 会话删除后
// PendingBindQQCreds 不再返回→supervisor 对账回收。唤醒 supervisor 立即收口。
// 非属主调用是 no-op（会话标识不构成访问凭据）。
// admin=操作者是管理员：只有管理员取消会话才清全局待钉微信凭据（wxConfirmedPin 是
// 管理员扫码登录后的待钉凭据，按 account_id 匹配；非管理员能用任意 bot_key 建会话
// 再取消，不设这道门就能把管理员的待钉凭据清掉、逼他重新扫码）。
func AbortBindSession(userID int64, admin bool, typ, scannerID, botKey string) {
	bindSessionMu.Lock()
	key := bindSessionKey(typ, scannerID, botKey)
	if s := bindSessions[key]; s == nil || s.UserID != userID {
		bindSessionMu.Unlock()
		return
	}
	delete(bindSessions, key)
	bindSessionMu.Unlock()
	if typ == "wx_clawbot" {
		if admin {
			wxCtxMu.Lock()
			if wxConfirmedPin != nil && wxConfirmedPin.AccountID == botKey {
				wxConfirmedPin, wxConfirmedPinAt = nil, time.Time{}
			}
			wxCtxMu.Unlock()
		}
		wakeWxBotConnection()
	} else {
		select {
		case qqWakeCh <- struct{}{}:
		default:
		}
	}
}

// BrandName 系统品牌名（branding.json app_name，缺省 Lazy Balancer），供消息
// 模板/日报/邮件署名。
func BrandName() string { return brandAppName() }

// BindSessionConnected 绑定会话对应 bot 的入站连接态（连接测试判据：API 正确、
// 系统能连上机器人）。
func BindSessionConnected(typ, botKey string) bool {
	switch typ {
	case "qq":
		c, _, _ := QQLinkStatusFor(botKey)
		return c
	case "wx_clawbot":
		c, _, _ := WxLinkStatusFor(botKey)
		return c
	}
	return false
}

// ConfirmBindSessionByInbound 入站「绑定测试」匹配活跃会话→confirmed（捕获
// receiver/context）。返回是否匹配——匹配则调用方回品牌确认文案。已确认会话
// 不重复回复（幂等）。
func ConfirmBindSessionByInbound(typ, scannerID, botKey, receiver, contextToken string) bool {
	bindSessionMu.Lock()
	defer bindSessionMu.Unlock()
	s := bindSessions[bindSessionKey(typ, scannerID, botKey)]
	if s == nil || s.Phase == "confirmed" {
		return false
	}
	s.Phase = "confirmed"
	s.Receiver = receiver
	s.ContextToken = contextToken
	s.UpdatedAt = time.Now()
	return true
}

// IsBindTestMessage 入站文本是否为绑定确认指令（去空白后精确匹配）。
func IsBindTestMessage(text string) bool {
	return strings.TrimSpace(text) == BindTestKeyword
}

// BindConfirmReply 品牌绑定成功文案（app_name 取自 branding.json，缺省 Lazy Balancer）。
// 与通道测试消息共用 channelValidationBody 信息层级，QQ/微信两端视觉一致。
func BindConfirmReply(channel ...string) string {
	label := "通知机器人"
	if len(channel) > 0 && strings.TrimSpace(channel[0]) != "" {
		label = channel[0]
	}
	brand := brandAppName()
	return "【" + brand + "】通知通道绑定成功\n" +
		channelValidationBody(label, "已绑定通知机器人，将为您推送相关通知。") +
		"\n—— " + brand
}

// brandAppName 读 branding.json app_name（notify 不依赖 handlers/services，避免
// 循环；自读 data 目录品牌文件，字段缺失/坏 JSON 回退默认）。
func brandAppName() string {
	const fallback = "Lazy Balancer"
	d := db.DataDir()
	if d == "" {
		return fallback
	}
	raw, err := os.ReadFile(filepath.Join(d, "branding.json"))
	if err != nil {
		return fallback
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return fallback
	}
	if v, ok := m["app_name"]; ok {
		var s string
		if json.Unmarshal(v, &s) == nil && s != "" {
			return s
		}
	}
	return fallback
}

// WxScanIdentity 最近扫码确认凭据的扫码者 wxid 与 bot account_id（弹框注册会话
// 用）。首登/二登均置 pin（见 WxQRLoginPoll），无 pin 回退全局首 bot。
func WxScanIdentity() (scannerID, botKey string) {
	wxCtxMu.Lock()
	pin := wxFreshPinLocked()
	wxCtxMu.Unlock()
	if pin != nil {
		return pin.UserID, pin.AccountID
	}
	if cred, ok := loadWxBotCred(); ok {
		return cred.UserID, cred.AccountID
	}
	return "", ""
}
