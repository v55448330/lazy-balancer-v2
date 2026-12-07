package notify

// 微信个人 Bot（iLink 协议）连接 Daemon：与 QQ 连接器同构（出站+绑定指令+
// 文本发送）。协议形态已按官方实现（腾讯 @tencent-weixin/openclaw-weixin）
// 公开整理文档确认：iLink 为 HTTP 长轮询收（getupdates，服务端挂起 ~35s）
// + REST 发（sendmessage），**无 WebSocket**。登录=二维码扫码确认→bot_token
// 凭证（按用户记为待钉凭据，保存通道时钉进通道行；管理员在全局登录凭据未配置时
// 首登才落全局 notify_wx_bot_cred，全局不再用于发送），通知中心页经 WxLinkStatus
// 透传状态。
//
// 会话路由锚点 context_token：sendmessage 必须回传对方最近一条入站消息携带
// 的 token（协议无「打开会话」API——主动通知要求接收方先给机器人发过消息，
// 缺失时 fail-loud 报错并留痕，绝不静默丢弃）。

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
)

// 协议对齐（B0，2026-12-08 用户裁定立项）：端点、请求头与请求体对照腾讯
// openclaw-weixin 官方协议文档（Tencent/openclaw-weixin docs/protocol_zh_CN.md）。
const (
	wxAPIBaseDefault  = "https://ilinkai.weixin.qq.com"
	wxQRBotType       = 3
	wxLongPollTimeout = 40 * time.Second // 服务端挂起约 35s，客户端留余量
	wxSendTimeout     = 10 * time.Second
	wxTextChunkLimit  = 2000 // 社区兼容口径的文本上限（协议未显式下发）
)

// wxPluginVersion 对齐的官方插件版本（channel_version 的前三段）。后台按它判定支持
// 情况：无法识别或低于最小支持版本按不支持的版本处理。这不是本产品的真实版本，而是
// 为通过后台版本判定填的兼容值（2026-12-08 用户裁定：取官方当时的最新版本号）。来源：
// npm @tencent-weixin/openclaw-weixin 的 latest dist-tag；刷新时只改这里，
// iLink-App-ClientVersion 由它编码。
const wxPluginVersion = "2.4.10"

// 官方公共请求头里的应用标识：所有微信接口请求都带（含扫码状态轮询）。
const (
	wxAppID           = "bot"
	wxHeaderAppID     = "iLink-App-Id"
	wxHeaderClientVer = "iLink-App-ClientVersion"
)

// encodeWxPluginVersion 插件版本 → iLink-App-ClientVersion：三段十进制整数按
// 0x00MMNNPP 编码后转十进制字符串；第三段之后的内容不参与。无法识别返回空串
// （调用方不下发该头）。
func encodeWxPluginVersion(version string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
	var n [3]uint64
	for i := range n {
		j := 0
		for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
			j++
		}
		if j == 0 {
			return ""
		}
		var err error
		if n[i], err = strconv.ParseUint(rest[:j], 10, 32); err != nil {
			return ""
		}
		rest = rest[j:]
		if i < 2 {
			if len(rest) == 0 || rest[0] != '.' {
				return ""
			}
			rest = rest[1:]
		}
	}
	if n[0] > 255 || n[1] > 255 || n[2] > 255 {
		return ""
	}
	return strconv.FormatUint(n[0]<<16|n[1]<<8|n[2], 10)
}

// wxOwnVersion 本产品版本（AppVersion）：未注入或 unknown 返回空串——不编造后缀。
// 只保留 token 允许的字符（字母、数字、. _ -）。
func wxOwnVersion() string {
	v := strings.TrimSpace(AppVersion)
	if v == "" || strings.EqualFold(v, "unknown") {
		return ""
	}
	var b strings.Builder
	for _, r := range v {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// wxBaseInfo 鉴权 Bot POST 请求的 base_info：channel_version（前三段=官方插件版本，
// 本产品版本按官方约定放在后缀）与 bot_agent（观测标识，不参与鉴权或路由）。
func wxBaseInfo() map[string]any {
	version, agent := wxPluginVersion, "LazyBalancer"
	if own := wxOwnVersion(); own != "" {
		version += "/lazybalancer-" + own
		agent += "/" + own
	}
	return map[string]any{"channel_version": version, "bot_agent": agent}
}

// 扫码端点 var（测试 mock 覆写；生产=官方 iLink 基址，同 qqbind.go 口径）。
var (
	WxQRCodeURL   = wxAPIBaseDefault + "/ilink/bot/get_bot_qrcode"
	WxQRStatusURL = wxAPIBaseDefault + "/ilink/bot/get_qrcode_status"
	// wxQRStatusPath 状态轮询路径；scaned_but_redirect 后拼在跳转基址之后。
	wxQRStatusPath = "/ilink/bot/get_qrcode_status"
	// wxRedirectBaseForHost 跳转基址：redirect_host → 基址（生产=官方默认 scheme）。
	wxRedirectBaseForHost = func(host string) string { return "https://" + host }
)

// wxBotCred 扫码确认后下发的登录态凭证（钉进通道行；管理员首登另落全局）。
type wxBotCred struct {
	Token     string `json:"token"`
	BaseURL   string `json:"baseUrl"`
	AccountID string `json:"accountId"`
	UserID    string `json:"userId"`
}

// wxLinks per-bot 连接态登记表（通知中心页状态点数据源）。
var wxLinks botLinkRegistry

// WxBotConfigured 微信 Bot 登录态凭证已配置。
func WxBotConfigured() bool {
	_, ok := loadWxBotCred()
	return ok
}

// WxAnyBotConfigured 任一 bot 凭据可枚举（全局或通道钉住）——daemon Run 包装
// 门判据：pinned-only 形态（全局未配置、仅通道带凭据）入站亦可启动。
func WxAnyBotConfigured() bool {
	return len(wxEnumerateBots()) > 0
}

// loadWxBotCred 读全局凭证（notify_settings KV：notify.wx_bot_cred JSON，
// 键常量 KeyWxBotCred 单源 settings.go；token 空=未配置）。
func loadWxBotCred() (wxBotCred, bool) {
	var cred wxBotCred
	raw := GetSetting(KeyWxBotCred)
	if raw == "" || json.Unmarshal([]byte(raw), &cred) != nil || cred.Token == "" {
		return cred, false
	}
	return cred, true
}

// saveWxBotCred 凭证落库（扫码确认后调用；经 SetSettings 事务 UPSERT）。
func saveWxBotCred(cred wxBotCred) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	return SetSettings(map[string]string{KeyWxBotCred: string(raw)})
}

// pruneStaleGlobalWx 脏全局凭据治理：全局 bot 登录态过期（fatal）且无任何微信
// 通道钉住它时，清除全局 cred（避免过期 bot 残留枚举产生掉线告警噪声）。
// 多 bot 通道合法（钉住凭据不受影响）；仅清理无引用的过期全局 bot。
func pruneStaleGlobalWx() {
	g, ok := loadWxBotCred()
	if !ok {
		return
	}
	key := wxCredKey(g)
	rows, err := db.DB.Query(`SELECT target FROM notification_channels WHERE type='wx_clawbot'`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var target string
		if rows.Scan(&target) != nil {
			continue
		}
		var t struct {
			AccountID string `json:"account_id"`
			Token     string `json:"token"`
		}
		if json.Unmarshal([]byte(target), &t) == nil {
			if t.AccountID == key || (t.AccountID == "" && t.Token == key) {
				return // 仍被通道引用，不清理
			}
		}
	}
	connected, _, _ := WxLinkStatusFor(key)
	// 清理依据=worker 写入的结构化过期标记（errWxSessionExpired 路径），
	// 不读 lastErr 文案子串——文案改词不得影响清理。
	if connected || !WxLinkSessionExpired(key) {
		return
	}
	_ = SetSettings(map[string]string{KeyWxBotCred: ""})
}

// wxCredKey bot 唯一键（account_id 优先，缺省 token）：在线态登记/游标/
// context_token 命名空间/枚举去重均用此键。
func wxCredKey(cred wxBotCred) string {
	if cred.AccountID != "" {
		return cred.AccountID
	}
	return cred.Token
}

// wxEnumerateBots 枚举 distinct bots：全局首 bot + 各通道钉住凭据 + 各用户待钉的扫码
// 凭据，按 account_id/token 归并，后加入的原位替换（全局首登 → 通道行 → 刚扫的待钉
// 凭据）——被通道行引用着的过期全局令牌排在前面，不让后到的替换它，worker 判过期后
// 「等凭据变更」却永远等不到，重新扫码救不回来。同一只机器人换了令牌时，各通道行
// 已在保存时一并换新（WxRefreshBotTokenRows），行与行之间不靠先后分新旧：行序按
// id，改名、启停抬 updated_at 不会让哪一行「变新」。首元素仍是全局首 bot（无参
// 在线态兼容锚点）。缺 token/坏 JSON 的 target 跳过。
func wxEnumerateBots() []wxBotCred {
	var bots []wxBotCred
	pos := map[string]int{} // bot 键 → 在 bots 里的下标
	add := func(cred wxBotCred) {
		if cred.Token == "" {
			return
		}
		key := wxCredKey(cred)
		if i, ok := pos[key]; ok {
			if bots[i].Token != cred.Token {
				bots[i] = cred
			}
			return
		}
		pos[key] = len(bots)
		bots = append(bots, cred)
	}
	if cred, ok := loadWxBotCred(); ok {
		add(cred)
	}
	if db.DB != nil {
		rows, err := db.DB.Query(`SELECT target FROM notification_channels WHERE type='wx_clawbot' ORDER BY id`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var target string
				if rows.Scan(&target) != nil {
					continue
				}
				add(wxTargetCredentials(target))
			}
		}
	}
	// 各用户待钉住的扫码凭据（wxPinsByUser）最后加入：它是刚扫的、最新；提前枚举建连
	// 也是为了破「连接测试↔保存门控」死锁。
	wxCtxMu.Lock()
	pins := wxFreshPinsLocked()
	wxCtxMu.Unlock()
	for _, pin := range pins {
		add(pin)
	}
	return bots
}

const (
	// wxConfirmedPinTTL 扫码确认凭据的待钉住保留期：用户扫码后未保存通道
	// （关闭弹框/换页）不得让该 bot 被 supervisor 永久枚举建连（幽灵入站）。
	wxConfirmedPinTTL = 10 * time.Minute
	// wxPendingQRTTL 登录二维码有效期：过期后 bind-state 不得继续视为
	// 「扫码进行中」（否则入站接收者捕获永久被屏蔽）。
	wxPendingQRTTL = 5 * time.Minute
)

// wxPrunePinsLocked 清掉过期的待钉凭据（wxCtxMu 必须已持有）：用户扫码后未保存
// 通道的 bot 不得被 supervisor 永久枚举建连（幽灵入站）。
func wxPrunePinsLocked(now time.Time) {
	for uid, p := range wxPinsByUser {
		if p == nil || (!p.At.IsZero() && now.Sub(p.At) > wxConfirmedPinTTL) {
			delete(wxPinsByUser, uid)
		}
	}
}

// wxFreshPinLocked 取用户未过期的待钉凭据快照（wxCtxMu 必须已持有）；没有或已过期
// 返回 nil。
func wxFreshPinLocked(uid int64) *wxBotCred {
	wxPrunePinsLocked(time.Now())
	if p := wxPinsByUser[uid]; p != nil {
		c := p.Cred
		return &c
	}
	return nil
}

// wxFreshPinsLocked 所有用户未过期的待钉凭据（supervisor 枚举用；wxCtxMu 必须已
// 持有）。
func wxFreshPinsLocked() []wxBotCred {
	wxPrunePinsLocked(time.Now())
	var out []wxBotCred
	for _, p := range wxPinsByUser {
		out = append(out, p.Cred)
	}
	return out
}

// wxWakeCh 凭据变更唤醒信号（扫码确认、待钉凭据被消费或随绑定会话取消、绑定会话注册
// 时投递；非阻塞，循环未运行时弃置——下轮对账自然读新凭据）。
var wxWakeCh = make(chan struct{}, 1)

func wakeWxBotConnection() {
	select {
	case wxWakeCh <- struct{}{}:
	default:
	}
}

// WxPinChannelTarget 通道 target 钉住机器人登录凭据：已带 token 原样返回；否则钉本人
// 待钉的扫码凭据。本人没有待钉凭据 → 原样返回，是否算「已绑定机器人」由保存前的
// wxBoundTarget 判定。全局登录凭据不再钉进通道（2026-12-08 裁定：微信通道一律带
// 属主自己扫码登录的机器人，与 QQ 同规则）。这里不消费待钉凭据：保存被别的校验拒了
// （如接收者已被他人绑定），用户改一改还能再存，不必重新扫码——通道保存成功后由
// WxConsumeScan 消费。target 键：token/baseurl/account_id/user_id。
func WxPinChannelTarget(uid int64, targetJSON string) string {
	if wxTargetCredentials(targetJSON).Token != "" {
		return targetJSON
	}
	wxCtxMu.Lock()
	pending := wxFreshPinLocked(uid)
	wxCtxMu.Unlock()
	if pending == nil {
		return targetJSON
	}
	return wxTargetWithCredentials(targetJSON, *pending)
}

// wxTargetWithCredentials 把登录凭据写进微信通道 target 的规范键（token / baseurl /
// account_id / user_id）：提交或库里已有的凭据键先清掉再写——两个大小写不同的同类键
// 并存时，结构体解码取 JSON 里靠后的那个，等于哪份生效取决于键序。解析不了或内容
// 为 null 的 target 原样返回。
func wxTargetWithCredentials(targetJSON string, cred wxBotCred) string {
	var m map[string]any
	if json.Unmarshal([]byte(targetJSON), &m) != nil || m == nil {
		return targetJSON
	}
	for k := range m {
		if isWxCredentialKey(k) {
			delete(m, k)
		}
	}
	m["token"], m["baseurl"], m["account_id"], m["user_id"] = cred.Token, cred.BaseURL, cred.AccountID, cred.UserID
	b, err := json.Marshal(m)
	if err != nil {
		return targetJSON
	}
	return string(b)
}

// WxConsumeScan 通道保存成功后消费用户的待钉凭据：防止下一个新通道弹框再自动回填
// 上一次扫码者的旧 id（用户实测「多次填旧 id」脏状态根因），没保存通道的机器人也不再
// 被 supervisor 枚举建连。
func WxConsumeScan(uid int64) {
	wxCtxMu.Lock()
	delete(wxPinsByUser, uid)
	wxCtxMu.Unlock()
	wakeWxBotConnection()
}

// wxRowQuerier 通道行读写能力（*sql.DB 与 *sql.Tx 都满足）：令牌换新随调用方落在
// 同一个写事务里。
type wxRowQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	Exec(query string, args ...any) (sql.Result, error)
}

// WxRefreshBotTokenRows 一只机器人的登录令牌只有一个有效值：这次扫码的凭据钉进通道
// （pinnedTarget=钉好凭据的 target JSON）后，把库里已经带着这只机器人令牌的其它通道
// 行（任何属主名下）一并换成这份——重新登录后旧令牌即失效，不换的话那些行继续带
// 旧令牌发、卡片却显示在线。只改已经带着这只机器人令牌的行（account_id 相同且
// token 非空）：只引用了机器人、没有令牌的行不因此得到凭据。不抬 updated_at：
// 这不是属主对通道的修改。返回换过的行数。
func WxRefreshBotTokenRows(q wxRowQuerier, pinnedTarget string) (int, error) {
	cred := wxTargetCredentials(pinnedTarget)
	if cred.AccountID == "" || cred.Token == "" {
		return 0, nil
	}
	rows, err := q.Query(`SELECT id, target FROM notification_channels WHERE type='wx_clawbot' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	type pending struct {
		id     int64
		target string
	}
	var todo []pending
	for rows.Next() {
		var id int64
		var raw string
		if rows.Scan(&id, &raw) != nil {
			continue
		}
		cur := wxTargetCredentials(raw)
		if cur.AccountID != cred.AccountID || cur.Token == "" || cur.Token == cred.Token {
			continue
		}
		todo = append(todo, pending{id: id, target: wxTargetWithCredentials(raw, cred)})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	// 先收完结果集再写：同一连接上边读边写会互相等待。
	_ = rows.Close()
	n := 0
	for _, p := range todo {
		res, err := q.Exec(`UPDATE notification_channels SET target=? WHERE id=?`, p.target, p.id)
		if err != nil {
			return n, err
		}
		if k, _ := res.RowsAffected(); k > 0 {
			n++
		}
	}
	return n, nil
}

// WxLinkStatus 连接状态（REST 只读）=首 bot（全局凭据 bot，单 bot 时代兼容
// 口径）；多机器人按 bot 查询用 WxLinkStatusFor。
func WxLinkStatus() (bool, string, time.Time) {
	return wxLinks.status("")
}

// WxLinkStatusFor 查指定 bot（account_id/token 键）入站会话在线态；空=首 bot；
// 未登记 bot=离线。
func WxLinkStatusFor(botID string) (bool, string, time.Time) {
	return wxLinks.status(botID)
}

// WxLinkSessionExpired 报告指定 bot（空=首 bot）是否因登录态过期（-14）终止；
// 未登记=false。过期全局 bot 清理的唯一依据。
func WxLinkSessionExpired(botID string) bool {
	return wxLinks.sessionExpired(botID)
}

// wxTargetBotKey 解析 target 所属 bot 键（account_id 优先，缺省 token）。Send/Test
// 闸门按 target 查对应 bot 的入站在线态（各 bot 会话独立）。通道没带登录凭据返回
// 空串——微信发送不再回退全局登录凭据。
func wxTargetBotKey(targetJSON string) string {
	cred := wxTargetCredentials(targetJSON)
	if cred.Token == "" {
		return ""
	}
	return wxCredKey(cred)
}

// 会话路由态（进程内存，per-bot 隔离）：getupdates 游标 + 各会话最近一次 context_token。
// 进程重启后游标清零（错过期间的私聊不补拉——绑定指令可重发）；
// context_token 缓存清零后需对方再发一条消息恢复主动发送。
var (
	wxCtxMu sync.Mutex
	// wxContextTokens botKey → from → context_token；wxUpdatesBufs botKey → getupdates 游标。
	// 多 bot 入站会话互不共用游标/会话令牌（二登不重置首 bot）。
	wxContextTokens = map[string]map[string]string{}
	wxUpdatesBufs   = map[string]string{}
	// wxLoginSessions 进行中的扫码登录会话，按发起的用户记（2026-12-08 裁定：微信
	// 机器人按用户）。二维码令牌、轮询基址、配对码只属于发起人——别人轮询得到
	// idle，也结束不了别人的会话。wxCtxMu 守护。
	wxLoginSessions = map[int64]*wxLoginSession{}
	// wxPinsByUser 待钉住的扫码凭据，按扫码的用户记：通道保存时钉住并消费。
	wxPinsByUser = map[int64]*wxUserPin{}
	// wxInboundByBot 各机器人最近一条入站私聊（通道向导「发送任意消息捕获
	// receiver」闭环的领取槽）：按机器人记，只有机器人主人的向导能领；时间窗外
	// 视为过期不交付。
	wxInboundByBot = map[string]wxInboundCapture{}
)

// wxLoginSession 一个用户进行中的扫码登录会话（进程内存，重启作废重新扫码）。
type wxLoginSession struct {
	QR         string    // 二维码令牌
	At         time.Time // 生成时刻（TTL 判定；过期不再视为进行中）
	Base       string    // 状态轮询基址（scaned_but_redirect 后切到 redirect_host；空=默认）
	VerifyCode string    // 待随下一次状态轮询提交的手机端数字配对码；被接受 / 不匹配 / 会话结束时清空
	Admin      bool      // 发起者是否管理员：只有管理员在全局未配置时落全局登录凭据
}

// wxUserPin 一个用户扫码确认后待钉进通道的凭据。
type wxUserPin struct {
	Cred wxBotCred
	At   time.Time // 生成时刻（TTL：未保存通道不得永久枚举幽灵 bot）
}

// wxInboundCapture 某个机器人最近一条入站私聊。
type wxInboundCapture struct {
	Receiver string
	At       time.Time
}

// noteWxInboundCapture 记录某机器人最近入站（向导轮询领取用；任意文本均捕获）。
func noteWxInboundCapture(botKey, receiver string) {
	wxCtxMu.Lock()
	wxInboundByBot[botKey] = wxInboundCapture{Receiver: receiver, At: time.Now()}
	wxCtxMu.Unlock()
}

// wxOwnBotKeys 用户名下的机器人键集合：本人微信通道里钉住的凭据 + 本人待钉的扫码
// 凭据。全局登录凭据的机器人不算（它不再用于发送），别人的通道更不算。
func wxOwnBotKeys(uid int64) map[string]bool {
	own := map[string]bool{}
	wxCtxMu.Lock()
	if pin := wxFreshPinLocked(uid); pin != nil {
		own[wxCredKey(*pin)] = true
	}
	wxCtxMu.Unlock()
	if db.DB == nil {
		return own
	}
	rows, err := db.DB.Query(`SELECT target FROM notification_channels WHERE user_id=? AND type='wx_clawbot'`, uid)
	if err != nil {
		return own
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		if cred := wxTargetCredentials(raw); cred.Token != "" {
			own[wxCredKey(cred)] = true
		}
	}
	return own
}

// WxTakePendingReceiver 领取本人机器人的最近入站接收者（maxAge 内有效；领取即清，
// 防重复回填；本人有几个机器人时取最近的一条，其余一并清掉，避免下一次轮询换成
// 另一条）。本人扫码进行中不回填：本轮确认之前，入站消息可能来自旧 bot，回填会
// 让新通道带上旧接收者（用户实测「未扫码跳 wxid」根因）——规则在这里生效，调用方
// 不必各自记得判。无有效捕获返回空串。
func WxTakePendingReceiver(uid int64, maxAge time.Duration) string {
	own := wxOwnBotKeys(uid)
	if len(own) == 0 {
		return ""
	}
	wxCtxMu.Lock()
	defer wxCtxMu.Unlock()
	wxPruneSessionsLocked(time.Now())
	if wxLoginSessions[uid] != nil {
		return ""
	}
	receiver := ""
	var latest time.Time
	for key := range own {
		c, ok := wxInboundByBot[key]
		delete(wxInboundByBot, key)
		if !ok || c.Receiver == "" || time.Since(c.At) > maxAge {
			continue
		}
		if receiver == "" || c.At.After(latest) {
			receiver, latest = c.Receiver, c.At
		}
	}
	return receiver
}

// WxBotLoggedIn 用户是否已有可用的微信机器人（通道向导分支判据）：本人有待钉的
// 扫码凭据，或本人通道里钉着登录凭据。全局登录凭据不算——它不再用于发送。
func WxBotLoggedIn(uid int64) bool {
	return len(wxOwnBotKeys(uid)) > 0
}

// wxPruneSessionsLocked 清掉过期的扫码会话（wxCtxMu 必须已持有）。
func wxPruneSessionsLocked(now time.Time) {
	for uid, s := range wxLoginSessions {
		if s == nil || s.QR == "" || (!s.At.IsZero() && now.Sub(s.At) > wxPendingQRTTL) {
			delete(wxLoginSessions, uid)
		}
	}
}

// WxQRLoginActiveFor 用户是否有进行中的扫码会话。过期会话不算进行中：被放弃的扫码
// 不能永久屏蔽入站回填。轮询限流据此决定一次轮询占不占额度（有会话才会外呼微信）。
func WxQRLoginActiveFor(uid int64) bool {
	wxCtxMu.Lock()
	defer wxCtxMu.Unlock()
	wxPruneSessionsLocked(time.Now())
	return wxLoginSessions[uid] != nil
}

// WxDefaultReceiver 用户「本次扫码确认」凭据的扫码者 wxid（本人的待钉凭据）。没扫
// 码/无本次确认返回空——不得回退全局首 bot，否则新建通道未扫码即被填旧 bot 接
// 收者，保存后凭据/接收者错配致测试失败（用户实测根因）。入站捕获仍可覆盖。
func WxDefaultReceiver(uid int64) string {
	wxCtxMu.Lock()
	pin := wxFreshPinLocked(uid)
	wxCtxMu.Unlock()
	if pin != nil {
		return pin.UserID
	}
	return ""
}

// wxContextKeyPrefix 会话上下文持久化键前缀（复用 notify_settings KV，与
// wx_bot_cred 同表，无新表）；命名空间 per-bot per-receiver 隔离（多通道共存）。
const wxContextKeyPrefix = "notify.wx_ctx:"

// wxCursorKeyPrefix 长轮询游标持久化（复用 notify_settings KV）：面板重启后从
// 上次游标继续，避免从头拉取导致入站消息重放/重复处理（QwenPaw #8757 同类教训）。
const wxCursorKeyPrefix = "notify.wx_cursor:"

func wxContextKey(botKey, receiver string) string {
	return wxContextKeyPrefix + botKey + ":" + receiver
}

func cacheWxContextToken(botKey, from, token string) {
	wxCtxMu.Lock()
	m := wxContextTokens[botKey]
	if m == nil {
		m = map[string]string{}
		wxContextTokens[botKey] = m
	}
	m[from] = token
	wxCtxMu.Unlock()
	// 持久化复用 notify_settings KV（值经 SetSettings 静态加密），扛面板重启。
	// 微信侧会话本身仍可能过期，过期须对方再发消息刷新（协议约束）。
	_ = SetSettings(map[string]string{wxContextKey(botKey, from): token + wxContextSep + strconv.FormatInt(time.Now().Unix(), 10)})
}

func wxContextTokenFor(botKey, to string) string {
	wxCtxMu.Lock()
	tok := wxContextTokens[botKey][to]
	wxCtxMu.Unlock()
	if tok != "" {
		return tok
	}
	// 内存未命中（如重启后）→ 读持久化 KV（GetSetting 自动解密）回填内存。
	persisted := GetSetting(wxContextKey(botKey, to))
	token := wxContextDecodeToken(persisted)
	if token == "" {
		return ""
	}
	wxCtxMu.Lock()
	m := wxContextTokens[botKey]
	if m == nil {
		m = map[string]string{}
		wxContextTokens[botKey] = m
	}
	m[to] = token
	wxCtxMu.Unlock()
	return token
}

// wxContextSep 持久化值分隔符：token\x1f<unixsec>（嵌入更新时间供 TTL 清理；
// KV 无 per-row 时间戳，复用 notify_settings 的代价以此弥补）。
const wxContextSep = "\x1f"

func wxContextDecodeToken(stored string) string {
	if stored == "" {
		return ""
	}
	return strings.SplitN(stored, wxContextSep, 2)[0]
}

func wxContextDecodeTime(stored string) int64 {
	parts := strings.SplitN(stored, wxContextSep, 2)
	if len(parts) < 2 {
		return 0 // 遗留无时间戳值视为最旧（清理后对方再发消息即重建）
	}
	ts, _ := strconv.ParseInt(parts[1], 10, 64)
	return ts
}

// PruneWxContextTokens 清理超过 maxAge 未刷新的会话上下文 KV（防 notify_settings
// 无界增长）。context_token 服务端早已过期，清掉仅意味着对方需再发一条消息重建
// （协议本就要求周期性互动）。挂投递保留任务周期执行。
func PruneWxContextTokens(maxAge time.Duration) (int, error) {
	if db.DB == nil {
		return 0, nil
	}
	rows, err := db.DB.Query(`SELECT key FROM notify_settings WHERE key LIKE ?`, wxContextKeyPrefix+"%")
	if err != nil {
		return 0, err
	}
	var keys []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			keys = append(keys, k)
		}
	}
	rows.Close()
	cutoff := time.Now().Add(-maxAge).Unix()
	deleted := 0
	var pruned [][2]string // botKey, receiver（删除 DB 行后同步清内存）
	for _, k := range keys {
		if wxContextDecodeTime(GetSetting(k)) < cutoff {
			if _, err := db.DB.Exec(`DELETE FROM notify_settings WHERE key=?`, k); err == nil {
				deleted++
				rest := strings.TrimPrefix(k, wxContextKeyPrefix)
				if botKey, receiver, ok := strings.Cut(rest, ":"); ok {
					pruned = append(pruned, [2]string{botKey, receiver})
				}
			}
		}
	}
	if len(pruned) > 0 {
		// 内存残留会让 WxSessionReady/发送侧在 DB 已判过期后仍认为就绪
		// （就绪判定反转）——DB 与内存必须同批失效。
		wxCtxMu.Lock()
		for _, p := range pruned {
			if m := wxContextTokens[p[0]]; m != nil {
				delete(m, p[1])
				if len(m) == 0 {
					delete(wxContextTokens, p[0])
				}
			}
		}
		wxCtxMu.Unlock()
	}
	return deleted, nil
}

// WxSessionReady 微信通道接收者是否已有会话上下文（context_token）=可主动发送。
// 供通道卡「会话就绪/待建立」指示与保存/测试前预警（连接在线≠会话就绪）。
func WxSessionReady(targetJSON string) bool {
	var cfg struct {
		Receiver string `json:"receiver"`
	}
	_ = json.Unmarshal([]byte(targetJSON), &cfg)
	if cfg.Receiver == "" {
		return false
	}
	key := wxTargetBotKey(targetJSON)
	if key == "" {
		return false
	}
	// token 存在≠服务端未过期：超过 TTL 视为失效（iLink 约 15h 无入站即拒发，
	// 取保守 12h），提前提示「会话待刷新」并引导重绑/让用户先发消息。
	token := wxContextTokenFor(key, cfg.Receiver)
	if token == "" {
		return false
	}
	stored := GetSetting(wxContextKey(key, cfg.Receiver))
	ts := wxContextDecodeTime(stored)
	if ts <= 0 {
		// 无持久化时间戳（遗留值/仅内存命中）=无法证明新鲜：按未就绪处理，
		// 由 PruneWxContextTokens 清理；否则 TTL 对遗留值永不生效。
		return false
	}
	if time.Since(time.Unix(ts, 0)) > 12*time.Hour {
		return false
	}
	return true
}

func wxUIN() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return base64.StdEncoding.EncodeToString([]byte(strconv.FormatUint(uint64(binary.BigEndian.Uint32(b[:])), 10)))
}

// applyWxAppHeaders 官方公共请求头里的应用标识：所有微信接口请求都带。
func applyWxAppHeaders(req *http.Request) {
	req.Header.Set(wxHeaderAppID, wxAppID)
	if v := encodeWxPluginVersion(wxPluginVersion); v != "" {
		req.Header.Set(wxHeaderClientVer, v)
	}
}

// applyWxHeaders 鉴权 Bot POST 的公共头（Content-Type/AuthorizationType/Bearer/
// X-WECHAT-UIN）+ 应用标识头。
func applyWxHeaders(req *http.Request, token string) {
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("AuthorizationType", "ilink_bot_token")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-WECHAT-UIN", wxUIN())
	applyWxAppHeaders(req)
}

// wxSender 微信通道适配器。
type wxSender struct{}

func (wxSender) Send(ctx context.Context, targetJSON string, msg Message) error {
	if wxTargetCredentials(targetJSON).Token == "" {
		return errWxBotUnbound
	}
	// 任务即服务（用户裁定，同 QQ）：出站闸门=引擎真实运行态（IsRunning），
	// 停止常驻任务=无法处理发送。iLink 仅文本，无 markdown 形态。
	connected, lastErr, _ := WxLinkStatusFor(wxTargetBotKey(targetJSON))
	if !botServiceRunning("wx-bot-connection", connected) {
		if lastErr != "" {
			return fmt.Errorf("微信机器人服务未运行: %s", lastErr)
		}
		return errors.New("微信机器人服务未运行（连接任务已停止或登录态未配置）")
	}
	// 模板键经样式解析（含存量日报模板归一）。
	style := ParseChannelStyle(targetJSON)
	contentTemplate := style.ContentTemplate
	if msg.EventType == EvtDailyReport {
		contentTemplate = style.DailyContentTemplate
	}
	return SendWxText(ctx, targetJSON, renderBotMessage(contentTemplate, msg, time.Now(), "wx_clawbot"))
}

// Test 所属 bot 连接离线时返回明确错误；在线则发测试文本。
func (wxSender) Test(ctx context.Context, targetJSON string) error {
	if wxTargetCredentials(targetJSON).Token == "" {
		return errWxBotUnbound
	}
	connected, lastErr, _ := WxLinkStatusFor(wxTargetBotKey(targetJSON))
	if !botServiceRunning("wx-bot-connection", connected) {
		if lastErr != "" {
			return fmt.Errorf("微信机器人连接离线: %s", lastErr)
		}
		return errors.New("微信机器人连接离线（连接任务未运行或登录态未配置）")
	}
	return SendWxText(ctx, targetJSON, formatBotText(testNotificationMessageFor("微信机器人")))
}

// SendWxText 发微信文本（投递通道适配器调用）。
// target JSON 形如 {"receiver":"wxid/群 id","token":"...","baseurl":"...",
// "account_id":"...","user_id":"..."}（凭据为扫码登录后保存通道时钉住的 bot 登录态，
// 不回退全局——没带凭据在任何请求发出之前失败）；错误全部返回（投递留痕）。
func SendWxText(ctx context.Context, targetJSON, text string) error {
	var cfg struct {
		Receiver string `json:"receiver"`
	}
	if err := json.Unmarshal([]byte(targetJSON), &cfg); err != nil {
		return fmt.Errorf("微信通道目标解析失败: %w", err)
	}
	if cfg.Receiver == "" {
		return errors.New("微信通道目标缺少 receiver（请先在微信内向机器人发送绑定指令完成绑定）")
	}
	cred := wxTargetCredentials(targetJSON)
	if cred.Token == "" {
		return errWxBotUnbound
	}
	return sendWxMessage(ctx, cred, cfg.Receiver, text, "")
}

// errWxChunksPartiallySent 部分送达哨兵：多片消息已有前 k-1 片送达后剩余片
// 仍失败。sendOneChannel 据此跳过整信重试——整信重发会把已送达的前 k-1 片
// 重复发给接收方。
var errWxChunksPartiallySent = errors.New("wx chunks partially sent")

// sendWxMessage REST 发送（contextToken 空=查缓存；缺失即 fail-loud——
// iLink 协议要求回传对方入站消息的会话令牌，绝不臆造）。文本超 2000 字符
// 分片发送，重试分三层：
//
//	① 片内重试 1 次：复用该片同一 client_id（幂等键——首个请求若已被服务端
//	   接收，重试不会造成重复送达）；
//	② 部分送达不整信重发：已有 ≥1 片送达后剩余片仍失败 → 返回包装
//	   errWxChunksPartiallySent 的错误（文本含「第 k/n 片发送失败（前 k-1 片
//	   已送达）」），sendOneChannel 据此跳过整信重试；
//	③ 整信重试保留：第 1 片（含其片内重试）就失败 → 普通错误（未送达任何
//	   片），sendOneChannel 的「失败重试 1 次」照常生效。
//
// 会话过期（-14）不做片内重试（重试仍返回过期），照旧 fail-loud 上抛。
func sendWxMessage(ctx context.Context, cred wxBotCred, toUserID, text, contextToken string) error {
	if contextToken == "" {
		contextToken = wxContextTokenFor(wxCredKey(cred), toUserID)
	}
	if contextToken == "" {
		return fmt.Errorf("微信接收方 %s 缺少会话上下文（请先在微信内向机器人发送任意消息以建立会话）", toUserID)
	}
	base := cred.BaseURL
	if base == "" {
		base = wxAPIBaseDefault
	}
	chunks := splitWxText(text, wxTextChunkLimit)
	sentChunks := 0
	// 片内重试一次（无退避、不查 ctx）：持续超时形态下单通道最坏阻塞 =
	// 每片 wxSendTimeout × 2 次，再乘整信 2 次（sendOneChannel 对非部分送达失败
	// 的整信重试）；双片即 40s。取舍：投递循环串行处理行，宁可拖慢批处理，
	// 也不留下需人工重发的半截消息。
	for i, chunk := range chunks {
		clientID := wxClientID() // 幂等键：该片的重试复用同一 client_id
		var lastErr error
		delivered := false
		for range 2 {
			lastErr = postWxChunk(ctx, cred, base, toUserID, contextToken, chunk, clientID)
			if lastErr == nil {
				delivered = true
				break
			}
			if errors.Is(lastErr, errWxSessionExpired) {
				break // 会话过期重试无意义（重试仍返回过期），立即收口
			}
		}
		if !delivered {
			if sentChunks > 0 {
				// 双 %w：调用方对任一哨兵（部分送达/会话过期）的 errors.Is 都成立。
				return fmt.Errorf("%w：第 %d/%d 片发送失败（前 %d 片已送达）: %w",
					errWxChunksPartiallySent, i+1, len(chunks), sentChunks, lastErr)
			}
			return lastErr
		}
		sentChunks++
	}
	return nil
}

// postWxChunk 单片单次 REST 发送。错误原样返回（含 errWxSessionExpired 包装），
// 重试与哨兵包装由 sendWxMessage 决定。
func postWxChunk(ctx context.Context, cred wxBotCred, base, toUserID, contextToken, chunk, clientID string) error {
	payload, err := json.Marshal(map[string]any{
		"msg": map[string]any{
			"from_user_id":  "",
			"to_user_id":    toUserID,
			"client_id":     clientID,
			"message_type":  2, // BOT
			"message_state": 2, // FINISH（稳定投递形态）
			"context_token": contextToken,
			"item_list": []map[string]any{{
				"type":      1, // TEXT
				"text_item": map[string]any{"text": chunk},
			}},
		},
		"base_info": wxBaseInfo(),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/ilink/bot/sendmessage", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	applyWxHeaders(req, cred.Token)
	resp, err := (&http.Client{Timeout: wxSendTimeout}).Do(req)
	if err != nil {
		return fmt.Errorf("微信发送请求失败: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("微信发送 status=%d body=%s", resp.StatusCode, string(raw))
	}
	// 解析业务错误码：HTTP 200 仍可能 ret/errcode 非 0（如 context_token
	// 过期/会话失效）。只查 HTTP 状态会误报成功（用户实测"提示成功但未收到"
	// 根因），与 getupdates 同口径 fail-loud。
	var sr struct {
		Ret     int    `json:"ret"`
		Errcode int    `json:"errcode"`
		Errmsg  string `json:"errmsg"`
	}
	if json.Unmarshal(raw, &sr) != nil {
		return fmt.Errorf("微信发送响应解析失败: %.256s", string(raw))
	}
	if sr.Ret != 0 || sr.Errcode != 0 {
		code := sr.Ret
		if code == 0 {
			code = sr.Errcode
		}
		if code == -14 {
			return fmt.Errorf("%w（发送 ret=%d errmsg=%s，请对方再发一条消息刷新会话）", errWxSessionExpired, sr.Ret, sr.Errmsg)
		}
		return fmt.Errorf("微信发送业务错误 ret=%d errcode=%d errmsg=%s", sr.Ret, sr.Errcode, sr.Errmsg)
	}
	return nil
}

// wxClientID 出站消息幂等 ID（时间戳+随机 4 字节 hex，协议未约束格式）。
func wxClientID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("lb-notify-%d-%s", time.Now().UnixMilli(), hexEncode(b[:]))
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}

// splitWxText 按上限分片：优先段落/换行/空格边界，均无则硬切。
// 分片不改动原文（不 trim）——通知文本逐字符保全，丢字符=静默截断。
func splitWxText(text string, limit int) []string {
	runes := []rune(text)
	if len(runes) <= limit {
		return []string{text}
	}
	var chunks []string
	for len(runes) > 0 {
		end := limit
		if end > len(runes) {
			end = len(runes)
		}
		if end < len(runes) {
			// 在窗口内回退寻找软边界。
			window := string(runes[:end])
			cut := strings.LastIndex(window, "\n\n")
			if cut < 0 {
				cut = strings.LastIndex(window, "\n")
			}
			if cut < 0 {
				cut = strings.LastIndex(window, " ")
			}
			if cut > 0 {
				end = len([]rune(window[:cut]))
			}
		}
		chunks = append(chunks, string(runes[:end]))
		runes = runes[end:]
	}
	return chunks
}

// errWxSessionExpired 登录态过期（-14）哨兵错误：worker 据此终止该 bot 长轮询
// （fail-loud 留痕），其它 bot 不受影响；重新扫码凭据变更后由 supervisor 重建。
var errWxSessionExpired = errors.New("微信登录态已过期")

// wxBotWorker 单 bot 入站会话句柄（supervisor 独占 cancel/done；fatal=登录
// 过期终止标记，仅 worker 退出前写、done 收口后读）。
type wxBotWorker struct {
	cred   wxBotCred
	cancel context.CancelFunc
	done   chan struct{}
	fatal  bool
}

// RunWxBotConnection 连接 supervisor（对称 RunQQBotConnection）：枚举 distinct
// bots（全局+通道钉住），每 bot 一个独立长轮询会话 goroutine（WaitGroup 同步
// 收口，ctx 取消全停），per-bot 游标/在线态/日志（bot=account）与退避重连。
// 登录态过期（-14）仅终止该 bot（fail-loud 留痕），其它 bot 不受影响；
// 凭据/钉住变更（wxWakeCh）立即对账，新 bot 上线不等周期。
func RunWxBotConnection(ctx context.Context) error { //scope-exempt: daemon-run-body-loop
	ctx = withTaskID(ctx, "wx-bot-connection")
	// 清洁停止置离线（同 QQ 根因）：防 per-bot 态残留假在线污染 Send/Test 门。
	defer wxLinks.stopAll("连接任务已停止")
	bots := wxEnumerateBots()
	// 0 bot 不退出：常驻等待扫码/保存新增凭据（wake/周期对账上线）。早退会使
	// 首绑 bot 无 supervisor 对账→getupdates 不运行（客户端网络错误根因）。
	var wg sync.WaitGroup
	defer wg.Wait() // Run 同步等待全部 bot 会话 goroutine 收口（引擎形态②子协程）
	workers := map[string]*wxBotWorker{}
	reconcile := func() {
		pruneStaleGlobalWx() // 先治理脏全局 cred，再枚举（过期无引用 bot 不再上线）
		bots := wxEnumerateBots()
		desired := map[string]wxBotCred{}
		for _, b := range bots {
			desired[wxCredKey(b)] = b
		}
		// 回收：不再枚举到的 bot / 凭据变更（取消+等待收口+注销登记）。
		for key, w := range workers {
			b, ok := desired[key]
			if ok && b == w.cred {
				select {
				case <-w.done:
					if w.fatal {
						continue // 登录过期：不自动重建，等重新扫码凭据变更
					}
				default:
					continue // 运行中
				}
			}
			w.cancel()
			<-w.done
			wxLinks.unregister(key)
			delete(workers, key)
			if ok {
				taskLogf(ctx, "connect", "微信机器人凭据更新（bot=%s），重建入站会话", key)
			} else {
				taskLogf(ctx, "connect", "微信机器人移除（bot=%s），关闭入站会话", key)
			}
		}
		// 入站捕获槽跟着机器人走：不再枚举到的机器人不留捕获（防长期累积）。
		wxCtxMu.Lock()
		for key := range wxInboundByBot {
			if _, ok := desired[key]; !ok {
				delete(wxInboundByBot, key)
			}
		}
		wxCtxMu.Unlock()
		// 新增 bot：独立长轮询会话 goroutine（游标/在线态 per-bot 隔离）。
		for _, b := range bots {
			key := wxCredKey(b)
			if _, ok := workers[key]; ok {
				continue
			}
			wctx, cancel := context.WithCancel(ctx)
			w := &wxBotWorker{cred: b, cancel: cancel, done: make(chan struct{})}
			workers[key] = w
			link := wxLinks.register(key)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer close(w.done)
				w.fatal = wxBotWorkerRun(wctx, b, link)
			}()
			taskLogf(ctx, "connect", "微信机器人入站会话启动（bot=%s，开始长轮询）", key)
		}
		if len(bots) > 0 {
			wxLinks.setFirst(wxCredKey(bots[0]))
		}
	}
	reconcile()
	ids := make([]string, 0, len(bots))
	for _, b := range bots {
		ids = append(ids, wxCredKey(b))
	}
	taskLogf(ctx, "connect", "微信机器人连接任务启动（%d 个 bot：%s）", len(bots), strings.Join(ids, ", "))
	for {
		select {
		case <-ctx.Done():
			for _, w := range workers {
				w.cancel()
			}
			return nil
		case <-wxWakeCh:
			reconcile()
		case <-time.After(botReconcileInterval):
			reconcile()
		}
	}
}

// wxBotWorkerRun 单 bot 长轮询会话循环：getupdates（挂起 ~35s）→断线退避重连。
// 登录态过期（-14）返回 fatal=true 终止该 bot（其它 bot 不受影响），supervisor
// 待重新扫码凭据变更重建；其它错误 per-bot 隔离退避重连。
func wxBotWorkerRun(ctx context.Context, cred wxBotCred, link *botLinkState) (fatal bool) {
	// 退出不置离线：计划内回收由 supervisor unregister 收口（无虚假掉线告警），
	// 清洁停止由 stopAll 统一置离线；fatal 分支自行置离线并保留「登录态过期」原因。
	key := wxCredKey(cred)
	attempt := 0
	for {
		if ctx.Err() != nil {
			return false
		}
		started := time.Now()
		err := wxBotSession(ctx, cred, link, attempt == 0)
		if ctx.Err() != nil {
			return false
		}
		if errors.Is(err, errWxSessionExpired) {
			link.set(false, fmt.Sprintf("bot=%s 登录态过期，需重新扫码", key))
			link.markSessionExpired()
			taskLogWarn(ctx, "connect", "微信机器人登录态过期（bot=%s），停止该 bot 长轮询（其它 bot 不受影响），需重新扫码: %v", key, err)
			return true
		}
		link.set(false, fmt.Sprintf("bot=%s 连接断开: %v", key, err))
		if time.Since(started) > 5*time.Minute {
			attempt = 0
		}
		attempt++
		taskLogWarn(ctx, "connect", "微信机器人连接断开（bot=%s 第 %d 次，%v 后重连）: %v", key, attempt, botBackoff(attempt), err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(botBackoff(attempt)):
		}
	}
}

// wxInMsg 入站消息（文本项拼接取绑定指令；context_token 回传缓存）。
type wxInMsg struct {
	FromUserID   string `json:"from_user_id"`
	ContextToken string `json:"context_token"`
	ItemList     []struct {
		Type     int `json:"type"`
		TextItem struct {
			Text string `json:"text"`
		} `json:"text_item"`
	} `json:"item_list"`
}

// wxBotSession 长轮询会话：getupdates 循环（游标 per-bot 进程内存态）→逐条分发。
// ret/errcode 非 0 视为失败；-14=登录态过期（errWxSessionExpired fail-loud 上抛）。
// cred/link=会话所属 bot 的凭据与连接态（per-bot 隔离）。
func wxBotSession(ctx context.Context, cred wxBotCred, link *botLinkState, markOnlineAtStart bool) error {
	key := wxCredKey(cred)
	base := cred.BaseURL
	if base == "" {
		base = wxAPIBaseDefault
	}
	// 首次会话启动即置在线（通道刚保存/扫码确认，UI 不等 ~35s 长轮询）；
	// 重连轮不预先置 true，避免每轮重试制造 true→false 假沿。首批 getupdates
	// 成功后仅纠正状态，不重复发 recovered。
	if markOnlineAtStart {
		link.set(true, "")
	}
	first := true
	for { //scope-exempt: daemon-run-body-loop（getupdates 长轮询挂起 ~35s，无 ticker）
		if ctx.Err() != nil {
			return nil
		}
		wxCtxMu.Lock()
		buf := wxUpdatesBufs[key]
		if buf == "" {
			buf = GetSetting(wxCursorKeyPrefix + key)
		}
		wxCtxMu.Unlock()
		payload, err := json.Marshal(map[string]any{
			"get_updates_buf": buf,
			"base_info":       wxBaseInfo(),
		})
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/ilink/bot/getupdates", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		applyWxHeaders(req, cred.Token)
		resp, err := (&http.Client{Timeout: wxLongPollTimeout}).Do(req)
		if err != nil {
			return fmt.Errorf("getupdates: %w", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("getupdates status=%d body=%s", resp.StatusCode, string(raw))
		}
		var ur struct {
			Ret           int       `json:"ret"`
			Errcode       int       `json:"errcode"`
			Errmsg        string    `json:"errmsg"`
			Msgs          []wxInMsg `json:"msgs"`
			GetUpdatesBuf string    `json:"get_updates_buf"`
		}
		if json.Unmarshal(raw, &ur) != nil {
			return fmt.Errorf("getupdates 响应解析失败: %.256s", string(raw))
		}
		if ur.Ret != 0 || ur.Errcode != 0 {
			code := ur.Ret
			if code == 0 {
				code = ur.Errcode
			}
			if code == -14 {
				return fmt.Errorf("%w（ret=%d errmsg=%s）", errWxSessionExpired, ur.Ret, ur.Errmsg)
			}
			return fmt.Errorf("getupdates 业务错误 ret=%d errcode=%d errmsg=%s", ur.Ret, ur.Errcode, ur.Errmsg)
		}
		if ur.GetUpdatesBuf != "" {
			wxCtxMu.Lock()
			wxUpdatesBufs[key] = ur.GetUpdatesBuf
			wxCtxMu.Unlock()
			_ = SetSettings(map[string]string{wxCursorKeyPrefix + key: ur.GetUpdatesBuf})
		}
		if first {
			first = false
			link.set(true, "")
			taskLogf(ctx, "connect", "微信机器人长轮询建立（bot=%s 首批 getupdates 成功，在线）", key)
		}
		for _, m := range ur.Msgs {
			handleWxInbound(ctx, cred, m)
		}
	}
}

// handleWxInbound 单条入站：缓存 context_token →「绑定测试」会话确认
// （回执走被动形态=回传本条 context_token）。
func handleWxInbound(ctx context.Context, cred wxBotCred, m wxInMsg) {
	if m.FromUserID == "" || strings.HasSuffix(m.FromUserID, "@im.bot") {
		return
	}
	if m.ContextToken != "" {
		cacheWxContextToken(wxCredKey(cred), m.FromUserID, m.ContextToken)
	}
	// 任意私聊均登记捕获槽（通道向导「发送任意消息自动回填 receiver」；
	// 领取即清——「绑定 XXX」指令形态并存不受影响）。
	noteWxInboundCapture(wxCredKey(cred), m.FromUserID)
	var text strings.Builder
	for _, it := range m.ItemList {
		if it.Type == 1 {
			text.WriteString(it.TextItem.Text)
		}
	}
	// 统一新流程：「绑定测试」匹配活跃会话→confirmed+品牌确认回复（不自动建
	// 通道，建通道交弹框保存）。旧「绑定 <验证码>」自动建通道已移除。
	if IsBindTestMessage(text.String()) {
		if ConfirmBindSessionByInbound("wx_clawbot", m.FromUserID, cred.AccountID, m.FromUserID, m.ContextToken) {
			if err := sendWxMessage(ctx, cred, m.FromUserID, BindConfirmReply("微信机器人"), m.ContextToken); err != nil {
				taskLogWarn(ctx, "bind", "微信绑定确认回复发送失败（bot=%s）: %v", wxCredKey(cred), err)
			}
		}
	}
}

// wxQRCodeResp 取二维码响应：qrcode 用于状态轮询，qrcode_img_content 用于展示。
type wxQRCodeResp struct {
	Qrcode       string `json:"qrcode"`
	QRImgContent string `json:"qrcode_img_content"`
}

// wxQRStatusResp 状态轮询响应。redirect_host 仅 scaned_but_redirect 时出现。
type wxQRStatusResp struct {
	Status       string `json:"status"`
	BotToken     string `json:"bot_token"`
	BotID        string `json:"ilink_bot_id"`
	UserID       string `json:"ilink_user_id"`
	BaseURL      string `json:"baseurl"`
	RedirectHost string `json:"redirect_host"`
}

// wxDoJSON 发请求，把 2xx 响应解成 JSON（响应体最多读 4 KiB）。what=接口名，进错误文案。
func wxDoJSON(req *http.Request, timeout time.Duration, what string, out any) error {
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return fmt.Errorf("%s失败: %w", what, err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s status=%d body=%s", what, resp.StatusCode, string(raw))
	}
	if json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("%s响应解析失败: %.256s", what, string(raw))
	}
	return nil
}

// wxFetchQRCode 官方形态取二维码：POST，请求体只有 local_token_list，带应用标识头与
// AuthorizationType / X-WECHAT-UIN，不带 Authorization 与 base_info。
//
// local_token_list 恒为空数组，不上报本地已有的 bot token：面板是多用户共用的客户端，
// 上报后服务端会对已绑定的账号回 binded_redirect 且不签发新凭据，面板无从判断该把
// 哪一份本地凭据交给当前用户（等于可能把别人的机器人交给扫码的人）；不上报则每次
// 扫码都签发新凭据，归属以扫码者为准。POST 不可用时回退早期实现的 GET。
func wxFetchQRCode(ctx context.Context) (wxQRCodeResp, error) {
	endpoint := fmt.Sprintf("%s?bot_type=%d", WxQRCodeURL, wxQRBotType)
	body, err := json.Marshal(map[string]any{"local_token_list": []string{}})
	if err != nil {
		return wxQRCodeResp{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return wxQRCodeResp{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("AuthorizationType", "ilink_bot_token")
	req.Header.Set("X-WECHAT-UIN", wxUIN())
	applyWxAppHeaders(req)
	var qr wxQRCodeResp
	postErr := wxDoJSON(req, wxSendTimeout, "获取登录二维码", &qr)
	if postErr == nil && qr.Qrcode != "" {
		return qr, nil
	}
	if postErr != nil {
		taskLogWarn(ctx, "bind", "取登录二维码（POST）失败，回退 GET: %v", postErr)
	} else {
		taskLogWarn(ctx, "bind", "取登录二维码（POST）响应缺 qrcode，回退 GET")
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return wxQRCodeResp{}, err
	}
	qr = wxQRCodeResp{}
	if err := wxDoJSON(req, wxSendTimeout, "获取登录二维码", &qr); err != nil {
		return wxQRCodeResp{}, err
	}
	if qr.Qrcode == "" {
		return wxQRCodeResp{}, fmt.Errorf("登录二维码响应缺 qrcode")
	}
	return qr, nil
}

// wxRedirectBaseValid 校验 scaned_but_redirect 的 redirect_host：只接受「主机名[:端口]」
// ——不接受 scheme、路径、用户信息、查询串、IP 字面量、单段主机名。跳转地址来自
// 服务端响应，放宽会把后续轮询（带二维码令牌与配对码）发到任意地址。
func wxRedirectBaseValid(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	name := host
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		name = host[:i]
		if port := host[i+1:]; port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
			return false
		}
	}
	if !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// wxClearQRSessionLocked 结束用户的扫码会话（wxCtxMu 必须已持有）；qr 非空时只在
// 该用户当前会话仍是它时才清（迟到的响应不误清新会话）。
func wxClearQRSessionLocked(uid int64, qr string) {
	if s := wxLoginSessions[uid]; s != nil && (qr == "" || s.QR == qr) {
		delete(wxLoginSessions, uid)
	}
}

// WxQRLoginStart 用户发起扫码登录：返回可直接渲染为二维码的 URL（qrcode_img_content）。
// REST 端点由通知中心包装暴露（本函数只管协议与凭证）。会话按用户记：同一用户重新
// 发起会替换自己的旧会话、清掉自己的旧待钉凭据（防新通道未扫码即回填上一个会话
// 的接收者），别人的会话与凭据不受影响。admin=发起者是管理员（全局登录凭据未配置
// 时首登落全局）。
func WxQRLoginStart(ctx context.Context, uid int64, admin bool) (qrURL string, err error) {
	qr, err := wxFetchQRCode(ctx)
	if err != nil {
		return "", err
	}
	wxCtxMu.Lock()
	wxPruneSessionsLocked(time.Now())
	wxLoginSessions[uid] = &wxLoginSession{QR: qr.Qrcode, At: time.Now(), Admin: admin}
	delete(wxPinsByUser, uid)
	wxCtxMu.Unlock()
	return qr.QRImgContent, nil
}

// wxValidVerifyCode 手机端数字配对码的形态：1–8 位数字。其它一律按未提交处理。
func wxValidVerifyCode(code string) bool {
	return code != "" && len(code) <= 8 && strings.Trim(code, "0123456789") == ""
}

// WxQRLoginPoll 轮询本人发起的扫码会话（长轮询，服务端挂起约 35s；只带应用标识头）。
// verifyCode=前端刚收到的手机端数字配对码：随这一次轮询提交，之后的轮询继续带着，
// 直到被接受（scaned）或服务端再次要求配对码（上一次的数字不匹配，清掉等新数字）。
// 没有本人的进行中会话返回 idle（确认后会话已清，前端在途轮询会打到此分支）——
// 不报错，避免轮询期报错刷屏。confirmed 时凭据记为本人待钉（扫码确认即唤醒连接
// 任务，新 bot 入站自动上线）并返回 confirmed=true；管理员在全局登录凭据未配置时
// 首登落全局，已配置则不覆盖（覆盖=首 bot 长轮询掉线根因）。
//
// 终止态（会话结束，后续轮询回 idle）：expired / cancelled /
// verify_code_blocked（数字错误次数过多，换二维码重来）/ binded_redirect（该微信
// 已绑定，服务端不再签发新凭据）。
func WxQRLoginPoll(ctx context.Context, uid int64, verifyCode string) (status string, confirmed bool, err error) {
	wxCtxMu.Lock()
	wxPruneSessionsLocked(time.Now())
	s := wxLoginSessions[uid]
	if s == nil {
		wxCtxMu.Unlock()
		return "idle", false, nil
	}
	qr, base, admin := s.QR, s.Base, s.Admin
	if wxValidVerifyCode(verifyCode) {
		s.VerifyCode = verifyCode
	}
	code := s.VerifyCode
	wxCtxMu.Unlock()
	if base == "" {
		base = WxQRStatusURL
	}
	query := url.Values{"qrcode": {qr}}
	if code != "" {
		query.Set("verify_code", code)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+query.Encode(), nil)
	if err != nil {
		return "", false, err
	}
	applyWxAppHeaders(req)
	resp, err := (&http.Client{Timeout: wxLongPollTimeout}).Do(req)
	if err != nil {
		// get_qrcode_status 为长轮询（服务端挂起 ~35s）。客户端本地超时按协议
		// 等价 wait 继续轮询，而非错误——旧 10s 短超时必超时→502 刷屏、扫码
		// 确认无法检出（用户实测客户端网络错误/弹框久卡根因）。
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return "wait", false, nil
		}
		return "", false, fmt.Errorf("扫码状态轮询失败: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", false, fmt.Errorf("扫码状态轮询 status=%d body=%s", resp.StatusCode, string(raw))
	}
	var pr wxQRStatusResp
	if json.Unmarshal(raw, &pr) != nil || pr.Status == "" {
		return "", false, fmt.Errorf("扫码状态响应解析失败: %.256s", string(raw))
	}
	// 轮询期间用户重新发起了扫码（或这次会话已被别的轮询收尾）：这份迟到的响应不属于
	// 当前会话——不报状态、不记待钉凭据，按 idle 收尾，免得被放弃的那个机器人成为
	// 待钉凭据、或把旧会话的状态回给已经换码的客户端。
	wxCtxMu.Lock()
	s = wxLoginSessions[uid]
	wxCtxMu.Unlock()
	if s == nil || s.QR != qr {
		return "idle", false, nil
	}
	if pr.Status == "confirmed" {
		// 扫码确认：凭据落库不占着 wxCtxMu（不持锁等数据库），与其它会话态的更新
		// 在同一个临界区内完成。
		if pr.BotToken == "" {
			return pr.Status, false, fmt.Errorf("扫码确认响应缺 bot_token: %.256s", string(raw))
		}
		applied, err := wxSaveLoginCred(uid, admin, pr, qr)
		if err != nil {
			return pr.Status, false, err
		}
		if !applied {
			return "idle", false, nil
		}
		wakeWxBotConnection()
		taskLogf(ctx, "bind", "微信机器人扫码登录成功（bot=%s）", pr.BotID)
		return pr.Status, true, nil
	}
	wxCtxMu.Lock()
	defer wxCtxMu.Unlock()
	if s = wxLoginSessions[uid]; s == nil || s.QR != qr {
		return "idle", false, nil
	}
	switch {
	case pr.Status == "expired" || pr.Status == "cancelled" || pr.Status == "verify_code_blocked" || pr.Status == "binded_redirect":
		// 二维码过期 / 被放弃 / 数字错误次数过多 / 已绑定不再签发：结束会话，
		// 下一轮轮询返回 idle，bind-state 恢复入站接收者捕获。
		wxClearQRSessionLocked(uid, qr)
		return pr.Status, false, nil
	case strings.Contains(pr.Status, "need_verifycode"):
		// 手机要求输入数字配对码：清掉待提交的码（上一次的数字不匹配），等前端
		// 收齐新数字随下一次轮询提交。
		s.VerifyCode = ""
		return pr.Status, false, nil
	case pr.Status == "scaned":
		s.VerifyCode = "" // 数字已被接受，之后的轮询不再带
		return pr.Status, false, nil
	case pr.Status == "scaned_but_redirect":
		// 服务端要求换节点：之后的轮询改到 redirect_host。
		if !wxRedirectBaseValid(pr.RedirectHost) {
			return "", false, fmt.Errorf("扫码跳转地址无效: %.128q", pr.RedirectHost)
		}
		s.Base = wxRedirectBaseForHost(pr.RedirectHost) + wxQRStatusPath
		return pr.Status, false, nil
	}
	return pr.Status, false, nil
}

// wxSaveLoginCred 扫码确认后的凭据：发起者是管理员且全局登录凭据未配置（首登）时
// 落全局（首 bot 兼容口径，此后全局不再用于发送）；其余情况不碰全局（覆盖=首 bot
// 长轮询掉线根因），也不动任何机器人的游标/会话令牌。两种情况都把这份凭据记为
// 发起人的待钉凭据：通道保存时钉住，扫码者 wxid 供自动回填——前提是这次会话没有
// 被重新发起的扫码替换：落库期间被替换则 applied=false、什么都不记，刚写进去的全局
// 凭据撤回（被放弃的那次登录不算首登）。落库失败时会话保持进行中（下一次轮询仍能
// 拿到 confirmed）。
func wxSaveLoginCred(uid int64, admin bool, pr wxQRStatusResp, qr string) (applied bool, err error) {
	cred := wxBotCred{Token: pr.BotToken, BaseURL: pr.BaseURL, AccountID: pr.BotID, UserID: pr.UserID}
	wroteGlobal := false
	if admin {
		if _, ok := loadWxBotCred(); !ok {
			if err := saveWxBotCred(cred); err != nil {
				return false, err
			}
			wroteGlobal = true
		}
	}
	wxCtxMu.Lock()
	if !wxQRSessionCurrentLocked(uid, qr) {
		wxCtxMu.Unlock()
		if wroteGlobal {
			wxUndoAbandonedGlobalLogin(cred)
		}
		return false, nil
	}
	wxPinsByUser[uid] = &wxUserPin{Cred: cred, At: time.Now()}
	wxClearQRSessionLocked(uid, qr)
	wxCtxMu.Unlock()
	return true, nil
}

// wxQRSessionCurrentLocked 用户的扫码会话是否仍是 qr 这一个（未被重新发起的扫码
// 替换、未被别的轮询收尾；wxCtxMu 必须已持有）。
func wxQRSessionCurrentLocked(uid int64, qr string) bool {
	s := wxLoginSessions[uid]
	return s != nil && s.QR == qr
}

// wxUndoAbandonedGlobalLogin 撤回被放弃的那次登录写进去的全局凭据：仍是这份才撤
// （期间被别的首登写过则不动）。撤回失败留痕——留下的是一只没人认领的 bot，过期
// 且无通道引用后由 pruneStaleGlobalWx 回收。
func wxUndoAbandonedGlobalLogin(cred wxBotCred) {
	if cur, ok := loadWxBotCred(); !ok || cur.Token != cred.Token {
		return
	}
	if err := SetSettings(map[string]string{KeyWxBotCred: ""}); err != nil {
		log.Printf("WARN: 被替换的扫码会话写了全局登录凭据，撤回失败: %v", err)
	}
}

func init() { RegisterSender("wx_clawbot", wxSender{}) }
