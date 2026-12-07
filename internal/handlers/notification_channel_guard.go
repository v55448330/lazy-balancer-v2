package handlers

// 通道对非管理员放开后的写侧与读侧防护（2026-12-07）。出站侧（属主不是管理员的
// webhook 通道只能指向公网地址）在这里做保存时校验；发送时的权威判定在
// notify/outbound_guard.go。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// 通知中心外发类动作的按用户限流（数值为 2026-12-07 安全复审后的定值；测试 / 重发 /
// 取码为用户裁定值）：通道 / 规则 / 日报测试合计 10 次/分钟，重发 20 次/分钟，QQ 取
// 绑定码 10 次/分钟，发起绑定会话 10 次/分钟，QQ 绑定轮询与微信扫码轮询（每次都外呼）
// 60 次/分钟，微信扫码产码 10 次/分钟。通道与绑定对非管理员放开后任何登录用户都能
// 触发外发或在内存里留下条目，次数必须有界；轮询上限高于前端轮询间隔（2.5–3 秒）的
// 20 倍余量，不影响正常扫码。
const (
	notifyTestRateLimit        = 10
	notifyResendRateLimit      = 20
	notifyActionWindow         = time.Minute
	notifyBindRateLimit        = 10
	notifyBindSessionRateLimit = 10
	notifyQQPollRateLimit      = 60
	notifyWxQRStartRateLimit   = 10
	notifyWxPollRateLimit      = 60
)

// maxChannelsPerUser 每用户通道数上限 10（对所有人生效；数值为 2026-12-07 用户裁定）：
// 每条通道都是一个外发落点，数量必须有界。
const maxChannelsPerUser = 10

// botChannelReceiverKeys 机器人通道的接收者键，也是非管理员提交 target 时唯一允许的键
// （白名单，用户裁定「只允许接收者键」）。不用黑名单的原因：发送侧按结构体标签解码
// 凭据，而 JSON 的结构体解码对键不区分大小写——拦 "token" 会被 "Token" 绕过。
var botChannelReceiverKeys = map[string]string{
	channelTypeQQ: "openid",
	channelTypeWx: "receiver",
}

// botChannelCredentialKeys 机器人通道 target 里的凭据键（小写规范形）：值来自属主自己
// 扫码得到的机器人（管理员也可经接口显式提交）。
var botChannelCredentialKeys = map[string][]string{
	channelTypeQQ: {"appid", "secret"},
	channelTypeWx: {"token", "baseurl", "account_id", "user_id"},
}

// isBotCredentialKey 报告 k 是否是该机器人通道的凭据键：忽略大小写与下划线。发送侧
// 按结构体标签解码、对键不区分大小写（"Token" 与 "token" 等价），只按原文比对会让
// "Token" 形态的存量凭据从读侧防护的缝里漏出去；下划线变体（"AccountID"）发送侧
// 并不认，读侧同样不留给属主。
func isBotCredentialKey(typ, k string) bool {
	k = normalizeCredentialKey(k)
	for _, credential := range botChannelCredentialKeys[typ] {
		if k == normalizeCredentialKey(credential) {
			return true
		}
	}
	return false
}

// normalizeCredentialKey 凭据键的比对形：小写并去掉下划线。
func normalizeCredentialKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(k), "_", "")
}

// rejectNonReceiverKeys 非管理员提交的机器人通道 target 只允许接收者键。返回的 error
// 只含多出来的键名（排序后）——回执会原样带给客户端，不得回显值。
func rejectNonReceiverKeys(typ, target string) error {
	receiver, isBot := botChannelReceiverKeys[typ]
	if !isBot {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil {
		return nil // 合法性由 validateChannelTarget 负责
	}
	var extra []string
	for k := range m {
		if k != receiver {
			extra = append(extra, k)
		}
	}
	if len(extra) == 0 {
		return nil
	}
	sort.Strings(extra)
	return errors.New(strings.Join(extra, "、"))
}

// channelOwnerRestricted 报告通道属主是否受「非管理员」约束（webhook 只能指向公网、
// 通道不钉全局机器人凭据）。账号行缺失不算受限（行缺失=停用，投递本就不发生）。
func channelOwnerRestricted(owner int64) (bool, error) {
	var role string
	err := db.DB.QueryRow(`SELECT COALESCE(role,'') FROM users WHERE id=?`, owner).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return role != "admin", nil
}

// notifyTestAllowed 一次测试发送（通道 / 规则 / 日报共用一个桶）是否在限流窗口内。
func notifyTestAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.test", uid, notifyTestRateLimit, notifyActionWindow)
}

// notifyResendAllowed 一次重发是否在限流窗口内。
func notifyResendAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.resend", uid, notifyResendRateLimit, notifyActionWindow)
}

// notifyBindAllowed 一次 QQ 取绑定码是否在限流窗口内。
func notifyBindAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.qq_bind", uid, notifyBindRateLimit, notifyActionWindow)
}

// notifyBindSessionAllowed 一次发起绑定会话是否在限流窗口内。
func notifyBindSessionAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.bind_session", uid, notifyBindSessionRateLimit, notifyActionWindow)
}

// notifyQQPollAllowed 一次 QQ 绑定轮询（会外呼 QQ）是否在限流窗口内。
func notifyQQPollAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.qq_poll", uid, notifyQQPollRateLimit, notifyActionWindow)
}

// notifyWxQRStartAllowed 一次微信扫码产码（会外呼微信）是否在限流窗口内。
func notifyWxQRStartAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.wx_qr_start", uid, notifyWxQRStartRateLimit, notifyActionWindow)
}

// notifyWxPollAllowed 一次微信扫码状态轮询（会外呼微信）是否在限流窗口内。
func notifyWxPollAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.wx_poll", uid, notifyWxPollRateLimit, notifyActionWindow)
}

// stripBotChannelCredentials 去掉机器人通道 target 里的凭据键（不区分大小写），其余键
// 原样保留；非机器人类型、解析不了或本就不带凭据键的 target 原样返回。
func stripBotChannelCredentials(typ, target string) string {
	if len(botChannelCredentialKeys[typ]) == 0 {
		return target
	}
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil {
		return target
	}
	changed := false
	for k := range m {
		if isBotCredentialKey(typ, k) {
			delete(m, k)
			changed = true
		}
	}
	if !changed {
		return target
	}
	return marshalChannelTarget(m, target)
}

// restoreStoredBotCredentials 属主不是管理员的通道更新 target 时，把库内已有的凭据键
// 带到新 target。列表对这类属主隐藏凭据，他回写的 target 天然不带凭据键，直接落库
// 会让「改个名字」丢掉管理员替他钉的机器人、换成全局机器人发送。提交里带了的
// 凭据键以提交为准（管理员替属主改凭据），只补提交里缺的。
func restoreStoredBotCredentials(typ, submitted, stored string) string {
	if len(botChannelCredentialKeys[typ]) == 0 {
		return submitted
	}
	var sub, cur map[string]any
	if json.Unmarshal([]byte(submitted), &sub) != nil || json.Unmarshal([]byte(stored), &cur) != nil {
		return submitted
	}
	merged := false
	for k, v := range cur {
		if !isBotCredentialKey(typ, k) {
			continue
		}
		if channelTargetHasKey(sub, k) {
			continue
		}
		sub[k] = v
		merged = true
	}
	if !merged {
		return submitted
	}
	return marshalChannelTarget(sub, submitted)
}

// channelTargetHasKey 报告 target 里是否已有与 key 等价（不区分大小写）的键。
func channelTargetHasKey(m map[string]any, key string) bool {
	for k := range m {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// marshalChannelTarget 序列化改写后的 target；失败时回退到原串（宁可不改，不写坏）。
func marshalChannelTarget(m map[string]any, fallback string) string {
	b, err := json.Marshal(m)
	if err != nil {
		return fallback
	}
	return string(b)
}

// webhookTargetURL 取 webhook 通道 target 里的 url（validateChannelTarget 通过后必有）。
func webhookTargetURL(target string) string {
	var m struct {
		URL string `json:"url"`
	}
	_ = json.Unmarshal([]byte(target), &m)
	return m.URL
}

// sameChannelTarget 两个 target JSON 的键值是否完全相同（键序与空白不计）；解析不了
// 的串按字面比较。
func sameChannelTarget(a, b string) bool {
	var ma, mb map[string]any
	if json.Unmarshal([]byte(a), &ma) != nil || json.Unmarshal([]byte(b), &mb) != nil {
		return a == b
	}
	return reflect.DeepEqual(ma, mb)
}

// qqOwnBoundCredentials 用户本人最近一次扫码绑定下发的机器人凭据；openid 必须与提交
// 的一致（防误钉）。
func qqOwnBoundCredentials(uid int64, openid string) (appid, secret string, ok bool) {
	if openid == "" {
		return "", "", false
	}
	qqTaskMu.Lock()
	bound, has := qqBoundByUser[uid]
	qqTaskMu.Unlock()
	if !has || bound.OpenID != openid {
		return "", "", false
	}
	return bound.AppID, bound.Secret, bound.AppID != "" && bound.Secret != ""
}

// pinOwnBotChannelTarget 机器人通道 target 钉入本人扫码得到的机器人凭据：提交里已带
// 凭据的原样保留（管理员经接口显式提交）。QQ：openid 是机器人维度的标识，必须由签发
// 它的那个机器人发送，只钉本人绑定且 openid 对得上的那一对；微信：钉本人这次扫码登录
// 得到的那份（钉住本身不消费，通道保存成功后才消费）。全局凭据不钉进任何人的行（读
// 侧对非管理员属主一律隐藏凭据键）。本人没有可钉的 → 原样返回，是否算「已绑定机器人」
// 由保存前的 qqBoundTarget / wxBoundTarget 判定。
func pinOwnBotChannelTarget(uid int64, typ, target string) string {
	switch typ {
	case channelTypeQQ:
		if hasQQCredentials(target) {
			return target
		}
		var m map[string]any
		if json.Unmarshal([]byte(target), &m) != nil {
			return target
		}
		openid, _ := m["openid"].(string)
		appid, secret, ok := qqOwnBoundCredentials(uid, openid)
		if !ok {
			return target
		}
		return withBotCredentials(target, appid, secret)
	case channelTypeWx:
		return notify.WxPinChannelTarget(uid, target)
	}
	return target
}

// withBotCredentials 把 QQ 机器人凭据写进 target 的规范键（appid / secret）。库内带来
// 的凭据键先清掉再写：两个大小写不同的同类键并存时，结构体解码取 JSON 里靠后的
// 那个，等于哪份生效取决于键序。解析不了的 target 原样返回。
func withBotCredentials(target, appid, secret string) string {
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil {
		return target
	}
	for k := range m {
		if strings.EqualFold(k, "appid") || strings.EqualFold(k, "secret") {
			delete(m, k)
		}
	}
	m["appid"], m["secret"] = appid, secret
	return marshalChannelTarget(m, target)
}

// qqTargetCredentials QQ 通道 target 里的机器人凭据，解码方式与发送侧一致（结构体
// 标签，键不区分大小写）。
func qqTargetCredentials(target string) (appid, secret string) {
	var cfg struct {
		AppID  string `json:"appid"`
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal([]byte(target), &cfg)
	return cfg.AppID, cfg.Secret
}

// hasQQCredentials QQ 通道 target 是否带成对的机器人凭据（解码方式与发送侧一致）。
func hasQQCredentials(target string) bool {
	appid, secret := qqTargetCredentials(target)
	return appid != "" && secret != ""
}

// targetValue target 里某个键的字符串值（精确键名；接收者键由 validateChannelTarget
// 按精确键名校验过）。
func targetValue(target, key string) string {
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

// qqBoundTarget 保存 QQ 通道前的最后一道（2026-12-07 用户裁定：QQ 通道一律带属主
// 自己绑定的机器人）。前面（本人扫码绑定 / 管理员显式提交）没带上成对凭据时，从本人
// 已有同一 openid 的通道复用——重启后内存里的绑定记录会丢，通道里的凭据是属主自己的，
// 复用不越权。仍没有 → ok=false（调用方回「请先扫码绑定」）。
//
// existingID>0：补齐后的 target 与本人已有的某条通道内容相同（键序不计），调用方按
// 幂等复用返回那一条，不另建行。
func qqBoundTarget(uid int64, target string) (bound string, existingID int64, ok bool) {
	if hasQQCredentials(target) {
		return target, 0, true
	}
	openid := targetValue(target, "openid")
	if openid == "" || db.DB == nil {
		return "", 0, false
	}
	rows, err := db.DB.Query(`SELECT id, target FROM notification_channels WHERE user_id=? AND type='qq'`, uid)
	if err != nil {
		services.Logf("warn", "QQ 通道保存前读取本人通道失败（user=%d）: %v", uid, err)
		return "", 0, false
	}
	type ownRow struct {
		id     int64
		target string
	}
	var own []ownRow
	for rows.Next() {
		var r ownRow
		if rows.Scan(&r.id, &r.target) == nil && targetValue(r.target, "openid") == openid {
			own = append(own, r)
		}
	}
	_ = rows.Close()
	var appid, secret string
	for _, r := range own {
		if a, s := qqTargetCredentials(r.target); a != "" && s != "" {
			appid, secret = a, s
			break
		}
	}
	if appid == "" {
		return "", 0, false
	}
	bound = withBotCredentials(target, appid, secret)
	for _, r := range own {
		if sameChannelTarget(bound, r.target) {
			return bound, r.id, true
		}
	}
	return bound, 0, true
}

// wxTargetCredentials 微信通道 target 里的机器人登录凭据，解码方式与发送侧一致（结构体
// 标签，键不区分大小写）。
func wxTargetCredentials(target string) (token, baseURL, accountID, userID string) {
	var cfg struct {
		Token     string `json:"token"`
		BaseURL   string `json:"baseurl"`
		AccountID string `json:"account_id"`
		UserID    string `json:"user_id"`
	}
	_ = json.Unmarshal([]byte(target), &cfg)
	return cfg.Token, cfg.BaseURL, cfg.AccountID, cfg.UserID
}

// wxTargetToken 微信通道 target 里的登录令牌（解码方式与发送侧一致）。
func wxTargetToken(target string) string {
	token, _, _, _ := wxTargetCredentials(target)
	return token
}

// wxTargetHasToken 微信通道 target 是否带机器人登录凭据。
func wxTargetHasToken(target string) bool {
	return wxTargetToken(target) != ""
}

// withWxCredentials 把微信登录凭据写进 target 的规范键（token / baseurl / account_id /
// user_id）。已有的凭据键先清掉再写：两个大小写不同的同类键并存时，结构体解码取
// JSON 里靠后的那个，等于哪份生效取决于键序。解析不了的 target 原样返回。
func withWxCredentials(target, token, baseURL, accountID, userID string) string {
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil || m == nil {
		return target
	}
	for k := range m {
		if isBotCredentialKey(channelTypeWx, k) {
			delete(m, k)
		}
	}
	m["token"], m["baseurl"], m["account_id"], m["user_id"] = token, baseURL, accountID, userID
	return marshalChannelTarget(m, target)
}

// wxBoundTarget 保存微信通道前的最后一道（2026-12-08 裁定：微信通道一律带属主自己扫码
// 登录的机器人，与 QQ 同规则）。前面（本人扫码 / 管理员显式提交）没带上登录凭据时，只
// 从本人已有的**同一接收者**的通道复用——重启后内存里的待钉凭据会丢，同一接收者再存
// 一次是幂等重存；别的接收者不算「已登录」，一律重新扫码（与 QQ 的「同一 openid」同
// 规则，免得名下带别人机器人的存量行被拿来给任意接收者建新通道）。仍没有 → ok=false
// （调用方回「请先扫码登录」）。
//
// existingID>0：补齐后的 target 与本人已有的那条通道内容相同（键序不计），调用方按
// 幂等复用返回那一条，不另建行。
func wxBoundTarget(uid int64, target string) (bound string, existingID int64, ok bool) {
	if wxTargetHasToken(target) {
		return target, 0, true
	}
	receiver := targetValue(target, "receiver")
	if db.DB == nil || receiver == "" {
		return "", 0, false
	}
	rows, err := db.DB.Query(`SELECT id, target FROM notification_channels WHERE user_id=? AND type='wx_clawbot' ORDER BY updated_at DESC, id DESC`, uid)
	if err != nil {
		services.Logf("warn", "微信通道保存前读取本人通道失败（user=%d）: %v", uid, err)
		return "", 0, false
	}
	type ownRow struct {
		id     int64
		target string
	}
	var own []ownRow
	for rows.Next() {
		var r ownRow
		if rows.Scan(&r.id, &r.target) == nil && targetValue(r.target, "receiver") == receiver {
			own = append(own, r)
		}
	}
	_ = rows.Close()
	var token, baseURL, accountID, userID string
	found := false
	for _, r := range own {
		if token, baseURL, accountID, userID = wxTargetCredentials(r.target); token != "" {
			found = true
			break
		}
	}
	if !found {
		return "", 0, false
	}
	bound = withWxCredentials(target, token, baseURL, accountID, userID)
	for _, r := range own {
		if sameChannelTarget(bound, r.target) {
			return bound, r.id, true
		}
	}
	return bound, 0, true
}

// wxGroupReceiverSuffix 微信群接收者 id 的结尾。个人接收者形如 xxx@im.wechat（腾讯
// openclaw-weixin 协议文档）；群 id 官方文档没给形态，两份公开实现（nanobot、
// cc-connect 的微信渠道）都以 @chatroom 结尾识别。对不上的形态一律按个人处理（排他）：
// 宁可保存被拦，也不让个人接收者被多个用户共用。
const wxGroupReceiverSuffix = "@chatroom"

// channelIdentity 通道的接收身份。QQ =（机器人 appid, openid）——openid 是机器人维度
// 的标识，换一只机器人就不是同一个人；微信 = receiver。exclusive=false 的身份可以被
// 多个用户共用（微信群，2026-12-07 裁定）。
type channelIdentity struct {
	bot, receiver string
	exclusive     bool
}

// channelIdentityOf 取通道的接收身份；接收者缺失时 ok=false（不参与冲突判定）。
func channelIdentityOf(typ, target string) (channelIdentity, bool) {
	switch typ {
	case channelTypeQQ:
		bot, _ := qqTargetCredentials(target)
		receiver := targetValue(target, "openid")
		return channelIdentity{bot: bot, receiver: receiver, exclusive: true}, receiver != ""
	case channelTypeWx:
		receiver := targetValue(target, "receiver")
		return channelIdentity{receiver: receiver, exclusive: !strings.HasSuffix(receiver, wxGroupReceiverSuffix)}, receiver != ""
	}
	return channelIdentity{}, false
}

// sameReceiver 两个 target 的接收者是否相同（不看机器人凭据）。
func sameReceiver(typ, a, b string) bool {
	ra, oka := channelIdentityOf(typ, a)
	rb, okb := channelIdentityOf(typ, b)
	return oka && okb && ra.receiver == rb.receiver
}

// sameChannelIdentity 两个 target 的接收身份是否相同：QQ 看机器人 appid 与 openid，
// 微信看接收者。身份不变、只是凭据换了（同一个微信重新登录换令牌）不算身份变更。
func sameChannelIdentity(typ, a, b string) bool {
	ia, oka := channelIdentityOf(typ, a)
	ib, okb := channelIdentityOf(typ, b)
	return oka && okb && ia == ib
}

// channelQueryRower 抽象 *sql.DB 与 *sql.Tx 的查询能力：身份占用判定要在写事务
// 内执行（查与写之间不留窗口），幂等查找随调用方落在同一事务里。
type channelQueryRower interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// ownWxRowByReceiver 属主名下接收者相同的微信通道行，不论行里带的是哪一次登录的
// 令牌。接收者缺失或没有这样的行时 id=0。
func ownWxRowByReceiver(q channelQueryRower, uid int64, receiver string) (id int64, target string, err error) {
	if receiver == "" {
		return 0, "", nil
	}
	rows, err := q.Query(`SELECT id, target FROM notification_channels WHERE user_id=? AND type='wx_clawbot' ORDER BY id`, uid)
	if err != nil {
		return 0, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var rowID int64
		var raw string
		if rows.Scan(&rowID, &raw) != nil {
			continue
		}
		if targetValue(raw, "receiver") == receiver {
			return rowID, raw, nil
		}
	}
	return 0, "", rows.Err()
}

// receiverBoundByOther 身份是否已被别的用户占用（含已停用通道，2026-12-07 裁定：否则
// 删掉再建就能绕过）。返回占用者的显示名（没设置显示名用用户名，都没有用 #id）。
// 接收者缺失或非排他身份恒为未占用。
//
// 调用方须在写事务里传入该事务（BEGIN IMMEDIATE 即取写锁）：两个用户同时保存
// 同一身份时，后到的一方等前者提交后再判定；判定与写入分开做，窗口里两边都查不到
// 对方，会双双落库。
func receiverBoundByOther(q channelQueryRower, owner int64, typ, target string) (name string, taken bool, err error) {
	id, ok := channelIdentityOf(typ, target)
	if !ok || !id.exclusive {
		return "", false, nil
	}
	rows, err := q.Query(`SELECT c.user_id, c.target, COALESCE(NULLIF(u.display_name,''), NULLIF(u.username,''), '') FROM notification_channels c LEFT JOIN users u ON u.id=c.user_id WHERE c.type=? AND c.user_id<>?`, typ, owner)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var userID int64
		var raw, display string
		if rows.Scan(&userID, &raw, &display) != nil {
			continue
		}
		other, ok := channelIdentityOf(typ, raw)
		if !ok || other != id {
			continue
		}
		return conflictParamName(userID, display), true, nil
	}
	return "", false, rows.Err()
}

// conflictParamName 409 提示里对方的称呼：显示名 → 用户名 → #id。昵称只限长度、
// 可以带换行等控制字符，作为提示参数下发前压成单行并去掉首尾空白；压完为空退回 #id。
// 格式类字符（零宽、双向控制符）一并压掉：纯零宽的昵称会让称呼处空白，单独一个
// 方向控制符会让提示后半句视觉倒序。零宽连接符 U+200D 保留（拆掉会打散 emoji 序列）。
func conflictParamName(userID int64, display string) string {
	clean := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || (unicode.In(r, unicode.Cf) && r != '\u200d') || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, display))
	if clean == "" {
		return "#" + strconv.FormatInt(userID, 10)
	}
	return clean
}

// ownChannelWithSameTarget 属主名下同类型、内容相同（键序不计）的另一条通道 id，
// 没有返回 0。excludeID=正在编辑的那条。更新成与另一条相同会撞
// UNIQUE(user_id,type,target)，调用方据此提前回明确的 400 而不是 500。
func ownChannelWithSameTarget(q channelQueryRower, owner int64, typ, target string, excludeID int64) (int64, error) {
	rows, err := q.Query(`SELECT id, target FROM notification_channels WHERE user_id=? AND type=? AND id<>?`, owner, typ, excludeID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var raw string
		if rows.Scan(&id, &raw) != nil {
			continue
		}
		if sameChannelTarget(target, raw) {
			return id, nil
		}
	}
	return 0, rows.Err()
}
