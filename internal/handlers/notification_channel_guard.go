package handlers

// 通道对非管理员放开后的写侧与读侧防护（2026-12-07）。出站侧（属主不是管理员的
// webhook 通道只能指向公网地址）在这里做保存时校验；发送时的权威判定在
// notify/outbound_guard.go。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 通知中心外发类动作的按用户限流：通道 / 规则 / 日报测试合计 10 次/分钟，重发
// 20 次/分钟。通道对非管理员放开后任何登录用户都能触发外发，次数必须有界。
const (
	notifyTestRateLimit   = 10
	notifyResendRateLimit = 20
	notifyActionWindow    = time.Minute
	notifyBindRateLimit   = 10
)

// maxChannelsPerUser 每用户通道数上限 10（对所有人生效；数值为 2026-12-07 用户裁定）：
// 每条通道都是一个外发落点，数量必须有界。
const maxChannelsPerUser = 10

// botChannelCredentialKeys 机器人通道 target 里的凭据键：值来自管理员配置的机器人
// （QQ appid/secret、微信登录凭据），只由管理员提交；非管理员提交即拒。
var botChannelCredentialKeys = map[string][]string{
	channelTypeQQ: {"appid", "secret"},
	channelTypeWx: {"token", "baseurl", "account_id", "user_id"},
}

// rejectBotCredentials 非管理员提交的机器人通道 target 不得带凭据键。返回的 error
// 只含键名——回执会原样带给客户端，不得回显值。
func rejectBotCredentials(typ, target string) error {
	keys := botChannelCredentialKeys[typ]
	if len(keys) == 0 {
		return nil
	}
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil {
		return nil // 合法性由 validateChannelTarget 负责
	}
	var present []string
	for _, k := range keys {
		if _, ok := m[k]; ok {
			present = append(present, k)
		}
	}
	if len(present) == 0 {
		return nil
	}
	return errors.New(strings.Join(present, "、"))
}

// channelOwnerRestricted 报告通道属主是否受「非管理员」约束（webhook 只能指向公网、
// 通道不钉机器人凭据）。账号行缺失不算受限（行缺失=停用，投递本就不发生）。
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

// stripBotChannelCredentials 去掉机器人通道 target 里的凭据键，其余键原样保留；非
// 机器人类型、解析不了或本就不带凭据键的 target 原样返回。
func stripBotChannelCredentials(typ, target string) string {
	keys := botChannelCredentialKeys[typ]
	if len(keys) == 0 {
		return target
	}
	var m map[string]any
	if json.Unmarshal([]byte(target), &m) != nil {
		return target
	}
	changed := false
	for _, k := range keys {
		if _, ok := m[k]; ok {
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
	keys := botChannelCredentialKeys[typ]
	if len(keys) == 0 {
		return submitted
	}
	var sub, cur map[string]any
	if json.Unmarshal([]byte(submitted), &sub) != nil || json.Unmarshal([]byte(stored), &cur) != nil {
		return submitted
	}
	merged := false
	for _, k := range keys {
		if v, had := cur[k]; had {
			if _, given := sub[k]; !given {
				sub[k] = v
				merged = true
			}
		}
	}
	if !merged {
		return submitted
	}
	return marshalChannelTarget(sub, submitted)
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

// countUserChannels 用户现有通道数（含停用）。
func countUserChannels(uid int64) (int, error) {
	var n int
	err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_channels WHERE user_id=?`, uid).Scan(&n)
	return n, err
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

// notifyBindAllowed 一次 QQ 取绑定码是否在限流窗口内。
func notifyBindAllowed(uid int64) bool {
	return services.NotifyActionAllowed("notify.qq_bind", uid, notifyBindRateLimit, notifyActionWindow)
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

// pinOwnBotChannelTarget 属主不是管理员的 QQ 通道只钉本人扫码绑定下发的机器人凭据：
// openid 是机器人维度的标识，必须由签发它的那个机器人发送；全局凭据不钉进他的行
// （读侧对这类属主一律隐藏凭据键）。本人没有绑定、或 openid 对不上 → 原样返回
// （发送侧回退全局机器人 / fail-loud）。微信：扫码登录是管理员路由，非管理员没有
// 本人凭据可钉，原样返回。
func pinOwnBotChannelTarget(uid int64, typ, target string) string {
	if typ != channelTypeQQ {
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
	m["appid"], m["secret"] = appid, secret
	return marshalChannelTarget(m, target)
}
