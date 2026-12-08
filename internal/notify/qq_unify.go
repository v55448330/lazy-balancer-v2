package notify

// QQ 通道一律带属主自己绑定的机器人（2026-12-07 用户裁定）：发送不再回退全局凭据。
// 此前通道里没带凭据时用全局那一对发——全局是「第一个绑定的人」定义的，别人在不知情
// 的情况下用它发消息。全局凭据保留（仍参与入站连接枚举与「首 bot」在线态锚点），
// 只是不再用于发送；靠回退发送的存量通道由 pinLegacyQQChannels 在进程启动时
// （Bootstrap，不依赖投递任务是否启用）一次性钉入当前全局凭据，行为不变。

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
)

// keyedSendError 发送器在任何请求发出之前就能判定的失败：封闭集合，逐个登记为稳定键。
// Error() 是中文母本（测试回执、通道结果行的原文不变）；SendFailureKey 取键，供投递行
// 落 error_key——前端有键就按界面语言渲染，英文界面的投递记录不出现中文。
type keyedSendError struct{ key string }

func (e keyedSendError) Error() string { return i18n.T(e.key) }

// errQQBotUnbound 通道没带机器人凭据：在任何请求发出之前失败，不回退全局。
var errQQBotUnbound error = keyedSendError{key: "notify.qqBotUnbound"}

// SendFailureKey 发送失败是否带稳定键（通道没带机器人凭据）；普通发送器错误返回空串。
func SendFailureKey(err error) string {
	var keyed keyedSendError
	if errors.As(err, &keyed) {
		return keyed.key
	}
	return ""
}

// qqTargetCredentialPair 通道 target 里的机器人凭据，解码方式与发送侧一致（结构体
// 标签，键不区分大小写）。
func qqTargetCredentialPair(raw string) (appid, secret string) {
	var cfg struct {
		AppID  string `json:"appid"`
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	return cfg.AppID, cfg.Secret
}

// qqCredentialsPaired 凭据是否成对齐全。
func qqCredentialsPaired(appid, secret string) bool {
	return appid != "" && secret != ""
}

// pinLegacyQQChannels 把靠全局回退发送的存量 QQ 通道钉上当前全局凭据。进程启动时
// 调用（Bootstrap）；幂等——只改写凭据不成对的行（缺任一半都整体钉入：留下不配套的
// appid + 全局 secret 会鉴权失败）。解析不了或内容为 null 的行跳过不动。全局未配置
// 时无从钉入，原样返回。返回实际改写的行数。
//
// 直接改写通道行、不经 handler，因此不抬 cluster_version：钉入与否只影响发送；
// 从节点不外发。
//
// 全局键读取内联（GetSettings）：本迁移必须在全局键删除（retireQQGlobalCredentials）
// 之前完成钉入——Bootstrap 顺序 pin → retire；升级实例可能尚未钉过，同一次启动内
// 先钉后删保证存量通道不丢凭据。
func pinLegacyQQChannels(ctx context.Context) int {
	// 键常量已随全局凭据退役移除（字符串字面量：本迁移是这些键的最后一个读者）
	kv := GetSettings("notify.qq_appid", "notify.qq_secret")
	appid, secret := kv["notify.qq_appid"], kv["notify.qq_secret"]
	ok := appid != "" && secret != ""
	if !ok || db.DB == nil {
		return 0
	}
	rows, err := db.DB.Query(`SELECT id, target FROM notification_channels WHERE type='qq' ORDER BY id`)
	if err != nil {
		taskLogWarn(ctx, "delivery", "存量 QQ 通道钉入全局凭据：查询失败: %v", err)
		return 0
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
		if a, s := qqTargetCredentialPair(raw); !qqCredentialsPaired(a, s) {
			todo = append(todo, pending{id: id, target: raw})
		}
	}
	if err := rows.Err(); err != nil {
		taskLogWarn(ctx, "delivery", "存量 QQ 通道钉入全局凭据：读取失败: %v", err)
	}
	// 先收完结果集再写：同一连接上边读边写会互相等待。
	_ = rows.Close()
	pinned := 0
	for _, p := range todo {
		var m map[string]any
		// 字面量 null 解码成 nil map 且不报错：往下就是向 nil map 赋值。
		if json.Unmarshal([]byte(p.target), &m) != nil || m == nil {
			continue
		}
		for k := range m {
			if strings.EqualFold(k, "appid") || strings.EqualFold(k, "secret") {
				delete(m, k)
			}
		}
		m["appid"], m["secret"] = appid, secret
		b, err := json.Marshal(m)
		if err != nil {
			continue
		}
		// 带原值做条件：行在此期间被改过就不覆盖，也不计入。
		res, err := db.DB.Exec(`UPDATE notification_channels SET target=? WHERE id=? AND target=?`, string(b), p.id, p.target)
		if err != nil {
			taskLogWarn(ctx, "delivery", "存量 QQ 通道 %d 钉入全局凭据失败: %v", p.id, err)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			pinned++
		}
	}
	if pinned > 0 {
		taskLogf(ctx, "delivery", "存量 QQ 通道钉入当前全局机器人凭据（%d 条）：QQ 发送不再回退全局", pinned)
	}
	return pinned
}
