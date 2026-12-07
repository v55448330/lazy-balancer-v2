package notify

// 微信通道一律带属主自己扫码登录的机器人（2026-12-08 裁定，与 QQ 同规则）：发送
// 不再回退全局登录凭据。此前通道里没带凭据时用全局那一发——全局是「第一个扫码的
// 管理员」定义的，别人在不知情的情况下用它发消息。全局凭据保留（管理员首登仍落
// 全局，仍参与入站连接枚举与「首 bot」在线态锚点），只是不再用于发送；靠回退发送
// 的存量通道由 pinLegacyWxChannels 在进程启动时（Bootstrap，不依赖投递任务是否
// 启用）一次性钉入当前全局凭据，行为不变。

import (
	"context"
	"encoding/json"
	"strings"

	"lazy-balancer-v2/internal/db"
)

// errWxBotUnbound 通道没带机器人登录凭据：在任何请求发出之前失败，不回退全局。
var errWxBotUnbound error = keyedSendError{key: "notify.wxBotUnbound"}

// wxTargetCredentials 微信通道 target 里的机器人登录凭据，解码方式与发送侧一致
// （结构体标签，键不区分大小写）。
func wxTargetCredentials(targetJSON string) wxBotCred {
	var cfg struct {
		Token     string `json:"token"`
		BaseURL   string `json:"baseurl"`
		AccountID string `json:"account_id"`
		UserID    string `json:"user_id"`
	}
	_ = json.Unmarshal([]byte(targetJSON), &cfg)
	return wxBotCred{Token: cfg.Token, BaseURL: cfg.BaseURL, AccountID: cfg.AccountID, UserID: cfg.UserID}
}

// isWxCredentialKey 报告 k 是否是微信通道的登录凭据键（忽略大小写与下划线）。
func isWxCredentialKey(k string) bool {
	switch strings.ToLower(strings.ReplaceAll(k, "_", "")) {
	case "token", "baseurl", "accountid", "userid":
		return true
	}
	return false
}

// pinLegacyWxChannels 把靠全局回退发送的存量微信通道钉上当前全局登录凭据。进程
// 启动时调用（Bootstrap）；幂等——只改写没带登录令牌的行。解析不了或内容为 null
// 的行跳过不动。全局未配置时无从钉入，原样返回。返回实际改写的行数。
//
// 直接改写通道行、不经 handler，因此不抬 cluster_version：钉入与否只影响发送；
// 从节点不外发。
func pinLegacyWxChannels(ctx context.Context) int {
	g, ok := loadWxBotCred()
	if !ok || db.DB == nil {
		return 0
	}
	rows, err := db.DB.Query(`SELECT id, target FROM notification_channels WHERE type='wx_clawbot' ORDER BY id`)
	if err != nil {
		taskLogWarn(ctx, "delivery", "存量微信通道钉入全局凭据：查询失败: %v", err)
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
		if wxTargetCredentials(raw).Token == "" {
			todo = append(todo, pending{id: id, target: raw})
		}
	}
	if err := rows.Err(); err != nil {
		taskLogWarn(ctx, "delivery", "存量微信通道钉入全局凭据：读取失败: %v", err)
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
			if isWxCredentialKey(k) {
				delete(m, k)
			}
		}
		m["token"], m["baseurl"], m["account_id"], m["user_id"] = g.Token, g.BaseURL, g.AccountID, g.UserID
		b, err := json.Marshal(m)
		if err != nil {
			continue
		}
		// 带原值做条件：行在此期间被改过就不覆盖，也不计入。
		res, err := db.DB.Exec(`UPDATE notification_channels SET target=? WHERE id=? AND target=?`, string(b), p.id, p.target)
		if err != nil {
			taskLogWarn(ctx, "delivery", "存量微信通道 %d 钉入全局凭据失败: %v", p.id, err)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			pinned++
		}
	}
	if pinned > 0 {
		taskLogf(ctx, "delivery", "存量微信通道钉入当前全局机器人凭据（%d 条）：微信发送不再回退全局", pinned)
	}
	return pinned
}
