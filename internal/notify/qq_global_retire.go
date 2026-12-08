package notify

// 全局 QQ 凭据退役（2026-12-08 用户裁定：没有全局概念——通道都是用户自己绑定
// 的；QQ 与飞书各自一个常驻任务，任务内处理对应类型的全部机器人）。
// 全局键（notify.qq_appid / notify.qq_secret）的历史角色：
//   - 发送回退源（2026-12-07 批 A 移除：QQ 通道一律带属主自己绑定的机器人）；
//   - 入站枚举成员与「首 bot」在线态锚点（本批移除：枚举只扫用户通道凭据 ∪
//     活跃绑定会话待钉凭据）。
// 启动迁移在 pinLegacyQQChannels（存量通道钉入当时全局凭据，幂等）之后删除
// 两键；后续启动读不到键为 no-op（无日志噪音）。

import "lazy-balancer-v2/internal/db"

// retireQQGlobalCredentials 删除全局 QQ 凭据两键；返回删除行数（幂等，0=已退役）。
func retireQQGlobalCredentials() int {
	if db.DB == nil {
		return 0
	}
	res, err := db.DB.Exec(`DELETE FROM notify_settings WHERE key IN ('notify.qq_appid','notify.qq_secret')`)
	if err != nil {
		return 0
	}
	n, _ := res.RowsAffected()
	return int(n)
}
