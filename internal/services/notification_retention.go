package services

// 通知投递记录保留清理（用户裁定：滚动写入/定期清理，基础设置可配保留期）。
// 主库 notification_deliveries + notification_delivery_channels 按保留期裁剪；
// 与安全事件保留步同族（24h Periodic 任务体），但无预聚合/行帽
// 复杂度——投递记录纯日志，年龄裁剪即可。保留期读 global_config
// notification_delivery_retention_days（默认 30，上限 3650）。

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

// NotificationDeliveryRetentionResult 清理构成（任务日志按构成披露）。
type NotificationDeliveryRetentionResult struct {
	Deliveries   int // 主表删除行数
	Channels     int // 每通道结果删除行数
	WxContexts   int // 过期微信会话上下文 KV 清理数
	BindSessions int // 过期绑定会话清理数
}

// notificationRetentionDeleteExec 保留分批删除的 Exec 注入缝，供「RowsAffected
// 错误不得被当成 0 行并按清理成功收尾」回归测试注入真实错误结果使用。
// 生产恒走 database.Exec（批间 ctx 检查语义不变：首批仍执行后才发现取消）。
var notificationRetentionDeleteExec = func(database *sql.DB, query string, args ...any) (sql.Result, error) {
	return database.Exec(query, args...)
}

// NotificationDeliveryRetentionCleanup 按保留期删除过期投递记录（分批，
// 批间让出写锁并响应 ctx 取消）。保留期读失败上抛（任务落 failed，不静默成功）。
func NotificationDeliveryRetentionCleanup(ctx context.Context) (NotificationDeliveryRetentionResult, error) {
	var result NotificationDeliveryRetentionResult
	if db.DB == nil {
		return result, fmt.Errorf("主库未初始化（清理未执行）")
	}
	var days int
	if err := db.DB.QueryRow(`SELECT COALESCE(notification_delivery_retention_days,?) FROM global_config WHERE id=1`,
		db.DefaultNotificationDeliveryRetentionDays).Scan(&days); err != nil {
		return result, fmt.Errorf("读取投递保留期失败（清理未执行）: %w", err)
	}
	if days < 1 {
		days = db.DefaultNotificationDeliveryRetentionDays
	}
	// 上限钳位与写侧校验（UpdateConfig 拒绝 >Max）同源：带外改库/旧备份
	// 可能带入超上限值，读侧钳到上限，避免按荒谬天数做全表保留扫描。
	if days > db.MaxNotificationDeliveryRetentionDays {
		days = db.MaxNotificationDeliveryRetentionDays
	}
	const batch = 500
	// 先删子表（每通道结果），再删主表——按 created_at 年龄裁剪。
	for {
		res, err := notificationRetentionDeleteExec(db.DB, `DELETE FROM notification_delivery_channels WHERE id IN (
			SELECT id FROM notification_delivery_channels WHERE created_at < datetime('now', printf('-%d days', ?)) ORDER BY id ASC LIMIT ?)`, days, batch)
		if err != nil {
			return result, err
		}
		affected, rerr := res.RowsAffected()
		if rerr != nil {
			// 行数不可知≠0 行：按失败上报，否则任务摘要把未清完的一轮谎报成
			// 「清理完成」（与同函数的 Exec/ctx 错误口径一致）。
			return result, fmt.Errorf("读取每通道结果删除行数失败（清理未完成）: %w", rerr)
		}
		result.Channels += int(affected)
		if affected == 0 {
			break
		}
		select {
		case <-ctx.Done():
			// 取消/关停不是「清理完成」：本轮只删了部分行，必须返回可见错误
			// （与审计清理同口径），否则任务摘要把中断轮谎报成功。
			return result, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	for {
		res, err := notificationRetentionDeleteExec(db.DB, `DELETE FROM notification_deliveries WHERE id IN (
			SELECT id FROM notification_deliveries WHERE created_at < datetime('now', printf('-%d days', ?)) ORDER BY id ASC LIMIT ?)`, days, batch)
		if err != nil {
			return result, err
		}
		affected, rerr := res.RowsAffected()
		if rerr != nil {
			return result, fmt.Errorf("读取投递记录删除行数失败（清理未完成）: %w", rerr)
		}
		result.Deliveries += int(affected)
		if affected == 0 {
			break
		}
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	// 顺带清理过期微信会话上下文 KV（防 notify_settings 无界增长；7 天远超
	// 微信会话窗口，清掉仅须对方再发消息重建）。失败不阻断投递清理结果。
	if n, err := notify.PruneWxContextTokens(7 * 24 * time.Hour); err == nil {
		result.WxContexts = n
	}
	result.BindSessions = notify.PruneBindSessions(notify.BindSessionTTL)
	return result, nil
}
