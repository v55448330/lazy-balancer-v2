package notify

// 微信机器人下线迁移（feishu 替代 wx_clawbot）：启动期一次性删除全部 wx_clawbot
// 通道行，并清理规则/日报对它们的引用（notification_subscriptions.channel_ids 数组
// 与 channel_templates 的键）。投递历史行（notification_deliveries /
// notification_delivery_channels 带 channel_type 快照）保留。幂等：第二次执行
// 无 wx 行时为 no-op。失败只留 WARN 不阻断启动。

import (
	"context"
	"encoding/json"
	"log"
	"strconv"

	"lazy-balancer-v2/internal/db"
)

// retireWxChannels 删除存量 wx_clawbot 通道并清理引用。返回删除的通道行数；
// 库未装配返回 0。单事务：通道行删除与引用清理同 commit，不存在「通道删了、
// 订阅还引用着」的中间态。
func retireWxChannels(ctx context.Context) (removed int) {
	if db.DB == nil {
		return 0
	}
	tx, err := db.DB.Begin()
	if err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（开事务）: %v", err)
		return 0
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id FROM notification_channels WHERE type='wx_clawbot'`)
	if err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（读通道行）: %v", err)
		return 0
	}
	wxIDs := map[int64]bool{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			wxIDs[id] = true
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（遍历通道行）: %v", err)
		return 0
	}

	if len(wxIDs) > 0 {
		if _, err := tx.Exec(`DELETE FROM notification_channels WHERE type='wx_clawbot'`); err != nil {
			log.Printf("WARN: 微信机器人通道下线迁移失败（删通道行）: %v", err)
			return 0
		}
	}

	// 订阅/日报引用清理：channel_ids 是 JSON 数字数组，channel_templates 的键是
	// 通道 id 字符串（strconv.FormatInt）。空串或坏 JSON 的字段原样跳过（不猜测
	// 意图）；有变化才 UPDATE。
	subRows, err := tx.Query(`SELECT user_id, event_type, channel_ids, channel_templates FROM notification_subscriptions`)
	if err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（读订阅行）: %v", err)
		return 0
	}
	type subRef struct {
		userID           int64
		eventType        string
		channelIDs       string
		channelTemplates string
	}
	updates := []subRef{}
	for subRows.Next() {
		var r subRef
		if subRows.Scan(&r.userID, &r.eventType, &r.channelIDs, &r.channelTemplates) != nil {
			continue
		}
		updates = append(updates, r)
	}
	_ = subRows.Close()
	if err := subRows.Err(); err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（遍历订阅行）: %v", err)
		return 0
	}

	for _, r := range updates {
		idsChanged, tplsChanged := false, false
		newIDs, newTpls := r.channelIDs, r.channelTemplates
		if r.channelIDs != "" {
			var ids []int64
			if json.Unmarshal([]byte(r.channelIDs), &ids) == nil {
				kept := make([]int64, 0, len(ids))
				changed := false
				for _, id := range ids {
					if wxIDs[id] {
						changed = true
						continue
					}
					kept = append(kept, id)
				}
				if changed {
					if b, err := json.Marshal(kept); err == nil {
						newIDs, idsChanged = string(b), true
					}
				}
			}
		}
		if r.channelTemplates != "" {
			var tpls map[string]string
			if json.Unmarshal([]byte(r.channelTemplates), &tpls) == nil {
				changed := false
				for id := range wxIDs {
					if _, ok := tpls[strconv.FormatInt(id, 10)]; ok {
						delete(tpls, strconv.FormatInt(id, 10))
						changed = true
					}
				}
				if changed {
					if b, err := json.Marshal(tpls); err == nil {
						newTpls, tplsChanged = string(b), true
					}
				}
			}
		}
		if !idsChanged && !tplsChanged {
			continue
		}
		if _, err := tx.Exec(`UPDATE notification_subscriptions SET channel_ids=?, channel_templates=?, updated_at=datetime('now') WHERE user_id=? AND event_type=?`,
			newIDs, newTpls, r.userID, r.eventType); err != nil {
			log.Printf("WARN: 微信机器人通道下线迁移失败（更新订阅行 user=%d event=%s）: %v", r.userID, r.eventType, err)
			return 0
		}
	}

	// 微信凭据/上下文/游标键一并删除（通道都没了，键不可能再被读）。
	if _, err := tx.Exec(`DELETE FROM notify_settings WHERE key='notify.wx_bot_cred' OR key LIKE 'notify.wx_ctx:%' OR key LIKE 'notify.wx_cursor:%'`); err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（删 notify_settings 键）: %v", err)
		return 0
	}

	if err := tx.Commit(); err != nil {
		log.Printf("WARN: 微信机器人通道下线迁移失败（提交）: %v", err)
		return 0
	}
	removed = len(wxIDs)
	if removed > 0 {
		taskLogf(ctx, "delivery", "微信机器人通道已下线：删除 %d 条通道，并清理规则/日报对它们的引用", removed)
	}
	return removed
}
