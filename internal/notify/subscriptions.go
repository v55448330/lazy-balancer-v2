package notify

import (
	"sort"

	"lazy-balancer-v2/internal/db"
)

// subscribersFor 返回订阅了 eventType 且级别达标、并至少启用了一条通道的用户
// ID 集合（升序去重），供外发通道投递落 pending 使用。默认订阅语义：无显式
// 订阅行的用户按目录 DefaultSub 兜底（critical+warn 默认开）——仅当其有启用
// 通道时才投递（无通道=无处投递，跳过）。
func subscribersFor(eventType string, level Level) ([]int64, error) {
	return subscribersMatching(eventType, level, true)
}

// subscribersForPush 返回 MCP 实时推送的订阅候选用户（升序去重）：
// 显式订阅行（enabled=1、级别达标）不要求有启用通知通道（MCP 会话本身不是
// notification_channels 行；停用账号仍排除，显式空选 channel_ids='[]' 由
// dispatch 按选择面剔除）；无显式行的 DefaultSub 默认兜底仍要求有启用通道
// （保留 §8.5 裁定：默认没有通知通道就不投递，MCP 推送也不凭空放大默认集）。
func subscribersForPush(eventType string, level Level) ([]int64, error) {
	return subscribersMatching(eventType, level, false)
}

func subscribersMatching(eventType string, level Level, requireChannel bool) ([]int64, error) {
	entry, ok := catalogByID(eventType)
	if !ok {
		return nil, nil
	}
	rows, err := db.DB.Query(`SELECT user_id, min_level, COALESCE(enabled,1) FROM notification_subscriptions WHERE event_type=?`, eventType)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byEvent := map[int64]string{}
	disabled := map[int64]bool{}
	for rows.Next() {
		var uid int64
		var minLevel string
		var enabled int
		if err := rows.Scan(&uid, &minLevel, &enabled); err != nil {
			return nil, err
		}
		if enabled == 0 {
			// 显式停用行：作为「用户意志」排除默认兜底（opt-out），不投递。
			disabled[uid] = true
			continue
		}
		byEvent[uid] = minLevel
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// 有启用通道的用户集合（一次查询）；停用账号不进收件面。
	chRows, err := db.DB.Query(`SELECT DISTINCT ch.user_id FROM notification_channels ch WHERE ch.enabled=1
		AND ` + AccountDeliverableSQL("ch.user_id"))
	if err != nil {
		return nil, err
	}
	defer chRows.Close()
	hasChannel := map[int64]bool{}
	for chRows.Next() {
		var uid int64
		if err := chRows.Scan(&uid); err != nil {
			return nil, err
		}
		hasChannel[uid] = true
	}
	if err := chRows.Err(); err != nil {
		return nil, err
	}

	// 推送候选无需启用通道，但仍须排除停用账号（AccountDeliverableSQL 同口径：
	// users 行缺失视为未停用）。
	disabledAccount := map[int64]bool{}
	if !requireChannel {
		accRows, err := db.DB.Query(`SELECT u.id FROM users u WHERE NOT (` + AccountDeliverableSQL("u.id") + `)`)
		if err != nil {
			return nil, err
		}
		defer accRows.Close()
		for accRows.Next() {
			var uid int64
			if err := accRows.Scan(&uid); err != nil {
				return nil, err
			}
			disabledAccount[uid] = true
		}
		if err := accRows.Err(); err != nil {
			return nil, err
		}
	}

	// 合并语义：显式订阅行是用户意志的唯一表达——凡有显式行的用户只按其
	// min_level 评估，绝不落入默认集（否则「显式订阅 min_level=critical」
	// 的用户会被 info 事件的默认兜底二次纳入，显式过滤形同虚设）。
	// 默认集仅补「本事件无任何显式行」的用户：目录 DefaultSub=true 且有
	// 启用通道且事件级别达标。
	out := make([]int64, 0, len(byEvent))
	for uid, minLevel := range byEvent {
		if requireChannel && !hasChannel[uid] {
			continue
		}
		if !requireChannel && disabledAccount[uid] {
			continue
		}
		if AtLeast(level, Level(minLevel)) {
			out = append(out, uid)
		}
	}
	if entry.DefaultSub {
		for uid := range hasChannel {
			if _, explicit := byEvent[uid]; explicit {
				continue
			}
			if disabled[uid] {
				continue // 显式停用=opt-out，不参与默认兜底
			}
			if AtLeast(level, entry.Level) {
				out = append(out, uid)
			}
		}
	}
	// 升序去重（map 遍历序不定；去重防御显式行与默认集理论上的交叠）。
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	deduped := out[:0]
	for i, uid := range out {
		if i == 0 || uid != out[i-1] {
			deduped = append(deduped, uid)
		}
	}
	return deduped, nil
}
