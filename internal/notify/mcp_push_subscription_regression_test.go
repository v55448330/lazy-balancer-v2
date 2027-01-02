package notify

import (
	"sync"
	"testing"
	"time"
)

// 显式订阅（enabled=1、级别达标、非显式空选）的用户即使没有任何启用通知通道
// （从未建通道或名下通道全部 enabled=0），也必须收到 MCP 实时推送；显式空选、
// 停用订阅、级别不达标、停用账号不推；DefaultSub 无显式行且零启用通道时按 §8.5
// 不投递也不推送，有启用通道时正常投递与推送。所有推送用户均不落 pending 投递行
// 除非其命中启用通道（通道投递行仍按启用通道子集产生）。
func TestDispatch_ExplicitSubscriberWithoutEnabledChannelReceivesPush(t *testing.T) {
	ensureBusStoppedForTest(t)
	database := newNotifyTestDB(t)

	mustExec(t, database, `INSERT INTO users (id, username, role, is_enabled) VALUES
		(101,'u101','user',1),(102,'u102','user',1),(103,'u103','user',1),(104,'u104','user',1),
		(105,'u105','user',1),(106,'u106','user',0),(107,'u107','user',1),(108,'u108','user',1)`)
	// 通道：102 全停用；103、104、105、107 各有启用通道；101、106、108 无启用通道。
	mustExec(t, database, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(102,'webhook','off','http://127.0.0.1:1/off',0),
		(103,'webhook','on103','http://127.0.0.1:1/103',1),
		(104,'webhook','on104','http://127.0.0.1:1/104',1),
		(105,'webhook','on105','http://127.0.0.1:1/105',1),
		(107,'webhook','on107','http://127.0.0.1:1/107',1)`)
	// EvtUserStatusChanged 目录默认级别 warn、DefaultSub=true。
	mustExec(t, database, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled, channel_ids) VALUES
		(101, ?, 'info', 1, ''),
		(102, ?, 'warn', 1, ''),
		(103, ?, 'info', 1, '[]'),
		(104, ?, 'info', 0, ''),
		(105, ?, 'critical', 1, ''),
		(106, ?, 'info', 1, '')`, EvtUserStatusChanged, EvtUserStatusChanged, EvtUserStatusChanged, EvtUserStatusChanged, EvtUserStatusChanged, EvtUserStatusChanged)

	var mu sync.Mutex
	pushed := map[int64]int{}
	RegisterPushHook(func(uid int64, _ Message) {
		mu.Lock()
		pushed[uid]++
		mu.Unlock()
	})
	t.Cleanup(func() { RegisterPushHook(nil) })

	dispatch(Event{Type: EvtUserStatusChanged, Level: LevelWarn, Title: "t", Body: "b"})

	// 等待预期 4 个收件人（101、102、107）到达后留窗口确认无多余推送。
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := pushed[101] + pushed[102] + pushed[107]
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	gotPush := map[int64]int{}
	for k, v := range pushed {
		gotPush[k] = v
	}
	mu.Unlock()

	wantPush := map[int64]int{101: 1, 102: 1, 107: 1}
	for uid := int64(101); uid <= 108; uid++ {
		if gotPush[uid] != wantPush[uid] {
			t.Errorf("user %d MCP 推送次数=%d, want %d（全部推送分布=%v）", uid, gotPush[uid], wantPush[uid], gotPush)
		}
	}

	wantPending := map[int64]int{107: 1}
	for uid := int64(101); uid <= 108; uid++ {
		if got := pendingRowCount(t, uid, EvtUserStatusChanged); got != wantPending[uid] {
			t.Errorf("user %d pending 投递行数=%d, want %d（通道投递仍按启用通道展开）", uid, got, wantPending[uid])
		}
	}
}
