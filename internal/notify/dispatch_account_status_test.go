package notify

// 停用账号（users.is_enabled=0）不进通知收件面：发送路径在发送时检查账号状态，
// 重新启用即恢复（不做停用时的状态改写）。users 行缺失（测试夹具/已级联删除的
// 账号）不等于停用——沿用既有投递行为。

import (
	"context"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// seedAccountStatusFixture：user 1 启用、user 2 停用，各一条启用 webhook 通道；
// user 3 无 users 行但有启用通道（夹具形态，必须照常投递）。
func seedAccountStatusFixture(t *testing.T) {
	t.Helper()
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (1,'alice','user',1),(2,'bob','user',0)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(1, 'webhook', 'alice-hook', '{"url":"http://127.0.0.1:1/a"}', 1),
		(2, 'webhook', 'bob-hook', '{"url":"http://127.0.0.1:1/b"}', 1),
		(3, 'webhook', 'ghost-hook', '{"url":"http://127.0.0.1:1/c"}', 1)`)
}

func pendingRowCount(t *testing.T, userID int64, eventType string) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=? AND event_type=?`, userID, eventType).Scan(&n); err != nil {
		t.Fatalf("count deliveries user=%d event=%s: %v", userID, eventType, err)
	}
	return n
}

func TestSubscribersFor_skipsDisabledAccount(t *testing.T) {
	newNotifyTestDB(t)
	seedAccountStatusFixture(t)

	// When 默认订阅的 warn 级事件选订阅者
	subs, err := subscribersFor(EvtUserStatusChanged, LevelWarn)
	if err != nil {
		t.Fatalf("subscribersFor: %v", err)
	}
	// Then 停用账号不在收件面；启用账号与无 users 行的夹具账号照常
	want := map[int64]bool{1: true, 3: true}
	if len(subs) != len(want) {
		t.Fatalf("订阅者集合=%v, want %v（停用账号 2 不得在收件面）", subs, []int64{1, 3})
	}
	for _, uid := range subs {
		if !want[uid] {
			t.Fatalf("订阅者集合=%v 含非预期账号 %d", subs, uid)
		}
	}

	// 重新启用后恢复（发送时检查，无状态改写）
	mustExec(t, db.DB, `UPDATE users SET is_enabled=1 WHERE id=2`)
	subs, err = subscribersFor(EvtUserStatusChanged, LevelWarn)
	if err != nil {
		t.Fatalf("subscribersFor after re-enable: %v", err)
	}
	if len(subs) != 3 {
		t.Fatalf("重新启用后订阅者集合=%v, want [1 2 3]", subs)
	}
}

func TestDispatch_skipsDisabledAccount(t *testing.T) {
	newNotifyTestDB(t)
	seedAccountStatusFixture(t)

	// When 停用动作本身发布的事件（界面停用后紧跟的那条提醒）
	dispatch(Event{Type: EvtUserStatusChanged, Level: LevelWarn, Title: "用户状态变更", Body: "b"})

	// Then 启用账号落 pending；停用账号零行；无 users 行的夹具账号照常
	if got := pendingRowCount(t, 1, EvtUserStatusChanged); got != 1 {
		t.Fatalf("启用账号 pending 行=%d, want 1", got)
	}
	if got := pendingRowCount(t, 2, EvtUserStatusChanged); got != 0 {
		t.Fatalf("停用账号 pending 行=%d, want 0（停用账号不收事件通知）", got)
	}
	if got := pendingRowCount(t, 3, EvtUserStatusChanged); got != 1 {
		t.Fatalf("无 users 行账号 pending 行=%d, want 1（行缺失≠停用）", got)
	}
}

func TestChannelsForUser_disabledAccountHasNoDeliverableChannels(t *testing.T) {
	newNotifyTestDB(t)
	seedAccountStatusFixture(t)

	// Then 停用账号在发送时拿不到可投递通道（停用前已入队的行不再外发）
	chDisabled, err := channelsForUser(2)
	if err != nil {
		t.Fatalf("channelsForUser(disabled): %v", err)
	}
	if len(chDisabled) != 0 {
		t.Fatalf("停用账号可投递通道=%d, want 0: %+v", len(chDisabled), chDisabled)
	}
	// 回归形状：启用账号与无 users 行的夹具账号不受影响
	for _, uid := range []int64{1, 3} {
		chs, err := channelsForUser(uid)
		if err != nil {
			t.Fatalf("channelsForUser(%d): %v", uid, err)
		}
		if len(chs) != 1 {
			t.Fatalf("账号 %d 可投递通道=%d, want 1", uid, len(chs))
		}
	}
	// 重新启用即恢复
	mustExec(t, db.DB, `UPDATE users SET is_enabled=1 WHERE id=2`)
	chReenabled, err := channelsForUser(2)
	if err != nil {
		t.Fatalf("channelsForUser(re-enabled): %v", err)
	}
	if len(chReenabled) != 1 {
		t.Fatalf("重新启用后可投递通道=%d, want 1", len(chReenabled))
	}
}

func TestDeliverDailyForAll_skipsDisabledAccount(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `CREATE TABLE notification_daily (user_id INTEGER PRIMARY KEY, config TEXT NOT NULL DEFAULT '', updated_at TEXT)`)
	seedAccountStatusFixture(t)
	// 无 users 行的夹具账号：日报候选集=「有配置行 ∪ 无配置行的 users」，
	// 给它一条配置行才会进候选集（行缺失≠停用，必须照常投递）。
	mustExec(t, db.DB, `INSERT INTO notification_daily (user_id, config) VALUES (3, '{"enabled":true}')`)
	old := dailyDataCollector
	dailyDataCollector = func(context.Context, time.Time) (DailyData, error) {
		return DailyData{Date: "2026-12-06", Requests: 1}, nil
	}
	t.Cleanup(func() { dailyDataCollector = old })

	// When 日报轮（手动全员形态）
	n, err := DeliverDailyForAll(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("DeliverDailyForAll: %v", err)
	}
	// Then 只给启用账号落行
	if n != 2 || dailyRows(t, 1) != 1 || dailyRows(t, 3) != 1 {
		t.Fatalf("日报 rendered=%d rows(1)=%d rows(3)=%d, want 2/1/1", n, dailyRows(t, 1), dailyRows(t, 3))
	}
	if got := dailyRows(t, 2); got != 0 {
		t.Fatalf("停用账号日报行=%d, want 0", got)
	}

	// 重新启用后恢复
	mustExec(t, db.DB, `UPDATE users SET is_enabled=1 WHERE id=2`)
	if _, err := DeliverDailyForAll(context.Background(), time.Now()); err != nil {
		t.Fatalf("DeliverDailyForAll after re-enable: %v", err)
	}
	if got := dailyRows(t, 2); got != 1 {
		t.Fatalf("重新启用后停用账号日报行=%d, want 1", got)
	}
}

func TestAllDailySendTimes_ignoresDisabledAccounts(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `CREATE TABLE notification_daily (user_id INTEGER PRIMARY KEY, config TEXT NOT NULL DEFAULT '', updated_at TEXT)`)
	// Given 停用账号是唯一配置 18:30 槽的用户；启用账号用默认 09:00
	mustExec(t, db.DB, `INSERT INTO users (id, username, is_enabled) VALUES (1,'alice',1),(2,'bob',0)`)
	mustExec(t, db.DB, `INSERT INTO notification_daily (user_id, config) VALUES (2, '{"enabled":true,"send_time":"18:30"}')`)

	times, err := AllDailySendTimes()
	if err != nil {
		t.Fatalf("AllDailySendTimes: %v", err)
	}
	if len(times) != 1 || times[0] != "09:00" {
		t.Fatalf("槽集合=%v, want [09:00]（停用账号的槽不得进入调度）", times)
	}
}

// 谓词要能贴在外层同样使用别名 u 的查询上（handlers 的 users 表查询形态）：
// 内部别名不得与外层撞名——撞名时 u.id=u.id 恒真，子查询退化成「取表里第一行
// 的状态」，停用账号过滤整体失效。
func TestAccountDeliverableSQL_worksWithOuterAliasU(t *testing.T) {
	newNotifyTestDB(t)
	seedAccountStatusFixture(t)

	rows, err := db.DB.Query(`SELECT u.id FROM users u WHERE ` + AccountDeliverableSQL("u.id") + ` ORDER BY u.id`)
	if err != nil {
		t.Fatalf("query with outer alias u: %v", err)
	}
	defer rows.Close()
	var got []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got = append(got, id)
	}
	if len(got) != 1 || got[0] != 1 {
		t.Fatalf("外层别名 u 下的可收件账号=%v, want [1]（停用账号 2 不得通过）", got)
	}
}
