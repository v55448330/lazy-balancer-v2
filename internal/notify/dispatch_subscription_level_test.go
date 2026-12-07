package notify

// 启用行带空级别（界面组开关重新打开时沿用了停用行的空级别）必须照常投递：
// 空串=未设门槛。只勾部分事件保存会把未勾选事件落成「停用 + 空级别」行，
// 组开关关再开后整组启用——这些行的 warn/info 事件不得被当成「只收严重级」。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestSubscribersFor_enabledRowWithEmptyMinLevelReceivesWarnAndInfo(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (7, 'webhook', 'w7', '{"url":"http://127.0.0.1:1/x"}', 1)`)
	// Given 两条启用行级别为空串（组开关打开后的历史形态）
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled) VALUES (7, ?, '', 1), (7, ?, '', 1)`,
		EvtCertExpiryWarning, EvtCertIssued)

	// When/Then warn 级事件落 pending
	dispatch(Event{Type: EvtCertExpiryWarning, Level: LevelWarn, Title: "证书临期预警", Body: "b",
		Fields: map[string]string{"1": "a.example", "2": "d", "3": "3"}})
	if got := pendingRowCount(t, 7, EvtCertExpiryWarning); got != 1 {
		t.Fatalf("warn 级事件 pending 行=%d, want 1（空级别启用行不得被过滤）", got)
	}
	// When/Then info 级事件同样落 pending
	dispatch(Event{Type: EvtCertIssued, Level: LevelInfo, Title: "证书签发成功", Body: "b"})
	if got := pendingRowCount(t, 7, EvtCertIssued); got != 1 {
		t.Fatalf("info 级事件 pending 行=%d, want 1（空级别启用行不得被过滤）", got)
	}
}

// 回归形状：停用行（空级别 + enabled=0）仍按用户意志排除默认兜底——空串放行
// 只对启用行生效。
func TestSubscribersFor_disabledRowWithEmptyMinLevelStillOptsOut(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (7, 'webhook', 'w7', '{"url":"http://127.0.0.1:1/x"}', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled) VALUES (7, ?, '', 0)`, EvtUserStatusChanged)

	dispatch(Event{Type: EvtUserStatusChanged, Level: LevelWarn, Title: "用户状态变更", Body: "b"})
	if got := pendingRowCount(t, 7, EvtUserStatusChanged); got != 0 {
		t.Fatalf("停用行不得落 pending：got %d", got)
	}
}
