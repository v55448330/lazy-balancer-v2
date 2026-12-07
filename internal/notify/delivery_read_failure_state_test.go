package notify

// 读失败状态推进只作用于 pending 行：markDeliveryReadFailure 不得把已收口
// （dead/failed/sent/partial）的投递行改写回 pending——状态机写明在 WHERE 里，
// 不依赖「投递循环单 goroutine」这一调用约定。

import (
	"errors"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestMarkDeliveryReadFailure_leavesNonPendingRowUntouched(t *testing.T) {
	newNotifyTestDB(t)

	// Given 一条已收口为 dead、attempts=3、带旧原因的投递行。
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, error, created_at)
		VALUES (7, 'cert.failed', 'critical', 'c', 'b', 'dead', 3, '旧原因', datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()

	// When 对它调用读失败推进。
	markDeliveryReadFailure(id, lookupFailureChannels, errors.New("x"))

	// Then 行终态不变。
	var status, errMsg string
	var attempts int
	if err := db.DB.QueryRow(`SELECT status, COALESCE(error,''), attempts FROM notification_deliveries WHERE id=?`, id).Scan(&status, &errMsg, &attempts); err != nil {
		t.Fatal(err)
	}
	if status != "dead" || attempts != 3 || errMsg != "旧原因" {
		t.Fatalf("非 pending 行被改写: status=%s attempts=%d error=%q, want dead/3/旧原因", status, attempts, errMsg)
	}
}
