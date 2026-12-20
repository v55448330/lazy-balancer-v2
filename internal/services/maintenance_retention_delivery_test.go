package services

import (
	"context"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// 通知投递记录的保留期清理与审计/任务历史/安全事件/指标的保留清理是同一件事（每日按
// 保留期分批删除过期数据），合并为维护保留任务的一步，不再单独占一个任务。
func TestMaintenanceRetention_includesNotificationDeliveryCleanupAndNoStandaloneTask(t *testing.T) {
	te := newWireTestEngine(t)
	// Then 投递清理不再是独立任务。
	if meta, ok := te.Lookup("notification-delivery-retention"); ok {
		t.Fatalf("投递清理应并入维护保留任务，不应再独立注册: %+v", meta)
	}
	if meta, ok := te.Lookup(maintenanceRetentionTaskID); !ok {
		t.Fatal("维护保留任务必须仍然注册")
	} else if meta.IntervalSec != 86400 {
		t.Fatalf("维护保留任务节拍 = %ds, want 86400", meta.IntervalSec)
	}

	// And 其运行体包含投递清理这一步（从任务日志可辨）。
	if err := runMaintenanceRetentionRound(context.Background(), ""); err != nil {
		// 某些步骤在测试环境可能因未接线而跳过；轮末汇总只在真实失败时非空。
		t.Logf("round returned: %v", err)
	}
	log := readTaskLog(t, maintenanceRetentionTaskID)
	if !strings.Contains(log, "delivery") && !strings.Contains(log, "投递保留") {
		t.Fatalf("维护保留任务日志应包含投递清理步骤的留痕，实际：\n%s", log)
	}
}

// 原独立任务声明 RoleMasterOnly（投递数据单点在主节点，多节点并发清理互相干扰）。
// 并入维护保留任务后该契约转移到步骤内的角色门：从节点跑维护保留不得删除投递记录，
// 主节点跑才会删。维护任务本身仍是 RoleAny（其余步骤从节点也要跑）。
func TestMaintenanceRetention_deliveryCleanupOnlyRunsOnMaster(t *testing.T) {
	initRetentionCleanupDB(t)
	te := newWireTestEngine(t)
	ancient := time.Now().AddDate(0, 0, -60).UTC().Format("2006-01-02 15:04:05")
	seed := func() {
		t.Helper()
		if _, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id,event_type,level,title,status,created_at) VALUES (1,'task','info','old','sent',?)`, ancient); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		t.Helper()
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Given 从节点上一条早已过期的投递记录。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	te.SetRole(false)
	seed()
	if err := runMaintenanceRetentionRound(context.Background(), ""); err != nil {
		t.Logf("slave round: %v", err)
	}
	if got := count(); got != 1 {
		t.Fatalf("从节点不得清理投递记录：剩余 %d 行，want 1", got)
	}

	// When 同一批数据在主节点上跑维护保留。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	te.SetRole(true)
	if err := runMaintenanceRetentionRound(context.Background(), ""); err != nil {
		t.Logf("master round: %v", err)
	}
	// Then 过期投递被删除。
	if got := count(); got != 0 {
		t.Fatalf("主节点应清理过期投递记录：剩余 %d 行，want 0", got)
	}
}
