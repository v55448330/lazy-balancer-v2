package services

// Lazy 威胁库更新排程（global_config lazysoft_schedule_days/time）随集群快照
// 传播：主节点保存的排程进入同步列/快照模型/快照装载/从端应用四面，从节点
// 升主后 rule-pack-update 按原主排程调度，而不是本地旧值或默认 04:00。

import (
	"context"
	"database/sql"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestClusterSnapshot_carriesLazySoftSchedule(t *testing.T) {
	cluster, _ := newClusterTestService(t)
	if err := SetLazySoftSchedule([]int{2, 4}, "05:30"); err != nil {
		t.Fatalf("SetLazySoftSchedule: %v", err)
	}

	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	settings := snapshot.BasicSettings
	if settings.LazySoftScheduleDays == nil || *settings.LazySoftScheduleDays != "2,4" ||
		settings.LazySoftScheduleTime == nil || *settings.LazySoftScheduleTime != "05:30" {
		t.Fatalf("快照必须携带 Lazy 排程两列: %+v", settings)
	}
}

func TestUpdateSnapshotSettings_lazySoftScheduleAppliedWhenPresent(t *testing.T) {
	_, database := newClusterTestService(t)
	ctx := context.Background()
	days, hhmm := "1,3,5", "23:15"
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := models.ClusterSnapshot{BasicSettings: models.ClusterBasicSettings{
		LazySoftScheduleDays: &days,
		LazySoftScheduleTime: &hhmm,
	}}
	if err := updateSnapshotSettings(ctx, tx, settings); err != nil {
		t.Fatalf("apply settings: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	gotDays, gotTime := readLazySoftScheduleColumns(t, database)
	if gotDays != days || gotTime != hhmm {
		t.Fatalf("从端落库=(%q,%q), want (%q,%q)——快照携带的排程必须应用", gotDays, gotTime, days, hhmm)
	}
}

func TestUpdateSnapshotSettings_lazySoftScheduleAbsentPreservesLocal(t *testing.T) {
	_, database := newClusterTestService(t)
	ctx := context.Background()
	if _, err := database.Exec(`UPDATE global_config SET lazysoft_schedule_days='7', lazysoft_schedule_time='06:00' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// 旧主端快照缺该组字段（nil 指针）：跳过写入，保留从端本地值，不清零。
	if err := updateSnapshotSettings(ctx, tx, models.ClusterSnapshot{}); err != nil {
		t.Fatalf("apply settings: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	gotDays, gotTime := readLazySoftScheduleColumns(t, database)
	if gotDays != "7" || gotTime != "06:00" {
		t.Fatalf("旧主端缺席时从端本地排程必须保留=(%q,%q), want (7,06:00)", gotDays, gotTime)
	}
}

// 快照 → 从端漂移 → apply → 从端库与读侧单源全部收敛到主端值（升主后
// lazySoftNextUpdateSlot 经 LazySoftSchedule() 求值，必须拿到原主排程）。
func TestClusterSync_lazySoftSchedulePropagates(t *testing.T) {
	cluster, database, syncService, bump := syncSemanticsEnv(t)
	ctx := context.Background()

	if err := SetLazySoftSchedule([]int{2, 4}, "05:30"); err != nil {
		t.Fatal(err)
	}
	bump(300)

	snap := snapshotAsMaster(t, cluster, database)
	// 从端本地值已漂移（模拟从未收到排程的存量从端）
	if _, err := database.Exec(`UPDATE global_config SET lazysoft_schedule_days='7', lazysoft_schedule_time='06:00' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := syncService.applySnapshot(ctx, snap); err != nil {
		t.Fatalf("apply: %v", err)
	}

	gotDays, gotTime := readLazySoftScheduleColumns(t, database)
	if gotDays != "2,4" || gotTime != "05:30" {
		t.Fatalf("升主后 Lazy 排程=(%q,%q), want (2,4,05:30)（主端排程须随快照到达从端）", gotDays, gotTime)
	}
	days, hhmm := LazySoftSchedule()
	if len(days) != 2 || days[0] != 2 || days[1] != 4 || hhmm != "05:30" {
		t.Fatalf("读侧单源 LazySoftSchedule()=(%v,%q), want ([2 4],05:30)", days, hhmm)
	}
}

func readLazySoftScheduleColumns(t *testing.T, database *sql.DB) (string, string) {
	t.Helper()
	var days, hhmm string
	if err := database.QueryRow(`SELECT COALESCE(lazysoft_schedule_days,''), COALESCE(lazysoft_schedule_time,'') FROM global_config WHERE id=1`).Scan(&days, &hhmm); err != nil {
		t.Fatalf("read lazysoft schedule columns: %v", err)
	}
	return days, hhmm
}
