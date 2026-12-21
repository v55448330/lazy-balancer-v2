package services

import (
	"context"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// 云备份计划与本地自动备份同一组字段（频率 / 备份时间 / 日期 / 保留份数 / 备份范围），
// 调度走同一套日历槽推算：到点执行、停机跨槽补跑、运行后从已执行的槽步进。

func enableCloudBackupSwitch(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=1 WHERE id=1`); err != nil {
		t.Fatalf("enable cloud backup switch: %v", err)
	}
}

func setCloudBackupLastRun(t *testing.T, at time.Time) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE lazysoft_cloud_backup_state SET last_run_at=? WHERE id=1`, at.UTC().Format(crsTimeLayout)); err != nil {
		t.Fatalf("seed cloud backup last run: %v", err)
	}
}

func TestCloudBackupPlan_defaultsPersistAndRejectInvalidShapes(t *testing.T) {
	setupIsolatedDBWithMetrics(t)

	// Given: 默认关闭，计划与本地自动备份的治理默认同源。
	enabled, plan, err := CloudBackupSettings()
	if err != nil {
		t.Fatal(err)
	}
	if enabled || plan != DefaultCloudBackupPlan() {
		t.Fatalf("默认计划不符: enabled=%v plan=%+v want=%+v", enabled, plan, DefaultCloudBackupPlan())
	}

	// When: 保存一份完整计划
	want := CloudBackupPlan{Frequency: "weekly", Time: "04:30", Day: 3, Keep: 9, Sections: `["rules","security"]`}
	if err := SetCloudBackupSettings(false, want); err != nil {
		t.Fatal(err)
	}
	// Then: 逐字段持久化
	if _, got, err := CloudBackupSettings(); err != nil || got != want {
		t.Fatalf("计划未持久化: got=%+v err=%v", got, err)
	}

	// 全形状：每一种畸形计划都被拒绝，且不覆盖已保存的计划。
	for name, bad := range map[string]CloudBackupPlan{
		"频率不在三档":    {Frequency: "hourly", Time: "03:00", Day: 1, Keep: 7, Sections: `["rules"]`},
		"时刻不是两位补零":  {Frequency: "daily", Time: "3:00", Day: 1, Keep: 7, Sections: `["rules"]`},
		"每周日期越界":    {Frequency: "weekly", Time: "03:00", Day: 8, Keep: 7, Sections: `["rules"]`},
		"每月日期为零":    {Frequency: "monthly", Time: "03:00", Day: 0, Keep: 7, Sections: `["rules"]`},
		"每月日期超过 28": {Frequency: "monthly", Time: "03:00", Day: 29, Keep: 7, Sections: `["rules"]`},
		"保留份数为零":    {Frequency: "daily", Time: "03:00", Day: 1, Keep: 0, Sections: `["rules"]`},
		"保留份数为负":    {Frequency: "daily", Time: "03:00", Day: 1, Keep: -1, Sections: `["rules"]`},
		"保留份数超过 90": {Frequency: "daily", Time: "03:00", Day: 1, Keep: cloudBackupKeepMax + 1, Sections: `["rules"]`},
		"备份范围为空":    {Frequency: "daily", Time: "03:00", Day: 1, Keep: 7, Sections: `[]`},
		"备份范围缺省":    {Frequency: "daily", Time: "03:00", Day: 1, Keep: 7, Sections: ``},
		"备份范围不是数组":  {Frequency: "daily", Time: "03:00", Day: 1, Keep: 7, Sections: `{"rules":true}`},
		"备份范围元素非串":  {Frequency: "daily", Time: "03:00", Day: 1, Keep: 7, Sections: `["rules",1]`},
	} {
		if err := SetCloudBackupSettings(false, bad); err == nil {
			t.Fatalf("%s: 应被拒绝: %+v", name, bad)
		}
	}
	if _, got, _ := CloudBackupSettings(); got != want {
		t.Fatalf("被拒绝的写入不得落库: %+v", got)
	}
}

func TestNextCloudBackupSlot_catchesUpMissedSlotAndStepsAfterRun(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	if err := SetCloudBackupSettings(false, CloudBackupPlan{Frequency: "daily", Time: "03:00", Day: 1, Keep: 7, Sections: `["rules"]`}); err != nil {
		t.Fatal(err)
	}
	loc := CurrentLocation()
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, loc)
	today := time.Date(2026, 12, 20, 3, 0, 0, 0, loc)

	// Given: 开关关闭 → 零槽（与本地自动备份同口径）。
	if _, ok := nextCloudBackupSlot(now); ok {
		t.Fatal("关闭时应零槽")
	}

	// When: 开启且今天 03:00 的槽未被 last_run 覆盖 → 补跑该槽。
	enableCloudBackupSwitch(t)
	if got, ok := nextCloudBackupSlot(now); !ok || !got.Equal(today) {
		t.Fatalf("漏跑的槽应被补跑: ok=%v got=%v want=%v", ok, got, today)
	}

	// When: 该槽已执行（last_run 晚于槽）→ 从已执行的槽步进到明天，而不是恒 +24h。
	setCloudBackupLastRun(t, today.Add(5*time.Minute))
	if got, ok := nextCloudBackupSlot(now); !ok || !got.Equal(today.AddDate(0, 0, 1)) {
		t.Fatalf("已执行的槽应步进到下一槽: ok=%v got=%v", ok, got)
	}

	// When: 周计划的日期被带外写成越界值 → 读侧收敛到默认 1，调度不得静默停摆。
	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_frequency='weekly', cloud_backup_day=9 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	setCloudBackupLastRun(t, time.Date(2026, 12, 20, 0, 0, 0, 0, loc))
	if _, ok := nextCloudBackupSlot(now); !ok {
		t.Fatal("周计划日期越界时应按默认日期继续排程")
	}
}

func TestRunCloudBackupTask_exportsConfiguredSections(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })

	// Given: 计划只备份负载规则与安全防护；导出器收到的是库里存的备份范围原文。
	if err := SetCloudBackupSettings(true, CloudBackupPlan{Frequency: "daily", Time: "03:00", Day: 1, Keep: 7, Sections: `["rules","security"]`}); err != nil {
		t.Fatal(err)
	}
	var exportedSections string
	SetCloudBackupExporter(func(_ context.Context, sectionsRaw string) ([]byte, []string, error) {
		exportedSections = sectionsRaw
		return []byte("LBBAK"), []string{"rules", "security"}, nil
	})
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if _, created, err := EnsureTenantKey(context.Background()); err != nil || !created {
		t.Fatalf("explicit tenant-key setup: created=%v err=%v", created, err)
	}

	// When
	if err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
		t.Fatalf("run: %v", err)
	}

	// Then
	if exportedSections != `["rules","security"]` {
		t.Fatalf("导出器应收到计划里的备份范围: %q", exportedSections)
	}
	if len(cloud.lastInit.Sections) != 2 {
		t.Fatalf("云端应收到两个分区: %+v", cloud.lastInit)
	}
}
