package db

import (
	"testing"
)

// 云备份计划从「间隔小时」换成与本地自动备份同形的日历计划（频率 / 备份时间 /
// 日期 / 范围）：升级时补四列并按旧值一次性映射（备份时间与范围取本地计划），
// 保留份数收敛到 1–90（90 是云端与用户端共同的硬上限），随后删除旧列；二次启动零写。经真实的重启迁移路径验证
//（reopenDatabaseForTest 走 Initialize → runMigrations）。

func globalConfigColumnExists(t *testing.T, column string) bool {
	t.Helper()
	var count int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name=?`, column).Scan(&count); err != nil {
		t.Fatalf("inspect column %s: %v", column, err)
	}
	return count > 0
}

func readCloudBackupPlan(t *testing.T) (frequency, hhmm, sections string, day, keep int) {
	t.Helper()
	if err := DB.QueryRow(`SELECT cloud_backup_frequency, cloud_backup_time, cloud_backup_day, cloud_backup_sections, cloud_backup_keep FROM global_config WHERE id=1`).
		Scan(&frequency, &hhmm, &day, &sections, &keep); err != nil {
		t.Fatalf("read cloud backup plan: %v", err)
	}
	return frequency, hhmm, sections, day, keep
}

func TestInitialize_cloudBackupPlanMapsLegacyIntervalAndDropsColumn(t *testing.T) {
	for name, tc := range map[string]struct {
		legacyHours   int
		wantFrequency string
		wantDay       int
	}{
		"每周间隔沿用本地周计划的日期": {legacyHours: 168, wantFrequency: "weekly", wantDay: 3},
		"每日及更短间隔归一为每天":   {legacyHours: 6, wantFrequency: "daily", wantDay: 1},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			preserveDatabaseHandles(t)
			if err := Initialize(dir); err != nil {
				t.Fatalf("initialize database: %v", err)
			}
			t.Cleanup(func() { drainSystemAuditBuffer() })

			// Given: 升级前的库——四个计划列不存在，旧「间隔小时」列仍在，保留份数超出新上限。
			// 版本触发器的列单引用这四列，按启动迁移同一入口删除（先摘触发器再删列）。
			for _, col := range []string{"cloud_backup_frequency", "cloud_backup_time", "cloud_backup_day", "cloud_backup_sections"} {
				dropped, err := dropColumnIfExists("global_config", col)
				if err != nil || !dropped {
					t.Fatalf("drop %s: dropped=%v err=%v", col, dropped, err)
				}
			}
			if _, err := DB.Exec(`ALTER TABLE global_config ADD COLUMN cloud_backup_interval_hours INTEGER DEFAULT 24`); err != nil {
				t.Fatalf("add legacy interval column: %v", err)
			}
			if _, err := DB.Exec(`UPDATE global_config SET cloud_backup_interval_hours=?, cloud_backup_keep=150,
				auto_backup_frequency='weekly', auto_backup_day=3, auto_backup_time='04:30', auto_backup_sections='["users","rules"]' WHERE id=1`, tc.legacyHours); err != nil {
				t.Fatalf("seed legacy settings: %v", err)
			}
			if err := Close(); err != nil {
				t.Fatalf("close database before restart: %v", err)
			}

			// When: 以升级后的版本重启
			reopenDatabaseForTest(t, dir)

			// Then: 备份时间与范围取本地计划；保留份数收敛到硬上限 90（90 以内的用户设置不动）；旧列删除。
			frequency, hhmm, sections, day, keep := readCloudBackupPlan(t)
			if frequency != tc.wantFrequency || hhmm != "04:30" || day != tc.wantDay || sections != `["users","rules"]` || keep != 90 {
				t.Fatalf("migrated plan = %s %s %d %s %d", frequency, hhmm, day, sections, keep)
			}
			if globalConfigColumnExists(t, "cloud_backup_interval_hours") {
				t.Fatal("旧的间隔小时列应删除")
			}

			// And: 再次重启零写（列已在位、旧列已删、保留份数已收敛）。
			if err := Close(); err != nil {
				t.Fatalf("close database before second restart: %v", err)
			}
			before := startupMigrationWriteStatements.Load()
			reopenDatabaseForTest(t, dir)
			if after := startupMigrationWriteStatements.Load(); after != before {
				t.Fatalf("二次启动不得再写: before=%d after=%d", before, after)
			}
		})
	}
}

func TestInitialize_cloudBackupPlanWithoutLegacyColumnUsesDefaults(t *testing.T) {
	// Given: 全新库（建表语句已含四个计划列，从未有过旧的间隔小时列）
	dir := t.TempDir()
	preserveDatabaseHandles(t)
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })

	// Then: 治理默认值在位，重启零写。
	frequency, hhmm, _, day, _ := readCloudBackupPlan(t)
	if frequency != DefaultAutoBackupFrequency || hhmm != DefaultAutoBackupTime || day != DefaultAutoBackupDay {
		t.Fatalf("fresh defaults = %s %s %d", frequency, hhmm, day)
	}
	if globalConfigColumnExists(t, "cloud_backup_interval_hours") {
		t.Fatal("全新库不得有旧的间隔小时列")
	}
	if err := Close(); err != nil {
		t.Fatalf("close database before restart: %v", err)
	}
	before := startupMigrationWriteStatements.Load()
	reopenDatabaseForTest(t, dir)
	if after := startupMigrationWriteStatements.Load(); after != before {
		t.Fatalf("全新库重启不得触发迁移写入: before=%d after=%d", before, after)
	}
}
