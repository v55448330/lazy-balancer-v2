package handlers

// 自动封禁合并代际地板是节点本地运行态（主端合并代际门的重启恢复值）：
// 随配置备份搬运会让目标节点照抄源节点的代际视界——偏小则旧代证据重新可并
// （重复计数），偏大则误堵新代证据。与 auto_backup_last_run / applied_waf_ref_*
// 同族：导出剔除 + 导入跳过（configBackupProtectedConfigKeys 双消费点）。
// 节点本地表 autoban_merged_batches 同理不进备份表清单（表清单为固定枚举，
// 本测试钉住不得纳入）。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestAutobanMergeFloorConfigKeyProtected(t *testing.T) {
	newBackupTestHandlers(t)

	if !configBackupProtectedConfigKeys["autoban_merge_floor_version"] {
		t.Fatal("autoban_merge_floor_version 必须为保护键（节点本地合并代际运行态）")
	}
	var exists int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='autoban_merge_floor_version'`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists != 1 {
		t.Fatal("global_config.autoban_merge_floor_version 列缺失（保护键必须对应真实列）")
	}
	for _, table := range configBackupTables {
		if table == "autoban_merged_batches" {
			t.Fatal("autoban_merged_batches 是节点本地运行态表，不得进配置备份表清单")
		}
	}
	if _, ok := configBackupRuntimeTables["autoban_merged_batches"]; !ok {
		t.Fatal("autoban_merged_batches 必须显式归类为运行时表（防 schema 归类黑箱）")
	}
}
