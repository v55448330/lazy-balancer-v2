package db

// 逐源自动更新偏好迁移：自 lazysoft_ip_feed 运行态表迁入 global_config
// （随集群快照 users 节与配置备份传播）。存量值必须忠实迁移；真实变化须
// 递增 cluster_version——迁移期版本触发器尚未安装（安装点在 main 的
// middleware 初始化），不显式 bump 会让已关闭的源等到下一次无关语义变更
// 才传播，升主窗口内自动轮仍按默认开启重同步。

import (
	"testing"
)

func TestMigrateLazySoftAutoUpdatePrefs_copiesLegacyValuesAndBumpsVersion(t *testing.T) {
	oldDB, oldMetricsDB := DB, MetricsDB
	if err := Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() {
		_ = Close()
		DB, MetricsDB = oldDB, oldMetricsDB
	})

	// Given 模拟存量库：旧运行态列仍在（fresh DDL 已不含，回补到库上模拟
	// 升级前形态），用户已关闭规则库源、地址库源保持开启。
	if _, err := DB.Exec(`ALTER TABLE lazysoft_ip_feed ADD COLUMN rule_packs_auto_update BOOLEAN NOT NULL DEFAULT TRUE`); err != nil {
		t.Fatal(err)
	}
	if _, err := DB.Exec(`ALTER TABLE lazysoft_ip_feed ADD COLUMN ip_feed_auto_update BOOLEAN NOT NULL DEFAULT TRUE`); err != nil {
		t.Fatal(err)
	}
	if _, err := DB.Exec(`UPDATE lazysoft_ip_feed SET rule_packs_auto_update=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	var versionBefore int64
	if err := DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionBefore); err != nil {
		t.Fatal(err)
	}

	// When
	if err := migrateLazySoftAutoUpdatePrefs(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	// Then：存量偏好忠实迁入 global_config；真实变化递增集群版本；再跑一次幂等。
	var rulePacks, ipFeed int
	if err := DB.QueryRow(`SELECT lazysoft_rule_packs_auto_update, lazysoft_ip_feed_auto_update FROM global_config WHERE id=1`).Scan(&rulePacks, &ipFeed); err != nil {
		t.Fatal(err)
	}
	if rulePacks != 0 || ipFeed != 1 {
		t.Fatalf("存量偏好迁移漂移: rule_packs=%d ip_feed=%d, want 0/1", rulePacks, ipFeed)
	}
	var versionAfter int64
	if err := DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionAfter); err != nil {
		t.Fatal(err)
	}
	if versionAfter != versionBefore+1 {
		t.Fatalf("偏好真实变化必须递增集群版本: %d → %d", versionBefore, versionAfter)
	}
	if err := migrateLazySoftAutoUpdatePrefs(); err != nil {
		t.Fatalf("migrate again: %v", err)
	}
	var versionRerun int64
	if err := DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionRerun); err != nil {
		t.Fatal(err)
	}
	if versionRerun != versionAfter {
		t.Fatalf("重复迁移不得重复递增集群版本: %d → %d", versionAfter, versionRerun)
	}
}

func TestMigrateLazySoftAutoUpdatePrefs_freshSchemaIsNoOp(t *testing.T) {
	oldDB, oldMetricsDB := DB, MetricsDB
	if err := Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() {
		_ = Close()
		DB, MetricsDB = oldDB, oldMetricsDB
	})

	var versionBefore int64
	if err := DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionBefore); err != nil {
		t.Fatal(err)
	}
	if err := migrateLazySoftAutoUpdatePrefs(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var versionAfter int64
	if err := DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&versionAfter); err != nil {
		t.Fatal(err)
	}
	if versionAfter != versionBefore {
		t.Fatalf("旧列已不存在的库不得迁移或递增版本: %d → %d", versionBefore, versionAfter)
	}
}
