package db

import (
	"fmt"
	"strings"
	"testing"
)

// 升级面镜像真实时序：先在新代码形态上收敛（createTables + runMigrations），
// 再叠加上一构建遗留的三列 + 中间件形态的 cluster_version_global_config_update
// 触发器（UPDATE OF 列单与 WHEN 值变化守卫都点名遗留列，与
// internal/middleware/cluster_version.go 的生成形态同构）。SQLite 在
// DROP COLUMN 后重解析表上触发器，WHEN 引用被删列即整句失败——死列清理
// 必须先摘除中间件自有的 cluster_version_* 触发器（启动期按注册清单重装）。
func TestRunMigrationsDropsLegacyLazyIPFeedGlobalColumns(t *testing.T) {
	// Given a converged database, then upgraded with the three retired columns,
	// residual values and the middleware-shaped cluster trigger still referencing them.
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	// 真实存量库恒有 global_config 单例行——迁移链的读取前提。
	if _, err := database.Exec(`INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')`); err != nil {
		t.Fatal(err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("converge migrations: %v", err)
	}
	columns := []string{"lazy_ip_feed_enabled", "lazy_ip_feed_enable_migrated", "lazy_ip_feed_reset_pending"}
	for _, column := range columns {
		if _, err := database.Exec(fmt.Sprintf(`ALTER TABLE global_config ADD COLUMN %s BOOLEAN NOT NULL DEFAULT FALSE`, column)); err != nil {
			t.Fatalf("add legacy %s: %v", column, err)
		}
	}
	if _, err := database.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1,lazy_ip_feed_enable_migrated=1,lazy_ip_feed_reset_pending=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// 与中间件安装器同形态：OF 列单含遗留列，WHEN 值变化守卫逐列引用
	//（OLD.col IS NOT NEW.col）——这正是让 DROP COLUMN 失败的引用形态。
	ofColumns := append([]string{"sync_users", "access_log_format", "task_log_size_mb"}, columns...)
	valueChange := make([]string, 0, len(ofColumns))
	for _, column := range ofColumns {
		valueChange = append(valueChange, fmt.Sprintf("OLD.%s IS NOT NEW.%s", column, column))
	}
	trigger := fmt.Sprintf(`CREATE TRIGGER cluster_version_global_config_update
		AFTER UPDATE OF %s
		ON global_config
		WHEN OLD.cluster_version IS NEW.cluster_version AND COALESCE(NEW.is_master,1)=1 AND (%s)
		BEGIN
			UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1;
		END`, strings.Join(ofColumns, ","), strings.Join(valueChange, " OR "))
	if _, err := database.Exec(trigger); err != nil {
		t.Fatalf("install middleware-shaped trigger: %v", err)
	}

	// When startup migrations run. Then every retired column is dropped while the row survives.
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	for _, column := range columns {
		var count int
		if err := database.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name=?`, column).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("retired global_config.%s still exists", column)
		}
	}
	var id int
	if err := database.QueryRow(`SELECT id FROM global_config WHERE id=1`).Scan(&id); err != nil {
		t.Fatalf("global config row must survive: %v", err)
	}
	var triggers int
	if err := database.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='cluster_version_global_config_update'`).Scan(&triggers); err != nil {
		t.Fatal(err)
	}
	if triggers != 0 {
		t.Errorf("stale middleware trigger must be removed by the migration (middleware reinstalls fresh at boot)")
	}

	// A second startup is idempotent.
	if err := runMigrations(); err != nil {
		t.Fatalf("second migration run: %v", err)
	}
}
