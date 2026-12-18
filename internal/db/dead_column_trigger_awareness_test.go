package db

import (
	"fmt"
	"strings"
	"testing"
)

// 死列清理的触发器处置面：DROP COLUMN 后 SQLite 重解析表上全部触发器，
// WHEN/正文引用被删列即整句失败。dropColumnIfExists 必须在删列前处置触发器：
// cluster_version_* 归中间件所有（启动期按注册清单重装）→ 先摘除；
// 其他触发器引用被删列 → 保留触发器与列、告警继续启动；不引用的触发器不动。

func addLegacyProbeColumn(t *testing.T, column, triggerName string) {
	t.Helper()
	if _, err := DB.Exec(fmt.Sprintf(`ALTER TABLE global_config ADD COLUMN %s INTEGER NOT NULL DEFAULT 0`, column)); err != nil {
		t.Fatalf("add legacy probe column %s: %v", column, err)
	}
	if triggerName != "" {
		if _, err := DB.Exec(fmt.Sprintf(`CREATE TRIGGER %s AFTER UPDATE OF %s ON global_config
			WHEN OLD.%s IS NOT NEW.%s
			BEGIN
				UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1;
			END`, triggerName, column, column, column)); err != nil {
			t.Fatalf("install trigger %s: %v", triggerName, err)
		}
	}
}

func columnExists(t *testing.T, table, column string) bool {
	t.Helper()
	var count int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, table, column).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count != 0
}

func triggerExists(t *testing.T, name string) bool {
	t.Helper()
	var count int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name=?`, name).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count != 0
}

// 中间件自有触发器引用被删列：删列前摘除（启动期按注册清单重装），
// 列照常删除。
func TestDropColumnIfExists_dropsClusterTriggerReferencingColumn(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	addLegacyProbeColumn(t, "legacy_probe_cluster", "cluster_version_global_config_update")

	dropped, err := dropColumnIfExists("global_config", "legacy_probe_cluster")
	if err != nil {
		t.Fatalf("dropColumnIfExists: %v", err)
	}
	if !dropped {
		t.Fatalf("column must be dropped, got dropped=false")
	}
	if columnExists(t, "global_config", "legacy_probe_cluster") {
		t.Fatalf("retired column still exists")
	}
	if triggerExists(t, "cluster_version_global_config_update") {
		t.Fatalf("middleware-owned trigger must be removed before the drop (boot reinstall restores it)")
	}
	_ = database
}

// 非中间件触发器引用被删列：不删触发器、不删列、不报错——退役列不得
// brick 启动；告警由日志承担。
func TestDropColumnIfExists_unrelatedTriggerReferencingColumnKeepsColumnAndTrigger(t *testing.T) {
	openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	addLegacyProbeColumn(t, "legacy_probe_foreign", "legacy_app_trigger")

	dropped, err := dropColumnIfExists("global_config", "legacy_probe_foreign")
	if err != nil {
		t.Fatalf("dropColumnIfExists must not fail with a foreign trigger referencing the column: %v", err)
	}
	if dropped {
		t.Fatalf("column must be kept while a foreign trigger references it")
	}
	if !columnExists(t, "global_config", "legacy_probe_foreign") {
		t.Fatalf("column must survive until the foreign trigger is removed")
	}
	if !triggerExists(t, "legacy_app_trigger") {
		t.Fatalf("foreign trigger must be preserved verbatim")
	}
}

// 同表但不引用被删列的触发器保持原样，列照常删除。
func TestDropColumnIfExists_leavesNonReferencingTriggerUntouched(t *testing.T) {
	openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	addLegacyProbeColumn(t, "legacy_probe_bystander", "")
	if _, err := DB.Exec(`CREATE TRIGGER bystander_trigger AFTER UPDATE ON global_config WHEN 1 BEGIN SELECT 1; END`); err != nil {
		t.Fatalf("install bystander trigger: %v", err)
	}

	dropped, err := dropColumnIfExists("global_config", "legacy_probe_bystander")
	if err != nil {
		t.Fatalf("dropColumnIfExists: %v", err)
	}
	if !dropped {
		t.Fatalf("column must be dropped")
	}
	if !triggerExists(t, "bystander_trigger") {
		t.Fatalf("trigger that does not reference the column must stay untouched")
	}
}

// 引用判定以标识符边界对齐（status 不得命中 status_code，大小写不敏感）。
// 正文字符串字面量里的同名词按引用计（保守方向：宁保列告警，不误删）。
func TestTriggerSQLReferencesColumn_identifierBoundaries(t *testing.T) {
	cases := []struct {
		sql    string
		column string
		want   bool
	}{
		{"AFTER UPDATE OF status_code ON t", "status", false},
		{"AFTER UPDATE OF status ON t", "status", true},
		{"WHEN NEW.STATUS IS NOT OLD.status", "Status", true},
		{"AFTER UPDATE OF legacy_status ON t", "status", false},
		{"WHEN OLD.note IS NOT NEW.note BEGIN UPDATE t SET note='x' END", "status", false},
		{"", "status", false},
	}
	for _, tc := range cases {
		if got := triggerSQLReferencesColumn(tc.sql, tc.column); got != tc.want {
			t.Errorf("triggerSQLReferencesColumn(%q, %q)=%v, want %v", tc.sql, tc.column, got, tc.want)
		}
	}
}

// 规则级响应安全头八列的升级面（与 lazy_ipfeed 升级测试同时序）：收敛库上
// 叠加上一构建创建的八列与中间件形态的 cluster_version_lb_rules_update 触发器
// （OF 列单含八列；lb_rules 触发器无值变化守卫，WHEN 为主节点角色条件），
// runMigrations 必须成功删列、保行、摘除陈旧触发器，二次启动幂等。
func TestRunMigrationsDropsRetiredRuleHeaderColumnsOnUpgradedDatabase(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')`); err != nil {
		t.Fatal(err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("converge migrations: %v", err)
	}

	columns := []struct {
		name    string
		ddl     string
		setTo   string
		wantRow string
	}{
		{"security_headers_x_content_type_options", "TEXT NOT NULL DEFAULT 'off'", "'nosniff'", "nosniff"},
		{"security_headers_referrer_policy", "TEXT NOT NULL DEFAULT 'off'", "'no-referrer'", "no-referrer"},
		{"security_headers_x_frame_options", "TEXT NOT NULL DEFAULT 'off'", "'DENY'", "DENY"},
		{"security_headers_hsts_enabled", "INTEGER NOT NULL DEFAULT 0", "1", "1"},
		{"security_headers_hsts_max_age", "INTEGER NOT NULL DEFAULT 0", "31536000", "31536000"},
		{"security_headers_hsts_include_subdomains", "INTEGER NOT NULL DEFAULT 0", "1", "1"},
		{"security_headers_csp_mode", "TEXT NOT NULL DEFAULT 'off'", "'enforce'", "enforce"},
		{"security_headers_csp_value", "TEXT NOT NULL DEFAULT ''", "'default-src ''self'''", "default-src 'self'"},
	}
	names := make([]string, 0, len(columns))
	for _, column := range columns {
		names = append(names, column.name)
		if _, err := database.Exec(fmt.Sprintf(`ALTER TABLE lb_rules ADD COLUMN %s %s`, column.name, column.ddl)); err != nil {
			t.Fatalf("add legacy %s: %v", column.name, err)
		}
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled)
		VALUES ('lb_headers_upgrade','headers upgrade','http','headers.example.test',18081,'weighted_round_robin',1)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	assignments := make([]string, 0, len(columns))
	for _, column := range columns {
		assignments = append(assignments, fmt.Sprintf("%s=%s", column.name, column.setTo))
	}
	if _, err := database.Exec(`UPDATE lb_rules SET ` + strings.Join(assignments, ",") + ` WHERE caddy_id='lb_headers_upgrade'`); err != nil {
		t.Fatal(err)
	}
	// 与中间件安装器同构：UPDATE OF 列单含八列（代表性地并列若干基础列），
	// WHEN 仅主节点角色条件（lb_rules 触发器无 OLD/NEW 值变化守卫）。
	ofColumns := append([]string{"caddy_id", "name", "protocol"}, names...)
	trigger := fmt.Sprintf(`CREATE TRIGGER cluster_version_lb_rules_update
		AFTER UPDATE OF %s
		ON lb_rules
		WHEN %s
		BEGIN
			UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1;
		END`, strings.Join(ofColumns, ","), MasterRoleConditionSQL)
	if _, err := database.Exec(trigger); err != nil {
		t.Fatalf("install middleware-shaped lb_rules trigger: %v", err)
	}

	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	for _, column := range columns {
		if columnExists(t, "lb_rules", column.name) {
			t.Errorf("retired lb_rules.%s still exists", column.name)
		}
	}
	var name string
	if err := database.QueryRow(`SELECT name FROM lb_rules WHERE caddy_id='lb_headers_upgrade'`).Scan(&name); err != nil {
		t.Fatalf("rule row must survive the column drops: %v", err)
	}
	if name != "headers upgrade" {
		t.Fatalf("rule row corrupted: %q", name)
	}
	if triggerExists(t, "cluster_version_lb_rules_update") {
		t.Fatalf("stale middleware trigger must be removed by the migration (boot reinstall restores the fresh shape)")
	}

	if err := runMigrations(); err != nil {
		t.Fatalf("second migration run: %v", err)
	}
}
