package db

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

// 口径单选→多选一次性迁移（2026-11-13 用户裁定）：旧 scope+count_human_failed
// 开关映射为四维集合，marker 幂等，旧列删除。映射语义镜像
// services.MigrateLegacyAutobanScope（db 不反向依赖 services）。

func TestLegacyAutobanScopeToSet_mapping(t *testing.T) {
	for _, tc := range []struct {
		scope      string
		countHuman bool
		want       string
	}{
		{"blocked", false, "blocked"},
		{"blocked", true, "blocked"},
		{"logged", false, "logged"},
		{"all", false, "blocked,logged"},
		{"all", true, "blocked,logged,challenge_failed"},
		{"", false, ""},           // 空串原样返回，交启动回填收敛默认
		{"bogus", false, "bogus"}, // 非法值原样返回，不伪装成合法默认
		// 已是新集合形态原样保留
		{"blocked,logged", false, "blocked,logged"},
		{"challenge_issued,challenge_failed", true, "challenge_issued,challenge_failed"},
		{"blocked,logged,challenge_issued,challenge_failed", false, "blocked,logged,challenge_issued,challenge_failed"},
	} {
		if got := legacyAutobanScopeToSet(tc.scope, tc.countHuman); got != tc.want {
			t.Errorf("legacyAutobanScopeToSet(%q,%v)=%q, want %q", tc.scope, tc.countHuman, got, tc.want)
		}
	}
}

// 端到端：存量库（旧单值 scope + 开关列）经 Initialize 迁移为集合，旧列删除，
// marker 置位；二次启动幂等不触碰运行期写值。
func TestInitialize_migratesAutobanScopeMultiselect(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	// 模拟存量旧形态：单值 all + 开关开 + marker 复位 + 旧列复活。
	if _, err := DB.Exec(`ALTER TABLE global_config ADD COLUMN autoban_count_human_failed BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatalf("re-add legacy column: %v", err)
	}
	if _, err := DB.Exec(`UPDATE global_config SET autoban_scope='all', autoban_count_human_failed=1, autoban_scope_multiselect_v1=0 WHERE id=1`); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	if err := migrateAutobanScopeMultiselect(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var scope string
	var marker int
	if err := DB.QueryRow(`SELECT autoban_scope, autoban_scope_multiselect_v1 FROM global_config WHERE id=1`).Scan(&scope, &marker); err != nil {
		t.Fatal(err)
	}
	if scope != "blocked,logged,challenge_failed" || marker != 1 {
		t.Fatalf("迁移后 scope=%q marker=%d, want blocked,logged,challenge_failed / 1", scope, marker)
	}
	var colCount int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='autoban_count_human_failed'`).Scan(&colCount); err != nil {
		t.Fatal(err)
	}
	if colCount != 0 {
		t.Fatal("退役列 autoban_count_human_failed 必须被删除")
	}
	// 幂等：运行期改值后二次迁移不触碰。
	if _, err := DB.Exec(`UPDATE global_config SET autoban_scope='logged' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := migrateAutobanScopeMultiselect(); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
	if err := DB.QueryRow(`SELECT autoban_scope FROM global_config WHERE id=1`).Scan(&scope); err != nil {
		t.Fatal(err)
	}
	if scope != "logged" {
		t.Fatalf("二次迁移不得触碰运行期写值，scope=%q", scope)
	}
}

// 启动序钉测：旧单值 scope 必须先经一次性映射（读 count_human_failed 开关）
// 再经 defaultUpdates 的非法值收敛——顺序颠倒时 'all' 在映射读取前就被复位成
// 默认全选，count_human_failed 开关语义丢失（用户显式口径被静默改写）。
func TestRunMigrations_legacyAutobanScopeMappedBeforeDefaults(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO global_config (id, caddy_config) VALUES (1, '{}')`); err != nil {
		t.Fatalf("seed global config singleton: %v", err)
	}
	if err := ensureNewColumns(newColumnsRegistry, nil); err != nil {
		t.Fatalf("ensure columns: %v", err)
	}
	// 模拟存量旧形态：单值 all + 开关开 + marker 未置位 + 旧列在场。
	if _, err := database.Exec(`ALTER TABLE global_config ADD COLUMN autoban_count_human_failed BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatalf("re-add legacy column: %v", err)
	}
	if _, err := database.Exec(`UPDATE global_config SET autoban_scope='all', autoban_count_human_failed=1, autoban_scope_multiselect_v1=0 WHERE id=1`); err != nil {
		t.Fatalf("seed legacy scope: %v", err)
	}

	// When：完整启动迁移链（映射必须发生在 defaultUpdates 之前）。
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}

	// Then：映射按开关落三维集合，而不是被默认回填抢先改写为四维全选。
	var scope string
	var marker int
	if err := database.QueryRow(`SELECT autoban_scope, autoban_scope_multiselect_v1 FROM global_config WHERE id=1`).Scan(&scope, &marker); err != nil {
		t.Fatal(err)
	}
	if scope != "blocked,logged,challenge_failed" || marker != 1 {
		t.Fatalf("启动迁移后 scope=%q marker=%d, want blocked,logged,challenge_failed / 1（旧单值映射必须先于默认回填）", scope, marker)
	}
	var colCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='autoban_count_human_failed'`).Scan(&colCount); err != nil {
		t.Fatal(err)
	}
	if colCount != 0 {
		t.Fatal("退役列 autoban_count_human_failed 必须被删除")
	}
}

// 值确实变化时必须与姊妹迁移同口径落「启动迁移」系统审计（内存缓冲通道，
// 审计库就绪后 flush 落 audit_log）：统计口径从单选被改写为多选集合，操作
// 日志里必须可追溯是哪次启动、按什么规则改的。marker 置位后不再触发，漏记
// 无法补。重跑（幂等）零新增。
func TestMigrateAutobanScopeMultiselect_recordsSystemAuditOnValueChange(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	// 模拟存量旧形态：单值 all + 开关开 + marker 复位 + 旧列复活。
	if _, err := DB.Exec(`ALTER TABLE global_config ADD COLUMN autoban_count_human_failed BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		t.Fatalf("re-add legacy column: %v", err)
	}
	if _, err := DB.Exec(`UPDATE global_config SET autoban_scope='all', autoban_count_human_failed=1, autoban_scope_multiselect_v1=0 WHERE id=1`); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}
	drainSystemAuditBuffer()
	var startupLog bytes.Buffer
	prevLogWriter := log.Writer()
	log.SetOutput(&startupLog)
	t.Cleanup(func() { log.SetOutput(prevLogWriter) })
	// When 一次性迁移真实改写统计口径。
	if err := migrateAutobanScopeMultiselect(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// And 启动日志的后缀不重复：词条文本自带「（count_human_failed 列退役）」。
	if n := strings.Count(startupLog.String(), "count_human_failed 列退役"); n != 1 {
		t.Errorf("启动日志应恰好带一次「列退役」后缀: n=%d log=%q", n, startupLog.String())
	}

	// Then 恰一条启动迁移审计，键点名本迁移，参数含旧值与映射后集合。
	entries := drainSystemAuditBuffer()
	if len(entries) != 1 {
		t.Fatalf("audit entries=%d, want 1（与姊妹迁移同口径一行聚合）: %+v", len(entries), entries)
	}
	if entries[0].action != "启动迁移" || entries[0].key != "audit.migrateAutobanScopeMultiselect" {
		t.Fatalf("audit entry=%+v, want action=启动迁移 key=audit.migrateAutobanScopeMultiselect", entries[0])
	}
	if len(entries[0].params) == 0 || len(entries[0].params[0]) < 2 {
		t.Fatalf("audit params=%+v, want 旧值与映射后集合两个槽位", entries[0].params)
	}
	if entries[0].params[0][0] != "all" || entries[0].params[0][1] != "blocked,logged,challenge_failed" {
		t.Fatalf("audit params=%+v, want [all blocked,logged,challenge_failed]", entries[0].params[0])
	}

	// And 幂等：重跑零新增（marker 已置位）。
	if err := migrateAutobanScopeMultiselect(); err != nil {
		t.Fatalf("re-migrate: %v", err)
	}
	if extra := drainSystemAuditBuffer(); len(extra) != 0 {
		t.Fatalf("重跑不得新增审计: %+v", extra)
	}
}

// 全新库首启：scope 已是合法集合（值未变化）——不写迁移审计（值未变的
// 「单选 X → 多选集合 X」行是噪音，姊妹迁移同口径只在值变化时留痕）。
func TestInitialize_freshDBWritesNoAutobanScopeAudit(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	for _, e := range drainSystemAuditBuffer() {
		if e.key == "audit.migrateAutobanScopeMultiselect" {
			t.Fatalf("全新库（值未变化）不得写迁移审计: %+v", e)
		}
	}
}
