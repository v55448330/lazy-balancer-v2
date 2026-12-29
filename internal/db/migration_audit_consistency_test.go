package db

import (
	"database/sql"
	"strings"
	"testing"
)

// 一次性迁移的审计口径必须统一为「提交后按实际变更计数、一行聚合」：
//   - 探测计数会重复计数（同一行命中多条子查询）且并发修正后与实际变更脱节，
//     不能直接当「已清零处数」；
//   - 逐规则一条审计在存量 N 条时写 N 条，受 systemAuditBufferCap 截断且噪音大。
func TestMigrateRuleTLSModeResidue_skipsAuditWhenNothingChanged(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec("INSERT OR IGNORE INTO global_config (id, caddy_config, cluster_version) VALUES (1,'{}',0)"); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (id, caddy_id, name, protocol, domain, listen_port, tls_source, tls_cert, tls_key)
		VALUES (1, 'lb_residue_noop', 'residue-noop', 'http', 'residue.example.test', 443, 'acme_dns', 'CERT', 'KEY')`); err != nil {
		t.Fatalf("seed residue rule: %v", err)
	}
	// 探测命中但 UPDATE 全部被跳过（等价：探测到加锁/执行之间行已被并发修正）。
	if _, err := database.Exec(`CREATE TRIGGER skip_tls_residue BEFORE UPDATE ON lb_rules
		BEGIN SELECT RAISE(IGNORE); END;`); err != nil {
		t.Fatalf("create skip trigger: %v", err)
	}
	drainSystemAuditBuffer()

	if err := migrateRuleTLSModeResidue(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	if entries := drainSystemAuditBuffer(); len(entries) != 0 {
		t.Fatalf("实际变更 0 行时不得写审计（探测计数不得冒充变更数）: %+v", entries)
	}
	var version int
	if err := database.QueryRow(`SELECT cluster_version FROM global_config WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 0 {
		t.Fatalf("cluster_version=%d, want 0（无实际变更不得 bump）", version)
	}
}

// 逐规则审计改一行聚合 + 计数（caddy_id 清单上限 20）：存量 N 条不再写 N 条。
func TestMigrateTCPRuleStaleDNSServer_aggregatesAudit(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec("INSERT OR IGNORE INTO global_config (id, caddy_config, cluster_version) VALUES (1,'{}',0)"); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id, name, protocol, domain, listen_port, enable_dns_server, dns_server)
		VALUES ('lb_tcp_dns_a','tcp-dns-a','tcp','',19001,1,'8.8.8.8:53'),
		       ('lb_tcp_dns_b','tcp-dns-b','tcp','',19002,1,'1.1.1.1:53')`); err != nil {
		t.Fatalf("seed stale dns rules: %v", err)
	}
	drainSystemAuditBuffer()

	if err := migrateTCPRuleStaleDNSServer(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	entries := drainSystemAuditBuffer()
	if len(entries) != 1 {
		t.Fatalf("audit entries=%d, want 1（按批聚合，避免截断与噪音）: %+v", len(entries), entries)
	}
	for _, fragment := range []string{"2", "lb_tcp_dns_a", "lb_tcp_dns_b"} {
		if !strings.Contains(entries[0].detail, fragment) {
			t.Fatalf("audit detail=%q, want 含 %q", entries[0].detail, fragment)
		}
	}
}

// 遗留记账行被删除时若目标列已非空（搬运 UPDATE 的谓词不成立），遗留哈希/版本
// 会被整体丢弃——一次性记账丢失不可恢复，必须留痕说明丢弃了什么。
func TestMigrateDropMergedSyncSwitchColumns_recordsDiscardedLegacyBookkeeping(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	// 目标记账列由 runMigrations 的 newColumns 通道补齐（本用例直调迁移，
	// 需显式补列以复现升级后形态）。
	if err := ensureNewColumns(map[string]string{
		"global_config.applied_waf_ref_hash":    "TEXT DEFAULT ''",
		"global_config.applied_waf_ref_version": "INTEGER DEFAULT 0",
	}, nil); err != nil {
		t.Fatalf("add bookkeeping columns: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO global_config (id, caddy_config, applied_waf_ref_hash, applied_waf_ref_version)
		VALUES (1,'{}','target-hash',9)`); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if _, err := database.Exec(`CREATE TABLE cluster_applied_sections (
		section TEXT PRIMARY KEY,
		hash TEXT DEFAULT '',
		applied_version INTEGER DEFAULT 0,
		applied_at DATETIME
	)`); err != nil {
		t.Fatalf("create legacy applied sections table: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO cluster_applied_sections (section, hash, applied_version, applied_at)
		VALUES ('waf_files','legacy-hash',3,datetime('now'))`); err != nil {
		t.Fatalf("seed legacy bookkeeping: %v", err)
	}
	drainSystemAuditBuffer()

	if err := migrateDropMergedSyncSwitchColumns(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var legacyRows int
	if err := database.QueryRow(`SELECT COUNT(*) FROM cluster_applied_sections WHERE section='waf_files'`).Scan(&legacyRows); err != nil {
		t.Fatal(err)
	}
	if legacyRows != 0 {
		t.Fatalf("legacy rows=%d, want 0", legacyRows)
	}
	var hash string
	var version int
	if err := database.QueryRow(`SELECT COALESCE(applied_waf_ref_hash,''), COALESCE(applied_waf_ref_version,0) FROM global_config WHERE id=1`).Scan(&hash, &version); err != nil {
		t.Fatal(err)
	}
	if hash != "target-hash" || version != 9 {
		t.Fatalf("target bookkeeping=(%q,%d), want (target-hash,9)（已非空的目标列不得被遗留值覆盖）", hash, version)
	}
	entries := drainSystemAuditBuffer()
	if len(entries) != 1 {
		t.Fatalf("audit entries=%d, want 1（丢弃遗留记账必须留痕）: %+v", len(entries), entries)
	}
	for _, fragment := range []string{"legacy-hash", "target-hash"} {
		if !strings.Contains(entries[0].detail, fragment) {
			t.Fatalf("audit detail=%q, want 含 %q", entries[0].detail, fragment)
		}
	}
}

// 正常搬移与新旧同值都没有丢弃任何记账，不得留下“丢弃遗留”假审计；
// 真实异值丢弃由上一条用例覆盖，重跑迁移不得新增审计。
func TestMigrateDropMergedSyncSwitchColumns_skipsAuditForMovedOrIdenticalBookkeeping(t *testing.T) {
	cases := []struct {
		name          string
		targetHash    string
		targetVersion int
		legacyHash    string
		legacyVersion int
	}{
		{name: "empty target moves legacy", targetHash: "", targetVersion: 0, legacyHash: "legacy-hash", legacyVersion: 3},
		{name: "identical target retains legacy", targetHash: "same-hash", targetVersion: 7, legacyHash: "same-hash", legacyVersion: 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := openMigrationTestDB(t)
			if err := createTables(); err != nil {
				t.Fatalf("create tables: %v", err)
			}
			if err := ensureNewColumns(map[string]string{
				"global_config.applied_waf_ref_hash":    "TEXT DEFAULT ''",
				"global_config.applied_waf_ref_version": "INTEGER DEFAULT 0",
			}, nil); err != nil {
				t.Fatalf("add bookkeeping columns: %v", err)
			}
			if _, err := database.Exec(`INSERT INTO global_config (id, caddy_config, applied_waf_ref_hash, applied_waf_ref_version)
				VALUES (1,'{}',?,?)`, tc.targetHash, tc.targetVersion); err != nil {
				t.Fatalf("seed global config: %v", err)
			}
			if _, err := database.Exec(`CREATE TABLE cluster_applied_sections (
				section TEXT PRIMARY KEY,
				hash TEXT DEFAULT '',
				applied_version INTEGER DEFAULT 0,
				applied_at DATETIME
			)`); err != nil {
				t.Fatalf("create legacy applied sections table: %v", err)
			}
			if _, err := database.Exec(`INSERT INTO cluster_applied_sections (section, hash, applied_version, applied_at)
				VALUES ('waf_files',?,?,datetime('now'))`, tc.legacyHash, tc.legacyVersion); err != nil {
				t.Fatalf("seed legacy bookkeeping: %v", err)
			}
			drainSystemAuditBuffer()

			if err := migrateDropMergedSyncSwitchColumns(); err != nil {
				t.Fatalf("migrate: %v", err)
			}

			var hash string
			var version int
			if err := database.QueryRow(`SELECT COALESCE(applied_waf_ref_hash,''), COALESCE(applied_waf_ref_version,0) FROM global_config WHERE id=1`).Scan(&hash, &version); err != nil {
				t.Fatal(err)
			}
			if hash != tc.legacyHash || version != tc.legacyVersion {
				t.Fatalf("bookkeeping=(%q,%d), want (%q,%d)", hash, version, tc.legacyHash, tc.legacyVersion)
			}
			if entries := drainSystemAuditBuffer(); len(entries) != 0 {
				t.Fatalf("无值丢弃时审计数=%d, want 0: %+v", len(entries), entries)
			}
			if err := migrateDropMergedSyncSwitchColumns(); err != nil {
				t.Fatalf("re-migrate: %v", err)
			}
			if entries := drainSystemAuditBuffer(); len(entries) != 0 {
				t.Fatalf("幂等重跑新增审计=%d, want 0: %+v", len(entries), entries)
			}
		})
	}
}

// seedWAFModeMigrationDB 建表并播种 global_config 行（一次性门列由迁移自身
// 补列）+ 四条覆盖迁移判据两面的策略行。
func seedWAFModeMigrationDB(t *testing.T) *sql.DB {
	t.Helper()
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec(`INSERT OR IGNORE INTO global_config (id, caddy_config, cluster_version) VALUES (1,'{}',0)`); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO security_policies (name, mode, custom_rules) VALUES
		('off-启用-a','off','[{"id":1,"enabled":true,"action":"block","score":5}]'),
		('off-启用-b','off','[{"id":2,"enabled":true,"action":"block","score":5}]'),
		('off-仅禁用','off','[{"id":3,"enabled":false,"action":"block","score":5}]'),
		('blocking-启用','blocking','[{"id":4,"enabled":true,"action":"block","score":5}]')`); err != nil {
		t.Fatalf("seed security policies: %v", err)
	}
	return database
}

func securityPolicyMode(t *testing.T, database *sql.DB, name string) string {
	t.Helper()
	var mode string
	if err := database.QueryRow(`SELECT mode FROM security_policies WHERE name=?`, name).Scan(&mode); err != nil {
		t.Fatalf("read mode of %s: %v", name, err)
	}
	return mode
}

// WAF 模式四态化迁移改写用户策略必须进操作审计：提交后按事务内实际变更
// 计数写一行聚合（存量 N 条不再写 N 条）；一次性门置位后重跑零新增。
func TestMigrateSecurityPolicyCustomOnlyMode_aggregatesAudit(t *testing.T) {
	seedWAFModeMigrationDB(t)
	drainSystemAuditBuffer()

	if err := migrateSecurityPolicyCustomOnlyMode(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	entries := drainSystemAuditBuffer()
	if len(entries) != 1 {
		t.Fatalf("audit entries=%d, want 1（聚合一行）: %+v", len(entries), entries)
	}
	if entries[0].action != "启动迁移" || entries[0].resource != "安全策略" {
		t.Fatalf("audit action/resource=(%q,%q), want (启动迁移,安全策略)", entries[0].action, entries[0].resource)
	}
	if !strings.Contains(entries[0].detail, "2") || !strings.Contains(entries[0].detail, "custom_only") {
		t.Fatalf("audit detail=%q, want 含实际变更计数 2 与目标模式", entries[0].detail)
	}

	// 一次性门已置位：重跑零变更、零新增审计。
	if err := migrateSecurityPolicyCustomOnlyMode(); err != nil {
		t.Fatalf("repeat migrate: %v", err)
	}
	if entries := drainSystemAuditBuffer(); len(entries) != 0 {
		t.Fatalf("重复启动不得重复留痕: %+v", entries)
	}
}

// 零实际变更不写审计（探测/无命中行时不得造留痕）。
func TestMigrateSecurityPolicyCustomOnlyMode_skipsAuditWhenNothingChanged(t *testing.T) {
	database := seedWAFModeMigrationDB(t)
	// 只留不满足迁移判据的行：off 仅挂禁用规则、blocking 挂启用规则。
	if _, err := database.Exec(`DELETE FROM security_policies WHERE name LIKE 'off-启用-%'`); err != nil {
		t.Fatalf("trim policies: %v", err)
	}
	drainSystemAuditBuffer()

	if err := migrateSecurityPolicyCustomOnlyMode(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	if entries := drainSystemAuditBuffer(); len(entries) != 0 {
		t.Fatalf("零变更不得写审计: %+v", entries)
	}
	if mode := securityPolicyMode(t, database, "off-仅禁用"); mode != "off" {
		t.Fatalf("off-仅禁用 mode=%q, want off", mode)
	}
	if mode := securityPolicyMode(t, database, "blocking-启用"); mode != "blocking" {
		t.Fatalf("blocking-启用 mode=%q, want blocking", mode)
	}
}

// 一次性门写失败必须整体回滚：数据保持原状且不得留下「已审计但未落库」的
// 假留痕；故障解除后重试成功只留一条。
func TestMigrateSecurityPolicyCustomOnlyMode_rollbackLeavesNoAudit(t *testing.T) {
	database := seedWAFModeMigrationDB(t)
	if _, err := database.Exec(`CREATE TRIGGER block_waf_mode_marker BEFORE UPDATE OF waf_mode4_migrated ON global_config
		BEGIN SELECT RAISE(ABORT, 'marker blocked'); END;`); err != nil {
		t.Fatalf("create blocking trigger: %v", err)
	}
	drainSystemAuditBuffer()

	if err := migrateSecurityPolicyCustomOnlyMode(); err == nil {
		t.Fatal("门写失败必须向上返回错误")
	}
	if entries := drainSystemAuditBuffer(); len(entries) != 0 {
		t.Fatalf("回滚后不得留痕: %+v", entries)
	}
	if mode := securityPolicyMode(t, database, "off-启用-a"); mode != "off" {
		t.Fatalf("回滚后 mode=%q, want off（归一与一次性门同事务）", mode)
	}

	if _, err := database.Exec(`DROP TRIGGER block_waf_mode_marker`); err != nil {
		t.Fatalf("drop blocking trigger: %v", err)
	}
	if err := migrateSecurityPolicyCustomOnlyMode(); err != nil {
		t.Fatalf("retry migrate: %v", err)
	}
	if mode := securityPolicyMode(t, database, "off-启用-a"); mode != "custom_only" {
		t.Fatalf("retry mode=%q, want custom_only", mode)
	}
	if entries := drainSystemAuditBuffer(); len(entries) != 1 || !strings.Contains(entries[0].detail, "2") {
		t.Fatalf("重试成功应恰留一条聚合审计: %+v", entries)
	}
}

// seedTCPBindingMigrationDB 播种两条 TCP 规则绑定 + 一条 HTTP 绑定（HTTP 与
// 无对应规则的历史行必须保留）。
func seedTCPBindingMigrationDB(t *testing.T) *sql.DB {
	t.Helper()
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	for _, column := range []string{"human_verify_mode TEXT DEFAULT 'off'", "cc_detect_enabled BOOLEAN DEFAULT FALSE"} {
		if _, err := database.Exec("ALTER TABLE security_policies ADD COLUMN " + column); err != nil {
			t.Fatalf("add test column %s: %v", column, err)
		}
	}
	if _, err := database.Exec(`INSERT INTO global_config (id,caddy_config,cluster_version) VALUES (1,'{}',0);
		INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,compress_types) VALUES
		('lb_audit_http','http-rule','http',8080,'gzip'),
		('lb_audit_tcp_a','tcp-a','tcp',9001,''),
		('lb_audit_tcp_b','tcp-b','tcp',9002,'');
		INSERT INTO security_policies (id,name,mode) VALUES (7,'audit-blocking','blocking');
		INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES
		('lb_audit_http',7),('lb_audit_tcp_a',7),('lb_audit_tcp_b',7);`); err != nil {
		t.Fatalf("seed bindings: %v", err)
	}
	return database
}

// TCP 绑定清理删除用户策略绑定必须进操作审计（聚合一行 + 实际变更计数），
// 重复启动零新增。
func TestMigrateTCPRuleSecurityPolicyBindings_aggregatesAudit(t *testing.T) {
	seedTCPBindingMigrationDB(t)
	drainSystemAuditBuffer()

	if err := migrateTCPRuleSecurityPolicyBindings(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	entries := drainSystemAuditBuffer()
	if len(entries) != 1 {
		t.Fatalf("audit entries=%d, want 1（聚合一行）: %+v", len(entries), entries)
	}
	if entries[0].action != "启动迁移" || entries[0].resource != "安全策略" {
		t.Fatalf("audit action/resource=(%q,%q), want (启动迁移,安全策略)", entries[0].action, entries[0].resource)
	}
	if !strings.Contains(entries[0].detail, "2") {
		t.Fatalf("audit detail=%q, want 含实际变更计数 2", entries[0].detail)
	}

	if err := migrateTCPRuleSecurityPolicyBindings(); err != nil {
		t.Fatalf("repeat migrate: %v", err)
	}
	if entries := drainSystemAuditBuffer(); len(entries) != 0 {
		t.Fatalf("无待清理行时不得重复留痕: %+v", entries)
	}
}

// 无 TCP 绑定（只有 HTTP/历史行）时零写、零版本扰动、零审计。
func TestMigrateTCPRuleSecurityPolicyBindings_skipsAuditWhenNothingChanged(t *testing.T) {
	database := seedTCPBindingMigrationDB(t)
	if _, err := database.Exec(`DELETE FROM security_policy_bindings WHERE rule_caddy_id LIKE 'lb_audit_tcp_%'`); err != nil {
		t.Fatalf("trim tcp bindings: %v", err)
	}
	drainSystemAuditBuffer()

	if err := migrateTCPRuleSecurityPolicyBindings(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	if entries := drainSystemAuditBuffer(); len(entries) != 0 {
		t.Fatalf("零变更不得写审计: %+v", entries)
	}
	var version int
	if err := database.QueryRow(`SELECT cluster_version FROM global_config WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != 0 {
		t.Fatalf("cluster_version=%d, want 0（无变更不得 bump）", version)
	}
}

// securityEventStartupAudits 读「启动迁移 / 安全事件」的系统审计明细（已 flush 落库的行）。
func securityEventStartupAudits(t *testing.T) []string {
	t.Helper()
	rows, err := AuditDB.Query(`SELECT COALESCE(detail,'') FROM audit_log WHERE username='system' AND action='启动迁移' AND resource='安全事件' ORDER BY id`)
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// 人机事件两条一次性迁移（挑战成功事件清理 / 挑战事件归属回填）删除、改写用户
// 可见的 security_events 历史行，必须与姊妹迁移同口径落系统审计（「启动迁移」，
// 按实际变更条数一行聚合）。它们在审计库就绪前运行：记录进内存缓冲，由
// InitializeAuditDB 末尾 flush 落 audit_log；marker 置位后不再触发，漏记无法补。
func TestHumanEventMigrations_recordSystemAudit(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)
	// 排空前序用例残留的全局内存审计缓冲，确保只统计本次全新库启动产生的审计
	drainSystemAuditBuffer()
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	// 回归形状：全新库没有存量行，零变更不写审计
	if got := securityEventStartupAudits(t); len(got) != 0 {
		t.Fatalf("全新库不得写人机事件迁移审计: %q", got)
	}
	// Given 升级前库形态：两个 marker 未置位 + 3 条存量 human_pass 行 + 2 条待回填
	// 的挑战事件（规则已删）
	if _, err := MetricsDB.Exec(`DELETE FROM metrics_meta WHERE key IN ('human_event_attribution_backfill_v1','human_pass_events_cleanup_v1')`); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := MetricsDB.Exec(`INSERT INTO security_events (event_time, rule_caddy_id, client_ip, event_type, action, policy_id, rule_triggered) VALUES ('2026-11-01 10:00:00','', '203.0.113.5','human','allowed',0,'human_pass')`); err != nil {
			t.Fatalf("seed human_pass: %v", err)
		}
	}
	for range 2 {
		if _, err := MetricsDB.Exec(`INSERT INTO security_events (event_time, rule_caddy_id, client_ip, event_type, action, policy_id, rule_triggered) VALUES ('2026-11-01 10:01:00','lb-gone', '203.0.113.6','human','challenged',0,'human_challenge')`); err != nil {
			t.Fatalf("seed human challenge: %v", err)
		}
	}
	if err := Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	drainSystemAuditBuffer()

	// When 升级首启（真实调用序：迁移在审计库就绪之前运行）
	if err := Initialize(dir); err != nil {
		t.Fatalf("reinitialize: %v", err)
	}

	// Then 行为不变：human_pass 3→0、待回填行全部改写
	var passRows, pendingRows int
	if err := MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE rule_triggered='human_pass'`).Scan(&passRows); err != nil {
		t.Fatal(err)
	}
	if err := MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE event_type='human' AND COALESCE(rule_name,'')=''`).Scan(&pendingRows); err != nil {
		t.Fatal(err)
	}
	if passRows != 0 || pendingRows != 0 {
		t.Fatalf("行为前提：human_pass 行=%d 待回填行=%d, want 0/0", passRows, pendingRows)
	}
	// Then 两条迁移各落一条系统审计，带实际变更条数
	audits := securityEventStartupAudits(t)
	var cleanupSeen, backfillSeen bool
	for _, d := range audits {
		if strings.Contains(d, "挑战成功") && strings.Contains(d, "3 条") {
			cleanupSeen = true
		}
		if strings.Contains(d, "归属") && strings.Contains(d, "2 条") {
			backfillSeen = true
		}
	}
	if !cleanupSeen || !backfillSeen {
		t.Fatalf("人机事件迁移审计缺失：清理（挑战成功…3 条）=%v 回填（归属…2 条）=%v，实际 %q", cleanupSeen, backfillSeen, audits)
	}

	// 回归形状：marker 已置位，再次启动不重复记
	if err := Close(); err != nil {
		t.Fatalf("close again: %v", err)
	}
	if err := Initialize(dir); err != nil {
		t.Fatalf("third initialize: %v", err)
	}
	if got := securityEventStartupAudits(t); len(got) != len(audits) {
		t.Fatalf("重复启动不得重复记审计：%d → %d（%q）", len(audits), len(got), got)
	}
}

// 清理语句的查询形态与清理语句同一份谓词：写路径靠它在删除前把受影响的 TCP 规则
// 写进审计——清理后绑定行已不在，事后无从追查是哪些规则失去了防护。
func TestTCPRuleUnsupportedBindingRuleIDs_matchesPruneScope(t *testing.T) {
	database := seedTCPBindingMigrationDB(t)
	// Given tcp_a 同时绑定一条合法的 stage0/1 策略（清理按「规则,策略」对）
	if _, err := database.Exec(`INSERT INTO security_policies (id,name,mode) VALUES (8,'audit-stage1','off');
		INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_audit_tcp_a',8)`); err != nil {
		t.Fatalf("seed supported binding: %v", err)
	}
	tx, err := database.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ruleIDs := func() []string {
		t.Helper()
		rows, err := tx.Query(TCPRuleUnsupportedBindingRuleIDsSQL)
		if err != nil {
			t.Fatalf("query pruned rule ids: %v", err)
		}
		defer rows.Close()
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return ids
	}
	// When/Then 清理前：清单=两条 TCP 规则（各点名一次；HTTP 规则不在内）
	if got := ruleIDs(); strings.Join(got, ",") != "lb_audit_tcp_a,lb_audit_tcp_b" {
		t.Fatalf("清理前清单=%v, want [lb_audit_tcp_a lb_audit_tcp_b]", got)
	}
	// When 执行清理语句；Then 清单为空，tcp_a 的合法绑定保留
	if _, err := tx.Exec(TCPRuleUnsupportedBindingPruneSQL); err != nil {
		t.Fatalf("prune: %v", err)
	}
	if got := ruleIDs(); len(got) != 0 {
		t.Fatalf("清理后清单=%v, want 空", got)
	}
	var kept int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_audit_tcp_a' AND policy_id=8`).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("tcp_a 的合法绑定保留=%d（err=%v）, want 1", kept, err)
	}
}

// marker 写失败时删除必须一并回滚：删除与 marker 分属两次提交时，marker 没落下而行
// 已删——下次启动读到「无 marker」重跑只删到 0 行，已删的行永远没有审计。
func TestCleanupHumanPassEvents_markerWriteFailureKeepsRows(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if _, err := MetricsDB.Exec(`DELETE FROM metrics_meta WHERE key='human_pass_events_cleanup_v1'`); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := MetricsDB.Exec(`INSERT INTO security_events (event_time, rule_caddy_id, client_ip, event_type, action, policy_id, rule_triggered) VALUES ('2026-11-01 10:00:00','', '203.0.113.5','human','allowed',0,'human_pass')`); err != nil {
			t.Fatalf("seed human_pass: %v", err)
		}
	}
	humanPassRows := func() int {
		t.Helper()
		var n int
		if err := MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE rule_triggered='human_pass'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Given marker 写入被拒（模拟写失败：磁盘满/锁超时/进程中断）
	if _, err := MetricsDB.Exec(`CREATE TRIGGER block_cleanup_marker BEFORE INSERT ON metrics_meta
		WHEN NEW.key='human_pass_events_cleanup_v1' BEGIN SELECT RAISE(ABORT, 'marker write blocked'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	// When 清理迁移在 marker 写失败下运行
	err := cleanupHumanPassEvents()

	// Then 报错、行原样保留（删除随 marker 一起回滚）
	if err == nil {
		t.Fatal("marker 写失败时迁移必须报错")
	}
	if got := humanPassRows(); got != 3 {
		t.Fatalf("marker 写失败后 human_pass 行=%d, want 3（不得留下「行已删、marker 未落」的半迁移态）", got)
	}

	// When 写失败消除后重跑；Then 行清掉、marker 落位、审计一条
	if _, err := MetricsDB.Exec(`DROP TRIGGER block_cleanup_marker`); err != nil {
		t.Fatal(err)
	}
	drainSystemAuditBuffer()
	if err := cleanupHumanPassEvents(); err != nil {
		t.Fatalf("rerun cleanup: %v", err)
	}
	if got := humanPassRows(); got != 0 {
		t.Fatalf("重跑后 human_pass 行=%d, want 0", got)
	}
	var marker string
	if err := MetricsDB.QueryRow(`SELECT value FROM metrics_meta WHERE key='human_pass_events_cleanup_v1'`).Scan(&marker); err != nil || marker != "3" {
		t.Fatalf("marker=%q（err=%v）, want 3", marker, err)
	}
	flushSystemAuditLogs()
	if audits := securityEventStartupAudits(t); len(audits) != 1 || !strings.Contains(audits[0], "3 条") {
		t.Fatalf("系统审计=%q, want 一条带条数的清理记录", audits)
	}
}
