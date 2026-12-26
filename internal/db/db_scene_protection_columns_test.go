package db

// 场景防护批次 A：security_policies 三新列（cc_path_rules / queue_config /
// crs_direction）的存储门——fresh DDL 与补列通道都必须落列，行缺省值与
// 发射/渲染默认同源（'[]' / '{}' / 'both'）。

import "testing"

func TestInitialize_securityPoliciesSceneColumns(t *testing.T) {
	preserveDatabaseHandles(t)
	dir := t.TempDir()
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })

	// fresh DDL：三列齐全；缺省行回落发射/渲染同一组默认值。
	if _, err := DB.Exec(`INSERT INTO security_policies (name) VALUES ('场景列默认值')`); err != nil {
		t.Fatalf("seed default row: %v", err)
	}
	var pathRules, queueConfig, crsDirection string
	if err := DB.QueryRow(`SELECT COALESCE(cc_path_rules,''), COALESCE(queue_config,''), COALESCE(crs_direction,'')
		FROM security_policies WHERE name='场景列默认值'`).Scan(&pathRules, &queueConfig, &crsDirection); err != nil {
		t.Fatalf("read scene columns of fresh row: %v", err)
	}
	if pathRules != "[]" || queueConfig != "{}" || crsDirection != "both" {
		t.Fatalf("fresh row defaults drifted: cc_path_rules=%q queue_config=%q crs_direction=%q, want []/{}/both",
			pathRules, queueConfig, crsDirection)
	}

	// 补列通道：删列模拟旧库 → 重启迁移必须补回三列，且既有行回落同一组默认。
	for _, col := range []string{"cc_path_rules", "queue_config", "crs_direction"} {
		dropped, err := dropColumnIfExists("security_policies", col)
		if err != nil || !dropped {
			t.Fatalf("drop %s: dropped=%v err=%v", col, dropped, err)
		}
	}
	reopenDatabaseForTest(t, dir)
	var count int
	for _, col := range []string{"cc_path_rules", "queue_config", "crs_direction"} {
		if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('security_policies') WHERE name=?`, col).Scan(&count); err != nil {
			t.Fatalf("inspect column %s: %v", col, err)
		}
		if count != 1 {
			t.Fatalf("补列通道未补回 security_policies.%s", col)
		}
	}
	if err := DB.QueryRow(`SELECT COALESCE(cc_path_rules,''), COALESCE(queue_config,''), COALESCE(crs_direction,'')
		FROM security_policies WHERE name='场景列默认值'`).Scan(&pathRules, &queueConfig, &crsDirection); err != nil {
		t.Fatalf("read scene columns after re-adding: %v", err)
	}
	if pathRules != "[]" || queueConfig != "{}" || crsDirection != "both" {
		t.Fatalf("补列后旧行默认值漂移: cc_path_rules=%q queue_config=%q crs_direction=%q", pathRules, queueConfig, crsDirection)
	}
}
