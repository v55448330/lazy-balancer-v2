package db

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
)

// security_policies 重建迁移的两条不变量：
//  1. 静态机器守卫：INSERT…SELECT 的拷贝清单必须等于 CREATE TABLE 的列全集
//     （新列进 DDL 而漏进拷贝清单 = 重建时静默重置为 DDL 默认）；
//  2. 行为回归：重建后行内全部列的显式值原样保留（哨兵值钉）。

// extractSecurityPoliciesRebuildCopylist 从 db.go 源码提取重建迁移的
// CREATE 列全集与 INSERT 拷贝清单（静态守卫不跑迁移，防源码形态漂移）。
func extractSecurityPoliciesRebuildCopylist(t *testing.T) (createCols, insertCols []string) {
	t.Helper()
	raw, err := os.ReadFile("db.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	ci := strings.Index(src, "CREATE TABLE security_policies_new (")
	if ci < 0 {
		t.Fatal("db.go 未找到 CREATE TABLE security_policies_new——守卫对象漂移")
	}
	createBlock := src[ci+len("CREATE TABLE security_policies_new ("):]
	if end := strings.Index(createBlock, "\n\t\t);"); end >= 0 {
		createBlock = createBlock[:end]
	}
	for _, line := range strings.Split(createBlock, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, _, _ := strings.Cut(line, " ")
		name = strings.TrimSuffix(name, ",")
		if name == "" {
			t.Fatalf("CREATE 列行解析失败: %q", line)
		}
		createCols = append(createCols, name)
	}
	ii := strings.Index(src, "INSERT INTO security_policies_new (")
	if ii < 0 {
		t.Fatal("db.go 未找到 INSERT INTO security_policies_new——守卫对象漂移")
	}
	insertBlock := src[ii+len("INSERT INTO security_policies_new ("):]
	if end := strings.Index(insertBlock, ")\n\t\tSELECT"); end >= 0 {
		insertBlock = insertBlock[:end]
	}
	for _, name := range strings.Split(strings.TrimSpace(insertBlock), ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			t.Fatalf("INSERT 列清单解析出空项: %q", insertBlock)
		}
		insertCols = append(insertCols, name)
	}
	if len(createCols) == 0 || len(insertCols) == 0 {
		t.Fatalf("解析面异常: createCols=%d insertCols=%d", len(createCols), len(insertCols))
	}
	return createCols, insertCols
}

// TestSecurityPoliciesRebuild_copylistCoversAllColumns 机器守卫：INSERT…SELECT
// 拷贝清单必须覆盖 CREATE TABLE 的列全集（双向）。拷贝清单缺列时，触发重建的
// 存量库会把该列静默重置为 fresh DDL 默认值（数据丢失无任何告警）。
func TestSecurityPoliciesRebuild_copylistCoversAllColumns(t *testing.T) {
	createCols, insertCols := extractSecurityPoliciesRebuildCopylist(t)
	createSet := make(map[string]bool, len(createCols))
	for _, name := range createCols {
		if createSet[name] {
			t.Fatalf("CREATE 列 %q 重复（解析或源码形态异常）", name)
		}
		createSet[name] = true
	}
	insertSet := make(map[string]bool, len(insertCols))
	for _, name := range insertCols {
		if !createSet[name] {
			t.Errorf("INSERT 拷贝清单含 CREATE 不存在的列 %q", name)
		}
		insertSet[name] = true
	}
	for _, name := range createCols {
		if !insertSet[name] {
			t.Errorf("拷贝清单缺列 %q——触发重建时该列会被静默重置为 DDL 默认", name)
		}
	}
	if len(insertSet) != len(insertCols) {
		t.Errorf("INSERT 拷贝清单存在重复列")
	}
}

// seedRebuildCopylistSecurityPolicies 建窗口期形态（可空 geoip/waf 列时代）
// 的 security_policies 并写入带哨兵值的行：rule_pack_refs/cc_min_requests/
// cc_4xx_count 三列在该时代由补列通道到达，但重建拷贝清单必须把它们搬过去。
func seedRebuildCopylistSecurityPolicies(t *testing.T, database *sql.DB) {
	t.Helper()
	if _, err := database.Exec(`CREATE TABLE security_policies (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		description TEXT DEFAULT '',
		mode TEXT DEFAULT 'off',
		anomaly_threshold INTEGER DEFAULT 5,
		ip_acl_mode TEXT DEFAULT '',
		ip_acl_list TEXT DEFAULT '[]',
		ip_acl_enabled BOOLEAN DEFAULT FALSE,
		ip_whitelist TEXT DEFAULT '[]',
		ip_blacklist TEXT DEFAULT '[]',
		crs_rule_groups TEXT DEFAULT '[]',
		crs_excluded_rules TEXT DEFAULT '[]',
		custom_rules TEXT DEFAULT '[]',
		block_page_id INTEGER DEFAULT 0,
		block_status_code INTEGER NOT NULL DEFAULT 0,
		block_response_mode TEXT DEFAULT 'auto',
		rule_pack_refs TEXT DEFAULT '[]',
		enabled BOOLEAN DEFAULT TRUE,
		updated_by INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_at DATETIME DEFAULT (datetime('now')),
		ip_whitelist_enabled INTEGER DEFAULT 1,
		geoip_countries TEXT NOT NULL DEFAULT '[]',
		geoip_mode TEXT NOT NULL DEFAULT 'deny',
		waf_check_response INTEGER NOT NULL DEFAULT 0,
		log_request_body INTEGER DEFAULT 0,
		ip_acl_list_refs TEXT DEFAULT '[]',
		ip_whitelist_refs TEXT DEFAULT '[]',
		policy_type TEXT NOT NULL DEFAULT '',
		trust_detection BOOLEAN NOT NULL DEFAULT 0,
		geoip_crawler_exempt INTEGER NOT NULL DEFAULT 0,
		geoip_crawler_engines TEXT NOT NULL DEFAULT '[]',
		human_verify_mode TEXT NOT NULL DEFAULT 'off',
		human_verify_type TEXT NOT NULL DEFAULT 'slider',
		human_verify_ttl INTEGER NOT NULL DEFAULT 30,
		human_exempt_paths TEXT NOT NULL DEFAULT '[]',
		cc_detect_enabled INTEGER NOT NULL DEFAULT 0,
		cc_rps_limit INTEGER NOT NULL DEFAULT 40,
		cc_rps_window INTEGER NOT NULL DEFAULT 10,
		cc_4xx_ratio INTEGER NOT NULL DEFAULT 70,
		cc_min_requests INTEGER NOT NULL DEFAULT 20,
		cc_4xx_count INTEGER NOT NULL DEFAULT 10,
		cc_session_anomaly INTEGER NOT NULL DEFAULT 0,
		cc_session_ua_threshold INTEGER NOT NULL DEFAULT 5
	);
	INSERT INTO security_policies (id,name,rule_pack_refs,cc_min_requests,cc_4xx_count)
		VALUES (1,'sentinel-row','["sentinel-pack"]',33,44);`); err != nil {
		t.Fatalf("seed sentinel security_policies: %v", err)
	}
}

// TestSecurityPoliciesRebuild_preservesRulePackRefsAndCCCounts 哨兵回归：
// 重建后 rule_pack_refs/cc_min_requests/cc_4xx_count 的显式值必须原样保留
// ——拷贝清单缺列时它们被静默重置为 fresh DDL 默认（rule_pack 引用丢失会让
// 策略引用的规则包选择清空）。
func TestSecurityPoliciesRebuild_preservesRulePackRefsAndCCCounts(t *testing.T) {
	database := openMigrationTestDB(t)
	seedRebuildCopylistSecurityPolicies(t, database)

	if err := migrateSecurityPoliciesNullable(); err != nil {
		t.Fatalf("rebuild security_policies: %v", err)
	}

	var refs string
	var minReq, count4xx int
	if err := database.QueryRow(`SELECT rule_pack_refs, cc_min_requests, cc_4xx_count FROM security_policies WHERE id=1`).Scan(&refs, &minReq, &count4xx); err != nil {
		t.Fatalf("read rebuilt row: %v", err)
	}
	if refs != `["sentinel-pack"]` {
		t.Fatalf("rule_pack_refs=%q, want 哨兵原样保留（拷贝清单缺列会被静默重置 '[]'）", refs)
	}
	if minReq != 33 || count4xx != 44 {
		t.Fatalf("cc_min_requests=%d cc_4xx_count=%d, want 哨兵 33/44（拷贝清单缺列会被静默重置为 DDL 默认）", minReq, count4xx)
	}
	// 重建后表形状仍须携带三列（fresh DDL 同形状）。
	for _, col := range []string{"rule_pack_refs", "cc_min_requests", "cc_4xx_count"} {
		var n int
		if err := database.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM pragma_table_info('security_policies') WHERE name='%s'`, col)).Scan(&n); err != nil || n != 1 {
			t.Fatalf("重建后缺列 %s: n=%d err=%v", col, n, err)
		}
	}
}
