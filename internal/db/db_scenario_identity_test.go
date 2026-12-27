package db

// 场景防护（批次 B）存储门：security_policies 托管身份两列（scenario_key /
// managed_hash）与 security_ip_lists.scenario_key 的 fresh DDL + 补列通道 +
// 迁移幂等，security_scenario_state 单行表种子，以及旧默认策略场景标识回填
//（身份判据与映射，计划第 5 节）。

import (
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestInitialize_scenarioIdentityColumns(t *testing.T) {
	preserveDatabaseHandles(t)
	dir := t.TempDir()
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })

	// fresh DDL：三处新列齐全，缺省行回落 ''（非托管/未自定义）。
	if _, err := DB.Exec(`INSERT INTO security_policies (name) VALUES ('场景身份列默认值')`); err != nil {
		t.Fatalf("seed default row: %v", err)
	}
	if _, err := DB.Exec(`INSERT INTO security_ip_lists (name, entries) VALUES ('场景身份名单默认值', '[]')`); err != nil {
		t.Fatalf("seed ip list row: %v", err)
	}
	var scenarioKey, managedHash, listScenarioKey string
	if err := DB.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(managed_hash,'')
		FROM security_policies WHERE name='场景身份列默认值'`).Scan(&scenarioKey, &managedHash); err != nil {
		t.Fatalf("read scenario identity of fresh row: %v", err)
	}
	if scenarioKey != "" || managedHash != "" {
		t.Fatalf("fresh policy row defaults drifted: scenario_key=%q managed_hash=%q, want ''/''", scenarioKey, managedHash)
	}
	if err := DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_ip_lists WHERE name='场景身份名单默认值'`).Scan(&listScenarioKey); err != nil {
		t.Fatalf("read ip list scenario key: %v", err)
	}
	if listScenarioKey != "" {
		t.Fatalf("fresh ip list row scenario_key=%q, want ''", listScenarioKey)
	}

	// 补列通道：删列模拟旧库 → 重启迁移必须补回，既有行回落 ''。
	for _, col := range []struct{ table, column string }{
		{"security_policies", "scenario_key"},
		{"security_policies", "managed_hash"},
		{"security_ip_lists", "scenario_key"},
	} {
		dropped, err := dropColumnIfExists(col.table, col.column)
		if err != nil || !dropped {
			t.Fatalf("drop %s.%s: dropped=%v err=%v", col.table, col.column, dropped, err)
		}
	}
	reopenDatabaseForTest(t, dir)
	var count int
	for _, col := range []struct{ table, column string }{
		{"security_policies", "scenario_key"},
		{"security_policies", "managed_hash"},
		{"security_ip_lists", "scenario_key"},
	} {
		if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, col.table, col.column).Scan(&count); err != nil {
			t.Fatalf("inspect %s.%s: %v", col.table, col.column, err)
		}
		if count != 1 {
			t.Fatalf("补列通道未补回 %s.%s", col.table, col.column)
		}
	}
	if err := DB.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(managed_hash,'')
		FROM security_policies WHERE name='场景身份列默认值'`).Scan(&scenarioKey, &managedHash); err != nil {
		t.Fatalf("read scenario identity after re-adding: %v", err)
	}
	if scenarioKey != "" || managedHash != "" {
		t.Fatalf("补列后旧行默认值漂移: scenario_key=%q managed_hash=%q", scenarioKey, managedHash)
	}

	// 迁移幂等：再开一遍库不报错（迁移跑两遍）。
	reopenDatabaseForTest(t, dir)
}

func TestInitialize_scenarioStateTableSeeded(t *testing.T) {
	preserveDatabaseHandles(t)
	if err := Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })
	var id int
	var state string
	if err := DB.QueryRow(`SELECT id, state FROM security_scenario_state WHERE id=1`).Scan(&id, &state); err != nil {
		t.Fatalf("seeded scenario state row missing: %v", err)
	}
	if state != "{}" {
		t.Fatalf("seeded state=%q, want '{}'", state)
	}
}

// TestBackfillDefaultPolicyScenarioKeys 计划第 5 节：旧库升级把全部默认策略
// （含曾用名行）回填到场景标识；同名自建策略永不回填；managed_hash 保持
// ”；绑定原样保留；再跑一遍幂等。
func TestBackfillDefaultPolicyScenarioKeys(t *testing.T) {
	preserveDatabaseHandles(t)
	dir := t.TempDir()
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })

	// 旧库形态：is_default_policy 列引入前的默认行（标记 0）+ 用户自建同名行
	//（无 [默认规则] 描述前缀）+ 曾用名行。
	legacyRows := []struct{ name, desc, ptype string }{
		{"信任名单", "[默认规则] 旧版描述", "stage0"},
		{"威胁情报拦截", "[默认规则] 旧版描述", "stage1"},
		{"手动黑名单", "[默认规则] 旧版描述", "stage1"},
		{"自动封禁联动", "[默认规则] 旧版描述", "stage1"},
		{"地域拦截", "[默认规则] 旧版描述", "stage1"},
		{"基础 CC 防护", "[默认规则] 旧版描述", "stage2"},
		{"WAF 请求防护", "[默认规则] 旧版描述", "stage3"},
		{"WAF 响应检测", "[默认规则] 旧版描述", "stage3"}, // 曾用名
		{"基础响应安全头", "[默认规则] 旧版描述", models.PolicyTypeResponseHeaders},
	}
	for _, row := range legacyRows {
		if _, err := DB.Exec(`INSERT INTO security_policies (name, description, policy_type, is_default_policy, mode)
			VALUES (?,?,?,0,'off')`, row.name, row.desc, row.ptype); err != nil {
			t.Fatalf("seed legacy default row %q: %v", row.name, err)
		}
	}
	// 同名自建（不带 [默认规则] 前缀）：补标/回填都不得碰。
	if _, err := DB.Exec(`INSERT INTO security_policies (name, description, policy_type, is_default_policy, mode)
		VALUES ('信任名单','我自己的同名策略','stage0',0,'off')`); err != nil {
		t.Fatalf("seed self-built row: %v", err)
	}
	var selfBuiltID int
	if err := DB.QueryRow(`SELECT id FROM security_policies WHERE description='我自己的同名策略'`).Scan(&selfBuiltID); err != nil {
		t.Fatalf("locate self-built row: %v", err)
	}
	if _, err := DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('legacy-rule', ?, 0)`, selfBuiltID); err != nil {
		t.Fatalf("seed binding: %v", err)
	}

	// 重启迁移：补标 + 场景标识回填都在启动链内完成。
	reopenDatabaseForTest(t, dir)

	want := map[string]string{
		"信任名单":     "trustSources",
		"威胁情报拦截":   "threatIntel",
		"手动黑名单":    "listLinkage",
		"自动封禁联动":   "listLinkage",
		"地域拦截":     "geo",
		"基础 CC 防护": "cc",
		"WAF 请求防护": "webAttack",
		"WAF 响应检测": "dataLeak", // 曾用名 → 对号到现名场景
		"基础响应安全头":  "dataLeak",
	}
	var scenarioKey, managedHash string
	var isDefault int
	for name, key := range want {
		if err := DB.QueryRow(`SELECT scenario_key, managed_hash, is_default_policy
			FROM security_policies WHERE name=? AND description='[默认规则] 旧版描述'`, name).Scan(&scenarioKey, &managedHash, &isDefault); err != nil {
			t.Fatalf("read backfilled row %q: %v", name, err)
		}
		if isDefault != 1 {
			t.Fatalf("row %q 未被补标为默认策略", name)
		}
		if scenarioKey != key {
			t.Fatalf("row %q scenario_key=%q, want %q", name, scenarioKey, key)
		}
		if managedHash != "" {
			t.Fatalf("row %q managed_hash=%q, want ''（回填不得写哈希）", name, managedHash)
		}
	}
	// 同名自建行：标记与场景标识都不得回填。
	if err := DB.QueryRow(`SELECT scenario_key, managed_hash, is_default_policy FROM security_policies WHERE id=?`, selfBuiltID).Scan(&scenarioKey, &managedHash, &isDefault); err != nil {
		t.Fatalf("read self-built row: %v", err)
	}
	if scenarioKey != "" || managedHash != "" || isDefault != 0 {
		t.Fatalf("自建同名行被回填: scenario_key=%q managed_hash=%q is_default=%d", scenarioKey, managedHash, isDefault)
	}
	// 绑定原样保留。
	var bindingCount int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, selfBuiltID).Scan(&bindingCount); err != nil {
		t.Fatalf("count bindings: %v", err)
	}
	if bindingCount != 1 {
		t.Fatalf("bindings=%d, want 1（回填不得动绑定）", bindingCount)
	}

	// 幂等：把一行显式改到别的场景键也不会被改回（回填只补空），且再开一遍库
	// 不报错。
	if _, err := DB.Exec(`UPDATE security_policies SET scenario_key='custom' WHERE description='[默认规则] 旧版描述' AND name='信任名单'`); err != nil {
		t.Fatalf("drift one row: %v", err)
	}
	reopenDatabaseForTest(t, dir)
	if err := DB.QueryRow(`SELECT scenario_key FROM security_policies WHERE description='[默认规则] 旧版描述' AND name='信任名单'`).Scan(&scenarioKey); err != nil {
		t.Fatalf("read drifted row: %v", err)
	}
	if scenarioKey != "custom" {
		t.Fatalf("回填覆盖了已填行: scenario_key=%q, want custom（幂等=只补空）", scenarioKey)
	}
}

// TestDefaultPolicyScenarioKeyMapping 钉住计划第 5 节对号关系（种子单源）：
// 全部默认策略名与曾用名都有映射，带外名称返回 ”。
func TestDefaultPolicyScenarioKeyMapping(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"信任名单", "trustSources"},
		{"手动黑名单", "listLinkage"},
		{"自动封禁联动", "listLinkage"},
		{"威胁情报拦截", "threatIntel"},
		{"地域拦截", "geo"},
		{"基础 CC 防护", "cc"},
		{"WAF 请求防护", "webAttack"},
		{"WAF 响应防护", "dataLeak"},
		{"WAF 响应检测", "dataLeak"},
		{"基础响应安全头", "dataLeak"},
		{"我的自定义策略", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := DefaultPolicyScenarioKey(tc.name); got != tc.want {
			t.Fatalf("DefaultPolicyScenarioKey(%q)=%q, want %q", tc.name, got, tc.want)
		}
	}
}
