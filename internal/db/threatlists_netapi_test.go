package db

// 第四个内置威胁源 netapi_attackers（2026-12-02 用户裁定）：
//   - 下载端 / 内置只读名单 / 目录显示键三处单源同步登记；
//   - 存量部署升级改走「默认策略」弹框（同日裁定，取代启动期静默追加）：
//     目录把「已存在、已启用、引用有效但与当前默认定义不一致」的策略标为 outdated（需更新），
//     apply 按默认定义更新引用（绑定保留）→ 结果 updated（已更新）；已禁用的不动；引用悬空仍 dirty→rebuilt。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"

	"lazy-balancer-v2/internal/models"
)

const (
	netapiSourceName = "netapi_attackers"
	netapiListName   = "NetAPI Attackers 失陷主机名单"
)

func TestThreatSourceSeeds_includeNetapi(t *testing.T) {
	seeds := ThreatSourceSeeds()
	if len(seeds) != 4 {
		t.Fatalf("内置威胁源=%d, want 4", len(seeds))
	}
	want := ThreatSourceSeed{Name: netapiSourceName, DisplayName: "NetAPI Attackers", URL: "https://netapi.com/api2/netapi-compromised-ips.txt", Format: "plain"}
	var found bool
	for _, seed := range seeds {
		if seed.Name == netapiSourceName {
			found = true
			if seed != want {
				t.Fatalf("netapi 种子=%+v, want %+v", seed, want)
			}
		}
	}
	if !found {
		t.Fatal("种子缺少 netapi_attackers")
	}
	if _, ok := CanonicalThreatSource(netapiSourceName); !ok {
		t.Fatal("CanonicalThreatSource 必须认可 netapi_attackers（备份导入/lbbak/WAF 文件名白名单经它）")
	}
	if got := ThreatListNameBySource(netapiSourceName); got != netapiListName {
		t.Fatalf("内置名单名=%q, want %q", got, netapiListName)
	}
	if got := models.DefaultCatalogPresetKey("NetAPI Attackers"); got != "default_preset.sourceNetapi" {
		t.Fatalf("源显示键=%q, want default_preset.sourceNetapi", got)
	}
	if got := models.DefaultCatalogPresetKey(netapiListName); got != "default_preset.systemNetapi" {
		t.Fatalf("名单显示键=%q, want default_preset.systemNetapi", got)
	}
}

func systemListIDsByName(t *testing.T, database *sql.DB, names ...string) []int64 {
	t.Helper()
	ids := make([]int64, 0, len(names))
	for _, name := range names {
		var id int64
		if err := database.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=1`, name).Scan(&id); err != nil {
			t.Fatalf("系统名单 %s: %v", name, err)
		}
		ids = append(ids, id)
	}
	return ids
}

func readThreatIntelPolicy(t *testing.T, database *sql.DB) (id int64, ids []int64, enabled int) {
	t.Helper()
	var raw string
	if err := database.QueryRow(`SELECT id, COALESCE(ip_acl_list_refs,'[]'), COALESCE(enabled,1) FROM security_policies WHERE name='威胁情报拦截' AND COALESCE(is_default_policy,0)=1 ORDER BY COALESCE(enabled,1) DESC, id LIMIT 1`).Scan(&id, &raw, &enabled); err != nil {
		t.Fatalf("读默认策略: %v", err)
	}
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		t.Fatalf("refs 解析: %v", err)
	}
	return id, ids, enabled
}

func writeThreatIntelPolicyRefs(t *testing.T, database *sql.DB, ids []int64, enabled int) {
	t.Helper()
	raw, _ := json.Marshal(ids)
	if _, err := database.Exec(`UPDATE security_policies SET ip_acl_list_refs=?, enabled=? WHERE name='威胁情报拦截' AND COALESCE(is_default_policy,0)=1`, string(raw), enabled); err != nil {
		t.Fatalf("写默认策略: %v", err)
	}
}

// setupLegacyThreatIntelPolicy 建库 → 创建默认策略 → 把「威胁情报拦截」refs 回拨成
// 升级前形态（三源名单，不含 netapi），模拟存量库。
func setupLegacyThreatIntelPolicy(t *testing.T) (*sql.DB, []int64, []int64) {
	t.Helper()
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec("INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')"); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	if _, err := ApplyDefaultSecurityPolicies(0); err != nil {
		t.Fatalf("apply default policies: %v", err)
	}
	_, seedIDs, _ := readThreatIntelPolicy(t, database)
	legacyIDs := systemListIDsByName(t, database, ThreatListNameBySource("ustc"), ThreatListNameBySource("firehol_l1"), ThreatListNameBySource("et_compromised"))
	writeThreatIntelPolicyRefs(t, database, legacyIDs, 1)
	return database, legacyIDs, seedIDs
}

// 升级不再在启动期静默改写策略：重启路径（createTables + runMigrations）保持旧 refs。
func TestRestart_doesNotRewriteThreatIntelPolicyRefs(t *testing.T) {
	database, legacyIDs, _ := setupLegacyThreatIntelPolicy(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	_, ids, _ := readThreatIntelPolicy(t, database)
	if fmt.Sprint(ids) != fmt.Sprint(legacyIDs) {
		t.Fatalf("重启后 refs=%v, want 保持 %v（升级走默认策略弹框）", ids, legacyIDs)
	}
}

func TestDefaultPolicyCatalog_marksOutdatedWhenRefsDifferFromSeed(t *testing.T) {
	_, _, _ = setupLegacyThreatIntelPolicy(t)
	cat := mustDefaultCatalog(t)
	if got := findPolicyStatus(cat, "威胁情报拦截"); got != "outdated" {
		t.Fatalf("三源旧 refs 的默认策略 status=%q, want outdated（需更新）", got)
	}
	for _, p := range cat.Policies {
		if p.Name != "威胁情报拦截" && (p.Status != "exists") {
			t.Fatalf("其他已应用默认策略 %s status=%q, want exists", p.Name, p.Status)
		}
	}
}

func TestApplyDefaultSecurityPolicies_updatesOutdatedPolicyAndKeepsBindings(t *testing.T) {
	database, legacyIDs, seedIDs := setupLegacyThreatIntelPolicy(t)
	oldID, _, _ := readThreatIntelPolicy(t, database)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_netapi_bind','bind-netapi','http','bind-netapi.example.com',443,1)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES ('lb_netapi_bind',?,2)`, oldID); err != nil {
		t.Fatalf("seed binding: %v", err)
	}
	items, err := ApplyDefaultSecurityPolicies(0)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	var status string
	for _, it := range items {
		if it.Kind == "policy" && it.Name == "威胁情报拦截" {
			status = it.Status
		}
		if it.Kind == "policy" && it.Name != "威胁情报拦截" && it.Status != "exists" {
			t.Fatalf("未过期的策略 %s 被改写：%q", it.Name, it.Status)
		}
	}
	if status != "updated" {
		t.Fatalf("过期默认策略 apply 结果=%q, want updated（已更新）", status)
	}
	newID, ids, _ := readThreatIntelPolicy(t, database)
	if fmt.Sprint(ids) != fmt.Sprint(seedIDs) {
		t.Fatalf("更新后 refs=%v, want 默认定义 %v（含 netapi）", ids, seedIDs)
	}
	if newID == oldID {
		t.Fatal("更新走重建路径（删除再创建），策略 id 应变化")
	}
	var bound int64
	if err := database.QueryRow(`SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id='lb_netapi_bind'`).Scan(&bound); err != nil {
		t.Fatalf("绑定丢失: %v", err)
	}
	if bound != newID {
		t.Fatalf("绑定仍指向旧策略 %d, want 迁移到 %d", bound, newID)
	}
	if got := findPolicyStatus(mustDefaultCatalog(t), "威胁情报拦截"); got != "exists" {
		t.Fatalf("更新后目录 status=%q, want exists", got)
	}
	_ = legacyIDs
}

func TestDefaultPolicyCatalog_disabledOutdatedStaysDisabledAndDirtyWins(t *testing.T) {
	t.Run("已禁用的过期策略不标需更新也不改写", func(t *testing.T) {
		database, legacyIDs, _ := setupLegacyThreatIntelPolicy(t)
		writeThreatIntelPolicyRefs(t, database, legacyIDs, 0)
		if got := findPolicyStatus(mustDefaultCatalog(t), "威胁情报拦截"); got != "disabled" {
			t.Fatalf("status=%q, want disabled（禁用压过过期）", got)
		}
		items, err := ApplyDefaultSecurityPolicies(0)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		for _, it := range items {
			if it.Kind == "policy" && it.Name == "威胁情报拦截" && it.Status != "disabled" {
				t.Fatalf("apply 改写了禁用策略：%q", it.Status)
			}
		}
		_, ids, enabled := readThreatIntelPolicy(t, database)
		if enabled != 0 || fmt.Sprint(ids) != fmt.Sprint(legacyIDs) {
			t.Fatalf("禁用策略被改写：enabled=%d refs=%v", enabled, ids)
		}
	})
	t.Run("引用悬空仍是 dirty（优先于过期）", func(t *testing.T) {
		database, legacyIDs, _ := setupLegacyThreatIntelPolicy(t)
		writeThreatIntelPolicyRefs(t, database, append(append([]int64{}, legacyIDs...), 999999), 1)
		if got := findPolicyStatus(mustDefaultCatalog(t), "威胁情报拦截"); got != "dirty" {
			t.Fatalf("status=%q, want dirty", got)
		}
	})
	t.Run("与默认定义一致时不是过期", func(t *testing.T) {
		setupLegacyThreatIntelPolicy(t)
		if _, err := ApplyDefaultSecurityPolicies(0); err != nil {
			t.Fatalf("apply: %v", err)
		}
		if got := findPolicyStatus(mustDefaultCatalog(t), "威胁情报拦截"); got != "exists" {
			t.Fatalf("status=%q, want exists", got)
		}
	})
}
