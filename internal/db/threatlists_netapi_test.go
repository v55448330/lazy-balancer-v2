package db

// 第四个内置威胁源 netapi_attackers（2026-12-02 用户裁定）：
//   - 下载端 / 内置只读名单 / 目录显示键三处单源同步登记；
//   - 存量部署升级跟进：默认策略「威胁情报拦截」若引用集仍恰等于上一版三源名单
//     （用户没改过），自动把新名单追加进 ip_acl_list_refs；引用集不同（用户增删过）、
//     含用户列表或策略已禁用则不动（默认策略目录按既有机制呈现）。幂等。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"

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

func readThreatIntelPolicy(t *testing.T, database *sql.DB) (ids []int64, enabled int, updatedAt string) {
	t.Helper()
	var raw string
	if err := database.QueryRow(`SELECT COALESCE(ip_acl_list_refs,'[]'), COALESCE(enabled,1), updated_at FROM security_policies WHERE name='威胁情报拦截' AND COALESCE(is_default_policy,0)=1`).Scan(&raw, &enabled, &updatedAt); err != nil {
		t.Fatalf("读默认策略: %v", err)
	}
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		t.Fatalf("refs 解析: %v", err)
	}
	return ids, enabled, updatedAt
}

func writeThreatIntelPolicyRefs(t *testing.T, database *sql.DB, ids []int64, enabled int, updatedAt string) {
	t.Helper()
	raw, _ := json.Marshal(ids)
	if _, err := database.Exec(`UPDATE security_policies SET ip_acl_list_refs=?, enabled=?, updated_at=? WHERE name='威胁情报拦截' AND COALESCE(is_default_policy,0)=1`, string(raw), enabled, updatedAt); err != nil {
		t.Fatalf("写默认策略: %v", err)
	}
}

// setupLegacyThreatIntelPolicy 建库 → 创建默认策略 → 把 refs 回拨成升级前形态
// （三源名单，不含 netapi），模拟存量库。
func setupLegacyThreatIntelPolicy(t *testing.T) (*sql.DB, []int64, int64) {
	t.Helper()
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec("INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')"); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	// 内置名单由 runMigrations→SeedSystemIPLists 播种（与生产 Initialize 同序）
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	// 默认策略经目录 apply 创建（与生产一致），再把 refs 回拨成升级前形态
	if _, err := ApplyDefaultSecurityPolicies(0); err != nil {
		t.Fatalf("apply default policies: %v", err)
	}
	legacyNames := []string{ThreatListNameBySource("ustc"), ThreatListNameBySource("firehol_l1"), ThreatListNameBySource("et_compromised")}
	legacyIDs := systemListIDsByName(t, database, legacyNames...)
	newIDs := systemListIDsByName(t, database, netapiListName)
	writeThreatIntelPolicyRefs(t, database, legacyIDs, 1, "2026-01-01 00:00:00")
	return database, legacyIDs, newIDs[0]
}

func TestUpgradeThreatIntelDefaultPolicyRefs_unmodifiedPolicyGainsNewList(t *testing.T) {
	database, legacyIDs, newID := setupLegacyThreatIntelPolicy(t)
	if err := UpgradeThreatIntelDefaultPolicyRefs(database); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	ids, _, updatedAt := readThreatIntelPolicy(t, database)
	want := append(append([]int64{}, legacyIDs...), newID)
	if len(ids) != len(want) {
		t.Fatalf("升级后 refs=%v, want %v（三源 + netapi）", ids, want)
	}
	for i := range want {
		if ids[i] != want[i] {
			t.Fatalf("升级后 refs=%v, want %v", ids, want)
		}
	}
	if updatedAt == "2026-01-01 00:00:00" {
		t.Fatal("升级跟进必须刷新 updated_at（集群按快照列同步，从节点要拿到新 refs）")
	}
	// 幂等：二次执行零写
	before, _, beforeAt := readThreatIntelPolicy(t, database)
	time.Sleep(1100 * time.Millisecond)
	if err := UpgradeThreatIntelDefaultPolicyRefs(database); err != nil {
		t.Fatalf("upgrade twice: %v", err)
	}
	after, _, afterAt := readThreatIntelPolicy(t, database)
	if len(after) != len(before) || afterAt != beforeAt {
		t.Fatalf("二次执行改写了策略: refs %v→%v updated_at %q→%q", before, after, beforeAt, afterAt)
	}
}

func TestUpgradeThreatIntelDefaultPolicyRefs_leavesUserChangedOrDisabledAlone(t *testing.T) {
	cases := []struct {
		name    string
		refs    func(legacy []int64) []int64
		enabled int
	}{
		{"用户删过一个名单", func(legacy []int64) []int64 { return legacy[:2] }, 1},
		{"用户加了用户自建列表", func(legacy []int64) []int64 { return append(append([]int64{}, legacy...), 999999) }, 1},
		{"策略已禁用", func(legacy []int64) []int64 { return legacy }, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database, legacyIDs, _ := setupLegacyThreatIntelPolicy(t)
			want := tc.refs(legacyIDs)
			writeThreatIntelPolicyRefs(t, database, want, tc.enabled, "2026-01-01 00:00:00")
			beforeIDs, beforeEnabled, beforeAt := readThreatIntelPolicy(t, database)
			if err := UpgradeThreatIntelDefaultPolicyRefs(database); err != nil {
				t.Fatalf("upgrade: %v", err)
			}
			ids, enabled, updatedAt := readThreatIntelPolicy(t, database)
			if fmt.Sprint(ids) != fmt.Sprint(beforeIDs) || enabled != beforeEnabled || updatedAt != beforeAt {
				t.Fatalf("不应改写：refs=%v want %v enabled=%d updated_at=%q（原 %q）", ids, want, enabled, updatedAt, beforeAt)
			}
		})
	}
}

func TestRestart_runsThreatIntelRefsUpgrade(t *testing.T) {
	database, legacyIDs, newID := setupLegacyThreatIntelPolicy(t)
	// 存量库重启路径：Initialize = createTables + runMigrations，升级跟进在其中执行
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	ids, _, _ := readThreatIntelPolicy(t, database)
	if len(ids) != len(legacyIDs)+1 || ids[len(ids)-1] != newID {
		t.Fatalf("重启后 refs=%v, want 三源 + netapi(%d)", ids, newID)
	}
}
