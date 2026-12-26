package db

// 第四个内置威胁源 netapi_attackers（2026-12-02 约定）：下载端 / 内置只读名单 /
// 显示键三处单源同步登记；存量部署升级不在启动期静默改写默认策略 refs
//（重启保持旧引用原样，治理归场景防护层）。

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

// setupLegacyThreatIntelPolicy 建库 → 直接种下已标记的默认「威胁情报拦截」行 →
// 把 refs 回拨成升级前形态（三源名单，不含 netapi），模拟存量库。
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
	if _, err := database.Exec(`INSERT INTO security_policies (name,description,policy_type,is_default_policy,enabled,ip_acl_enabled,ip_acl_mode,ip_acl_list_refs)
		VALUES ('威胁情报拦截','[默认规则] 拒绝内置威胁情报名单（中科大/FireHOL/ET/NetAPI 失陷主机）中的已知恶意 IP；威胁库可经规则集页面更新','stage1',1,1,1,'deny','[]')`); err != nil {
		t.Fatalf("seed default threat policy: %v", err)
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
