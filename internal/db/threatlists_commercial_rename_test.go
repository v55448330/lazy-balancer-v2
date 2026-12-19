package db

import "testing"

// Lazy 地址库名单改名（2026-12-19 用户裁定：库存名应为「Lazy 地址库」，与界面
// 用语一致）。名单名是渲染路由的匹配键（渲染层按名单名反查源名再定位
// threat-<源名>.iplist），改名必须与存量行迁移同批落地：只改注册表不改存量行，
// 旧行会脱注册表→引用它的 deny 策略渲染成空集，且下次同步按新名再建第二行。

const commercialListLegacyNameTier1 = "LazySoft 托管威胁情报库（一级）"
const commercialListLegacyNameTier2 = "LazySoft 托管威胁情报库（二级）"

// Given 存量 system=1 行仍用旧名，且有一条策略引用旧名行
// When 执行启动迁移
// Then 行按新名存在、id 不变（策略 refs 按 id 引用，不丢引用）、描述归一、旧名清零
func TestCommercialSystemListRename_migratesLegacyNamesKeepingID(t *testing.T) {
	openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system, created_at, updated_at) VALUES
		(?, '旧描述', '恶意 IP', '[]', 1, datetime('now'), datetime('now')),
		(?, '旧描述', '恶意 IP', '[]', 1, datetime('now'), datetime('now'))`, commercialListLegacyNameTier1, commercialListLegacyNameTier2); err != nil {
		t.Fatal(err)
	}
	oldIDs := map[string]int{}
	for _, legacy := range []string{commercialListLegacyNameTier1, commercialListLegacyNameTier2} {
		var id int
		if err := DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=1`, legacy).Scan(&id); err != nil {
			t.Fatal(err)
		}
		oldIDs[legacy] = id
	}

	if err := migrateThreatSystemListNames(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	for i, sl := range CommercialSystemLists() {
		legacy := []string{commercialListLegacyNameTier1, commercialListLegacyNameTier2}[i]
		if sl.Name == legacy {
			t.Fatalf("注册表名单名仍为旧名 %q", legacy)
		}
		var id int
		var description string
		if err := DB.QueryRow(`SELECT id, description FROM security_ip_lists WHERE name=? AND system=1`, sl.Name).Scan(&id, &description); err != nil {
			t.Fatalf("新名行不存在（%s）: %v", sl.Name, err)
		}
		if id != oldIDs[legacy] {
			t.Fatalf("%s id 漂移: %d→%d", sl.Name, oldIDs[legacy], id)
		}
		if description != sl.Description {
			t.Fatalf("%s 描述未归一到注册表: %q", sl.Name, description)
		}
		var legacyRows int
		if err := DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=?`, legacy).Scan(&legacyRows); err != nil {
			t.Fatal(err)
		}
		if legacyRows != 0 {
			t.Fatalf("旧名 %q 残留 %d 行", legacy, legacyRows)
		}
	}

	// 幂等：二次执行无变化、无错误。
	if err := migrateThreatSystemListNames(); err != nil {
		t.Fatalf("二次执行: %v", err)
	}
	for _, sl := range CommercialSystemLists() {
		var count int
		if err := DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=?`, sl.Name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("二次迁移后 %s 出现 %d 行（应恰为 1）", sl.Name, count)
		}
	}
}

// Given 全新库（从未同步过商业名单：零 system 行）
// When 执行启动迁移
// Then 零命中、不报错，也不得凭空创建名单行（名单行由首次成功同步创建）
func TestCommercialSystemListRename_noRowsIsNoop(t *testing.T) {
	openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}

	if err := migrateThreatSystemListNames(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, sl := range CommercialSystemLists() {
		var count int
		if err := DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=?`, sl.Name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("迁移不得凭空创建名单行 %s", sl.Name)
		}
	}
}

// Given 同时存在威胁名单旧名行与商业名单旧名行
// When 执行启动迁移
// Then 两族各自迁移，互不串改
func TestCommercialSystemListRename_doesNotDisturbThreatListRename(t *testing.T) {
	openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	threatLegacy := "威胁情报库-中科大黑 IP"
	if _, err := DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system, created_at, updated_at) VALUES
		(?, '旧', '恶意 IP', '[]', 1, datetime('now'), datetime('now')),
		(?, '旧', '恶意 IP', '[]', 1, datetime('now'), datetime('now'))`, threatLegacy, commercialListLegacyNameTier1); err != nil {
		t.Fatal(err)
	}

	if err := migrateThreatSystemListNames(); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	for name, wantCount := range map[string]int{
		ThreatListNameBySource("ustc"):           1,
		ThreatListNameBySource("lazysoft_tier1"): 1,
		ThreatListNameBySource("lazysoft_tier2"): 0,
		threatLegacy:                             0,
		commercialListLegacyNameTier1:            0,
	} {
		var count int
		if err := DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=?`, name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != wantCount {
			t.Errorf("%q 行数=%d, want %d", name, count, wantCount)
		}
	}
}
