package db

import (
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestMigrateThreatSharedBlacklistOwnership(t *testing.T) {
	preserveDatabaseHandles(t)
	dir := t.TempDir()
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })

	// 启动链已执行迁移：与威胁情报共享的手动黑名单名单带场景归属（禁删门与快捷弹框场景标签的依据），
	// 且归属不改变名单条目本身。
	// 预置名单在场景应用或首次播种时才建行；模拟早期版本建出的无场景归属存量行
	//（带 [默认规则] 预置描述前缀的历史播种行才会被迁移认领；空描述同名行属用户自建，不认领）。
	if _, err := DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, scenario_key) VALUES (?, '[默认规则] 手动维护的拒绝 IP/网段', '黑名单', '[]', '')`, DefaultManualBlacklistListSeedName); err != nil {
		t.Fatalf("seed manual blacklist row: %v", err)
	}
	if err := migrateThreatSharedBlacklistOwnership(); err != nil {
		t.Fatalf("run migration on seeded row: %v", err)
	}
	var blID int64
	var blKey, blEntries string
	if err := DB.QueryRow(`SELECT id, COALESCE(scenario_key,''), COALESCE(entries,'[]') FROM security_ip_lists WHERE name=?`, DefaultManualBlacklistListSeedName).
		Scan(&blID, &blKey, &blEntries); err != nil {
		t.Fatalf("read shared manual blacklist: %v", err)
	}
	if blKey != models.SecurityScenarioThreatIntel {
		t.Fatalf("手动黑名单地址列表 scenario_key = %q, want %q（与威胁情报共享黑名单须带场景归属）", blKey, models.SecurityScenarioThreatIntel)
	}
	if blEntries == "" {
		t.Fatal("迁移不得清空名单条目字段")
	}

	// 已清空合并完的废弃额外名单：解除场景归属与黑名单分类，避免在快捷弹框黑名单候选里残留旧入口。
	if _, err := DB.Exec(`INSERT INTO security_ip_lists (name, category, entries, scenario_key) VALUES (?, '黑名单', '[]', ?)`,
		DefaultThreatExtraListSeedName, models.SecurityScenarioThreatIntel); err != nil {
		t.Fatal(err)
	}
	if err := migrateThreatSharedBlacklistOwnership(); err != nil {
		t.Fatalf("migrate after drain: %v", err)
	}
	var extraKey, extraCat string
	if err := DB.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(category,'') FROM security_ip_lists WHERE name=?`, DefaultThreatExtraListSeedName).
		Scan(&extraKey, &extraCat); err != nil {
		t.Fatal(err)
	}
	if extraKey != "" || extraCat != "" {
		t.Fatalf("已清空的废弃额外名单应退出场景黑名单候选，got key=%q cat=%q", extraKey, extraCat)
	}

	// 尚有未合并条目的额外名单：不得清归属或分类（防丢未迁移数据标识）。
	if _, err := DB.Exec(`UPDATE security_ip_lists SET entries='[{"value":"203.0.113.88"}]', scenario_key=?, category='黑名单' WHERE name=?`,
		models.SecurityScenarioThreatIntel, DefaultThreatExtraListSeedName); err != nil {
		t.Fatal(err)
	}
	if err := migrateThreatSharedBlacklistOwnership(); err != nil {
		t.Fatal(err)
	}
	if err := DB.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(category,'') FROM security_ip_lists WHERE name=?`, DefaultThreatExtraListSeedName).
		Scan(&extraKey, &extraCat); err != nil {
		t.Fatal(err)
	}
	if extraKey != models.SecurityScenarioThreatIntel || extraCat != "黑名单" {
		t.Fatalf("仍有条目的额外名单不得被清归属，got key=%q cat=%q", extraKey, extraCat)
	}
}
