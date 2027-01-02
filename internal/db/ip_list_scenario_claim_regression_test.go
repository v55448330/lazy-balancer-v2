package db

import (
	"testing"

	"lazy-balancer-v2/internal/models"
)

// 用户自建同名普通名单（system=0、scenario_key=”、预置分类、空描述或任意
// 非预置标识描述）在启动迁移与整库重启后均不被场景认领；带 [默认规则] 预置
// 描述前缀的历史行与 listLinkage 存量行仍按原口径回填归属。
func TestScenarioListOwnershipMigration_UserSameNamePresetShapeNotClaimed(t *testing.T) {
	preserveDatabaseHandles(t)
	dir := t.TempDir()
	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() { drainSystemAuditBuffer() })

	type inserted struct {
		id    int64
		want  string
		label string
	}
	var ids []inserted
	add := func(name, desc, cat, key, want, label string) {
		t.Helper()
		res, err := DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, scenario_key, system)
			VALUES (?, ?, ?, '[{"value":"192.0.2.1"}]', ?, 0)`, name, desc, cat, key)
		if err != nil {
			t.Fatalf("seed %s: %v", label, err)
		}
		id, _ := res.LastInsertId()
		ids = append(ids, inserted{id: id, want: want, label: label})
	}

	add(DefaultTrustListSeedName, "", "内网", "", "", "trust-empty-desc-user")
	add(DefaultManualBlacklistListSeedName, "", "黑名单", "", "", "blacklist-empty-desc-user")
	add(DefaultTrustListSeedName, "管理员自建同名名单", "内网", "", "", "trust-custom-desc-user")
	add(DefaultManualBlacklistListSeedName, "临时手工维护", "黑名单", "", "", "blacklist-custom-desc-user")
	// 正对照各用独立名字插入再改为预置名？同名允许（无唯一约束），直接插同名行按 id 读。
	add(DefaultTrustListSeedName, "[默认规则] 内网/可信 IP 网段；旧版播种行", "内网", "", models.SecurityScenarioTrustSources, "trust-legacy-preset-desc")
	add(DefaultManualBlacklistListSeedName, "[默认规则] 手动维护的拒绝 IP/网段；旧版播种行", "黑名单", "", models.SecurityScenarioThreatIntel, "blacklist-legacy-preset-desc")
	add(DefaultManualBlacklistListSeedName, "", "黑名单", "listLinkage", models.SecurityScenarioThreatIntel, "blacklist-legacy-listLinkage")

	if err := migrateTrustSourcesOwnership(); err != nil {
		t.Fatalf("migrateTrustSourcesOwnership: %v", err)
	}
	if err := migrateThreatSharedBlacklistOwnership(); err != nil {
		t.Fatalf("migrateThreatSharedBlacklistOwnership: %v", err)
	}

	// 模拟服务重启：关闭句柄重新 Initialize 触发完整 runMigrations。
	if err := Close(); err != nil {
		t.Fatalf("close before restart: %v", err)
	}
	if err := Initialize(dir); err != nil {
		t.Fatalf("re-Initialize after restart: %v", err)
	}

	for _, row := range ids {
		var got string
		if err := DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_ip_lists WHERE id=?`, row.id).Scan(&got); err != nil {
			t.Fatalf("read %s: %v", row.label, err)
		}
		if got != row.want {
			t.Errorf("%s scenario_key=%q, want %q", row.label, got, row.want)
		}
	}
}
