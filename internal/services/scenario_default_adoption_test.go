package services

import (
	"context"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 预置默认行让位：只在用户主动 Apply 启用场景时，解绑同阶段启用中预置默认行的绑定，
// 保留其策略行本体、不删行、不改 scenario_key（不触发托管锁定）。
func TestPresetDefaultSlotYield_ApplyReleasesDefaultBindingWithoutLockingRow(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 21, "caddy-yield-1", "http", "yield1.example.com")

	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, policy_type, enabled, is_default_policy, scenario_key, managed_hash, queue_config)
		VALUES (9401, '基础 CC 防护', 'stage2', 1, 1, '', '', '{}')`); err != nil {
		t.Fatalf("seed preset default cc row: %v", err)
	}
	bindScenarioPolicy(t, "caddy-yield-1", 9401)

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled["waitingRoom"] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply waitingRoom: %v", err)
	}

	var scenarioBinds int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id='caddy-yield-1' AND COALESCE(p.scenario_key,'')='cc'`).Scan(&scenarioBinds); err != nil {
		t.Fatalf("count scenario cc bindings: %v", err)
	}
	if scenarioBinds != 1 {
		t.Fatalf("expected site bound to 1 scenario CC row carrying waiting room, got %d", scenarioBinds)
	}

	var oldBinds int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='caddy-yield-1' AND policy_id=9401`).Scan(&oldBinds)
	if oldBinds != 0 {
		t.Fatalf("preset default CC row binding must be released to scenario CC row, got %d", oldBinds)
	}

	// 老默认行本体保留、未被锁定为托管行（scenario_key 仍为空）。
	var rowExists int
	var sk string
	if err := db.DB.QueryRow(`SELECT COUNT(*), COALESCE(MAX(scenario_key),'') FROM security_policies WHERE id=9401`).Scan(&rowExists, &sk); err != nil {
		t.Fatalf("query old row: %v", err)
	}
	if rowExists != 1 || sk != "" {
		t.Fatalf("default row must be preserved and not locked with scenario_key: exists=%d scenario_key=%q", rowExists, sk)
	}
}

// 用户自建行与禁用行绝不因场景应用被抢占解绑或删除。
func TestPresetDefaultSlotYield_NeverTouchesUserCustomOrDisabledRows(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 22, "caddy-yield-2", "http", "yield2.example.com")

	// 用户自建 CC 行（is_default_policy=0）占 stage2 槽位。
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, policy_type, enabled, is_default_policy, scenario_key) VALUES (9402, '用户自建 CC 策略', 'stage2', 1, 0, '')`); err != nil {
		t.Fatalf("seed custom cc: %v", err)
	}
	bindScenarioPolicy(t, "caddy-yield-2", 9402)

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled["waitingRoom"] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply with custom cc occupying: %v", err)
	}

	var customBinds int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='caddy-yield-2' AND policy_id=9402`).Scan(&customBinds)
	if customBinds != 1 {
		t.Fatalf("user custom policy binding must never be unbound by scenario apply, got %d", customBinds)
	}
}

// BackfillDefaultPolicyMarkers 不在收敛库给默认行盲目补 scenario_key 导致锁定。
func TestBackfillDefaultPolicyMarkers_DoesNotBlindlyLockDefaults(t *testing.T) {
	scenarioTestEnv(t)
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, description, policy_type, enabled, is_default_policy, scenario_key, managed_hash)
		VALUES (9301, '地域拦截', '[默认规则] 拦截所选海外区域（其他放行）；IP 库可经规则集页面更新；地理库 IPv6 未启用时 IPv6 客户端同样按海外拦截', 'stage1', 1, 1, '', '')`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	_ = context.Background()
	if err := db.BackfillDefaultPolicyMarkers(); err != nil {
		t.Fatalf("BackfillDefaultPolicyMarkers: %v", err)
	}
	var sk string
	_ = db.DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_policies WHERE id=9301`).Scan(&sk)
	if sk != "" {
		t.Fatalf("already-marked default row must not get scenario_key blindly (would lock user binding), got %q", sk)
	}
}
