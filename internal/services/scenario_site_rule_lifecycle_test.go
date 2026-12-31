package services

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func scenarioSiteOverrideJSON(t *testing.T, enabled map[string]bool) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(scenarioSiteParams{Enabled: enabled})
	if err != nil {
		t.Fatalf("marshal site override: %v", err)
	}
	return raw
}

// siteBoundScenarioRuleRows 返回站点当前绑定的托管自定义规则行 (name, description)。
func siteBoundScenarioRuleRows(t *testing.T, caddyID string) map[string]string {
	t.Helper()
	rows, err := db.DB.Query(`
		SELECT DISTINCT cr.name, COALESCE(cr.description,'')
		FROM security_policy_bindings b
		JOIN security_policies p ON p.id = b.policy_id AND COALESCE(p.scenario_key,'') = 'siteRule'
		JOIN security_custom_rules cr ON cr.owner_policy_id = p.id
		WHERE b.rule_caddy_id = ? AND COALESCE(cr.scenario_key,'') != ''
	`, caddyID)
	if err != nil {
		t.Fatalf("query bound custom rules for %s: %v", caddyID, err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name, desc string
		if err := rows.Scan(&name, &desc); err != nil {
			t.Fatalf("scan rule: %v", err)
		}
		out[name] = desc
	}
	return out
}

func countRows(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count query failed: %v", err)
	}
	return n
}

func TestScenarioSiteRuleLifecycle_PerSiteEffectiveTrimming(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-hl-a", "http", "a.example.com")
	seedScenarioSite(t, 2, "caddy-hl-b", "http", "b.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true
	// A 站只关防盗链、保留 CSRF；B 站跟随全局两者都开。
	intent.Sites["caddy-hl-a"] = scenarioSiteOverrideJSON(t, map[string]bool{models.SecurityScenarioHotlink: false})

	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}

	rulesA := siteBoundScenarioRuleRows(t, "caddy-hl-a")
	rulesB := siteBoundScenarioRuleRows(t, "caddy-hl-b")
	if _, ok := rulesA["scenario.hotlink"]; ok {
		t.Fatalf("A 站已单独关闭防盗链，不应再绑定防盗链规则，实际: %v", rulesA)
	}
	if _, ok := rulesA["scenario.csrf"]; !ok {
		t.Fatalf("A 站 CSRF 仍开启，应保留 CSRF 规则，实际: %v", rulesA)
	}
	if _, ok := rulesB["scenario.hotlink"]; !ok {
		t.Fatalf("B 站防盗链开启，应绑定防盗链规则，实际: %v", rulesB)
	}
	if !strings.Contains(rulesA["scenario.csrf"], "a.example.com") {
		t.Fatalf("A 站规则描述应携带站点域名供多语言展示区分，实际 description=%q", rulesA["scenario.csrf"])
	}
	if !strings.Contains(rulesB["scenario.hotlink"], "b.example.com") {
		t.Fatalf("B 站规则描述应携带站点域名，实际 description=%q", rulesB["scenario.hotlink"])
	}
}

func TestScenarioSiteRuleLifecycle_UnboundSiteRuleRowsAndRulesCleaned(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-hl-a", "http", "a.example.com")
	seedScenarioSite(t, 2, "caddy-hl-b", "http", "b.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule'`); n != 2 {
		t.Fatalf("initial apply expected 2 siteRule policy rows, got %d", n)
	}

	// 两站防盗链与 CSRF 全部单独关闭。
	bothOff := scenarioSiteOverrideJSON(t, map[string]bool{
		models.SecurityScenarioHotlink: false,
		models.SecurityScenarioCSRF:    false,
	})
	intent.Sites["caddy-hl-a"] = bothOff
	intent.Sites["caddy-hl-b"] = bothOff
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply all off: %v", err)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule'`); n != 0 {
		t.Fatalf("两站场景均关闭后不应残留空壳 siteRule 策略行，剩余 %d 行", n)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_custom_rules WHERE name IN ('scenario.hotlink','scenario.csrf')`); n != 0 {
		t.Fatalf("两站场景均关闭后名下自定义规则应全部清理，剩余 %d 条", n)
	}

	// 重新开启 A 站防盗链：自动重建该站策略与规则，B 站不建。
	intent.Sites["caddy-hl-a"] = scenarioSiteOverrideJSON(t, map[string]bool{models.SecurityScenarioHotlink: true})
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("re-enable A hotlink: %v", err)
	}
	rulesA := siteBoundScenarioRuleRows(t, "caddy-hl-a")
	if _, ok := rulesA["scenario.hotlink"]; !ok {
		t.Fatalf("重新开启 A 防盗链后应自动重建并绑定防盗链规则，实际: %v", rulesA)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule'`); n != 1 {
		t.Fatalf("重新开启后只应有 A 站一条 siteRule 策略行，实际 %d", n)
	}
}

func TestScenarioSiteRuleLifecycle_StartupMigrationCleansLegacyUnboundSiteRule(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-hl-a", "http", "a.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	// 模拟历史遗留：场景状态未收敛或旧版本只解绑未删行，产生 0 绑定 siteRule 行。
	if _, err := db.DB.Exec(`DELETE FROM security_policy_bindings WHERE policy_id IN (SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule')`); err != nil {
		t.Fatalf("unbind siteRule rows to simulate legacy leftover: %v", err)
	}
	if err := runScenarioStartupDataMigration(); err != nil {
		t.Fatalf("startup migration: %v", err)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule'`); n != 0 {
		t.Fatalf("启动迁移后仍残留 0 绑定 siteRule 空壳策略行 %d 条", n)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_custom_rules WHERE name = 'scenario.hotlink'`); n != 0 {
		t.Fatalf("启动迁移后仍残留无引用防盗链规则 %d 条", n)
	}
}
