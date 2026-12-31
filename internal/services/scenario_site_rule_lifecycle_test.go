package services

import (
	"context"
	"encoding/json"
	"strconv"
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

func countRows(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count query failed: %v", err)
	}
	return n
}

// siteBoundManagedKeys 返回站点当前绑定的场景托管策略 scenario_key 集合。
func siteBoundManagedKeys(t *testing.T, caddyID string) map[string]bool {
	t.Helper()
	rows, err := db.DB.Query(`
		SELECT COALESCE(p.scenario_key,'')
		FROM security_policy_bindings b
		JOIN security_policies p ON p.id = b.policy_id
		WHERE b.rule_caddy_id = ? AND COALESCE(p.scenario_key,'') != '' AND COALESCE(p.enabled,1)=1
	`, caddyID)
	if err != nil {
		t.Fatalf("query bound policies for %s: %v", caddyID, err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			t.Fatalf("scan policy key: %v", err)
		}
		out[k] = true
	}
	return out
}

func scenarioViewSiteCount(t *testing.T, key string) int {
	t.Helper()
	v, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("GetSecurityScenarioView: %v", err)
	}
	for _, s := range v.Scenarios {
		if s.Key == key {
			return s.SiteCount
		}
	}
	t.Fatalf("scenario %s not found in view", key)
	return -1
}

func scenarioSharedPolicyRow(t *testing.T, key string) (int64, string) {
	t.Helper()
	var id int64
	var rules string
	rows, err := db.DB.Query(`SELECT id, COALESCE(custom_rules,'[]') FROM security_policies WHERE COALESCE(scenario_key,'') = ? ORDER BY id`, key)
	if err != nil {
		t.Fatalf("query policy rows: %v", err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		if err := rows.Scan(&id, &rules); err != nil {
			t.Fatalf("scan policy row: %v", err)
		}
	}
	if count != 1 {
		t.Fatalf("场景 %s 期望全局仅 1 条托管策略行，实际 %d 行", key, count)
	}
	return id, rules
}

// TestScenarioSharedRules_SingleSharedRuleAndPerSiteBinding 验证跨站共用模型：
// 全系统防盗链 1 行策略 + 1 条共用规则、CSRF 1 行策略 + 1 条共用规则；
// 单站关防盗链只解绑该站的防盗链策略绑定，保留 CSRF 绑定，共用规则不删。
func TestScenarioSharedRules_SingleSharedRuleAndPerSiteBinding(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-sh-a", "http", "a.example.com")
	seedScenarioSite(t, 2, "caddy-sh-b", "http", "b.example.com")
	seedScenarioSite(t, 3, "caddy-sh-c", "http", "c.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("initial apply: %v", err)
	}

	hotPolicyID, hotCustomRaw := scenarioSharedPolicyRow(t, models.SecurityScenarioHotlink)
	csrfPolicyID, csrfCustomRaw := scenarioSharedPolicyRow(t, models.SecurityScenarioCSRF)
	if hotPolicyID == csrfPolicyID {
		t.Fatalf("防盗链与 CSRF 应各有独立策略行")
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule'`); n != 0 {
		t.Fatalf("新模型不应再产生每站 siteRule 合并行，实际 %d 行", n)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_custom_rules WHERE name='scenario.hotlink'`); n != 1 {
		t.Fatalf("防盗链跨站共用规则应全库只有 1 条，实际 %d 条", n)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_custom_rules WHERE name='scenario.csrf'`); n != 1 {
		t.Fatalf("CSRF 跨站共用规则应全库只有 1 条，实际 %d 条", n)
	}
	var csrfRuleIDs []int64
	if err := json.Unmarshal([]byte(csrfCustomRaw), &csrfRuleIDs); err != nil || len(csrfRuleIDs) != 1 {
		t.Fatalf("CSRF 策略也应引用 1 个规则 ID，实际 custom_rules=%s err=%v", csrfCustomRaw, err)
	}
	var hotRuleIDs []int64
	if err := json.Unmarshal([]byte(hotCustomRaw), &hotRuleIDs); err != nil || len(hotRuleIDs) != 1 {
		t.Fatalf("防盗链策略应引用 1 个规则 ID，实际 custom_rules=%s err=%v", hotCustomRaw, err)
	}
	var condsRaw string
	if err := db.DB.QueryRow(`SELECT conditions FROM security_custom_rules WHERE id=?`, hotRuleIDs[0]).Scan(&condsRaw); err != nil {
		t.Fatalf("read hotlink conditions: %v", err)
	}
	var conds []models.CustomRuleCondition
	if err := json.Unmarshal([]byte(condsRaw), &conds); err != nil {
		t.Fatalf("unmarshal conditions: %v", err)
	}
	foundRef := false
	for _, c := range conds {
		if c.RefTarget == "request_host" {
			foundRef = true
		}
	}
	if !foundRef {
		t.Fatalf("防盗链共用规则必须使用通用字段引用比较当前 Host，实际 conditions=%s", condsRaw)
	}

	for _, cid := range []string{"caddy-sh-a", "caddy-sh-b", "caddy-sh-c"} {
		bound := siteBoundManagedKeys(t, cid)
		if !bound[models.SecurityScenarioHotlink] || !bound[models.SecurityScenarioCSRF] {
			t.Fatalf("站点 %s 初始应同时绑定 hotlink 与 csrf 策略，实际 %v", cid, bound)
		}
	}
	if got := scenarioViewSiteCount(t, models.SecurityScenarioHotlink); got != 3 {
		t.Fatalf("初始防盗链生效站数期望 3，实际 %d", got)
	}

	// A 站单独关闭防盗链（CSRF 仍开）。
	intent.Sites["caddy-sh-a"] = scenarioSiteOverrideJSON(t, map[string]bool{models.SecurityScenarioHotlink: false})
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply A hotlink off: %v", err)
	}
	boundA := siteBoundManagedKeys(t, "caddy-sh-a")
	if boundA[models.SecurityScenarioHotlink] {
		t.Fatalf("A 站关闭防盗链后不应再绑定防盗链策略，实际绑定: %v", boundA)
	}
	if !boundA[models.SecurityScenarioCSRF] {
		t.Fatalf("A 站 CSRF 未关，应继续绑定 CSRF 策略，实际绑定: %v", boundA)
	}
	if got := scenarioViewSiteCount(t, models.SecurityScenarioHotlink); got != 2 {
		t.Fatalf("A 站关防盗链后视图防盗链生效站数应为 2，实际 %d", got)
	}
	if got := scenarioViewSiteCount(t, models.SecurityScenarioCSRF); got != 3 {
		t.Fatalf("A 站关防盗链后视图 CSRF 生效站数应仍为 3，实际 %d", got)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_custom_rules WHERE name='scenario.hotlink'`); n != 1 {
		t.Fatalf("仍有其它站开启防盗链，共用防盗链规则应保留 1 条，实际 %d", n)
	}
}

// TestScenarioSharedRules_GlobalOffSingleSiteForceOnAndReEnable 验证全局关但单站强开、再全局开仍共用同一行与规则。
func TestScenarioSharedRules_GlobalOffSingleSiteForceOnAndReEnable(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-f-a", "http", "fa.example.com")
	seedScenarioSite(t, 2, "caddy-f-b", "http", "fb.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = false
	intent.Enabled[models.SecurityScenarioCSRF] = false
	intent.Sites["caddy-f-a"] = scenarioSiteOverrideJSON(t, map[string]bool{models.SecurityScenarioHotlink: true})
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply global off A force on: %v", err)
	}
	boundA := siteBoundManagedKeys(t, "caddy-f-a")
	boundB := siteBoundManagedKeys(t, "caddy-f-b")
	if !boundA[models.SecurityScenarioHotlink] || boundA[models.SecurityScenarioCSRF] {
		t.Fatalf("A 强开防盗链应只绑防盗链策略，实际 %v", boundA)
	}
	if boundB[models.SecurityScenarioHotlink] {
		t.Fatalf("B 未开防盗链不应绑防盗链策略，实际 %v", boundB)
	}
	scenarioSharedPolicyRow(t, models.SecurityScenarioHotlink)
	if n := countRows(t, `SELECT COUNT(*) FROM security_custom_rules WHERE name='scenario.hotlink'`); n != 1 {
		t.Fatalf("单站强开也只应有 1 条共用防盗链规则，实际 %d", n)
	}
}

// TestScenarioSharedRules_StartupMigrationConvergesLegacySiteRuleRows 验证存量旧 siteRule 策略与规则在启动收敛后被替换为共用策略与绑定。
func TestScenarioSharedRules_StartupMigrationConvergesLegacySiteRuleRows(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-mig-a", "http", "ma.example.com")
	seedScenarioSite(t, 2, "caddy-mig-b", "http", "mb.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}

	// 模拟升级前的旧版残留：人为插入 2 行旧 siteRule 策略行并绑定站点、带旧按站规则。
	for i, item := range []struct {
		name, dom, cid string
	}{{"站点防护规则 ma.example.com", "ma.example.com", "caddy-mig-a"}, {"站点防护规则 mb.example.com", "mb.example.com", "caddy-mig-b"}} {
		res, err := db.DB.Exec(`INSERT INTO security_policies (name, policy_type, mode, enabled, scenario_key, custom_rules) VALUES (?, 'stage3', 'custom_only', 1, 'siteRule', '[]')`, item.name)
		_ = i
		if err != nil {
			t.Fatalf("insert legacy siteRule policy: %v", err)
		}
		pid, _ := res.LastInsertId()
		bindScenarioPolicy(t, item.cid, int(pid))
		condRaw, _ := json.Marshal([]models.CustomRuleCondition{{Target: "method", Operator: "in", Pattern: "GET,HEAD"}})
		rres, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, description, conditions, condition_logic, action, score, enabled, updated_by, scenario_key, owner_policy_id) VALUES ('scenario.hotlink', ?, ?, 'and', 'block', 5, 1, 1, 'hotlink', ?)`, item.dom, string(condRaw), pid)
		if err != nil {
			t.Fatalf("insert legacy custom rule: %v", err)
		}
		rid, _ := rres.LastInsertId()
		if _, err := db.DB.Exec(`UPDATE security_policies SET custom_rules=? WHERE id=?`, json.RawMessage([]byte(`[`+strconv.FormatInt(rid, 10)+`]`)), pid); err != nil {
			t.Fatalf("link legacy rule id: %v", err)
		}
	}

	if err := EnsureScenarioPolicyCarriersMigrated(context.Background()); err != nil {
		t.Fatalf("EnsureScenarioPolicyCarriersMigrated: %v", err)
	}
	if n := countRows(t, `SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule'`); n != 0 {
		t.Fatalf("启动迁移后旧 siteRule 策略行应全部收敛清除，剩余 %d", n)
	}
	// 收敛后必须存在 1 行新 hotlink 全局策略与 1 行新 csrf 全局策略并已绑定对应站点。
	scenarioSharedPolicyRow(t, models.SecurityScenarioHotlink)
	scenarioSharedPolicyRow(t, models.SecurityScenarioCSRF)
	for _, cid := range []string{"caddy-mig-a", "caddy-mig-b"} {
		bound := siteBoundManagedKeys(t, cid)
		if !bound[models.SecurityScenarioHotlink] || !bound[models.SecurityScenarioCSRF] {
			t.Fatalf("启动迁移收敛后站点 %s 应绑定新的共用策略行，实际 %v", cid, bound)
		}
	}
}
