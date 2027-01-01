package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 恢复标准（ResetSecurityScenario）契约：
// 1. trustSources 恢复标准后仍引用内置「信任名单地址列表」，managed_hash 自洽、
//    自定义标记消除，且内置名单里的可信 IP 继续进入 stage0 直通集（视图/DB/引擎一致）。
// 2. CC / loginProtect 恢复标准只清参数/档位/处置覆盖，不替用户打开已关成员、
//    不丢仅部分站点强制开启的成员，也不把成员规则泄漏给未开启站点（lb_human 渲染口径）。

func resetTestAllOffIntent() models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled = map[string]bool{}
	for _, k := range SecurityScenarioCatalogKeys() {
		in.Enabled[k] = false
	}
	return in
}

func resetTestContainsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func resetTestHasRulePrefix(rules []scenarioPathRule, prefix string) bool {
	for _, r := range rules {
		if strings.HasPrefix(r.ID, prefix) {
			return true
		}
	}
	return false
}

// resetTestCoversHost 与 lb_human 的 Hosts 语义一致：空 Hosts = 不限定（覆盖全部站点）。
func resetTestCoversHost(hosts []string, domain string) bool {
	return len(hosts) == 0 || hasScopeHost(hosts, domain)
}

// resetTestEffectivePathRules 返回站点在 lb_human 渲染产物里实际生效的 cc_path_rules。
func resetTestEffectivePathRules(t *testing.T, caddyID, domain string) []scenarioPathRule {
	t.Helper()
	h := buildHumanHandler(caddyID, GetSecurityPoliciesForRule(caddyID))
	if h == nil {
		return nil
	}
	raw, err := json.Marshal(h["cc_path_rules"])
	if err != nil {
		t.Fatalf("marshal rendered cc_path_rules: %v", err)
	}
	var all []scenarioPathRule
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &all); err != nil {
			t.Fatalf("unmarshal rendered cc_path_rules %s: %v", string(raw), err)
		}
	}
	var out []scenarioPathRule
	for _, r := range all {
		if resetTestCoversHost(r.Hosts, domain) {
			out = append(out, r)
		}
	}
	return out
}

func resetTestRuleIDs(rules []scenarioPathRule) []string {
	ids := make([]string, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

func TestResetSecurityScenario_TrustSourcesRestoresBuiltinListAndBypass(t *testing.T) {
	// Given 信任地址场景默认开启并已绑定，内置信任名单含可信 IP 198.51.100.77。
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_reset_tr", "http", "reset-tr.example.test")
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 1); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	var trustListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.DefaultTrustListSeedName).Scan(&trustListID); err != nil {
		t.Fatalf("query builtin trust list id: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`,
		`[{"value":"198.51.100.77","remark":"trusted-corp"}]`, trustListID); err != nil {
		t.Fatalf("seed trust list entry: %v", err)
	}
	ids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioTrustSources)
	if len(ids) != 1 {
		t.Fatalf("trustSources policy rows=%v, want 1", ids)
	}
	polID := ids[0]
	_, pasBefore := stage0TrustSets(GetSecurityPoliciesForRule("lb_reset_tr"))
	if len(pasBefore) == 0 {
		t.Fatalf("precondition: builtin trust passthrough empty before reset (refs missing builtin list)")
	}

	// When 对 trustSources 执行恢复标准
	if _, err := ResetSecurityScenario(models.SecurityScenarioTrustSources, 1); err != nil {
		t.Fatalf("ResetSecurityScenario(trustSources): %v", err)
	}

	// Then DB 策略行仍启用、绑定未丢、ip_whitelist_refs 含内置名单 id 且托管哈希自洽
	after := scenarioPolicyRowByID(t, polID)
	if !after.Enabled || !after.IPWhitelistEnabled {
		t.Errorf("trust policy must stay enabled with whitelist enabled after reset, got enabled=%v wl=%v", after.Enabled, after.IPWhitelistEnabled)
	}
	if !scenarioBoundPolicyIDs(t, "lb_reset_tr")[polID] {
		t.Errorf("trust policy #%d must remain bound to site after reset", polID)
	}
	var refs []int64
	if err := json.Unmarshal([]byte(after.IPWhitelistRefs), &refs); err != nil {
		t.Errorf("ip_whitelist_refs not JSON array of ids: %s (%v)", after.IPWhitelistRefs, err)
	}
	foundListRef := false
	for _, id := range refs {
		if id == trustListID {
			foundListRef = true
		}
	}
	if !foundListRef {
		t.Errorf("after reset ip_whitelist_refs=%s, want to include builtin trust list id %d", after.IPWhitelistRefs, trustListID)
	}
	if wantHash := SecurityScenarioManagedHash(models.SecurityScenarioTrustSources, *after); after.ManagedHash != wantHash {
		t.Errorf("managed_hash not computed over final injected row: got %q want %q", after.ManagedHash, wantHash)
	}
	if SecurityScenarioIsCustomized(models.SecurityScenarioTrustSources, *after) {
		t.Errorf("trustSources row still marked customized after reset")
	}

	// And 视图显示未自定义且已启用
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("GetSecurityScenarioView: %v", err)
	}
	for _, s := range view.Scenarios {
		if s.Key == models.SecurityScenarioTrustSources {
			if !s.Enabled || s.Customized || s.ParamsCustomized {
				t.Errorf("view trustSources card: enabled=%v customized=%v paramsCustomized=%v, want true/false/false", s.Enabled, s.Customized, s.ParamsCustomized)
			}
		}
	}

	// And 引擎 stage0 直通集仍包含内置名单里的可信 IP
	_, pasAfter := stage0TrustSets(GetSecurityPoliciesForRule("lb_reset_tr"))
	if !resetTestContainsString(pasAfter, "198.51.100.77/32") && !resetTestContainsString(pasAfter, "198.51.100.77") {
		t.Errorf("trusted IP lost stage0 passthrough after reset: passthrough=%v, want to contain 198.51.100.77", pasAfter)
	}
}

func TestResetSecurityScenario_CCAndLoginProtectKeepSwitchBoundaries(t *testing.T) {
	setupCase := func(t *testing.T) {
		t.Helper()
		scenarioTestEnv(t)
		seedScenarioSite(t, 1, "lb_reset_a", "http", "a-reset.example.test")
		seedScenarioSite(t, 2, "lb_reset_b", "http", "b-reset.example.test")

		// 全局 cc 开、pathRateLimit 全局关仅 A 站强开、loginProtect 全局关；
		// 站点 B 显式保持 loginProtect 关。
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioCC] = true
		in.Enabled[models.SecurityScenarioPathRateLimit] = false
		in.Enabled[models.SecurityScenarioLoginProtect] = false
		in.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"entries":[{"path_prefixes":["/api/"],"window_sec":60,"max_requests":7,"action":"reject"}]}`)
		in.Sites["lb_reset_a"] = json.RawMessage(`{"enabled":{"pathRateLimit":true,"loginProtect":false}}`)
		in.Sites["lb_reset_b"] = json.RawMessage(`{"enabled":{"pathRateLimit":false,"loginProtect":false}}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatalf("initial apply: %v", err)
		}
	}

	t.Run("reset_cc_keeps_site_scoped_path_rate_limit_and_off_login_protect", func(t *testing.T) {
		// Given pathRateLimit 仅 A 站开启、loginProtect 全关
		setupCase(t)
		aBefore := resetTestEffectivePathRules(t, "lb_reset_a", "a-reset.example.test")
		bBefore := resetTestEffectivePathRules(t, "lb_reset_b", "b-reset.example.test")
		if !resetTestHasRulePrefix(aBefore, "pathratelimit-") || resetTestHasRulePrefix(bBefore, "pathratelimit-") {
			t.Fatalf("precondition apply path scope mismatch: A=%v B=%v", resetTestRuleIDs(aBefore), resetTestRuleIDs(bBefore))
		}

		// When 对 cc 主卡恢复标准
		if _, err := ResetSecurityScenario(models.SecurityScenarioCC, 1); err != nil {
			t.Fatalf("ResetSecurityScenario(cc): %v", err)
		}

		// Then 意图开关与站点覆盖未被改动
		saved, err := LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		if !saved.Enabled[models.SecurityScenarioCC] || saved.Enabled[models.SecurityScenarioPathRateLimit] || saved.Enabled[models.SecurityScenarioLoginProtect] {
			t.Errorf("reset changed global switches: cc=%v pathRateLimit=%v loginProtect=%v",
				saved.Enabled[models.SecurityScenarioCC], saved.Enabled[models.SecurityScenarioPathRateLimit], saved.Enabled[models.SecurityScenarioLoginProtect])
		}

		// And DB CC 行与 Caddy lb_human 渲染：A 仍生效 pathRateLimit、B 不生效、两站都不出现 loginProtect
		ccIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)
		if len(ccIDs) == 0 {
			t.Fatal("no CC policy rows after reset")
		}
		ccRow := scenarioPolicyRowByID(t, ccIDs[0])
		var dbRules []scenarioPathRule
		_ = json.Unmarshal(ccRow.CCPathRules, &dbRules)
		if resetTestHasRulePrefix(dbRules, "loginprotect-") {
			t.Errorf("DB CCPathRules contains loginprotect rule while loginProtect is OFF on all sites: %s", string(ccRow.CCPathRules))
		}
		aAfter := resetTestEffectivePathRules(t, "lb_reset_a", "a-reset.example.test")
		bAfter := resetTestEffectivePathRules(t, "lb_reset_b", "b-reset.example.test")
		if got, want := fmt.Sprint(resetTestRuleIDs(aAfter)), fmt.Sprint(resetTestRuleIDs(aBefore)); got != want {
			t.Errorf("site A lb_human effective path rule ids changed after Reset(cc): got %s want %s", got, want)
		}
		if got, want := fmt.Sprint(resetTestRuleIDs(bAfter)), fmt.Sprint(resetTestRuleIDs(bBefore)); got != want {
			t.Errorf("site B lb_human effective path rule ids changed after Reset(cc): got %s want %s", got, want)
		}
	})

	t.Run("reset_loginprotect_does_not_inject_closed_rule_into_any_site", func(t *testing.T) {
		// Given loginProtect 全局与分站均关闭，pathRateLimit 仅 A 站开
		setupCase(t)

		// When 对 loginProtect 恢复标准
		if _, err := ResetSecurityScenario(models.SecurityScenarioLoginProtect, 1); err != nil {
			t.Fatalf("ResetSecurityScenario(loginProtect): %v", err)
		}

		// Then loginProtect 开关仍关，DB CCPathRules 不注入 loginprotect 规则
		saved, err := LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		if saved.Enabled[models.SecurityScenarioLoginProtect] {
			t.Errorf("Reset(loginProtect) turned ON global loginProtect switch while it was OFF")
		}
		ccIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)
		ccRow := scenarioPolicyRowByID(t, ccIDs[0])
		var dbRules []scenarioPathRule
		_ = json.Unmarshal(ccRow.CCPathRules, &dbRules)
		if resetTestHasRulePrefix(dbRules, "loginprotect-") {
			t.Errorf("Reset(loginProtect) injected loginprotect rules into DB CCPathRules while switch OFF: %s", string(ccRow.CCPathRules))
		}

		// And Caddy lb_human 渲染下 A、B 两站均不执行 loginProtect，A 的 pathRateLimit 不受影响
		for _, site := range []struct{ caddyID, domain string }{
			{"lb_reset_a", "a-reset.example.test"},
			{"lb_reset_b", "b-reset.example.test"},
		} {
			rules := resetTestEffectivePathRules(t, site.caddyID, site.domain)
			if resetTestHasRulePrefix(rules, "loginprotect-") {
				t.Errorf("site %s lb_human executes loginprotect rule after reset while loginProtect OFF: %s", site.caddyID, string(ccRow.CCPathRules))
			}
		}
		if aRules := resetTestEffectivePathRules(t, "lb_reset_a", "a-reset.example.test"); !resetTestHasRulePrefix(aRules, "pathratelimit-") {
			t.Errorf("site A lost its forced-on pathRateLimit after Reset(loginProtect)")
		}
		if bRules := resetTestEffectivePathRules(t, "lb_reset_b", "b-reset.example.test"); resetTestHasRulePrefix(bRules, "pathratelimit-") {
			t.Errorf("site B unexpectedly executes pathRateLimit after Reset(loginProtect)")
		}
	})
}
