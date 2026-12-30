package services

// 场景防护应用与迁移的不变量钉测（计划第 2/4/5 节；任务书第 6 条）：
//   - 幂等：同一意图连续应用两次，第二次 actions 为空；
//   - 迁移：旧默认行原地升级、绑定保留、不产生重复行；被停用的行不改字段；
//   - 冲突不覆盖：单选位被自建策略占用时跳过并提示，自建绑定不变；
//   - 范围：范围外站点不改动、移出范围解绑；
//   - dry_run：不写库、不重载，与随后的实做逐项一致；
//   - TCP 站点：不支持的场景不绑定并提示；
//   - 全流程序列：空库默认 → 全开 → 观察模式 → 关闭某场景 → 改范围 → 恢复标准。

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// ---- 夹具 ----

type scenarioReloadSpy struct{ count int }

func scenarioTestEnv(t *testing.T) *scenarioReloadSpy {
	t.Helper()
	setupIsolatedDB(t)
	spy := &scenarioReloadSpy{}
	SetSecurityScenarioReloader(func() error { spy.count++; return nil })
	t.Cleanup(func() { SetSecurityScenarioReloader(nil) })
	return spy
}

func seedScenarioSite(t *testing.T, id int, caddyID, protocol, domain string) {
	t.Helper()
	_, err := db.DB.Exec(`INSERT INTO lb_rules (id, caddy_id, name, protocol, domain, listen_port, enabled)
		VALUES (?,?,?,?,?,?,1)`, id, caddyID, "site-"+caddyID, protocol, domain, 8000+id)
	if err != nil {
		t.Fatalf("seed site %s: %v", caddyID, err)
	}
}

func seedScenarioLegacyPolicy(t *testing.T, id int, name, scenarioKey, policyType string, enabled bool) {
	t.Helper()
	_, err := db.DB.Exec(`INSERT INTO security_policies (id, name, mode, policy_type, enabled, scenario_key, managed_hash)
		VALUES (?,?,?,?,?,?, '')`, id, name, "off", policyType, enabled, scenarioKey)
	if err != nil {
		t.Fatalf("seed legacy policy #%d %s: %v", id, name, err)
	}
}

func bindScenarioPolicy(t *testing.T, caddyID string, policyID int) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES (?, ?, 0)`, caddyID, policyID); err != nil {
		t.Fatalf("seed binding %s→#%d: %v", caddyID, policyID, err)
	}
}

func scenarioPolicyRowByID(t *testing.T, id int64) *models.SecurityPolicy {
	t.Helper()
	row, err := scanScenarioManagedRow(db.DB.QueryRow(`SELECT `+scenarioPolicyRowColumns+` FROM security_policies WHERE id=?`, id))
	if err != nil {
		t.Fatalf("load policy #%d: %v", id, err)
	}
	return row
}

func scenarioPolicyIDsByScenarioKey(t *testing.T, scenarioKey string) []int64 {
	t.Helper()
	rows, err := db.DB.Query(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')=? ORDER BY id`, scenarioKey)
	if err != nil {
		t.Fatalf("query policies by scenario: %v", err)
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan policy id: %v", err)
		}
		out = append(out, id)
	}
	return out
}

func scenarioBoundPolicyIDs(t *testing.T, caddyID string) map[int64]bool {
	t.Helper()
	rows, err := db.DB.Query(`SELECT policy_id FROM security_policy_bindings WHERE rule_caddy_id=?`, caddyID)
	if err != nil {
		t.Fatalf("query bindings of %s: %v", caddyID, err)
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan binding: %v", err)
		}
		out[id] = true
	}
	return out
}

func scenarioHasAction(res *SecurityScenarioApplyResult, op, scenario string) bool {
	for _, a := range res.Actions {
		if a.Op == op && (scenario == "" || a.Scenario == scenario) {
			return true
		}
	}
	return false
}

func scenarioHasNotice(res *SecurityScenarioApplyResult, code string) bool {
	for _, n := range res.Notices {
		if n.Code == code {
			return true
		}
	}
	return false
}

func scenarioCountPolicies(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&n); err != nil {
		t.Fatalf("count policies: %v", err)
	}
	return n
}

func scenarioCountBindings(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings`).Scan(&n); err != nil {
		t.Fatalf("count bindings: %v", err)
	}
	return n
}

// ---- 幂等 + 推荐组合 ----

func TestSecurityScenarioApplyRecommendedAndIdempotent(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")

	res, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !res.Applied || !res.Reloaded {
		t.Fatalf("applied=%v reloaded=%v, want true/true", res.Applied, res.Reloaded)
	}
	if spy.count != 1 {
		t.Fatalf("reloads=%d, want 1", spy.count)
	}
	if scenarioHasNotice(res, ScenarioNoticeReloadFailed) {
		t.Fatalf("unexpected reload failure notice")
	}
	// 推荐组合（DefaultOn）：webAttack/sensitiveFiles/falsePositive/cc/threatIntel/listLinkage。
	if got := len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)); got != 4 {
		t.Fatalf("cc rows=%d, want 4", got)
	}
	if got := len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)); got != 1 {
		t.Fatalf("webAttack rows=%d, want 1", got)
	}
	waf := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0])
	if waf.Mode != models.SecurityScenarioModeBlocking || waf.AnomalyThreshold != 5 || waf.CRSDirection != models.CRSDirectionRequest {
		t.Fatalf("webAttack fields off: mode=%s threshold=%d direction=%s", waf.Mode, waf.AnomalyThreshold, waf.CRSDirection)
	}
	if waf.ManagedHash == "" {
		t.Fatalf("managed hash must be written on apply")
	}
	// 绑定：threatIntel + 三条名单联动 + webAttack + sensitiveFiles + cc（personal 档）。
	bound := scenarioBoundPolicyIDs(t, "lb_a")
	if len(bound) == 0 {
		t.Fatalf("site lb_a must be bound to scenario policies")
	}
	if !bound[int64(waf.ID)] {
		t.Fatalf("webAttack must be bound to lb_a")
	}
	if !scenarioHasAction(res, ScenarioActionCreatePolicy, models.SecurityScenarioWebAttack) {
		t.Fatalf("missing create action for webAttack")
	}
	if !scenarioHasAction(res, ScenarioActionBind, models.SecurityScenarioThreatIntel) {
		t.Fatalf("missing bind action for threatIntel")
	}

	// 幂等：同一意图再应用一次，actions 为空、不再重载。
	res2, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7)
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if len(res2.Actions) != 0 {
		t.Fatalf("second apply actions=%v, want empty", res2.Actions)
	}
	if spy.count != 1 {
		t.Fatalf("reloads after idempotent apply=%d, want 1", spy.count)
	}
}

// ---- 迁移：旧默认行原地升级 ----

func TestSecurityScenarioApplyMigratesLegacyDefaults(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")
	// 旧默认行：scenario_key 已回填、managed_hash 空；带着旧选择与绑定。
	seedScenarioLegacyPolicy(t, 5, db.SecurityScenarioPolicyNameWebAttack, models.SecurityScenarioWebAttack, models.PolicyTypeStage3, true)
	if _, err := db.DB.Exec(`UPDATE security_policies SET crs_rule_groups=?, block_page_id=1 WHERE id=5`,
		`["05","11","13","20","21","22","30","31","32","33","34","41","42","43","44"]`); err != nil {
		t.Fatalf("seed legacy groups: %v", err)
	}
	bindScenarioPolicy(t, "lb_a", 5)
	// 被用户停用的旧行（threatIntel 属推荐组合，会被处理）：不改字段。
	seedScenarioLegacyPolicy(t, 6, db.SecurityScenarioPolicyNameThreatIntel, models.SecurityScenarioThreatIntel, models.PolicyTypeStage1, false)
	if _, err := db.DB.Exec(`UPDATE security_policies SET ip_acl_mode='off' WHERE id=6`); err != nil {
		t.Fatalf("seed disabled row: %v", err)
	}

	res, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !scenarioHasAction(res, ScenarioActionRetemplatePolicy, models.SecurityScenarioWebAttack) {
		t.Fatalf("legacy webAttack must be retemplated, actions=%v", res.Actions)
	}
	row := scenarioPolicyRowByID(t, 5)
	if row.Name != db.SecurityScenarioPolicyNameWebAttack || row.ID != 5 {
		t.Fatalf("legacy row identity changed: id=%d name=%s", row.ID, row.Name)
	}
	if string(row.CRSRuleGroups) != "[]" || row.CRSDirection != models.CRSDirectionRequest || row.ManagedHash == "" {
		t.Fatalf("legacy row not migrated to template: groups=%s direction=%s hash=%q", row.CRSRuleGroups, row.CRSDirection, row.ManagedHash)
	}
	if !scenarioBoundPolicyIDs(t, "lb_a")[5] {
		t.Fatalf("legacy binding must be preserved")
	}
	if got := len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)); got != 1 {
		t.Fatalf("webAttack rows=%d, want 1 (no duplicates)", got)
	}
	// 被停用的行不改字段。
	disabled := scenarioPolicyRowByID(t, 6)
	if disabled.Enabled || disabled.IPACLMode != "off" || disabled.ManagedHash != "" {
		t.Fatalf("disabled legacy row must stay untouched: %+v", disabled)
	}
	if !scenarioHasNotice(res, ScenarioNoticePolicyDisabled) {
		t.Fatalf("policy_disabled notice expected")
	}
	_ = spy
}

// ---- 冲突不覆盖：单选位被自建策略占用 ----

func TestSecurityScenarioApplySlotOccupiedByCustom(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")
	seedScenarioSite(t, 2, "lb_b", "http", "b.test")
	// 自建 CC（stage2）策略占住 lb_a 的单选位。
	seedScenarioLegacyPolicy(t, 9, "自建 CC", "", models.PolicyTypeStage2, true)
	bindScenarioPolicy(t, "lb_a", 9)

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioCC] = true
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !scenarioHasNotice(res, ScenarioNoticeSlotOccupied) {
		t.Fatalf("slot_occupied notice expected, notices=%v", res.Notices)
	}
	// 自建策略绑定不变；该站点不得绑任何托管 CC 行（冲突不覆盖）。
	boundA := scenarioBoundPolicyIDs(t, "lb_a")
	if !boundA[9] {
		t.Fatalf("custom policy binding must stay untouched on lb_a, got %v", boundA)
	}
	for _, id := range scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC) {
		if boundA[id] {
			t.Fatalf("occupied slot must not bind managed CC row #%d", id)
		}
	}
	// lb_b 无占用：正常绑定 personal 档 CC 行。
	ccIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)
	boundB := scenarioBoundPolicyIDs(t, "lb_b")
	boundCC := false
	for _, id := range ccIDs {
		if boundB[id] {
			boundCC = true
		}
	}
	if !boundCC {
		t.Fatalf("lb_b must bind its scale CC policy, bindings=%v", boundB)
	}
	_ = spy
}

// ---- 范围：排除站点解绑、范围外不改动 ----

func TestSecurityScenarioApplyScopeExclusion(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")
	seedScenarioSite(t, 2, "lb_b", "http", "b.test")

	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	before := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0])

	intent := models.DefaultSecurityScenarioIntent()
	intent.Scope.Excluded = []string{"lb_b"}
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("scope apply: %v", err)
	}
	if !scenarioHasAction(res, ScenarioActionUnbind, models.SecurityScenarioWebAttack) {
		t.Fatalf("unbind actions expected, actions=%v", res.Actions)
	}
	if bound := scenarioBoundPolicyIDs(t, "lb_b"); len(bound) != 0 {
		t.Fatalf("excluded site must lose all managed bindings, got %v", bound)
	}
	// 站点行本身不改动（策略行仍在，仅解绑）。
	if got := len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)); got != 1 {
		t.Fatalf("policy rows must survive scope change, got %d", got)
	}
	after := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0])
	if after.ID != before.ID || after.ManagedHash != before.ManagedHash {
		t.Fatalf("in-scope policy must stay untouched on scope-only change")
	}
	_ = spy
}

// ---- dry_run：不写库、不重载，与实做逐项一致 ----

func TestSecurityScenarioApplyDryRunMatchesReal(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioGeo] = true

	dry, err := ApplySecurityScenarios(intent, true, 7)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if dry.DryRun != true || dry.Applied || dry.Reloaded {
		t.Fatalf("dry run flags off: %+v", dry)
	}
	if len(dry.Actions) == 0 {
		t.Fatalf("dry run must produce preview actions")
	}
	if scenarioCountPolicies(t) != 0 || scenarioCountBindings(t) != 0 {
		t.Fatalf("dry run must not write db (policies=%d bindings=%d)", scenarioCountPolicies(t), scenarioCountBindings(t))
	}
	if spy.count != 0 {
		t.Fatalf("dry run must not reload")
	}

	real, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("real apply: %v", err)
	}
	if len(dry.Actions) != len(real.Actions) {
		t.Fatalf("preview actions=%d real=%d", len(dry.Actions), len(real.Actions))
	}
	for i := range dry.Actions {
		if dry.Actions[i] != real.Actions[i] {
			t.Fatalf("action[%d] differs: preview %+v real %+v", i, dry.Actions[i], real.Actions[i])
		}
	}
	if scenarioCountPolicies(t) == 0 {
		t.Fatalf("real apply must write policies")
	}
	if spy.count != 1 {
		t.Fatalf("real apply reloads=%d, want 1", spy.count)
	}
	// 意图已保存：geo=true。
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	if !stored.Enabled[models.SecurityScenarioGeo] {
		t.Fatalf("intent must be saved with geo=true")
	}
}

// ---- TCP 站点：不支持的场景不绑定并提示 ----

func TestSecurityScenarioApplyTCPSiteUnsupported(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_http", "http", "h.test")
	seedScenarioSite(t, 2, "lb_tcp", "tcp", "")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Enabled[models.SecurityScenarioCC] = true
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioThreatIntel] = true

	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	// TCP 站点只绑支持面（threatIntel / 名单联动），其余给 unsupported 提示。
	for b := range scenarioBoundPolicyIDs(t, "lb_tcp") {
		row := scenarioPolicyRowByID(t, b)
		switch row.ScenarioKey {
		case models.SecurityScenarioThreatIntel, models.SecurityScenarioListLinkage, models.SecurityScenarioTrustSources:
		default:
			t.Fatalf("tcp site must not bind scenario %s", row.ScenarioKey)
		}
	}
	if !scenarioHasNotice(res, ScenarioNoticeUnsupportedSite) {
		t.Fatalf("unsupported_site notice expected")
	}
	// HTTP 站点有站点规则行（hotlink 启用）且绑定。
	siteRules := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioSiteRule)
	if len(siteRules) != 1 {
		t.Fatalf("site rule rows=%d, want 1 (http site only)", len(siteRules))
	}
	row := scenarioPolicyRowByID(t, siteRules[0])
	if !scenarioSiteRuleHasRule(row, scenarioRuleNameHotlink) || scenarioSiteRuleHasRule(row, scenarioRuleNameCSRF) {
		t.Fatalf("site rule must contain hotlink only, rules=%s", row.CustomRules)
	}
	if !scenarioBoundPolicyIDs(t, "lb_http")[siteRules[0]] {
		t.Fatalf("site rule must be bound to http site")
	}
	_ = spy
}

// ---- 已自定义识别与覆盖提示 ----

func TestSecurityScenarioApplyCustomizedOverwrite(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")

	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	wafID := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0]
	if _, err := db.DB.Exec(`UPDATE security_policies SET anomaly_threshold=15 WHERE id=?`, wafID); err != nil {
		t.Fatalf("simulate user edit: %v", err)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	for _, s := range view.Scenarios {
		if s.Key == models.SecurityScenarioWebAttack && !s.Customized {
			t.Fatalf("webAttack must be detected as customized")
		}
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("overwrite apply: %v", err)
	}
	if !scenarioHasNotice(res, ScenarioNoticeCustomizedOverwrite) {
		t.Fatalf("customized_overwritten notice expected, notices=%v", res.Notices)
	}
	row := scenarioPolicyRowByID(t, wafID)
	if row.AnomalyThreshold != 5 {
		t.Fatalf("apply must retemplate customized row, threshold=%d", row.AnomalyThreshold)
	}
	_ = spy
}

// TestSecurityScenarioApplyObservationMode：观察模式落地口径（主审补充）——
// 能只记录的场景只记录（自定义规则策略 detection + CRS 全组排除；WAF 已由
// 意图模式直传），无只记录形态的场景不下发拦截配置并提示
// observe_mode_not_enforced；恢复拦截模式回到原状。
func TestSecurityScenarioApplyObservationMode(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")

	intent := models.DefaultSecurityScenarioIntent()
	for _, key := range SecurityScenarioCatalogKeys() {
		intent.Enabled[key] = key != models.SecurityScenarioVirtualPatch
	}
	intent.Params[models.SecurityScenarioAdminProtect], _ = json.Marshal(map[string]any{
		"admin_paths":       []string{"/admin"},
		"allowed_addresses": []string{"203.0.113.9"},
	})
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("blocking apply: %v", err)
	}
	// 拦截基线：CC 行人机验证开启；威胁情报 deny；敏感文件 custom_only。
	ccRow := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)[0])
	if ccRow.HumanVerifyMode != "auto" || !ccRow.CCDetectEnabled {
		t.Fatalf("blocking baseline cc carrier expected")
	}
	threat := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioThreatIntel)[0])
	if !threat.IPACLEnabled || threat.IPACLMode != "deny" {
		t.Fatalf("blocking baseline threat intel deny expected")
	}
	sensitive := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioSensitiveFiles)[0])
	if sensitive.Mode != "custom_only" || string(sensitive.CRSExcludedRules) != "[]" {
		t.Fatalf("blocking baseline sensitive files custom_only expected")
	}

	// 观察模式。
	observe := intent
	observe.Mode = "detection"
	res, err := ApplySecurityScenarios(observe, false, 1)
	if err != nil {
		t.Fatalf("observe apply: %v", err)
	}
	if !scenarioHasNotice(res, ScenarioNoticeObserveNotEnforced) {
		t.Fatalf("observe_mode_not_enforced notices expected, notices=%v", res.Notices)
	}
	// 自定义规则策略：detection + CRS 全组排除（23 组）。
	sensitive = scenarioPolicyRowByID(t, int64(sensitive.ID))
	if sensitive.Mode != "detection" {
		t.Fatalf("observe sensitive files mode=%s, want detection", sensitive.Mode)
	}
	entries := ParseCRSExcludedRules(string(sensitive.CRSExcludedRules))
	if len(entries) != len(scenarioRequestGroupsAllCodes)+8 {
		t.Fatalf("observe sensitive files exclusions=%d, want all 23 groups", len(entries))
	}
	// CC 家族：拦截载体不下发（人机验证关、CC 检测关、无路径规则、无等待室）。
	ccRow = scenarioPolicyRowByID(t, int64(ccRow.ID))
	if ccRow.HumanVerifyMode != "off" || ccRow.CCDetectEnabled || string(ccRow.CCPathRules) != "[]" || string(ccRow.QueueConfig) != "{}" {
		t.Fatalf("observe cc carrier must be off: mode=%s detect=%v rules=%s queue=%s", ccRow.HumanVerifyMode, ccRow.CCDetectEnabled, ccRow.CCPathRules, ccRow.QueueConfig)
	}
	// 自定义规则动作：观察模式全部 log，无任何 action=block 的托管全局模板
	//（站点规则另行检查，见下方 siteRuleTpl）。
	for _, key := range []string{
		models.SecurityScenarioSensitiveFiles, models.SecurityScenarioAdminProtect,
	} {
		templates, err := SecurityScenarioPolicyTemplates(key, observe)
		if err != nil {
			t.Fatalf("observe templates %s: %v", key, err)
		}
		for _, tpl := range templates {
			for _, rule := range scenarioCustomRulesOf(&tpl) {
				if rule.Action == "block" {
					t.Fatalf("observe %s must not carry block action, rule=%s", key, rule.Name)
				}
			}
		}
	}
	siteRuleTpl, err := SecurityScenarioSiteRuleTemplate(SecurityScenarioSiteFacts{SiteID: 1, Domain: "a.test"}, observe)
	if err != nil {
		t.Fatalf("observe site rule template: %v", err)
	}
	for _, rule := range scenarioCustomRulesOf(siteRuleTpl) {
		if rule.Action == "block" {
			t.Fatalf("observe site rule must not carry block action, rule=%s", rule.Name)
		}
	}
	// 访问控制：拦截开关不下发（威胁情报/黑名单）。
	threat = scenarioPolicyRowByID(t, int64(threat.ID))
	if threat.IPACLEnabled || threat.IPACLMode == "deny" {
		t.Fatalf("observe threat intel must not enforce")
	}
	// 视图 conflicts 含 observe_mode_not_enforced。
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	found := false
	for _, c := range view.Conflicts {
		if c.Code == ScenarioNoticeObserveNotEnforced && c.Scenario == models.SecurityScenarioCC {
			found = true
		}
	}
	if !found {
		t.Fatalf("view conflicts must carry observe_mode_not_enforced for cc")
	}

	// 恢复拦截模式回到原状。
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("restore apply: %v", err)
	}
	ccRow = scenarioPolicyRowByID(t, int64(ccRow.ID))
	if ccRow.HumanVerifyMode != "auto" || !ccRow.CCDetectEnabled {
		t.Fatalf("restore cc carrier expected")
	}
	sensitive = scenarioPolicyRowByID(t, int64(sensitive.ID))
	if sensitive.Mode != "custom_only" {
		t.Fatalf("restore sensitive files custom_only expected")
	}
	_ = spy
}

// TestSecurityScenarioApplyFalsePositiveDefaultOn：目录 DefaultOn=true 的
// falsePositive 在意图缺键时随推荐组合生效（主审夹具实录：模板直接读原始
// Enabled 会把缺键当 false）——零值意图应用后 webAttack 行排除含两条种子
// 规则、视图判已启用；显式 false 不写排除（强度组排除不受影响）；autoban
// 缺键默认仍关；幂等不受影响。
func TestSecurityScenarioApplyFalsePositiveDefaultOn(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")

	// ① 零值意图（空映射）：缺键 → DefaultOn=true。
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	waf := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0])
	excluded := map[string]bool{}
	for _, e := range ParseCRSExcludedRules(string(waf.CRSExcludedRules)) {
		excluded[e.Target] = true
	}
	if !excluded["920273"] || !excluded["942431"] {
		t.Fatalf("zero intent must carry falsePositive exclusions, got %v", excluded)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	for _, s := range view.Scenarios {
		if s.Key == models.SecurityScenarioFalsePositive && !s.Enabled {
			t.Fatalf("view must report falsePositive enabled under default-on")
		}
	}

	// ② 显式 false：不写两条排除；强度组排除不受影响（宽松档）。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioFalsePositive] = false
	intent.Strength = models.SecurityScenarioStrengthRelaxed
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("explicit off apply: %v", err)
	}
	waf = scenarioPolicyRowByID(t, int64(waf.ID))
	excluded = map[string]bool{}
	for _, e := range ParseCRSExcludedRules(string(waf.CRSExcludedRules)) {
		excluded[e.Target] = true
	}
	if excluded["920273"] || excluded["942431"] {
		t.Fatalf("explicit false must drop falsePositive exclusions, got %v", excluded)
	}
	if !excluded["20"] || excluded["32"] {
		t.Fatalf("strength group exclusions must be intact, got %v", excluded)
	}

	// ③ autoban 缺键默认仍关（未被本次修正打开）。
	var autobanEnabled int
	if err := db.DB.QueryRow(`SELECT autoban_enabled FROM global_config WHERE id=1`).Scan(&autobanEnabled); err != nil {
		t.Fatalf("autoban read: %v", err)
	}
	if autobanEnabled != 0 {
		t.Fatalf("autoban must stay off under zero/default intent, got %d", autobanEnabled)
	}

	// ④ 幂等：回零值意图再连续应用两次，第二次无动作。
	zero := models.DefaultSecurityScenarioIntent()
	if _, err := ApplySecurityScenarios(zero, false, 1); err != nil {
		t.Fatalf("back to zero apply: %v", err)
	}
	again, err := ApplySecurityScenarios(zero, false, 1)
	if err != nil {
		t.Fatalf("idempotent apply: %v", err)
	}
	if len(again.Actions) != 0 {
		t.Fatalf("idempotent actions=%v, want empty", again.Actions)
	}
	_ = spy
}

// TestSecurityScenarioObservationEngineBehavior：面板模板 vs 活引擎一致性
// （照 security_customrules_negate_test.go 的真实事务写法）——观察模式敏感
// 文件防护的规则命中 /.git/config 只留记录（不中断），拦截模式同一请求被拒。
func TestSecurityScenarioObservationEngineBehavior(t *testing.T) {
	observeIntent := models.DefaultSecurityScenarioIntent()
	observeIntent.Mode = "detection"
	observePolicies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, observeIntent)
	if err != nil {
		t.Fatalf("observe template: %v", err)
	}
	observeRules := scenarioCustomRulesOf(&observePolicies[0])
	if len(observeRules) != 1 {
		t.Fatalf("observe template rules=%d, want 1", len(observeRules))
	}
	if interrupted, matched := runRuleAgainstRequest(t, observeRules[0], sampleRequest{Method: "GET", URI: "/.git/config", ClientIP: "203.0.113.5"}); interrupted || !matched {
		t.Fatalf("observe mode must log without interruption: interrupted=%v matched=%v", interrupted, matched)
	}

	blockIntent := models.DefaultSecurityScenarioIntent()
	blockPolicies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, blockIntent)
	if err != nil {
		t.Fatalf("blocking template: %v", err)
	}
	blockRules := scenarioCustomRulesOf(&blockPolicies[0])
	if interrupted, matched := runRuleAgainstRequest(t, blockRules[0], sampleRequest{Method: "GET", URI: "/.git/config", ClientIP: "203.0.113.5"}); !interrupted || !matched {
		t.Fatalf("blocking mode must interrupt: interrupted=%v matched=%v", interrupted, matched)
	}
}

// ---- 全流程序列 ----

// 回归钉测（处置档覆盖语义）：改 webAttack 的处置档覆盖不拖动自动封禁，
// 手工调过的配置列不被模板回填；只有自动封禁生效档切观察（全局或其自身
// 覆盖）才把配置翻成演练态。
func TestSecurityScenarioApplyAutobanGateOnModeOverride(t *testing.T) {
	setupIsolatedDB(t)
	base := models.DefaultSecurityScenarioIntent()
	base.Enabled[models.SecurityScenarioWebAttack] = true
	base.Enabled[models.SecurityScenarioAutoban] = true
	if _, err := ApplySecurityScenarios(base, false, 1); err != nil {
		t.Fatalf("base apply: %v", err)
	}
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	// 制造现配置与模板的漂移（管理员手工调阈值）：无关变更不得回填。
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_threshold=? WHERE id=1`, 123); err != nil {
		t.Fatalf("tune autoban: %v", err)
	}
	// 改 webAttack 的处置档覆盖：预览不得出现 set_autoban。
	cover := stored
	cover.ModeOverrides = map[string]string{models.SecurityScenarioWebAttack: "detection"}
	res, err := ApplySecurityScenarios(cover, true, 1)
	if err != nil {
		t.Fatalf("override preview: %v", err)
	}
	if scenarioHasAction(res, ScenarioActionSetAutoban, models.SecurityScenarioAutoban) {
		t.Fatalf("webAttack mode override must not touch autoban, actions=%v", res.Actions)
	}
	// 自动封禁生效档切观察（全局）：实做落库（stored 意图翻成观察档），
	// 演练态写入出现在实做结果里（其后的预览幂等空清单）。
	global := cover
	global.Mode = "detection"
	res2, err := ApplySecurityScenarios(global, false, 1)
	if err != nil {
		t.Fatalf("global observe apply: %v", err)
	}
	if !scenarioHasAction(res2, ScenarioActionSetAutoban, models.SecurityScenarioAutoban) {
		t.Fatalf("global observe must flip autoban to dry-run, actions=%v", res2.Actions)
	}
	// 自动封禁自己的覆盖切回拦截：set_autoban 再次出现。
	own := global
	own.ModeOverrides[models.SecurityScenarioAutoban] = "blocking"
	res3, err := ApplySecurityScenarios(own, true, 1)
	if err != nil {
		t.Fatalf("own override preview: %v", err)
	}
	if !scenarioHasAction(res3, ScenarioActionSetAutoban, models.SecurityScenarioAutoban) {
		t.Fatalf("autoban blocking override must rewrite config, actions=%v", res3.Actions)
	}
}

// 自动封禁阈值 / 封禁时长覆盖：改这两个参数必须进应用计划并真的写进配置
// （「相关输入变化」门要认它们，否则用户改了设置、应用时被跳过）。越界值
// 被拒（阈值上限 10000、时长取值非法），且不落库。
func TestSecurityScenarioApplyAutobanThresholdDurationOverrides(t *testing.T) {
	setupIsolatedDB(t)
	base := models.DefaultSecurityScenarioIntent()
	base.Enabled[models.SecurityScenarioAutoban] = true
	if _, err := ApplySecurityScenarios(base, false, 1); err != nil {
		t.Fatalf("base apply: %v", err)
	}
	before, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	// 只改阈值与时长：预览必须出现 set_autoban。
	tuned := stored
	tuned.Params = map[string]json.RawMessage{}
	for k, v := range stored.Params {
		tuned.Params[k] = v
	}
	tuned.Params[models.SecurityScenarioAutoban], _ = json.Marshal(map[string]any{
		"autoban_threshold": before.Threshold + 40, "autoban_duration": "12h",
	})
	res, err := ApplySecurityScenarios(tuned, true, 1)
	if err != nil {
		t.Fatalf("tuned preview: %v", err)
	}
	if !scenarioHasAction(res, ScenarioActionSetAutoban, models.SecurityScenarioAutoban) {
		t.Fatalf("threshold/duration change must plan set_autoban, actions=%v", res.Actions)
	}
	if _, err := ApplySecurityScenarios(tuned, false, 1); err != nil {
		t.Fatalf("tuned apply: %v", err)
	}
	after, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read config after: %v", err)
	}
	if after.Threshold != before.Threshold+40 || after.Duration != "12h" {
		t.Fatalf("overrides not applied: threshold %d→%d, duration %q→%q", before.Threshold, after.Threshold, before.Duration, after.Duration)
	}
	// 升级策略与计数方式跟档位走：不被参数触碰。
	if after.Escalation != before.Escalation || after.CountingMode != before.CountingMode {
		t.Fatalf("escalation/counting must follow level, got %q/%q (was %q/%q)", after.Escalation, after.CountingMode, before.Escalation, before.CountingMode)
	}
	// 越界：阈值超上限 / 时长非法 → 拒绝，配置不变。
	for name, bad := range map[string]map[string]any{
		"threshold_over_max": {"autoban_threshold": 10001},
		"duration_invalid":   {"autoban_duration": "not-a-duration"},
	} {
		badIntent := stored
		badIntent.Params = map[string]json.RawMessage{}
		for k, v := range stored.Params {
			badIntent.Params[k] = v
		}
		badIntent.Params[models.SecurityScenarioAutoban], _ = json.Marshal(bad)
		if _, err := ApplySecurityScenarios(badIntent, true, 1); err == nil {
			t.Fatalf("%s: out-of-range override must be rejected", name)
		}
	}
	kept, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read config after rejects: %v", err)
	}
	if kept.Threshold != after.Threshold || kept.Duration != after.Duration {
		t.Fatalf("rejected overrides must not touch config: threshold=%d duration=%q", kept.Threshold, kept.Duration)
	}
}

// 虚拟补丁需要专业版授权：社区版不得启用该场景（预览与实做都拒，稳定键=
// 托管规则包的专业版要求）。不启用或显式关闭不报错；其它场景不受影响。
// 未拒绝时的后果=开关显示「已启用」而模板静默产零策略。
func TestSecurityScenarioApplyVirtualPatchRequiresPro(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	for _, dryRun := range []bool{true, false} {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioVirtualPatch] = true
		_, err := ApplySecurityScenarios(intent, dryRun, 1)
		var keyed *ValidationError
		if !errors.As(err, &keyed) {
			t.Fatalf("community edition enabling virtualPatch (dry_run=%v) must be rejected, got err=%v", dryRun, err)
		}
		if keyed.Key != "security.rulePackProFeatureRequired" {
			t.Fatalf("unexpected key %q", keyed.Key)
		}
	}
	// 显式关闭：合法，不报错；其它场景的启用不受授权门影响。
	off := models.DefaultSecurityScenarioIntent()
	off.Enabled[models.SecurityScenarioVirtualPatch] = false
	off.Enabled[models.SecurityScenarioWebAttack] = true
	if _, err := ApplySecurityScenarios(off, true, 1); err != nil {
		t.Fatalf("community edition with virtualPatch off must be accepted: %v", err)
	}
	// 存量已开（例如授权到期前打开过）：原样提交不得报错——否则任何一次
	// 无关的场景变更都会被拒、场景页被锁死。
	if _, err := db.DB.Exec(`UPDATE security_scenario_state SET state=? WHERE id=1`, `{"enabled":{"`+models.SecurityScenarioVirtualPatch+`":true}}`); err != nil {
		t.Fatalf("seed stored intent: %v", err)
	}
	legacy := models.DefaultSecurityScenarioIntent()
	legacy.Enabled[models.SecurityScenarioVirtualPatch] = true
	if _, err := ApplySecurityScenarios(legacy, true, 1); err != nil {
		t.Fatalf("already-enabled virtualPatch must not lock the whole page: %v", err)
	}
	// 存量已开时把它关掉：合法。
	legacy.Enabled[models.SecurityScenarioVirtualPatch] = false
	if _, err := ApplySecurityScenarios(legacy, true, 1); err != nil {
		t.Fatalf("turning virtualPatch off must be accepted: %v", err)
	}
}

func TestSecurityScenarioApplyFullFlow(t *testing.T) {
	spy := scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")
	seedScenarioSite(t, 2, "lb_b", "http", "b.test")

	// ① 空库默认 = 推荐组合。
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 1); err != nil {
		t.Fatalf("step1 apply: %v", err)
	}
	if got := len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)); got != 1 {
		t.Fatalf("step1 webAttack rows=%d", got)
	}

	// ② 全开（含家族与站点规则、adminProtect 名单、autoban）。社区版不含
	// 虚拟补丁——它需要专业版授权，应用层会拒绝新打开（覆盖见
	// TestSecurityScenarioApplyVirtualPatch*）。
	intent := models.DefaultSecurityScenarioIntent()
	for _, key := range SecurityScenarioCatalogKeys() {
		intent.Enabled[key] = key != models.SecurityScenarioVirtualPatch
	}
	intent.Params[models.SecurityScenarioPathRateLimit], _ = json.Marshal(map[string]any{
		"entries": []map[string]any{{
			"path_prefixes": []string{"/api"}, "methods": []string{"GET"},
			"window_sec": 60, "max_requests": 100, "action": "reject",
		}},
	})
	intent.Params[models.SecurityScenarioCC], _ = json.Marshal(map[string]any{
		"status_rate_limit_enabled": true,
	})
	intent.Params[models.SecurityScenarioAdminProtect], _ = json.Marshal(map[string]any{
		"admin_paths":       []string{"/admin"},
		"allowed_addresses": []string{"203.0.113.9"},
	})
	res, err := ApplySecurityScenarios(intent, false, 1)
	if err != nil {
		t.Fatalf("step2 apply: %v", err)
	}
	if !scenarioHasAction(res, ScenarioActionSaveIntent, "") {
		t.Fatalf("step2 must save intent, actions=%v", res.Actions)
	}
	if !scenarioHasAction(res, ScenarioActionUpsertIPList, models.SecurityScenarioAdminProtect) {
		t.Fatalf("step2 must upsert managed ip list, actions=%v", res.Actions)
	}
	if !scenarioHasAction(res, ScenarioActionSetAutoban, models.SecurityScenarioAutoban) {
		t.Fatalf("step2 must set autoban config")
	}
	// CC 家族合并后 4xx 只有一套判据：不再额外注入状态码限次路径规则，仅剩分路径限流与登录保护两条贡献。
	ccRow := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)[0])
	ids := scenarioPathRuleIDsOf(ccRow)
	if len(ids) != 2 {
		t.Fatalf("step2 merged path rules=%v, want 2 (pathratelimit + loginprotect, no second 4xx rule)", ids)
	}
	if !models.QueueConfigWaitingRoomOn(ccRow.QueueConfig) {
		t.Fatalf("step2 waiting room config expected")
	}
	// 站点规则：两个子场景的规则都在。
	siteRules := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioSiteRule)
	if len(siteRules) != 2 {
		t.Fatalf("step2 site rule rows=%d, want 2", len(siteRules))
	}
	siteRule := scenarioPolicyRowByID(t, siteRules[0])
	if !scenarioSiteRuleHasRule(siteRule, scenarioRuleNameHotlink) || !scenarioSiteRuleHasRule(siteRule, scenarioRuleNameCSRF) {
		t.Fatalf("step2 site rule must contain both rules")
	}
	// 后台保护=面板守卫：托管名单已建（守卫状态从名单推导），但不再产出
	// 任何策略行（面板 8000 由 Go 直服，不经 Caddy 管线）。
	var listID int64
	var listEntries string
	if err := db.DB.QueryRow(`SELECT id, entries FROM security_ip_lists WHERE scenario_key=?`, models.SecurityScenarioAdminProtect).Scan(&listID, &listEntries); err != nil {
		t.Fatalf("step2 managed list: %v", err)
	}
	if rows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioAdminProtect); len(rows) != 1 {
		t.Fatalf("step2 adminProtect must produce one standard policy row, got %d", len(rows))
	}
	// autoban 已启用（标准档）。
	var autobanEnabled int
	if err := db.DB.QueryRow(`SELECT autoban_enabled FROM global_config WHERE id=1`).Scan(&autobanEnabled); err != nil {
		t.Fatalf("step2 autoban read: %v", err)
	}
	if autobanEnabled != 1 {
		t.Fatalf("step2 autoban must be enabled, got %d", autobanEnabled)
	}
	stored, _ := LoadSecurityScenarioIntent()
	if !stored.Enabled[models.SecurityScenarioGeo] || !stored.Enabled[models.SecurityScenarioCSRF] {
		t.Fatalf("step2 intent must persist enabled map")
	}

	// ③ 观察模式：WAF 行进 detection、autoban 演练态；CC 拦截载体不下发。
	observe := stored
	observe.Mode = "detection"
	if _, err := ApplySecurityScenarios(observe, false, 1); err != nil {
		t.Fatalf("step3 apply: %v", err)
	}
	wafRow := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0])
	if wafRow.Mode != "detection" {
		t.Fatalf("step3 waf mode=%s, want detection", wafRow.Mode)
	}
	var autobanDry int
	if err := db.DB.QueryRow(`SELECT autoban_dry_run FROM global_config WHERE id=1`).Scan(&autobanDry); err != nil {
		t.Fatalf("step3 autoban read: %v", err)
	}
	if autobanDry != 1 {
		t.Fatalf("step3 autoban must be dry-run under observation mode, got %d", autobanDry)
	}
	ccRow = scenarioPolicyRowByID(t, int64(ccRow.ID))
	if ccRow.HumanVerifyMode != "off" || ccRow.CCDetectEnabled || string(ccRow.CCPathRules) != "[]" {
		t.Fatalf("step3 cc carrier must be off under observation mode")
	}

	// ④ 关闭 geo：策略行不动、托管绑定解除。
	off := observe
	off.Enabled[models.SecurityScenarioGeo] = false
	res, err = ApplySecurityScenarios(off, false, 1)
	if err != nil {
		t.Fatalf("step4 apply: %v", err)
	}
	if !scenarioHasAction(res, ScenarioActionUnbind, models.SecurityScenarioGeo) {
		t.Fatalf("step4 geo unbind expected, actions=%v", res.Actions)
	}
	if got := len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioGeo)); got != 1 {
		t.Fatalf("step4 geo row must survive disable, got %d", got)
	}

	// ⑤ 改范围：排除 site2 → site2 托管绑定全部解除、site1 不动。
	narrowed := off
	narrowed.Scope.Excluded = []string{"lb_b"}
	if _, err = ApplySecurityScenarios(narrowed, false, 1); err != nil {
		t.Fatalf("step5 apply: %v", err)
	}
	if bound := scenarioBoundPolicyIDs(t, "lb_b"); len(bound) != 0 {
		t.Fatalf("step5 excluded site must be unbound, got %v", bound)
	}
	if bound := scenarioBoundPolicyIDs(t, "lb_a"); len(bound) == 0 {
		t.Fatalf("step5 in-scope site must keep bindings")
	}

	// ⑥ 恢复拦截模式回原状，再恢复标准：geo 行回到当前意图模板（绑定不动）。
	final := narrowed
	final.Mode = "blocking"
	final.Enabled[models.SecurityScenarioGeo] = true // 步骤④已关闭，恢复拦截时一并打开
	if _, err = ApplySecurityScenarios(final, false, 1); err != nil {
		t.Fatalf("step6 restore blocking: %v", err)
	}
	geoID := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioGeo)[0]
	geoBefore := scenarioPolicyRowByID(t, geoID)
	if geoBefore.GeoIPMode != "deny" {
		t.Fatalf("step6 blocking restore must re-enable geo deny, got %s", geoBefore.GeoIPMode)
	}
	if _, err := db.DB.Exec(`UPDATE security_policies SET geoip_countries=? WHERE id=?`, `["日本","韩国"]`, geoID); err != nil {
		t.Fatalf("step6 simulate edit: %v", err)
	}
	resetRes, err := ResetSecurityScenario(models.SecurityScenarioGeo, 1)
	if err != nil {
		t.Fatalf("step6 reset: %v", err)
	}
	if !resetRes.Applied {
		t.Fatalf("step6 reset applied expected")
	}
	geoRow := scenarioPolicyRowByID(t, geoID)
	if string(geoRow.GeoIPCountries) != scenarioGeoDefaultCountries {
		t.Fatalf("step6 geo countries=%s, want template default", geoRow.GeoIPCountries)
	}
	if !scenarioBoundPolicyIDs(t, "lb_a")[geoID] {
		t.Fatalf("step6 geo binding must be untouched by reset")
	}
	if spy.count < 1 {
		t.Fatalf("reload hook must have been exercised")
	}
}

// 响应安全头从「信息防泄漏」拆出为独立场景后，存量部署里挂在 dataLeak 名下的「基础响应
// 安全头」托管行必须换归属到 responseHeaders：同一行（ID 不变）、绑定保留、三项值不变；
// 不得另起一行同名的，也不得让旧行留在 dataLeak 名下成为不再产出的孤儿。
func TestSecurityScenarioApplyMovesLegacyResponseHeadersToItsOwnScenario(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "https", "a.test")
	// https 站点启用 TLS（enable_tls 列）；响应安全头标准档开 HSTS 只绑 TLS 规则。
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='lb_a'`); err != nil {
		t.Fatalf("enable tls: %v", err)
	}
	seedScenarioLegacyPolicy(t, 5, db.SecurityScenarioPolicyNameDataLeakHeaders, models.SecurityScenarioDataLeak, models.PolicyTypeResponseHeaders, true)
	// 真实存量形态：三项已由旧模板写入，managed_hash 为空（旧默认策略）。
	if _, err := db.DB.Exec(`UPDATE security_policies SET response_headers_x_content_type_options=?, response_headers_referrer_policy=?, response_headers_x_frame_options=? WHERE id=5`,
		models.SecurityHeadersNosniff, "strict-origin-when-cross-origin", "SAMEORIGIN"); err != nil {
		t.Fatalf("seed legacy header values: %v", err)
	}
	bindScenarioPolicy(t, "lb_a", 5)

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioDataLeak] = true
	intent.Enabled[models.SecurityScenarioResponseHeaders] = true
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply: %v", err)
	}

	row := scenarioPolicyRowByID(t, 5)
	if row.ScenarioKey != models.SecurityScenarioResponseHeaders {
		t.Fatalf("legacy headers row must move to responseHeaders, scenario_key=%q", row.ScenarioKey)
	}
	if row.ResponseHeadersXContentTypeOptions != models.SecurityHeadersNosniff ||
		row.ResponseHeadersReferrerPolicy != "strict-origin-when-cross-origin" ||
		row.ResponseHeadersXFrameOptions != "SAMEORIGIN" {
		t.Fatalf("the three default headers must be unchanged by the move: %+v", row)
	}
	if !scenarioBoundPolicyIDs(t, "lb_a")[5] {
		t.Fatalf("the binding must survive the move")
	}
	if got := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioResponseHeaders); len(got) != 1 || got[0] != 5 {
		t.Fatalf("responseHeaders must own exactly the moved row, got %v", got)
	}
	for _, id := range scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioDataLeak) {
		if id == 5 {
			t.Fatalf("dataLeak must no longer own the headers row")
		}
	}
	var sameName int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE name=?`, db.SecurityScenarioPolicyNameDataLeakHeaders).Scan(&sameName); err != nil || sameName != 1 {
		t.Fatalf("there must be exactly one policy named %q, got %d (err=%v)", db.SecurityScenarioPolicyNameDataLeakHeaders, sameName, err)
	}
}

// 回归：旧行被用户停用时同样换归属（否则它会留在 dataLeak 名下），但字段与停用状态不动。
func TestSecurityScenarioApplyMovesDisabledLegacyResponseHeadersWithoutTouchingFields(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "https", "a.test")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='lb_a'`); err != nil {
		t.Fatalf("enable tls: %v", err)
	}
	seedScenarioLegacyPolicy(t, 5, db.SecurityScenarioPolicyNameDataLeakHeaders, models.SecurityScenarioDataLeak, models.PolicyTypeResponseHeaders, false)
	if _, err := db.DB.Exec(`UPDATE security_policies SET response_headers_x_frame_options='DENY' WHERE id=5`); err != nil {
		t.Fatalf("seed customized disabled row: %v", err)
	}

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioResponseHeaders] = true
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	row := scenarioPolicyRowByID(t, 5)
	if row.ScenarioKey != models.SecurityScenarioResponseHeaders {
		t.Fatalf("a disabled legacy headers row must still move to responseHeaders, scenario_key=%q", row.ScenarioKey)
	}
	if row.Enabled || row.ResponseHeadersXFrameOptions != "DENY" || row.ManagedHash != "" {
		t.Fatalf("a disabled row must keep its state and fields: %+v", row)
	}
	if !scenarioHasNotice(res, ScenarioNoticePolicyDisabled) {
		t.Fatalf("policy_disabled notice expected, actions=%v", res.Actions)
	}
}

// 响应安全头的值必须真的落库：模板里的三项（以及用户显式打开的 HSTS / CSP）要写进策略行，
// 而不是只在内存里的模板上。落库缺口会让「默认开启的三项」在实际渲染里全是 off。
func TestSecurityScenarioApplyPersistsResponseHeaderValues(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "https", "a.test")

	// 目标：默认三项落库
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7); err != nil {
		t.Fatalf("apply defaults: %v", err)
	}
	ids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioResponseHeaders)
	if len(ids) != 1 {
		t.Fatalf("responseHeaders rows=%v, want exactly one", ids)
	}
	row := scenarioPolicyRowByID(t, ids[0])
	if row.ResponseHeadersXContentTypeOptions != models.SecurityHeadersNosniff ||
		row.ResponseHeadersReferrerPolicy != "strict-origin-when-cross-origin" ||
		row.ResponseHeadersXFrameOptions != "SAMEORIGIN" {
		t.Fatalf("the three default headers must be persisted, got xcto=%q ref=%q xfo=%q",
			row.ResponseHeadersXContentTypeOptions, row.ResponseHeadersReferrerPolicy, row.ResponseHeadersXFrameOptions)
	}

	// 畸形/边界：用户显式打开的 HSTS 与 CSP 经已有行走 UPDATE 落库（不是只在新建时写）
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{
		"hsts":{"enabled":true,"max_age":600,"include_subdomains":true},
		"csp":{"mode":"report-only","template":"api","value":"default-src 'none'; frame-ancestors 'none'","config":"{\"origins\":[]}"}
	}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply params: %v", err)
	}
	row = scenarioPolicyRowByID(t, ids[0])
	if !row.ResponseHeadersHSTSEnabled || row.ResponseHeadersHSTSMaxAge != 600 || !row.ResponseHeadersHSTSIncludeSubdomains {
		t.Fatalf("HSTS must be persisted via UPDATE: %+v", row)
	}
	if row.ResponseHeadersCSPMode != models.SecurityHeadersCSPReportOnly || row.ResponseHeadersCSPTemplate != models.ResponseHeadersCSPTemplateAPI ||
		row.ResponseHeadersCSPValue != "default-src 'none'; frame-ancestors 'none'" || row.ResponseHeadersCSPConfig != `{"origins":[]}` {
		t.Fatalf("CSP must be persisted via UPDATE: mode=%q tpl=%q value=%q config=%q",
			row.ResponseHeadersCSPMode, row.ResponseHeadersCSPTemplate, row.ResponseHeadersCSPValue, row.ResponseHeadersCSPConfig)
	}
	// 回归：带参数的意图重复应用同样幂等
	res2, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if len(res2.Actions) != 0 {
		t.Fatalf("second apply with params actions=%v, want empty", res2.Actions)
	}
}

// 响应安全头在标准及以上档位开 HSTS，而 HSTS 只能绑 TLS 规则（绑定不变量）：
// 未启用 TLS 的 HTTP 站点不绑该场景并给 site_without_tls 提示，启用 TLS 的站点
// 照常绑定；宽松 / 偏宽档不开 HSTS，无 TLS 站点照常绑定（回归形状）。
func TestSecurityScenarioApplyResponseHeadersSkipsSitesWithoutTLS(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_tls", "http", "tls.test")
	seedScenarioSite(t, 2, "lb_plain", "http", "plain.test")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='lb_tls'`); err != nil {
		t.Fatalf("enable tls: %v", err)
	}
	bindings := func(t *testing.T) map[string]bool {
		t.Helper()
		out := map[string]bool{}
		for _, site := range []string{"lb_tls", "lb_plain"} {
			for b := range scenarioBoundPolicyIDs(t, site) {
				row := scenarioPolicyRowByID(t, b)
				if row.ScenarioKey == models.SecurityScenarioResponseHeaders {
					out[site] = true
				}
			}
		}
		return out
	}
	t.Run("标准档：无 TLS 站点不绑并提示", func(t *testing.T) {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioResponseHeaders] = true
		res, err := ApplySecurityScenarios(intent, false, 7)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		got := bindings(t)
		if !got["lb_tls"] {
			t.Fatalf("TLS 站点必须绑定响应安全头")
		}
		if got["lb_plain"] {
			t.Fatalf("无 TLS 站点不得绑定带 HSTS 的响应安全头")
		}
		if !scenarioHasNotice(res, ScenarioNoticeSiteWithoutTLS) {
			t.Fatalf("site_without_tls notice expected")
		}
	})
	t.Run("宽松档：不开 HSTS，无 TLS 站点照常绑定", func(t *testing.T) {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioResponseHeaders] = true
		intent.LevelOverrides = map[string]string{models.SecurityScenarioResponseHeaders: models.SecurityScenarioStrengthRelaxed}
		if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
			t.Fatalf("apply: %v", err)
		}
		got := bindings(t)
		if !got["lb_tls"] || !got["lb_plain"] {
			t.Fatalf("宽松档两个站点都必须绑定: %+v", got)
		}
	})
}

// 存量绑定 + 开 HSTS：响应安全头在 HSTS 关时绑到了无 TLS 站点，改到标准及以上档位
// （开 HSTS）后必须把这些站点解绑并提示，否则渲染层绑定不变量（HSTS 必须绑 TLS 规则）
// 拒绝整份配置。有 TLS 的站点与宽松档（不开 HSTS）不受影响（回归形状）。
func TestSecurityScenarioApplyResponseHeadersUnbindsStaleSitesWithoutTLS(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_tls", "http", "tls.test")
	seedScenarioSite(t, 2, "lb_plain", "http", "plain.test")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='lb_tls'`); err != nil {
		t.Fatalf("enable tls: %v", err)
	}
	bound := func(t *testing.T) map[string]bool {
		t.Helper()
		out := map[string]bool{}
		for _, site := range []string{"lb_tls", "lb_plain"} {
			for b := range scenarioBoundPolicyIDs(t, site) {
				if scenarioPolicyRowByID(t, b).ScenarioKey == models.SecurityScenarioResponseHeaders {
					out[site] = true
				}
			}
		}
		return out
	}
	// 第 1 步：宽松档应用——两站点都绑（不开 HSTS）。
	loose := models.DefaultSecurityScenarioIntent()
	loose.Enabled[models.SecurityScenarioResponseHeaders] = true
	loose.LevelOverrides = map[string]string{models.SecurityScenarioResponseHeaders: models.SecurityScenarioStrengthRelaxed}
	if _, err := ApplySecurityScenarios(loose, false, 7); err != nil {
		t.Fatalf("apply loose: %v", err)
	}
	if got := bound(t); !got["lb_tls"] || !got["lb_plain"] {
		t.Fatalf("宽松档两站点都应绑定: %+v", got)
	}
	// 第 2 步：改到标准档（开 HSTS）——无 TLS 站点必须被解绑并提示，TLS 站点保留。
	std := models.DefaultSecurityScenarioIntent()
	std.Enabled[models.SecurityScenarioResponseHeaders] = true
	res, err := ApplySecurityScenarios(std, false, 7)
	if err != nil {
		t.Fatalf("apply standard: %v", err)
	}
	got := bound(t)
	if !got["lb_tls"] {
		t.Fatalf("TLS 站点必须保留绑定: %+v", got)
	}
	if got["lb_plain"] {
		t.Fatalf("开 HSTS 后无 TLS 站点必须被解绑（存量绑定），否则渲染层不变量拒绝整份配置: %+v", got)
	}
	if !scenarioHasNotice(res, ScenarioNoticeSiteWithoutTLS) {
		t.Fatalf("site_without_tls notice expected")
	}
}

// 受信代理场景（全局配置型，不产策略）：应用时写 caddy_config 的 5 列并触发重载；
// 关闭场景 = 关受信代理；参数（网段 / 严格模式）落全局配置。事实「已启用」= trusted_proxy_enabled。
func TestSecurityScenarioApplyTrustedProxyWritesGlobalConfig(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "http", "a.test")
	read := func() (enabled, strict bool, ranges string) {
		var en int
		var auxRaw string
		if err := db.DB.QueryRow(`SELECT COALESCE(enabled,0), COALESCE(policy_aux_config,'{}') FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&en, &auxRaw); err != nil {
			t.Fatalf("read trustedProxy policy row: %v", err)
		}
		aux := parsePolicyAuxConfig(json.RawMessage(auxRaw))
		enabled = en != 0
		if aux.Strict != nil {
			strict = *aux.Strict
		}
		b, _ := json.Marshal(aux.Ranges)
		ranges = string(b)
		return
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"ranges":["10.0.0.0/8","192.168.50.0/24"],"strict":true}`)
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	en, strict, ranges := read()
	// 契约变更（与信任地址同形）：网段是场景名单的条目，全局内联列恒为 []，
	// range_refs 指向内置名单「受信代理地址列表」。
	if !en || !strict || ranges != "[]" {
		t.Fatalf("受信代理应启用、严格、内联置空: enabled=%v strict=%v ranges=%s", en, strict, ranges)
	}
	var tpEntries string
	if err := db.DB.QueryRow(`SELECT entries FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustedProxyListSeedName).Scan(&tpEntries); err != nil {
		t.Fatalf("read managed list: %v", err)
	}
	if !strings.Contains(tpEntries, "10.0.0.0/8") || !strings.Contains(tpEntries, "192.168.50.0/24") {
		t.Fatalf("意图网段必须迁进名单: %s", tpEntries)
	}
	// range_refs 指向内置名单；headers 透传且不得为空串——渲染层解析空串会报
	//「请求头配置解析失败」并按未启用处理（2026-12-28 实例实录）。
	var tpAuxRaw string
	if err := db.DB.QueryRow(`SELECT COALESCE(policy_aux_config,'{}') FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&tpAuxRaw); err != nil {
		t.Fatalf("read policy_aux_config: %v", err)
	}
	tpAux := parsePolicyAuxConfig(json.RawMessage(tpAuxRaw))
	refsBytes, _ := json.Marshal(tpAux.Refs)
	headersBytes, _ := json.Marshal(tpAux.Headers)
	refsJSON, headersJSON := string(refsBytes), string(headersBytes)
	var tpListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustedProxyListSeedName).Scan(&tpListID); err != nil {
		t.Fatalf("read managed list id: %v", err)
	}
	if refsJSON != fmt.Sprintf("[%d]", tpListID) || headersJSON != "[]" {
		t.Fatalf("range_refs 必须指向内置名单、headers 保持 []: refs=%q headers=%q", refsJSON, headersJSON)
	}
	// 动作清单里有对应动作（不是静默写）。
	found := false
	for _, a := range res.Actions {
		if strings.Contains(a.Op, "trusted_proxy") || a.Scenario == models.SecurityScenarioTrustedProxy {
			found = true
		}
	}
	if !found {
		t.Fatalf("动作清单必须含受信代理写入: %+v", res.Actions)
	}
	// 关闭场景 = 关受信代理（网段保留，便于再开）。
	intent.Enabled[models.SecurityScenarioTrustedProxy] = false
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply off: %v", err)
	}
	if en, _, _ = read(); en {
		t.Fatalf("关闭场景必须关受信代理")
	}
	// 目录：访问控制页签、有卡片、支持 TCP、默认关。
	entry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioTrustedProxy)
	if !ok || entry.Tab != models.SecurityScenarioTabAccess || !entry.HasCard || !entry.SupportsTCP || entry.DefaultOn {
		t.Fatalf("受信代理目录条目: %+v", entry)
	}
}

// 受信代理参数畸形（非法网段）在应用入口被拒，不落库。
func TestSecurityScenarioApplyTrustedProxyRejectsBadRange(t *testing.T) {
	scenarioTestEnv(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"ranges":["not-a-cidr"],"strict":false}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err == nil {
		t.Fatal("非法网段必须被拒")
	}
	var enabled bool
	_ = db.DB.QueryRow(`SELECT COALESCE(trusted_proxy_enabled,0) FROM global_config WHERE id=1`).Scan(&enabled)
	if enabled {
		t.Fatal("被拒的意图不得改全局配置")
	}
}

// 存量脏数据自愈：global_config 的 range_refs / headers 被写坏成空串时，即使开关 / 网段 /
// 严格都与意图一致，应用也必须重新写入（把两列修回 []），否则渲染层持续报解析失败。
func TestSecurityScenarioApplyTrustedProxyRepairsCorruptPassthroughColumns(t *testing.T) {
	scenarioTestEnv(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=1, trusted_proxy_ranges='["10.0.0.0/8"]', trusted_proxy_range_refs='', trusted_proxy_headers='', trusted_proxy_strict=1 WHERE id=1`); err != nil {
		t.Fatalf("seed corrupt: %v", err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"ranges":["10.0.0.0/8"],"strict":true}`)
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	var tpAuxRaw string
	if err := db.DB.QueryRow(`SELECT COALESCE(policy_aux_config,'{}') FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&tpAuxRaw); err != nil {
		t.Fatalf("read: %v", err)
	}
	tpAux := parsePolicyAuxConfig(json.RawMessage(tpAuxRaw))
	refsBytes, _ := json.Marshal(tpAux.Refs)
	headersBytes, _ := json.Marshal(tpAux.Headers)
	refsJSON, headersJSON := string(refsBytes), string(headersBytes)
	var tpListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustedProxyListSeedName).Scan(&tpListID); err != nil {
		t.Fatalf("read managed list id: %v", err)
	}
	// 契约变更：refs 指向内置名单（不再是 []）；headers 仍透传并修回 []。
	if refsJSON != fmt.Sprintf("[%d]", tpListID) || headersJSON != "[]" {
		t.Fatalf("refs 必须指向内置名单、脏 headers 必须修回 []: refs=%q headers=%q", refsJSON, headersJSON)
	}
	found := false
	for _, a := range res.Actions {
		if a.Op == ScenarioActionSetTrustedProxy {
			found = true
		}
	}
	if !found {
		t.Fatalf("修复写入必须出现在动作清单（可见而非静默）: %+v", res.Actions)
	}
}

// 隐藏服务器标识随信息防泄漏场景开关与档位参数生效：开启时写 global_config.server_tokens_hidden，
// 参数缺省按当前档位推荐值；动作清单可见（关闭场景回退 false 由开关门控测试覆盖）。
func TestSecurityScenarioApplyDataLeakHideServerTokens(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_a", "https", "a.test")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='lb_a'`); err != nil {
		t.Fatalf("tls: %v", err)
	}
	read := func() bool {
		var v bool
		if err := db.DB.QueryRow(`SELECT COALESCE(MAX(instr(policy_aux_config, '"hide_server_tokens":true') > 0),0) FROM security_policies WHERE COALESCE(scenario_key,'')='dataLeak'`).Scan(&v); err != nil {
			t.Fatalf("read policy_aux_config: %v", err)
		}
		return v
	}
	// 显式开 → 全局列置真 + 动作可见。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioDataLeak] = true
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":true}`)
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply on: %v", err)
	}
	if !read() {
		t.Fatal("显式开隐藏标识必须写全局列")
	}
	found := false
	for _, a := range res.Actions {
		if a.Scenario == models.SecurityScenarioDataLeak && (a.Op == ScenarioActionCreatePolicy || a.Op == ScenarioActionUpdatePolicy || a.Op == ScenarioActionRetemplatePolicy) {
			found = true
		}
	}
	if !found {
		t.Fatalf("写全局列必须出现在动作清单: %+v", res.Actions)
	}
	// 显式关 → 置假。
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":false}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply off: %v", err)
	}
	if read() {
		t.Fatal("显式关必须置假")
	}
	// 场景保持开启时参数缺省按标准档推荐（开）对齐。
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=1 WHERE id=1`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply unset: %v", err)
	}
	if !read() {
		t.Fatal("参数缺省不得动全局列")
	}
}

// 受信代理按信任地址同形：场景拥有固定名单「受信代理地址列表」（scenario_key 归属，
// 自动创建，禁删）；用户在弹框直接编辑条目（走名单接口立即生效），场景只把名单 id
// 写进 trusted_proxy_range_refs。存量内联网段首次应用迁进名单（不丢配置）。
func TestSecurityScenarioApplyTrustedProxy_managedListSameShapeAsTrustSources(t *testing.T) {
	scenarioTestEnv(t)
	// 存量：旧全局设置页配的内联网段。
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_ranges='["10.0.0.0/8","192.168.1.1"]', trusted_proxy_range_refs='[]' WHERE id=1`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var id int64
	var scenarioKey, entries string
	if err := db.DB.QueryRow(`SELECT id, scenario_key, entries FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustedProxyListSeedName).Scan(&id, &scenarioKey, &entries); err != nil {
		t.Fatalf("内置受信代理名单应已创建: %v", err)
	}
	if scenarioKey != models.SecurityScenarioTrustedProxy {
		t.Fatalf("名单应归属 trustedProxy 场景（禁删门依据），got %q", scenarioKey)
	}
	// 条目格式必须能被渲染层同一解析器读懂（models.IPListEntry 对象数组）——实拍实录：
	// 写成纯字符串数组时渲染层解析失败、按「名单不存在」贡献零条目，真实 IP 还原静默失效。
	parsed, perr := parseIPListEntriesStrict(entries)
	if perr != nil {
		t.Fatalf("迁移写入的条目格式渲染层无法解析: %v (raw=%s)", perr, entries)
	}
	got := make([]string, 0, len(parsed))
	for _, e := range parsed {
		got = append(got, e.Value)
	}
	if strings.Join(got, ",") != "10.0.0.0/8,192.168.1.1" {
		t.Fatalf("存量内联网段必须迁进名单，got %v", got)
	}
	var auxRaw string
	if err := db.DB.QueryRow(`SELECT COALESCE(policy_aux_config,'{}') FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&auxRaw); err != nil {
		t.Fatalf("read policy_aux_config: %v", err)
	}
	pAux := parsePolicyAuxConfig(json.RawMessage(auxRaw))
	refsB, _ := json.Marshal(pAux.Refs)
	inlineB, _ := json.Marshal(pAux.Ranges)
	refs, inline := string(refsB), string(inlineB)
	if refs != fmt.Sprintf("[%d]", id) || inline != "[]" {
		t.Fatalf("全局列应引用名单且内联置空，got refs=%s inline=%s", refs, inline)
	}
	// 用户直接编辑名单条目后再应用：条目不被改写（apply 只保证存在、不碰条目）。
	want := `[{"value":"10.0.0.0/8"},{"value":"172.16.0.0/12"}]`
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`, want, id); err != nil {
		t.Fatalf("edit: %v", err)
	}
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	if err := db.DB.QueryRow(`SELECT entries FROM security_ip_lists WHERE id=?`, id).Scan(&entries); err != nil {
		t.Fatalf("read: %v", err)
	}
	if entries != want {
		t.Fatalf("用户编辑的条目不得被应用改写，got %s", entries)
	}
}

// 存量名单条目格式损坏（旧版本写成纯字符串数组）：内联已置空时迁移本不触发，
// 但渲染层持续按「名单不存在」处理。apply 必须把能救的条目救回对象数组形态（自愈）。
func TestSecurityScenarioApplyTrustedProxy_repairsCorruptManagedListEntries(t *testing.T) {
	scenarioTestEnv(t)
	// 真实形态（实拍实录）：先正常应用到位（名单建好、refs 指向它、内联空、开关 / 严格
	// 都与意图一致），之后名单条目被腐坏。此时「开关 / 严格 / refs / 内联」全部一致——
	// 变更判定若不看名单健康度就判「无变化」，自愈代码永远不跑。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply setup: %v", err)
	}
	var lid int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id ASC LIMIT 1`, db.DefaultTrustedProxyListSeedName).Scan(&lid); err != nil {
		t.Fatalf("setup list: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries='["10.0.0.0/8","bad entry"]' WHERE id=?`, lid); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	found := false
	for _, a := range res.Actions {
		if a.Op == ScenarioActionSetTrustedProxy {
			found = true
		}
	}
	if !found {
		t.Fatalf("名单条目损坏必须触发 set_trusted_proxy（自愈要可见，不能静默判无变化），actions=%+v", res.Actions)
	}
	var entries string
	if err := db.DB.QueryRow(`SELECT entries FROM security_ip_lists WHERE id=?`, lid).Scan(&entries); err != nil {
		t.Fatalf("read: %v", err)
	}
	parsed, perr := parseIPListEntriesStrict(entries)
	if perr != nil {
		t.Fatalf("损坏条目必须被修回渲染层可解析的形态: %v (raw=%s)", perr, entries)
	}
	if len(parsed) != 1 || parsed[0].Value != "10.0.0.0/8" {
		t.Fatalf("合法条目保留、非法条目丢弃，got %+v", parsed)
	}
}
