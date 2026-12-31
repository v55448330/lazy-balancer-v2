package services

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

func putScenarioParam(t *testing.T, intent *models.SecurityScenarioIntent, key string, obj map[string]any) {
	t.Helper()
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	intent.Params[key] = b
}

func defaultOffIntent() models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled = map[string]bool{}
	for _, e := range securityScenarioCatalog {
		in.Enabled[e.Key] = false
	}
	return in
}

func TestScenarioResponseHeadersSubdomainsAndReferrerLevelDriven(t *testing.T) {
	keys := scenarioLevelParamKeysByScenario[models.SecurityScenarioResponseHeaders]
	joined := strings.Join(keys, ",")
	if !strings.Contains(joined, "hsts_include_subdomains") || !strings.Contains(joined, "referrer_policy") {
		t.Fatalf("level_param_keys of responseHeaders missing hsts_include_subdomains/referrer_policy: %v", keys)
	}

	relaxed, err := scenarioLevelParamsEffective(models.SecurityScenarioIntent{Strength: models.SecurityScenarioStrengthRelaxed}, models.SecurityScenarioResponseHeaders)
	if err != nil {
		t.Fatalf("relaxed effective: %v", err)
	}
	tight, err := scenarioLevelParamsEffective(models.SecurityScenarioIntent{Strength: models.SecurityScenarioStrengthTightest}, models.SecurityScenarioResponseHeaders)
	if err != nil {
		t.Fatalf("tightest effective: %v", err)
	}
	if relaxed["hsts_include_subdomains"] != false || tight["hsts_include_subdomains"] != true {
		t.Fatalf("hsts_include_subdomains default mismatch: relaxed=%v tight=%v", relaxed["hsts_include_subdomains"], tight["hsts_include_subdomains"])
	}
	if tight["referrer_policy"] != "no-referrer" {
		t.Fatalf("tightest referrer_policy = %v, want no-referrer", tight["referrer_policy"])
	}

	intent := models.DefaultSecurityScenarioIntent()
	putScenarioParam(t, &intent, models.SecurityScenarioResponseHeaders, map[string]any{
		"hsts_include_subdomains": true,
		"referrer_policy":         "no-referrer",
	})
	pols, err := scenarioResponseHeadersTemplate(intent)
	if err != nil || len(pols) != 1 {
		t.Fatalf("template err=%v len=%d", err, len(pols))
	}
	if !pols[0].ResponseHeadersHSTSIncludeSubdomains || pols[0].ResponseHeadersReferrerPolicy != "no-referrer" {
		t.Fatalf("template not consuming params: sub=%v ref=%q", pols[0].ResponseHeadersHSTSIncludeSubdomains, pols[0].ResponseHeadersReferrerPolicy)
	}
	if err := pols[0].ResponseHeaderPolicyValues().Validate(); err != nil {
		t.Fatalf("header values validation failed: %+v", err)
	}

	putScenarioParam(t, &intent, models.SecurityScenarioResponseHeaders, map[string]any{"referrer_policy": "bogus-value"})
	if _, err := scenarioResponseHeadersTemplate(intent); err == nil {
		t.Fatal("invalid referrer_policy must be rejected")
	}
}

func TestScenarioBlockStatusCodeConsumedByNonCC2Templates(t *testing.T) {
	cases := []string{
		models.SecurityScenarioWebAttack,
		models.SecurityScenarioSensitiveFiles,
		models.SecurityScenarioGeo,
		models.SecurityScenarioThreatIntel,
	}
	for _, key := range cases {
		defRaw, ok := SecurityScenarioDefaultParams(key)
		if !ok || !strings.Contains(string(defRaw), `"block_status_code"`) {
			t.Fatalf("scenario %s default_params missing block_status_code: %s", key, string(defRaw))
		}
		intent := models.DefaultSecurityScenarioIntent()
		putScenarioParam(t, &intent, key, map[string]any{"block_status_code": 503})
		tpls, err := SecurityScenarioPolicyTemplates(key, intent)
		if err != nil {
			t.Fatalf("scenario %s templates err: %v", key, err)
		}
		if len(tpls) == 0 {
			t.Fatalf("scenario %s produced no templates", key)
		}
		for _, p := range tpls {
			if p.PolicyType != models.PolicyTypeResponseHeaders && p.BlockStatusCode != 503 {
				t.Fatalf("scenario %s row %q BlockStatusCode=%d, want 503", key, p.Name, p.BlockStatusCode)
			}
		}
		putScenarioParam(t, &intent, key, map[string]any{"block_status_code": 418})
		if _, err := SecurityScenarioPolicyTemplates(key, intent); err == nil {
			t.Fatalf("scenario %s must reject invalid status code 418", key)
		}
	}
}

func TestScenarioTrustSourcesTrustDetectionParam(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	pols, err := scenarioTrustSourcesTemplate(intent)
	if err != nil || len(pols) != 1 || pols[0].TrustDetection != false {
		t.Fatalf("default trust detection should be 0: %+v err=%v", pols, err)
	}
	putScenarioParam(t, &intent, models.SecurityScenarioTrustSources, map[string]any{"trust_detection": true})
	pols, err = scenarioTrustSourcesTemplate(intent)
	if err != nil || len(pols) != 1 || pols[0].TrustDetection != true {
		t.Fatalf("trust_detection=true must produce TrustDetection=1: %+v err=%v", pols, err)
	}
	defRaw, _ := SecurityScenarioDefaultParams(models.SecurityScenarioTrustSources)
	if !strings.Contains(string(defRaw), `"trust_detection"`) {
		t.Fatalf("default_params.trustSources missing trust_detection: %s", string(defRaw))
	}
}

func TestScenarioCCExtendedParamsOptionalOverrideConsumed(t *testing.T) {
	var ccKeys []string
	for _, item := range securityScenarioCatalog {
		if item.Key == models.SecurityScenarioCC {
			ccKeys = item.Settings
		}
	}
	joinedCC := strings.Join(ccKeys, ",")
	ccDef, _ := SecurityScenarioDefaultParams(models.SecurityScenarioCC)
	for _, k := range []string{"cc_window_sec", "cc_queue_wait_sec", "cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_ua_threshold"} {
		if !strings.Contains(joinedCC, k) {
			t.Fatalf("cc Settings missing %s: %s", k, joinedCC)
		}
		if strings.Contains(string(ccDef), `"`+k+`"`) {
			t.Fatalf("cc default_params 不应预填可选覆盖键 %s: %s", k, string(ccDef))
		}
	}

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioCC] = true
	putScenarioParam(t, &intent, models.SecurityScenarioCC, map[string]any{
		"cc_window_sec": 12, "cc_queue_wait_sec": 30,
		"cc_4xx_ratio": 65, "cc_ua_threshold": 4, "cc_min_requests": 15, "cc_4xx_count": 50,
	})
	strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	pols, err := scenarioCCFamilyMerged(intent, strength, scenarioEffectiveEnabled(intent))
	if err != nil || len(pols) != 4 {
		t.Fatalf("cc family merged err=%v len=%d", err, len(pols))
	}
	for _, p := range pols {
		if p.CCRPSWindow != 12 || p.CC4xxRatio != 65 || p.CCSessionUAThreshold != 4 ||
			p.CCMinRequests != 15 || p.CC4xxCount != 50 || p.CCQueueWaitSec != 30 {
			t.Fatalf("merged row %q did not consume split params: win=%d ratio=%d ua=%d min=%d cnt=%d qwait=%d",
				p.Name, p.CCRPSWindow, p.CC4xxRatio, p.CCSessionUAThreshold, p.CCMinRequests, p.CC4xxCount, p.CCQueueWaitSec)
		}
	}

	putScenarioParam(t, &intent, models.SecurityScenarioCC, map[string]any{"cc_queue_wait_sec": 999})
	if _, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, intent, strength); err == nil {
		t.Fatal("cc_queue_wait_sec > 300 must be rejected by template")
	}
}

func TestScenarioWebAttackAndVirtualPatchNewParams(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	putScenarioParam(t, &intent, models.SecurityScenarioWebAttack, map[string]any{"waf_check_response": true})
	st0, _ := SecurityScenarioStrengthFor(intent, models.SecurityScenarioWebAttack)
	pols, err := scenarioWebAttackTemplate(intent, st0)
	if err != nil || len(pols) != 1 || !pols[0].WAFCheckResponse {
		t.Fatalf("webAttack waf_check_response=true not consumed: %+v err=%v", pols, err)
	}
	defWeb, _ := SecurityScenarioDefaultParams(models.SecurityScenarioWebAttack)
	if !strings.Contains(string(defWeb), `"waf_check_response"`) {
		t.Fatalf("default_params.webAttack missing waf_check_response: %s", string(defWeb))
	}

	vpIntent := models.DefaultSecurityScenarioIntent()
	putScenarioParam(t, vpIntentPtr(vpIntent), models.SecurityScenarioVirtualPatch, map[string]any{"detection_only": true})
	packs := []entitlement.RulePackInfo{{PackID: "pack-test", Rules: []entitlement.RuleMeta{{RuleID: "R1"}}}}
	vpPols, err := scenarioVirtualPackTemplate(vpIntent, packs)
	if err != nil || len(vpPols) != 1 {
		t.Fatalf("virtualPack err=%v len=%d", err, len(vpPols))
	}
	var sels []entitlement.RulePackSelection
	if err := json.Unmarshal([]byte(vpPols[0].RulePackRefs), &sels); err != nil || len(sels) != 1 || !sels[0].DetectionOnly {
		t.Fatalf("virtualPatch detection_only not consumed: %+v err=%v", sels, err)
	}
}

func vpIntentPtr(v models.SecurityScenarioIntent) *models.SecurityScenarioIntent { return &v }

func TestScenarioApplyEnforcesSharedBindingBudgetAndStageRank(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 301, "zz-budget-site", "http", "budget.example.com")
	// 预置 15 条自建策略绑定（接近 16 上限）
	for i := 0; i < 15; i++ {
		id := 500 + i
		if _, err := db.DB.Exec(`INSERT INTO security_policies (id, name, mode, policy_type, enabled, scenario_key) VALUES (?, ?, 'blocking', 'stage3', 1, '')`, id, "custom-budget"); err != nil {
			t.Fatalf("seed custom policy: %v", err)
		}
		if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('zz-budget-site', ?, ?)`, id, i+1); err != nil {
			t.Fatalf("seed custom binding: %v", err)
		}
	}
	intent := defaultOffIntent()
	intent.Enabled[models.SecurityScenarioThreatIntel] = true
	intent.Enabled[models.SecurityScenarioGeo] = true
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Enabled[models.SecurityScenarioSensitiveFiles] = true
	intent.Enabled[models.SecurityScenarioListLinkage] = true

	res, err := ApplySecurityScenarios(intent, false, 1)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='zz-budget-site'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count > 16 {
		t.Fatalf("scenario apply exceeded maxBindingsPerRule=16: got %d bindings", count)
	}
	foundLimitNotice := false
	for _, n := range res.Notices {
		if n.Code == "bind_limit_reached" {
			foundLimitNotice = true
		}
	}
	if !foundLimitNotice {
		t.Fatalf("expected notice code %s in %+v", "bind_limit_reached", res.Notices)
	}
}

func TestScenarioApplyWritesStageOrderedRank(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 302, "zz-rank-site", "http", "rank.example.com")
	intent := defaultOffIntent()
	intent.Enabled[models.SecurityScenarioTrustSources] = true
	intent.Enabled[models.SecurityScenarioThreatIntel] = true
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Enabled[models.SecurityScenarioListLinkage] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	rows, err := db.DB.Query(`SELECT p.policy_type, b.rank FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id='zz-rank-site' AND p.scenario_key<>''`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	typeRank := map[string]int{"stage0": 0, "stage1": 0, "stage2": 0, "stage3": 0, "response_headers": 0}
	seen := 0
	for rows.Next() {
		var pt string
		var r int
		rows.Scan(&pt, &r)
		if r <= 0 {
			t.Fatalf("managed binding for %s has non-positive rank %d (want stage-ordered positive rank)", pt, r)
		}
		typeRank[pt] = r
		seen++
	}
	if seen < 3 || !(typeRank["stage0"] < typeRank["stage1"] && typeRank["stage1"] < typeRank["stage3"]) {
		t.Fatalf("stage rank ordering wrong: %v", typeRank)
	}
}

func TestScenarioMergedIPLinkageSingleStage1Row(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 303, "zz-link-site", "http", "link.example.com")
	intent := defaultOffIntent()
	intent.Enabled[models.SecurityScenarioThreatIntel] = true
	intent.Enabled[models.SecurityScenarioAutoban] = true
	intent.Enabled[models.SecurityScenarioListLinkage] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var n int
	db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id='zz-link-site' AND p.scenario_key=? AND p.enabled=1`, models.SecurityScenarioListLinkage).Scan(&n)
	if n != 1 {
		t.Fatalf("listLinkage must bind exactly 1 merged stage1 row, got %d", n)
	}
	var refs string
	db.DB.QueryRow(`SELECT p.ip_acl_list_refs FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id='zz-link-site' AND p.scenario_key=? AND p.enabled=1`, models.SecurityScenarioListLinkage).Scan(&refs)
	var ids []int64
	_ = json.Unmarshal([]byte(refs), &ids)
	var manualID, autobanListID int64
	_ = db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? LIMIT 1`, db.DefaultManualBlacklistListSeedName).Scan(&manualID)
	_ = db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? LIMIT 1`, db.AutobanPresetListName).Scan(&autobanListID)
	// 原生载体契约：手动黑名单合并行只引用手动名单；自动封禁名单由 autoban 自有 stage1 行单独引用。
	if len(ids) != 1 || ids[0] != manualID {
		t.Fatalf("manual blacklist linkage row must reference ONLY manual list %d, got refs=%s", manualID, refs)
	}
	var abRefs string
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_list_refs,'[]') FROM security_policies WHERE COALESCE(scenario_key,'')='autoban' ORDER BY id LIMIT 1`).Scan(&abRefs); err != nil {
		t.Fatalf("autoban policy row must exist: %v", err)
	}
	var abIDs []int64
	_ = json.Unmarshal([]byte(abRefs), &abIDs)
	hasABList := false
	for _, id := range abIDs {
		if id == autobanListID {
			hasABList = true
		}
	}
	if !hasABList {
		t.Fatalf("autoban policy row must reference autoban list %d, got %s", autobanListID, abRefs)
	}
	// 旧「自动封禁联动」独立行不得再启用绑定
	var legacyBound int
	db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id='zz-link-site' AND p.name=?`, db.SecurityScenarioPolicyNameAutobanLinkage).Scan(&legacyBound)
	if legacyBound != 0 {
		t.Fatalf("legacy autoban linkage row must be unbound, got %d bindings", legacyBound)
	}
}
