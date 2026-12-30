package services

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestUnifiedCCScenario_catalogAndSettings(t *testing.T) {
	if _, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioErrorRateLimit); ok {
		t.Fatal("errorRateLimit must be removed from scenario catalog after merging into cc")
	}
	for _, k := range SecurityScenarioCatalogKeys() {
		if k == models.SecurityScenarioErrorRateLimit {
			t.Fatal("SecurityScenarioCatalogKeys must not include errorRateLimit")
		}
	}
	cc, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc scenario must exist")
	}
	settings := map[string]bool{}
	for _, s := range cc.Settings {
		settings[s] = true
	}
	for _, want := range []string{
		"trigger_action", "human_verify_type", "scale_mode", "cc_window_sec", "cc_queue_wait_sec",
		"cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_session_anomaly", "cc_ua_threshold",
		"status_rate_limit_enabled", "status_codes", "window_sec", "max_requests",
		"exempt_paths", "block_response_mode", "block_page",
	} {
		if !settings[want] {
			t.Fatalf("cc.Settings missing unified param %q (got %v)", want, cc.Settings)
		}
	}
}

func TestUnifiedCCScenario_saveAndLoadMergesLegacyDoubleCards(t *testing.T) {
	setupIsolatedDB(t)
	legacy := models.SecurityScenarioIntent{
		Strength:      models.SecurityScenarioStrengthStandard,
		IntentVersion: 2,
		Enabled:       map[string]bool{"cc": true, models.SecurityScenarioErrorRateLimit: true},
		LevelOverrides: map[string]string{
			models.SecurityScenarioErrorRateLimit: models.SecurityScenarioStrengthStrict,
		},
		Params: map[string]json.RawMessage{
			models.SecurityScenarioCC: json.RawMessage(`{"cc_multiplier":1.5,"scale_mode":"manual"}`),
			models.SecurityScenarioErrorRateLimit: json.RawMessage(`{
				"cc_4xx_ratio":65,"cc_4xx_count":40,"cc_min_requests":30,"cc_ua_threshold":6,
				"status_rate_limit_enabled":true,"status_codes":[403,404],"window_sec":90,"max_requests":80
			}`),
		},
		Sites: map[string]json.RawMessage{
			"site-a": json.RawMessage(`{"enabled":{"cc":true,"errorRateLimit":true}}`),
		},
	}
	if err := SaveSecurityScenarioIntent(legacy, 7); err != nil {
		t.Fatalf("save legacy intent: %v", err)
	}
	got, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load merged intent: %v", err)
	}
	if got.IntentVersion < 3 {
		t.Fatalf("intent_version = %d, want >=3 (merged single-card format)", got.IntentVersion)
	}
	if _, exists := got.Enabled[models.SecurityScenarioErrorRateLimit]; exists {
		t.Fatal("Enabled must not retain errorRateLimit after load")
	}
	if !got.Enabled[models.SecurityScenarioCC] {
		t.Fatal("cc must remain enabled")
	}
	if _, exists := got.Params[models.SecurityScenarioErrorRateLimit]; exists {
		t.Fatal("Params must not retain errorRateLimit after load")
	}
	if got.LevelOverrides[models.SecurityScenarioCC] != models.SecurityScenarioStrengthStrict {
		t.Fatalf("cc LevelOverride = %q, want strict merged from errorRateLimit", got.LevelOverrides[models.SecurityScenarioCC])
	}
	var ccP map[string]any
	if err := json.Unmarshal(got.Params[models.SecurityScenarioCC], &ccP); err != nil {
		t.Fatalf("unmarshal merged cc params: %v", err)
	}
	for _, k := range []string{"cc_multiplier", "scale_mode", "cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_ua_threshold", "status_rate_limit_enabled", "status_codes", "window_sec", "max_requests"} {
		if _, ok := ccP[k]; !ok {
			t.Fatalf("merged cc params missing %q: %+v", k, ccP)
		}
	}
	if ccP["cc_4xx_ratio"].(float64) != 65 || ccP["max_requests"].(float64) != 80 {
		t.Fatalf("merged cc params values wrong: %+v", ccP)
	}
	for siteID, rawSite := range got.Sites {
		var s struct {
			Enabled map[string]bool `json:"enabled"`
		}
		if json.Unmarshal(rawSite, &s) == nil {
			if _, ok := s.Enabled[models.SecurityScenarioErrorRateLimit]; ok {
				t.Fatalf("site %s still has errorRateLimit override", siteID)
			}
		}
	}

	// Legacy payload passed straight to normalizeScenarioIntent must also normalize without unknown-key error.
	norm, err := normalizeScenarioIntent(legacy)
	if err != nil {
		t.Fatalf("normalizeScenarioIntent on legacy double-card payload must succeed: %v", err)
	}
	if _, ok := norm.Params[models.SecurityScenarioErrorRateLimit]; ok {
		t.Fatal("normalizeScenarioIntent must strip errorRateLimit from Params")
	}
}

func TestUnifiedCCScenario_levelThresholdMatrixAndOverrides(t *testing.T) {
	cases := []struct {
		level string
		mult  float64
		ratio int
		minR  int
		ua    int
	}{
		{models.SecurityScenarioStrengthRelaxed, 2, 95, 50, 12},
		{models.SecurityScenarioStrengthLenient, 1.5, 90, 35, 10},
		{models.SecurityScenarioStrengthStandard, 1, 80, 20, 8},
		{models.SecurityScenarioStrengthStrict, 0.75, 70, 15, 6},
		{models.SecurityScenarioStrengthTightest, 0.5, 60, 10, 4},
	}
	for _, tc := range cases {
		in := models.SecurityScenarioIntent{
			Strength:       tc.level,
			LevelOverrides: map[string]string{models.SecurityScenarioCC: tc.level},
		}
		lv, err := scenarioLevelParamsEffective(in, models.SecurityScenarioCC)
		if err != nil {
			t.Fatalf("level %s error: %v", tc.level, err)
		}
		if lv["cc_multiplier"].(float64) != tc.mult || lv["cc_4xx_ratio"].(int) != tc.ratio ||
			lv["cc_min_requests"].(int) != tc.minR || lv["cc_ua_threshold"].(int) != tc.ua {
			t.Fatalf("level %s threshold matrix mismatch: %+v, want mult=%v ratio=%d min=%d ua=%d",
				tc.level, lv, tc.mult, tc.ratio, tc.minR, tc.ua)
		}
	}

	over := models.SecurityScenarioIntent{
		Strength:       models.SecurityScenarioStrengthStrict,
		LevelOverrides: map[string]string{models.SecurityScenarioCC: models.SecurityScenarioStrengthStrict},
		Params: map[string]json.RawMessage{
			models.SecurityScenarioCC: json.RawMessage(`{"cc_4xx_ratio":42}`),
		},
	}
	lv, err := scenarioLevelParamsEffective(over, models.SecurityScenarioCC)
	if err != nil {
		t.Fatalf("override eval error: %v", err)
	}
	if lv["cc_4xx_ratio"].(int) != 42 || lv["cc_min_requests"].(int) != 15 || lv["cc_ua_threshold"].(int) != 6 {
		t.Fatalf("override must replace only cc_4xx_ratio: %+v", lv)
	}

	bad := over
	bad.Params = map[string]json.RawMessage{models.SecurityScenarioCC: json.RawMessage(`{"cc_4xx_ratio":101}`)}
	if _, err := scenarioLevelParamsEffective(bad, models.SecurityScenarioCC); err == nil {
		t.Fatal("out-of-range cc_4xx_ratio override must return validation error")
	}
}

func TestUnifiedCCScenario_policyProjectionAndPathRuleSwitch(t *testing.T) {
	setupIsolatedDB(t)
	nodes := scenarioClusterNodeCount()

	strictOff := models.SecurityScenarioIntent{
		Strength:       models.SecurityScenarioStrengthStrict,
		LevelOverrides: map[string]string{models.SecurityScenarioCC: models.SecurityScenarioStrengthStrict},
		Enabled:        map[string]bool{models.SecurityScenarioCC: true},
		Params: map[string]json.RawMessage{
			models.SecurityScenarioCC: json.RawMessage(`{"scale_mode":"off"}`),
		},
	}
	strictOff = mergeUnifiedCCIntentForTest(strictOff)
	eff := scenarioEffectiveEnabled(strictOff)
	st, err := SecurityScenarioStrengthFor(strictOff, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	family, err := scenarioCCFamilyMerged(strictOff, st, eff)
	if err != nil {
		t.Fatalf("scenarioCCFamilyMerged error: %v", err)
	}
	if len(family) != 4 {
		t.Fatalf("family rows = %d, want 4", len(family))
	}
	wantRPS := scaleShare(25, scaleShareFloorRPS, nodes)
	wantMin := scaleShare(15, scaleShareFloorMinRequests, nodes)
	wantUA := scaleShare(6, scaleShareFloorUAThreshold, nodes)
	for i, row := range family {
		if row.CCRPSLimit != wantRPS || row.CC4xxRatio != 70 || row.CCMinRequests != wantMin || row.CCSessionUAThreshold != wantUA {
			t.Fatalf("row %d thresholds = rps:%d ratio:%d min:%d ua:%d, want %d/%d/%d/%d",
				i, row.CCRPSLimit, row.CC4xxRatio, row.CCMinRequests, row.CCSessionUAThreshold, wantRPS, 70, wantMin, wantUA)
		}
		if !row.CCDetectEnabled {
			t.Fatalf("row %d CCDetectEnabled must be true on enabled unified cc card", i)
		}
		if rules := parseTestCCRules(t, row.CCPathRules); len(rules) != 0 {
			t.Fatalf("row %d must have no path rate-limit rules when status_rate_limit_enabled unset: %+v", i, rules)
		}
	}

	// Explicit zero override for ratio and explicit status rate limit switch.
	withRules := strictOff
	withRules.Params = map[string]json.RawMessage{
		models.SecurityScenarioCC: json.RawMessage(`{
			"scale_mode":"off","cc_4xx_ratio":0,
			"status_rate_limit_enabled":true,"status_codes":[403,404],"window_sec":90,"max_requests":80
		}`),
	}
	family, err = scenarioCCFamilyMerged(withRules, st, eff)
	if err != nil {
		t.Fatalf("scenarioCCFamilyMerged with rules error: %v", err)
	}
	if family[0].CC4xxRatio != 0 {
		t.Fatalf("explicit cc_4xx_ratio=0 override must be honored, got %d", family[0].CC4xxRatio)
	}
	rules := parseTestCCRules(t, family[0].CCPathRules)
	foundStatus := false
	for _, r := range rules {
		if r.ID == "errorratelimit-site" {
			foundStatus = true
			if r.MaxRequests != 80 || r.WindowSec != 90 || len(r.StatusCodes) != 2 || r.BlockPageHTML != "" {
				t.Fatalf("status rate-limit rule params or shared block page wrong: %+v", r)
			}
		}
	}
	if !foundStatus {
		t.Fatalf("status_rate_limit_enabled=true must produce errorratelimit-site rule: %+v", rules)
	}

	// Disabled single card clears both RPS and anomaly judgements.
	offCard := strictOff
	offCard.Enabled = map[string]bool{models.SecurityScenarioCC: false}
	familyOff, err := scenarioCCFamilyMerged(offCard, st, scenarioEffectiveEnabled(offCard))
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range familyOff {
		if row.CCDetectEnabled || row.CCRPSLimit != 0 || row.CC4xxRatio != 0 || row.CC4xxCount != 0 || row.CCSessionAnomaly {
			t.Fatalf("disabled unified cc card row %d must clear all checks: %+v", i, row)
		}
	}
}

func mergeUnifiedCCIntentForTest(in models.SecurityScenarioIntent) models.SecurityScenarioIntent {
	n, err := normalizeScenarioIntent(in)
	if err != nil {
		panic(err)
	}
	return n
}

func parseTestCCRules(t *testing.T, raw json.RawMessage) []scenarioPathRule {
	t.Helper()
	if len(raw) == 0 {
		return nil
	}
	var out []scenarioPathRule
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal CCPathRules: %v", err)
	}
	return out
}
