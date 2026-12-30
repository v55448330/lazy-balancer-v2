package services

import (
	"encoding/json"
	"errors"
	"math"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func ccBonusTestIntent(params string) models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.LevelOverrides = map[string]string{models.SecurityScenarioCC: models.SecurityScenarioStrengthStandard}
	in.Strength = models.SecurityScenarioStrengthStandard
	if params != "" {
		in.Params[models.SecurityScenarioCC] = json.RawMessage(params)
	}
	return in
}

func TestCCScaleBonusAccurate_DefaultRowsFollowScaleFactorAndPreviewMatches(t *testing.T) {
	// Given 标准强度档、手动规模方式且未给任何阈值显式覆盖。
	nodes := scenarioClusterNodeCount()
	in := ccBonusTestIntent(`{"scale_mode":"manual"}`)
	st, err := SecurityScenarioStrengthFor(in, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := scenarioCCFamilyMerged(in, st, scenarioEnabledWithDefaults(map[string]bool{models.SecurityScenarioCC: true}))
	if err != nil {
		t.Fatalf("scenarioCCFamilyMerged: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %d, want 4", len(rows))
	}
	// When 逐规模档核对计数/样本/UA 规模加成公式与 RPS 基准倍率。
	factors := []float64{0.5, 1.0, 2.0, 1.5}
	for i, key := range scenarioScaleOrder {
		f := factors[i]
		wantCount := scaleShare(int(math.Round(30*f)), scaleShareFloorCount4xx, nodes)
		wantMin := scaleShare(max(1, int(math.Round(20*f))), scaleShareFloorMinRequests, nodes)
		wantUA := scaleShare(max(1, int(math.Round(8*f))), scaleShareFloorUAThreshold, nodes)
		prof, err := SecurityScenarioScaleProfileFor(key, nodes)
		if err != nil {
			t.Fatal(err)
		}
		wantRPS := scenarioScaledThreshold(prof.RPSLimit, 1.0) // standard 档倍率 1.0
		p := rows[i]
		if p.CC4xxCount != wantCount || p.CCMinRequests != wantMin || p.CCSessionUAThreshold != wantUA {
			t.Errorf("row %d (%s) count/min/ua = %d/%d/%d, want %d/%d/%d", i, key, p.CC4xxCount, p.CCMinRequests, p.CCSessionUAThreshold, wantCount, wantMin, wantUA)
		}
		if p.CCRPSLimit != wantRPS {
			t.Errorf("row %d (%s) CCRPSLimit = %d, want %d", i, key, p.CCRPSLimit, wantRPS)
		}
		if p.CC4xxRatio != 80 || p.CCRPSWindow != 10 || !p.CCSessionAnomaly {
			t.Errorf("row %d ratio/window/session = %d/%d/%v, want 80/10/true", i, p.CC4xxRatio, p.CCRPSWindow, p.CCSessionAnomaly)
		}
	}

	// Then scale-preview 与策略模板字段逐一相等（同源闭环）。
	preview, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, in)
	if err != nil {
		t.Fatalf("ScenarioScaleEffectivePreview: %v", err)
	}
	for i, item := range preview {
		p := rows[i]
		if item.MinRequests != p.CCMinRequests || item.RPSLimit != p.CCRPSLimit ||
			item.Window != p.CCRPSWindow || item.Ratio4xx != p.CC4xxRatio ||
			item.Count4xx != p.CC4xxCount || item.UAThreshold != p.CCSessionUAThreshold ||
			item.SessionAnomaly != p.CCSessionAnomaly {
			t.Errorf("preview[%d] = %+v, want template row %+v", i, item, p)
		}
	}
}

func TestCCScaleBonusAccurate_OffModeUsesBusinessFactorAndOffRPS(t *testing.T) {
	nodes := scenarioClusterNodeCount()
	in := ccBonusTestIntent(`{"scale_mode":"off"}`)
	st, err := SecurityScenarioStrengthFor(in, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := scenarioCCFamilyMerged(in, st, scenarioEnabledWithDefaults(map[string]bool{models.SecurityScenarioCC: true}))
	if err != nil {
		t.Fatal(err)
	}
	wantRPS := scaleShare(scenarioCCLevelOffRPS(models.SecurityScenarioStrengthStandard), scaleShareFloorRPS, nodes)
	wantMin := scaleShare(20, scaleShareFloorMinRequests, nodes)
	wantCount := scaleShare(30, scaleShareFloorCount4xx, nodes)
	wantUA := scaleShare(8, scaleShareFloorUAThreshold, nodes)
	for i, p := range rows {
		if p.CCRPSLimit != wantRPS || p.CCMinRequests != wantMin || p.CC4xxCount != wantCount || p.CCSessionUAThreshold != wantUA {
			t.Errorf("off row %d got rps/min/count/ua=%d/%d/%d/%d, want %d/%d/%d/%d",
				i, p.CCRPSLimit, p.CCMinRequests, p.CC4xxCount, p.CCSessionUAThreshold, wantRPS, wantMin, wantCount, wantUA)
		}
	}
}

func TestCCScaleBonusAccurate_ExplicitOverridesBypassScaleBonus(t *testing.T) {
	in := ccBonusTestIntent(`{"scale_mode":"manual","cc_rps_limit":123,"cc_4xx_count":77,"cc_min_requests":42,"cc_ua_threshold":9,"cc_window_sec":17,"cc_4xx_ratio":66,"cc_session_anomaly":false}`)
	st, err := SecurityScenarioStrengthFor(in, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := scenarioCCFamilyMerged(in, st, scenarioEnabledWithDefaults(map[string]bool{models.SecurityScenarioCC: true}))
	if err != nil {
		t.Fatal(err)
	}
	preview, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, in)
	if err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		p, it := rows[i], preview[i]
		if p.CCRPSLimit != 123 || it.RPSLimit != 123 {
			t.Errorf("row %d rps override = %d / %d, want 123", i, p.CCRPSLimit, it.RPSLimit)
		}
		if p.CC4xxCount != 77 || p.CCMinRequests != 42 || p.CCSessionUAThreshold != 9 ||
			p.CCRPSWindow != 17 || p.CC4xxRatio != 66 || p.CCSessionAnomaly {
			t.Errorf("row %d explicit overrides not honored verbatim: %+v", i, p)
		}
		if it.Count4xx != 77 || it.MinRequests != 42 || it.UAThreshold != 9 || it.Window != 17 || it.Ratio4xx != 66 || it.SessionAnomaly {
			t.Errorf("preview[%d] explicit overrides mismatch: %+v", i, it)
		}
	}
}

func TestCCScaleBonusAccurate_RPSLimitRangeValidation(t *testing.T) {
	for _, bad := range []string{`{"cc_rps_limit":0}`, `{"cc_rps_limit":-1}`, `{"cc_rps_limit":100001}`, `{"cc_rps_limit":"abc"}`} {
		_, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, ccBonusTestIntent(bad))
		assertScenarioParamInvalid(t, err, "cc_rps_limit")
		var ve *ValidationError
		ok := errors.As(err, &ve)
		if !ok || len(ve.Args) == 0 || ve.Args[0] != "cc_rps_limit" {
			t.Fatalf("cc_rps_limit invalid Args = %+v, want [cc_rps_limit]", ve)
		}
		if vErr := scenarioCCParamsValidate(ccBonusTestIntent(bad)); vErr == nil {
			t.Fatalf("scenarioCCParamsValidate must reject %s", bad)
		}
	}
	for _, good := range []string{`{"cc_rps_limit":1}`, `{"cc_rps_limit":100000}`, `{"cc_rps_limit":null}`} {
		if _, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, ccBonusTestIntent(good)); err != nil {
			t.Fatalf("expected %s valid, got %v", good, err)
		}
	}
}
