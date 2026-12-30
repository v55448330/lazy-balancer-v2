package services

import (
	"context"
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestScenarioSiteScale_ManualByDefaultWithoutAutotuneEntitlement(t *testing.T) {
	// Given 无 traffic_autotune 授权（社区版），站点未指定手动规模，流量预估为 heavy。
	stubAutotuneLicense(t, false)
	intent := models.DefaultSecurityScenarioIntent()
	site := scenarioSite{CaddyID: "lb-gate-1"}
	est := scenarioTrafficEstimate{Scale: models.SecurityScenarioScaleHeavy, RPS: 70, Available: true}

	// When 计算站点生效规模；Then 社区版不默认走自动预估，落手动默认档 manual/business。
	scale, source, _, err := scenarioSiteScale(site, intent, est)
	if err != nil {
		t.Fatal(err)
	}
	if source != ScenarioScaleSourceManual || scale != models.SecurityScenarioScaleBusiness {
		t.Fatalf("community edition without traffic_autotune must use manual business scale, got scale=%s source=%s", scale, source)
	}

	// 无授权时即便前端误传 auto 或站点显式覆盖，显式手动 scale 始终优先尊重。
	raw, _ := json.Marshal(map[string]any{"scale": models.SecurityScenarioScaleAPI})
	intent.Sites["lb-gate-1"] = raw
	scale, source, _, err = scenarioSiteScale(site, intent, est)
	if err != nil || source != ScenarioScaleSourceManual || scale != models.SecurityScenarioScaleAPI {
		t.Fatalf("explicit per-site manual scale must always win, got scale=%s source=%s err=%v", scale, source, err)
	}
}

func TestScenarioSiteScale_AutoScaleOnlyWithAutotuneEntitlement(t *testing.T) {
	// Given 持有 traffic_autotune 专业版授权，站点未指定手动 scale。
	stubAutotuneLicense(t, true)
	intent := models.DefaultSecurityScenarioIntent()
	site := scenarioSite{CaddyID: "lb-gate-2"}
	est := scenarioTrafficEstimate{Scale: models.SecurityScenarioScaleHeavy, RPS: 70, Available: true}

	// When 计算规模；Then 走自动预估 auto/heavy。
	scale, source, _, err := scenarioSiteScale(site, intent, est)
	if err != nil || source != ScenarioScaleSourceAuto || scale != models.SecurityScenarioScaleHeavy {
		t.Fatalf("licensed auto scale expected heavy/auto, got scale=%s source=%s err=%v", scale, source, err)
	}

	// 专业版用户也可给站点显式指定手动规模覆盖自动预估。
	raw, _ := json.Marshal(map[string]any{"scale": models.SecurityScenarioScalePersonal})
	intent.Sites["lb-gate-2"] = raw
	scale, source, _, _ = scenarioSiteScale(site, intent, est)
	if source != ScenarioScaleSourceManual || scale != models.SecurityScenarioScalePersonal {
		t.Fatalf("pro manual override must win over auto, got scale=%s source=%s", scale, source)
	}
}

func TestScenarioView_ExposesAutotuneAllowedFlag(t *testing.T) {
	setupIsolatedDB(t)
	stubAutotuneLicense(t, false)
	ctx := context.Background()
	_ = ctx
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	if view.AutotuneAllowed {
		t.Fatal("view.AutotuneAllowed must be false without traffic_autotune license")
	}
	stubAutotuneLicense(t, true)
	view2, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	if !view2.AutotuneAllowed {
		t.Fatal("view.AutotuneAllowed must be true with traffic_autotune license")
	}
}

func TestScenarioScaleEffectivePreview_AnomalyCardReflectsSharedMultiplier(t *testing.T) {
	// Given 用户在弹框里把共享 cc_multiplier 调到 2.5（异常卡预览请求 params 带 cc_multiplier）。
	intent := models.DefaultSecurityScenarioIntent()
	anomParams, _ := json.Marshal(map[string]any{"cc_multiplier": 2.5, "cc_4xx_ratio": 75})
	intent.Params[models.SecurityScenarioErrorRateLimit] = anomParams
	intent.LevelOverrides[models.SecurityScenarioErrorRateLimit] = "standard"
	intent.LevelOverrides[models.SecurityScenarioCC] = "standard"

	// When 分别计算 cc 卡与异常卡的规模建议预览（两边共享同一 cc_multiplier 与 4xx 覆盖）。
	anomView, err := ScenarioScaleEffectivePreview(models.SecurityScenarioErrorRateLimit, intent)
	if err != nil {
		t.Fatal(err)
	}
	// Then 预览中的速率阈值应按 cc_multiplier=2.5 缩放（企业基准 40 × 2.5 = 100），且 4xx 覆盖为 75。
	if len(anomView) != 4 {
		t.Fatalf("expected 4 scale rows, got %d", len(anomView))
	}
	if anomView[1].RPSLimit != 100 {
		t.Fatalf("anomaly card preview must scale RPS by shared cc_multiplier=2.5 (business 40*2.5=100), got %d", anomView[1].RPSLimit)
	}
	if anomView[1].Ratio4xx != 75 {
		t.Fatalf("expected Ratio4xx=75 from anomaly card override, got %d", anomView[1].Ratio4xx)
	}
}
