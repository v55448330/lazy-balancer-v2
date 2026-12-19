package services

import (
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// Given 启用 CC 检测的策略带下限 7 / 次数阈值 9；以及未启用 CC 检测的策略。
// When buildHumanHandler 渲染 lb_human 配置。
// Then 两字段按策略值下发（键 cc_min_requests / cc_4xx_count）；未启用时回落
// 治理缺省 20 / 0——缺省行为与字段引入前逐字节一致。
func TestBuildHumanHandler_emitsMinRequestsAnd4xxCount(t *testing.T) {
	setupGeoipConfigTestDB(t)
	humanSecretMu.Lock()
	humanSecretCache = ""
	humanSecretMu.Unlock()

	p := &models.SecurityPolicy{
		ID: 1, Name: "cc-floor", Mode: "off",
		HumanVerifyMode: "auto", HumanVerifyType: "js", HumanVerifyTTL: 30,
		CCDetectEnabled: true, CCRPSLimit: 40, CCRPSWindow: 10, CC4xxRatio: 80,
		CCMinRequests: 7, CC4xxCount: 9,
	}
	cfg := buildHumanHandler("lb-floor", []*models.SecurityPolicy{p})
	if cfg == nil {
		t.Fatal("auto 模式策略必须渲染 lb_human handler")
	}
	if cfg["cc_min_requests"] != 7 || cfg["cc_4xx_count"] != 9 {
		t.Fatalf("cc_min_requests/cc_4xx_count=%v/%v, want 7/9", cfg["cc_min_requests"], cfg["cc_4xx_count"])
	}

	p2 := &models.SecurityPolicy{
		ID: 2, Name: "cc-floor-off", Mode: "off",
		HumanVerifyMode: "auto", HumanVerifyType: "js", HumanVerifyTTL: 30,
	}
	cfg2 := buildHumanHandler("lb-floor-off", []*models.SecurityPolicy{p2})
	if cfg2 == nil {
		t.Fatal("auto 模式策略必须渲染 lb_human handler")
	}
	if cfg2["cc_min_requests"] != db.DefaultCCMinRequests || cfg2["cc_4xx_count"] != db.DefaultCC4xxCount {
		t.Fatalf("未启用 CC 检测时 cc_min_requests/cc_4xx_count=%v/%v, want %d/%d（治理缺省）",
			cfg2["cc_min_requests"], cfg2["cc_4xx_count"], db.DefaultCCMinRequests, db.DefaultCC4xxCount)
	}
}
