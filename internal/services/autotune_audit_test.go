package services

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 手动在「站点与规模」中调整某站规模并导致策略重绑定时，场景应用审计明细必须如实记录
// 哪个站点从什么规模改成什么规模、绑定到了哪条策略，不得只写「场景开关/档位/模式/参数无差异」。
func TestScenarioApplyAuditDetailRecordsSiteScaleDeltaAndRebinding(t *testing.T) {
	before := models.SecurityScenarioIntent{}
	after := models.SecurityScenarioIntent{
		Sites: map[string]json.RawMessage{"caddy-shop-1": json.RawMessage(`{"scale":"heavy"}`)},
	}
	result := &SecurityScenarioApplyResult{
		Actions: []SecurityScenarioAction{
			{Op: ScenarioActionUnbind, Scenario: models.SecurityScenarioCC, SiteID: 11, Name: "基础 CC 防护（企业）"},
			{Op: ScenarioActionBind, Scenario: models.SecurityScenarioCC, SiteID: 11, Name: "基础 CC 防护（大型）"},
		},
	}
	detail := buildScenarioApplyAuditDetail(before, after, result)
	text := detail.Text()
	if !strings.Contains(text, "caddy-shop-1") || !strings.Contains(text, "大型") {
		t.Fatalf("site scale delta missing site or target scale label: %s", text)
	}
	if !strings.Contains(text, "基础 CC 防护（大型）") {
		t.Fatalf("rebinding target policy name missing from audit detail: %s", text)
	}
	noDiffText := AuditTextDetail("audit.scenarioNoFieldDiff").Text()
	if strings.Contains(text, noDiffText) {
		t.Fatalf("audit must not claim no field diff when site scale changed: %s", text)
	}
}

// 智能流量预估自动切档后必须落完整操作审计：评估站点数、发生升降级的站点（原档→新档、参考速率）
// 以及重绑定动作计数（策略重绑定），操作者为 system，且采用键化存储。
func TestRecordTrafficAutotuneSwitchAuditLogsEvaluationChangesAndRebinding(t *testing.T) {
	database := setupIsolatedDB(t)
	if db.AuditDB == nil {
		db.AuditDB = database
	}
	_, _ = db.AuditDB.Exec(`DELETE FROM audit_log`)

	items := []autotuneScaleSwitchItem{
		{SiteLabel: "shop.example.com", FromScale: "business", ToScale: "heavy", SuggestedRPS: 95},
	}
	res := &SecurityScenarioApplyResult{
		Reloaded: true,
		Actions: []SecurityScenarioAction{
			{Op: ScenarioActionUnbind, Scenario: models.SecurityScenarioCC, SiteID: 3, Name: "基础 CC 防护（中型）"},
			{Op: ScenarioActionBind, Scenario: models.SecurityScenarioCC, SiteID: 3, Name: "基础 CC 防护（大型）"},
		},
	}
	recordTrafficAutotuneSwitchAudit(4, items, res)

	var username, detail, detailKey string
	if err := db.AuditDB.QueryRow(`SELECT username, COALESCE(detail,''), COALESCE(detail_key,'') FROM audit_log WHERE resource='场景防护' ORDER BY id DESC LIMIT 1`).Scan(&username, &detail, &detailKey); err != nil {
		t.Fatalf("expected traffic autotune switch audit row: %v", err)
	}
	if username != "system" {
		t.Fatalf("auto patrol audit must be system actor, got %s", username)
	}
	if detailKey == "" {
		t.Fatalf("audit must use keyed detail storage (detail_key non-empty)")
	}
	for _, want := range []string{"4", "shop.example.com", "中型", "大型", "95"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("autotune switch audit detail %q missing %q", detail, want)
		}
	}
}

// 规模档位正名：流量规模三档为 小型/中型/大型，business 后缀由「（企业）」正名为「（中型）」；
// API 属于业务形态，不再冒充第四个流量规模档位。
func TestMediumScalePolicyRowSuffixRenamed(t *testing.T) {
	if db.SecurityScenarioPolicyNameCCScaleBusiness != "（中型）" {
		t.Fatalf("medium scale policy suffix must be （中型）, got %s", db.SecurityScenarioPolicyNameCCScaleBusiness)
	}
}
