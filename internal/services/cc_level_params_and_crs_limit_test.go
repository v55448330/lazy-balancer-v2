package services

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/models"
)

// 给定：CC 场景目录。当：读取档位参数键清单。则：包含 4xx 次数与多 UA 开关（共 7 键）。
func TestCCLevelParamKeysIncludeCountAndSession(t *testing.T) {
	entry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc scenario missing from catalog")
	}
	want := []string{
		"cc_multiplier", "cc_window_sec", "cc_4xx_ratio", "cc_min_requests",
		"cc_ua_threshold", "cc_4xx_count", "cc_session_anomaly",
	}
	got := map[string]bool{}
	for _, k := range entry.LevelParamKeys {
		got[k] = true
	}
	for _, k := range want {
		if !got[k] {
			t.Fatalf("level_param_keys missing %q: got %v", k, entry.LevelParamKeys)
		}
	}
	if len(entry.LevelParamKeys) != len(want) {
		t.Fatalf("level_param_keys count = %d, want %d (%v)", len(entry.LevelParamKeys), len(want), entry.LevelParamKeys)
	}
}

// 给定：五个强度档、无显式参数覆盖。当：计算 CC 档位参数有效值。则：4xx 次数与多 UA 开关取强度档矩阵值。
func TestCCLevelEffectiveMatrixCountAndSession(t *testing.T) {
	cases := []struct {
		level       string
		wantCount   int
		wantSession bool
	}{
		{models.SecurityScenarioStrengthRelaxed, 60, false},
		{"lenient", 45, true},
		{models.SecurityScenarioStrengthStandard, 30, true},
		{"strict", 20, true},
		{models.SecurityScenarioStrengthTightest, 10, true},
	}
	for _, tc := range cases {
		t.Run(tc.level, func(t *testing.T) {
			intent := models.DefaultSecurityScenarioIntent()
			intent.Strength = tc.level
			m, err := scenarioLevelParamsEffective(intent, models.SecurityScenarioCC)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := m["cc_4xx_count"].(int); !ok || got != tc.wantCount {
				t.Fatalf("cc_4xx_count = %#v, want %d", m["cc_4xx_count"], tc.wantCount)
			}
			if got, ok := m["cc_session_anomaly"].(bool); !ok || got != tc.wantSession {
				t.Fatalf("cc_session_anomaly = %#v, want %v", m["cc_session_anomaly"], tc.wantSession)
			}
		})
	}
}

// 给定：显式覆盖 cc_4xx_count 与 cc_session_anomaly。当：生成 CC 模板策略。则：覆盖值优先；未覆盖时随强度档变。
func TestCCTemplateUnoverriddenUsesLevelCountAndSession(t *testing.T) {
	base := models.DefaultSecurityScenarioIntent()
	base.Strength = models.SecurityScenarioStrengthRelaxed
	relaxedPols, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, base, mustStrength(t, models.SecurityScenarioCC, models.SecurityScenarioStrengthRelaxed))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range relaxedPols {
		if p.CCSessionAnomaly {
			t.Fatalf("relaxed level must default session anomaly off, got policy %s on", p.Name)
		}
	}

	base.Strength = models.SecurityScenarioStrengthStandard
	stdPols, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, base, mustStrength(t, models.SecurityScenarioCC, models.SecurityScenarioStrengthStandard))
	if err != nil {
		t.Fatal(err)
	}
	if len(relaxedPols) != 4 || len(stdPols) != 4 {
		t.Fatalf("expected 4 CC scale rows, got %d/%d", len(relaxedPols), len(stdPols))
	}
	for i := range relaxedPols {
		if relaxedPols[i].CC4xxCount <= stdPols[i].CC4xxCount {
			t.Fatalf("relaxed 4xx count %d should exceed standard %d", relaxedPols[i].CC4xxCount, stdPols[i].CC4xxCount)
		}
	}

	over := models.DefaultSecurityScenarioIntent()
	over.Strength = models.SecurityScenarioStrengthRelaxed
	over.Params = map[string]json.RawMessage{
		models.SecurityScenarioCC: json.RawMessage(`{"cc_4xx_count":120,"cc_session_anomaly":false}`),
	}
	overPols, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, over, mustStrength(t, models.SecurityScenarioCC, models.SecurityScenarioStrengthRelaxed))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range overPols {
		if p.CC4xxCount != 120 || p.CCSessionAnomaly {
			t.Fatalf("explicit override not respected: count=%d session=%v", p.CC4xxCount, p.CCSessionAnomaly)
		}
	}
}

// 给定：新格式 CRS 排除上限常量。当：读取常量。则：上限为 500（容纳场景托管自动展开并保留防呆上限）。
func TestCRSExcludedRulesMaxEntriesIs500(t *testing.T) {
	if CRSExcludedRulesMaxEntries != 500 {
		t.Fatalf("CRSExcludedRulesMaxEntries = %d, want 500", CRSExcludedRulesMaxEntries)
	}
}

// 给定：多路排除中存在相同的非组号规则 target。当：合并排除。则：非组号条目也按 (target, scope) 去重，组号顺序稳定。
func TestMergeScenarioGroupExclusionsDedupsNonGroupTargets(t *testing.T) {
	merged := mergeScenarioGroupExclusions(
		[]CRSExcludedEntry{{Target: "05", Scope: "all"}, {Target: "950011", Scope: "all"}, {Target: "950012", Scope: "all"}},
		[]CRSExcludedEntry{{Target: "950011", Scope: "all"}, {Target: "05", Scope: "all"}, {Target: "950011", Scope: "path", Path: "/admin"}},
	)
	groupCount := 0
	scopeAllTargets := map[string]int{}
	scopePathCount := 0
	for _, e := range merged {
		if e.Target == "05" {
			groupCount++
		}
		if e.Scope == "path" {
			scopePathCount++
		} else {
			scopeAllTargets[e.Target]++
		}
	}
	if groupCount != 1 {
		t.Fatalf("group 05 count = %d, want 1", groupCount)
	}
	for target, n := range scopeAllTargets {
		if n != 1 {
			t.Fatalf("scope=all target %q appears %d times, want 1", target, n)
		}
	}
	if scopePathCount != 1 {
		t.Fatalf("distinct scope=path entry must be preserved, got %d", scopePathCount)
	}
}

// 给定：宽松强度 + 常见误报优化开启。当：生成 WAF 托管策略。则：排除列表在新上限 500 内。
func TestScenarioWebAttackTemplateExclusionsWithin500(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Strength = models.SecurityScenarioStrengthRelaxed
	intent.Enabled[models.SecurityScenarioFalsePositive] = true
	st := mustStrength(t, models.SecurityScenarioWebAttack, models.SecurityScenarioStrengthRelaxed)
	pols, err := scenarioWebAttackTemplate(intent, st)
	if err != nil {
		t.Fatal(err)
	}
	if len(pols) != 1 {
		t.Fatalf("expected 1 WAF policy, got %d", len(pols))
	}
	var entries []CRSExcludedEntry
	if len(pols[0].CRSExcludedRules) > 0 {
		if err := json.Unmarshal(pols[0].CRSExcludedRules, &entries); err != nil {
			t.Fatalf("unmarshal exclusions: %v", err)
		}
	}
	if len(entries) > CRSExcludedRulesMaxEntries {
		t.Fatalf("exclusions count %d exceeds max %d", len(entries), CRSExcludedRulesMaxEntries)
	}
}
