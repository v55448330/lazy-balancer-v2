package services

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 场景拆分契约：CC 流量防护（卡 1）管速率与统一托管动作，异常行为限制（卡 2，
// 沿用 errorRateLimit 键原位升级）管 4xx 比例/次数、多 UA 与样本下限，原指定状态码
// 限次保留在独立子开关下；迁移保护存量防护不缩水、不给未开 CC 的老用户新增判据。

func splitCardIntent(enabled map[string]bool, ccParams, anomalyParams string) models.SecurityScenarioIntent {
	it := models.DefaultSecurityScenarioIntent()
	it.Enabled = map[string]bool{}
	for k, v := range enabled {
		it.Enabled[k] = v
	}
	it.Params = map[string]json.RawMessage{}
	if ccParams != "" {
		it.Params[models.SecurityScenarioCC] = json.RawMessage(ccParams)
	}
	if anomalyParams != "" {
		it.Params[models.SecurityScenarioErrorRateLimit] = json.RawMessage(anomalyParams)
	}
	return it
}

func TestSplitCards_CatalogOwnershipAndDefaults(t *testing.T) {
	// 合并契约：目录只有一张统一 CC 防护卡，同时持有速率窗口/排队与全部异常判据参数，并拥有唯一拦截页设置。
	ccEntry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc entry missing")
	}
	if _, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioErrorRateLimit); ok {
		t.Fatal("errorRateLimit must be merged into cc and absent from catalog")
	}

	ccSettings := map[string]bool{}
	for _, s := range ccEntry.Settings {
		ccSettings[s] = true
	}
	for _, want := range []string{
		"trigger_action", "human_verify_type", "exempt_paths", "block_page", "cc_window_sec", "cc_queue_wait_sec", "block_response_mode", "scale_mode",
		"cc_min_requests", "cc_4xx_count", "cc_4xx_ratio", "cc_ua_threshold", "cc_session_anomaly",
	} {
		if !ccSettings[want] {
			t.Errorf("unified cc card must own setting %s, settings=%v", want, ccEntry.Settings)
		}
	}
	for _, removed := range []string{"status_rate_limit_enabled", "status_codes", "window_sec", "max_requests"} {
		if ccSettings[removed] {
			t.Errorf("removed second 4xx rule setting must not belong to cc card: %s", removed)
		}
	}
	if !ccEntry.DefaultOn {
		t.Errorf("cc DefaultOn should stay true")
	}

	ccDefRaw, ok := SecurityScenarioDefaultParams(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc default params missing")
	}
	var ccDef map[string]any
	_ = json.Unmarshal(ccDefRaw, &ccDef)
	if _, has := ccDef["status_rate_limit_enabled"]; has {
		t.Errorf("fresh unified cc default must not contain removed second 4xx switch status_rate_limit_enabled, got %v", ccDef)
	}
	if v, has := ccDef["cc_session_anomaly"]; !has || v != true {
		t.Errorf("fresh unified cc default cc_session_anomaly must be true, got %v", v)
	}
}

func TestSplitCards_MergeCCOnly_RateActiveAnomalyDisabled(t *testing.T) {
	// Given 只开启 CC 流量防护（卡 2 关）；When 合并家族模板；Then 只跑速率判据，4xx 比例/次数与多 UA 全关。
	intent := splitCardIntent(map[string]bool{"cc": true, "errorRateLimit": false}, `{"trigger_action":"reject"}`, "")
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": true, "errorRateLimit": false})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("expected 4 family rows, got %d", len(rows))
	}
	for i, p := range rows {
		if !p.CCDetectEnabled {
			t.Errorf("row %d: CCDetectEnabled must be true when cc card on", i)
		}
		if p.CCRPSLimit <= 0 {
			t.Errorf("row %d: CCRPSLimit must be >0 when cc card on, got %d", i, p.CCRPSLimit)
		}
		if p.CC4xxRatio != 0 || p.CC4xxCount != 0 || p.CCSessionAnomaly {
			t.Errorf("row %d: 4xx/session checks must be disabled when anomaly card off: ratio=%d count=%d session=%v", i, p.CC4xxRatio, p.CC4xxCount, p.CCSessionAnomaly)
		}
		if p.CCTriggerAction != "reject" {
			t.Errorf("row %d: trigger action must follow cc card settings, got %s", i, p.CCTriggerAction)
		}
	}
}

func TestSplitCards_MergeAnomalyOnly_RateDisabledAnomalyActive(t *testing.T) {
	// 统一单卡开启并配置自定义判据值（比例55/次数12/样本25/多UA关/状态码限次关）：判据覆盖全部生效，速率阈值仍按模板下发。
	intent := splitCardIntent(map[string]bool{"cc": true}, `{"trigger_action":"queue","cc_window_sec":20,"cc_4xx_ratio":55,"cc_4xx_count":12,"cc_min_requests":25,"cc_session_anomaly":false,"status_rate_limit_enabled":false}`, "")
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": true})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	for i, p := range rows {
		if !p.CCDetectEnabled {
			t.Errorf("row %d: CCDetectEnabled must be true when unified cc card on", i)
		}
		if p.CCRPSLimit <= 0 {
			t.Errorf("row %d: CCRPSLimit must be >0 when unified cc card on, got %d", i, p.CCRPSLimit)
		}
		if p.CC4xxRatio != 55 || p.CC4xxCount != 12 || p.CCMinRequests != 25 || p.CCSessionAnomaly {
			t.Errorf("row %d: anomaly params mismatch: ratio=%d count=%d min=%d session=%v", i, p.CC4xxRatio, p.CC4xxCount, p.CCMinRequests, p.CCSessionAnomaly)
		}
		if p.CCRPSWindow != 20 {
			t.Errorf("row %d: window from cc card must be 20, got %d", i, p.CCRPSWindow)
		}
		if p.CCTriggerAction != "queue" {
			t.Errorf("row %d: trigger action must follow cc card unified setting (queue), got %s", i, p.CCTriggerAction)
		}
		if strings.Contains(string(p.CCPathRules), "errorratelimit-") {
			t.Errorf("row %d: status-code rate limit rule must not render when status_rate_limit_enabled=false: %s", i, p.CCPathRules)
		}
	}
}

func TestSplitCards_4xxCountFollowsStrengthLevelDefault(t *testing.T) {
	// 标准强度档未覆盖时：4xx 比例取强度档基准 80 不按规模加成；4xx 次数按强度档基准 30 × 规模系数（0.5/1/2/1.5）再均摊。
	intent := splitCardIntent(map[string]bool{"cc": true}, `{"trigger_action":"challenge"}`, "")
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": true})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	nodes := scenarioClusterNodeCount()
	wantCount := []int{
		scaleShare(15, scaleShareFloorCount4xx, nodes), scaleShare(30, scaleShareFloorCount4xx, nodes),
		scaleShare(60, scaleShareFloorCount4xx, nodes), scaleShare(45, scaleShareFloorCount4xx, nodes),
	}
	for i := range rows {
		if rows[i].CC4xxRatio != 80 || rows[i].CC4xxCount != wantCount[i] {
			t.Errorf("row %d baseline mismatch: got ratio=%d count=%d, want ratio=80 count=%d", i, rows[i].CC4xxRatio, rows[i].CC4xxCount, wantCount[i])
		}
	}
}

func TestSplitCards_MergeBothOn_StatusSubSwitchControlsRules(t *testing.T) {
	// 4xx 合并去重后：即使历史参数带旧状态码限次开关，也只跑唯一的 4xx 判据（绝对次数承接 max_requests），不再产出第二条路径限次规则。
	intent := splitCardIntent(map[string]bool{"cc": true, "errorRateLimit": true}, `{"cc_window_sec":30}`, `{"status_rate_limit_enabled":true,"status_codes":[404,429],"window_sec":45,"max_requests":22}`)
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": true, "errorRateLimit": true})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	for _, p := range rows {
		if p.CCRPSLimit <= 0 || p.CC4xxCount != 22 {
			t.Errorf("unified 4xx count must take legacy max_requests=22 and rps active, got rps=%d count=%d", p.CCRPSLimit, p.CC4xxCount)
		}
		var rules []scenarioPathRule
		if err := json.Unmarshal(p.CCPathRules, &rules); err != nil {
			t.Fatalf("parse path rules: %v", err)
		}
		for _, r := range rules {
			if r.ID == "errorratelimit-site" {
				t.Fatalf("second status rate-limit path rule must not be produced after 4xx unification: %+v", r)
			}
		}
	}
}

func TestSplitCards_WriteIntentValidationRejectsBadAnomalyParams(t *testing.T) {
	// Given 带越界或畸形卡 2 参数的意图；When 走写意图归一校验；Then 返回 scenarioParamInvalid 且 Args[0] 指向参数键。
	badCases := []struct {
		param string
		val   string
	}{
		{"cc_4xx_ratio", "101"},
		{"cc_4xx_ratio", "-1"},
		{"cc_4xx_count", "3"},
		{"cc_4xx_count", "501"},
		{"cc_min_requests", "4"},
		{"cc_min_requests", "501"},
		{"cc_ua_threshold", "0"},
		{"cc_ua_threshold", "1001"},
		{"cc_session_anomaly", `"off"`},
		{"status_rate_limit_enabled", `"yes"`},
	}
	for _, tc := range badCases {
		t.Run(tc.param+"="+tc.val, func(t *testing.T) {
			intent := splitCardIntent(map[string]bool{"errorRateLimit": true}, ``, `{"`+tc.param+`":`+tc.val+`}`)
			_, err := normalizeScenarioIntent(intent)
			var ve *ValidationError
			if !errors.As(err, &ve) || ve.Key != "security.scenarioParamInvalid" || len(ve.Args) == 0 || ve.Args[0] != tc.param {
				t.Fatalf("expected scenarioParamInvalid for %s, got err=%v", tc.param, err)
			}
		})
	}
	// 合法边界值必须通过。
	good := splitCardIntent(map[string]bool{"errorRateLimit": true}, `{"cc_window_sec":300,"cc_queue_wait_sec":0}`, `{"cc_4xx_ratio":0,"cc_4xx_count":0,"cc_min_requests":5,"cc_ua_threshold":1000,"cc_session_anomaly":true,"status_rate_limit_enabled":false}`)
	if _, err := normalizeScenarioIntent(good); err != nil {
		t.Fatalf("valid boundary anomaly params must pass, got %v", err)
	}
}

func TestSplitCards_LoadIntentMigratesPersistedLegacyUsers(t *testing.T) {
	setupIsolatedDB(t)
	// 形状 A：存量 CC 开、旧状态码卡未开，但有自定义样本下限 40 与多 UA 关。
	legacyA := `{"strength":"standard","mode":"blocking","enabled":{"cc":true,"errorRateLimit":false},"params":{"cc":{"trigger_action":"challenge","cc_min_requests":40,"cc_session_anomaly":false}}}`
	if err := saveRawScenarioStateForTest(legacyA); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if _, hasErr := got.Enabled[models.SecurityScenarioErrorRateLimit]; hasErr || !got.Enabled[models.SecurityScenarioCC] {
		t.Errorf("migration must fold enabled state into single cc card without errorRateLimit key, enabled=%v", got.Enabled)
	}
	if got.IntentVersion < 3 {
		t.Errorf("migrated intent version must be >=3, got %d", got.IntentVersion)
	}
	var cp map[string]any
	_ = json.Unmarshal(got.Params[models.SecurityScenarioCC], &cp)
	if cp["cc_min_requests"] != float64(40) || cp["cc_session_anomaly"] != false {
		t.Errorf("migrated params must preserve legacy custom sample and session values in cc, got %v", cp)
	}
	if v, has := cp["status_rate_limit_enabled"]; !has || v != false {
		t.Errorf("status_rate_limit_enabled must be false when legacy status card was off, got %v", cp)
	}
	if _, has := got.Params[models.SecurityScenarioErrorRateLimit]; has {
		t.Errorf("params must no longer contain errorRateLimit after migration")
	}
	// 读路径零副作用验证：DB 原文与 updated_at 均不变；重复读取幂等一致。
	var rawBefore, rawAfter, tsBefore, tsAfter string
	_ = db.DB.QueryRow(`SELECT state, COALESCE(updated_at,'') FROM security_scenario_state WHERE id=1`).Scan(&rawBefore, &tsBefore)
	again, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	_ = db.DB.QueryRow(`SELECT state, COALESCE(updated_at,'') FROM security_scenario_state WHERE id=1`).Scan(&rawAfter, &tsAfter)
	if rawBefore != legacyA || rawAfter != legacyA || tsBefore != tsAfter || tsAfter == "" {
		t.Errorf("read-time migration must not write DB, got rawBefore=%q rawAfter=%q ts=%q->%q", rawBefore, rawAfter, tsBefore, tsAfter)
	}
	if again.Enabled[models.SecurityScenarioCC] != got.Enabled[models.SecurityScenarioCC] {
		t.Errorf("repeated read must stay idempotent, got enabled=%v", again.Enabled)
	}
	// 写路径升级落库验证：Save 后 JSON 携带 intent_version，再读结果与内存迁移一致。
	if err := SaveSecurityScenarioIntent(got, 1); err != nil {
		t.Fatalf("save migrated intent: %v", err)
	}
	var savedRaw string
	_ = db.DB.QueryRow(`SELECT state FROM security_scenario_state WHERE id=1`).Scan(&savedRaw)
	if !strings.Contains(savedRaw, `"intent_version":3`) {
		t.Errorf("saved state must record intent_version 3, got %s", savedRaw)
	}
	loadedAfterSave, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if loadedAfterSave.Enabled[models.SecurityScenarioCC] != got.Enabled[models.SecurityScenarioCC] || string(loadedAfterSave.Params[models.SecurityScenarioCC]) != string(got.Params[models.SecurityScenarioCC]) {
		t.Errorf("load after save must match migrated intent: %+v vs %+v", loadedAfterSave, got)
	}

	// 形状 B：存量 CC 关、旧 4xx 状态码卡开（只保留原限次行为、不新增 4xx 比例与多 UA 判据）。
	legacyB := `{"strength":"standard","mode":"blocking","enabled":{"cc":false,"errorRateLimit":true},"params":{"errorRateLimit":{"status_codes":[418],"window_sec":60,"max_requests":15}}}`
	if err := saveRawScenarioStateForTest(legacyB); err != nil {
		t.Fatal(err)
	}
	gotB, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if gotB.Enabled[models.SecurityScenarioCC] != true {
		t.Fatalf("shape B unified cc card must be enabled (status rate limit was on): %v", gotB.Enabled)
	}
	if _, has := gotB.Enabled[models.SecurityScenarioErrorRateLimit]; has {
		t.Fatalf("shape B must not retain errorRateLimit enabled key: %v", gotB.Enabled)
	}
	ap := map[string]any{}
	_ = json.Unmarshal(gotB.Params[models.SecurityScenarioCC], &ap)
	if ap["status_rate_limit_enabled"] == true || ap["cc_4xx_ratio"] != float64(0) || ap["cc_4xx_count"] != float64(15) || ap["cc_session_anomaly"] != false {
		t.Fatalf("shape B params must fold status limit into unified 4xx count=15 and keep ratio/session off: %v", ap)
	}
	codes, ok := ap["status_codes"].([]any)
	if !ok || len(codes) != 1 || codes[0] != float64(418) {
		t.Fatalf("shape B original status_codes [418] must be preserved, got %v", ap["status_codes"])
	}
	// 引擎级配置映射验证：合并家族后给 loadCCConfig 消费。
	mergedB, err := scenarioCCFamilyMerged(gotB, SecurityScenarioStrength{CCMultiplier: 1}, scenarioEffectiveEnabled(gotB))
	if err != nil {
		t.Fatal(err)
	}
	cfg := loadCCConfig([]*models.SecurityPolicy{&mergedB[0]})
	if !cfg.Enabled || cfg.Ratio4xx != 0 || cfg.Count4xx != 15 || cfg.SessionAnomaly || strings.Contains(string(mergedB[0].CCPathRules), "errorratelimit-site") {
		t.Fatalf("shape B engine config must run unified 4xx count=15 with ratio/session off and no status path rule: cfg=%+v rules=%s", cfg, string(mergedB[0].CCPathRules))
	}

	// 形状 C：存量 CC 与旧状态码卡都显式关 → 迁移后异常卡也必须显式关（不被新 DefaultOn=true 误开）。
	legacyC := `{"strength":"standard","mode":"blocking","enabled":{"cc":false,"errorRateLimit":false},"params":{}}`
	if err := saveRawScenarioStateForTest(legacyC); err != nil {
		t.Fatal(err)
	}
	gotC, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if gotC.Enabled[models.SecurityScenarioCC] {
		t.Fatalf("shape C merged card must stay disabled: %v", gotC.Enabled)
	}
	if _, has := gotC.Enabled[models.SecurityScenarioErrorRateLimit]; has {
		t.Fatalf("shape C must not retain errorRateLimit key: %v", gotC.Enabled)
	}
}

func saveRawScenarioStateForTest(state string) error {
	_, err := db.DB.Exec(`INSERT INTO security_scenario_state (id,state,updated_by,updated_at) VALUES (1,?,0,'2026-01-01 00:00:00')
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at`, state)
	return err
}
