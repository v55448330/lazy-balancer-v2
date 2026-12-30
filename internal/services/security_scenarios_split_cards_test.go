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
	// Given 场景目录与默认参数；When 读取两张卡的定义；Then 参数归属符合两张卡职责。
	ccEntry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc entry missing")
	}
	errEntry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioErrorRateLimit)
	if !ok {
		t.Fatal("errorRateLimit entry missing")
	}

	ccSettings := map[string]bool{}
	for _, s := range ccEntry.Settings {
		ccSettings[s] = true
	}
	for _, want := range []string{"trigger_action", "human_verify_type", "exempt_paths", "block_page", "cc_window_sec", "cc_queue_wait_sec", "block_response_mode", "scale_mode"} {
		if !ccSettings[want] {
			t.Errorf("cc card must own setting %s, settings=%v", want, ccEntry.Settings)
		}
	}
	for _, moved := range []string{"cc_min_requests", "cc_4xx_count", "cc_4xx_ratio", "cc_ua_threshold", "cc_session_anomaly"} {
		if ccSettings[moved] {
			t.Errorf("cc card must NOT own anomaly setting %s (belongs to errorRateLimit)", moved)
		}
	}

	anomSettings := map[string]bool{}
	for _, s := range errEntry.Settings {
		anomSettings[s] = true
	}
	for _, want := range []string{"cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_session_anomaly", "cc_ua_threshold", "status_rate_limit_enabled", "status_codes", "window_sec", "max_requests"} {
		if !anomSettings[want] {
			t.Errorf("errorRateLimit card must own setting %s, settings=%v", want, errEntry.Settings)
		}
	}
	// 异常卡与 CC 合并为同一条策略，不单独拥有拦截页与拦截响应设置（统一在 CC 卡设置）。
	for _, sharedOnly := range []string{"block_response_mode", "block_page"} {
		if anomSettings[sharedOnly] {
			t.Errorf("errorRateLimit card must NOT own shared block setting %s (owned by cc card)", sharedOnly)
		}
	}
	if !errEntry.DefaultOn {
		t.Errorf("errorRateLimit DefaultOn should be true so fresh-install recommended combo keeps default 4xx and session protection")
	}

	ccDefRaw, ok := SecurityScenarioDefaultParams(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc default params missing")
	}
	var ccDef map[string]any
	_ = json.Unmarshal(ccDefRaw, &ccDef)
	if _, has := ccDef["cc_session_anomaly"]; has {
		t.Errorf("cc default params must not carry cc_session_anomaly (belongs to anomaly card): %s", ccDefRaw)
	}

	errDefRaw, ok := SecurityScenarioDefaultParams(models.SecurityScenarioErrorRateLimit)
	if !ok {
		t.Fatal("errorRateLimit default params missing")
	}
	var errDef map[string]any
	_ = json.Unmarshal(errDefRaw, &errDef)
	if v, has := errDef["status_rate_limit_enabled"]; !has || v != false {
		t.Errorf("fresh anomaly card default must explicitly set status_rate_limit_enabled=false (avoid blocking 401/404 by default), got %v", errDef["status_rate_limit_enabled"])
	}
	if v, has := errDef["cc_session_anomaly"]; !has || v != true {
		t.Errorf("fresh anomaly card default cc_session_anomaly must be true, got %v", v)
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
	// Given 只开异常行为限制卡（CC 卡关），指定 4xx/样本参数与多 UA 关；When 合并家族模板；
	// Then 总开关开、速率判据为 0（关）、4xx/样本用卡 2 值、动作沿用卡 1 托管动作且不产状态码限次规则。
	intent := splitCardIntent(map[string]bool{"cc": false, "errorRateLimit": true}, `{"trigger_action":"queue","cc_window_sec":20}`, `{"cc_4xx_ratio":55,"cc_4xx_count":12,"cc_min_requests":25,"cc_session_anomaly":false,"status_rate_limit_enabled":false}`)
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": false, "errorRateLimit": true})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	for i, p := range rows {
		if !p.CCDetectEnabled {
			t.Errorf("row %d: CCDetectEnabled must be true when anomaly card on", i)
		}
		if p.CCRPSLimit != 0 {
			t.Errorf("row %d: CCRPSLimit must be 0 when cc card off (engine RPS check requires >0), got %d", i, p.CCRPSLimit)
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

func TestSplitCards_AnomalyBaselinePerScalePreserved(t *testing.T) {
	// Given 只开异常行为限制卡且阈值键留空（跟随规模基准）；When 合并；Then 各规模档基准 4xx/次数不被压平。
	intent := splitCardIntent(map[string]bool{"cc": false, "errorRateLimit": true}, `{"trigger_action":"challenge"}`, `{}`)
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": false, "errorRateLimit": true})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	// 顺序 personal / business / heavy / api（scenarioScaleOrder）
	wantRatio := []int{90, 80, 80, 0}
	wantCount := []int{30, 0, 0, 200}
	for i := range rows {
		if rows[i].CC4xxRatio != wantRatio[i] || rows[i].CC4xxCount != wantCount[i] {
			t.Errorf("row %d baseline mismatch: got ratio=%d count=%d, want ratio=%d count=%d", i, rows[i].CC4xxRatio, rows[i].CC4xxCount, wantRatio[i], wantCount[i])
		}
	}
}

func TestSplitCards_MergeBothOn_StatusSubSwitchControlsRules(t *testing.T) {
	// Given 两卡都开且状态码限次子开关显式开启；When 合并；Then 路径规则带自定义状态码/窗口/次数，速率与 4xx 同时生效。
	intent := splitCardIntent(map[string]bool{"cc": true, "errorRateLimit": true}, `{"cc_window_sec":30}`, `{"status_rate_limit_enabled":true,"status_codes":[404,429],"window_sec":45,"max_requests":22}`)
	rows, err := scenarioCCFamilyMerged(intent, SecurityScenarioStrength{CCMultiplier: 1}, map[string]bool{"cc": true, "errorRateLimit": true})
	if err != nil {
		t.Fatalf("merge err: %v", err)
	}
	found := false
	for _, p := range rows {
		if p.CCRPSLimit <= 0 || (p.CC4xxRatio <= 0 && p.CC4xxCount <= 0) {
			t.Errorf("both rate and 4xx checks expected active, got rps=%d ratio=%d count=%d", p.CCRPSLimit, p.CC4xxRatio, p.CC4xxCount)
		}
		var rules []scenarioPathRule
		if err := json.Unmarshal(p.CCPathRules, &rules); err != nil {
			t.Fatalf("parse path rules: %v", err)
		}
		for _, r := range rules {
			if r.ID == "errorratelimit-site" {
				found = true
				if r.WindowSec != 45 || r.MaxRequests != 22 || len(r.StatusCodes) != 2 || r.StatusCodes[0] != 404 || r.StatusCodes[1] != 429 {
					t.Errorf("status rate limit rule params mismatch: %+v", r)
				}
			}
		}
	}
	if !found {
		t.Fatal("errorratelimit-site path rule expected in merged CCPathRules when sub-switch enabled")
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
	if got.Enabled[models.SecurityScenarioErrorRateLimit] != true {
		t.Errorf("user who had CC on must get anomaly card enabled after migration, enabled=%v", got.Enabled)
	}
	var ap map[string]any
	_ = json.Unmarshal(got.Params[models.SecurityScenarioErrorRateLimit], &ap)
	if ap["cc_min_requests"] != float64(40) || ap["cc_session_anomaly"] != false {
		t.Errorf("migrated anomaly params must preserve legacy custom values, got %v", ap)
	}
	if v, has := ap["status_rate_limit_enabled"]; !has || v != false {
		t.Errorf("status_rate_limit_enabled must be false when legacy status card was off, got %v", ap)
	}
	var cp map[string]any
	_ = json.Unmarshal(got.Params[models.SecurityScenarioCC], &cp)
	if _, has := cp["cc_min_requests"]; has {
		t.Errorf("migrated cc params must no longer carry moved keys: %v", cp)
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
	if again.Enabled[models.SecurityScenarioErrorRateLimit] != true {
		t.Errorf("repeated read must stay idempotent, got enabled=%v", again.Enabled)
	}
	// 写路径升级落库验证：Save 后 JSON 携带 intent_version，再读结果与内存迁移一致。
	if err := SaveSecurityScenarioIntent(got, 1); err != nil {
		t.Fatalf("save migrated intent: %v", err)
	}
	var savedRaw string
	_ = db.DB.QueryRow(`SELECT state FROM security_scenario_state WHERE id=1`).Scan(&savedRaw)
	if !strings.Contains(savedRaw, `"intent_version":2`) {
		t.Errorf("saved state must record intent_version 2, got %s", savedRaw)
	}
	loadedAfterSave, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if loadedAfterSave.Enabled[models.SecurityScenarioErrorRateLimit] != true || string(loadedAfterSave.Params[models.SecurityScenarioErrorRateLimit]) != string(got.Params[models.SecurityScenarioErrorRateLimit]) {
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
	if gotB.Enabled[models.SecurityScenarioCC] != false || gotB.Enabled[models.SecurityScenarioErrorRateLimit] != true {
		t.Fatalf("shape B enabled mismatch: %v", gotB.Enabled)
	}
	_ = json.Unmarshal(gotB.Params[models.SecurityScenarioErrorRateLimit], &ap)
	if ap["status_rate_limit_enabled"] != true || ap["cc_4xx_ratio"] != float64(0) || ap["cc_4xx_count"] != float64(0) || ap["cc_session_anomaly"] != false {
		t.Fatalf("shape B anomaly params must keep status limit but disable 4xx ratio/count/session: %v", ap)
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
	if !cfg.Enabled || cfg.RPSLimit != 0 || cfg.Ratio4xx != 0 || cfg.Count4xx != 0 || cfg.SessionAnomaly {
		t.Fatalf("shape B engine config must have rate and ratio/session off: %+v", cfg)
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
	if gotC.Enabled[models.SecurityScenarioCC] || gotC.Enabled[models.SecurityScenarioErrorRateLimit] {
		t.Fatalf("shape C both cards must stay disabled: %v", gotC.Enabled)
	}
}

func saveRawScenarioStateForTest(state string) error {
	_, err := db.DB.Exec(`INSERT INTO security_scenario_state (id,state,updated_by,updated_at) VALUES (1,?,0,'2026-01-01 00:00:00')
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at`, state)
	return err
}
