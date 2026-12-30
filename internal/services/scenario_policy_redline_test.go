package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func redlineScenarioStatus(t *testing.T, key string) SecurityScenarioStatus {
	t.Helper()
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("GetSecurityScenarioView: %v", err)
	}
	for _, s := range view.Scenarios {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("scenario %s missing in view", key)
	return SecurityScenarioStatus{}
}

func redlineAllScenariosOff() map[string]bool {
	out := map[string]bool{}
	for _, entry := range securityScenarioCatalog {
		out[entry.Key] = false
	}
	return out
}

// 红线 1：Caddy 渲染严格按 security_policies 策略行字段，不得再按场景意图二次投影篡改阈值。
func TestRedline_CCRowRenderedVerbatimWithoutIntentProjection(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9101, "lb_redline_cc", "http", "cc-redline.example.test")

	res, err := db.DB.Exec(`INSERT INTO security_policies
		(name, mode, policy_type, enabled, cc_detect_enabled, cc_rps_limit, cc_rps_window, cc_4xx_ratio, cc_4xx_count, cc_min_requests, cc_session_anomaly, cc_session_ua_threshold, cc_trigger_action, scenario_key, managed_hash)
		VALUES ('CC 托管测试行', 'blocking', 'stage2', 1, 1, 40, 10, 80, 25, 20, 1, 8, 'challenge', 'cc', 'hash-fixed')`)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := res.LastInsertId()
	row := &models.SecurityPolicy{
		ID: int(pid), Name: "CC 托管测试行", Mode: "blocking", PolicyType: models.PolicyTypeStage2, Enabled: true,
		HumanVerifyMode: "auto", HumanVerifyType: "slider",
		CCDetectEnabled: true, CCRPSLimit: 40, CCRPSWindow: 10, CC4xxRatio: 80, CC4xxCount: 25,
		CCMinRequests: 20, CCSessionAnomaly: true, CCSessionUAThreshold: 8, CCTriggerAction: "challenge",
	}

	// 意图里的参数与站点开关故意与策略行不一致：旧代码会在渲染层按 intent 改数值/清零。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioCC] = false
	intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"cc_4xx_count":99,"cc_4xx_ratio":99}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}

	handler := buildHumanHandler("lb_redline_cc", []*models.SecurityPolicy{row})
	raw, _ := json.Marshal(handler)
	s := string(raw)
	if strings.Contains(s, `"cc_4xx_count":99`) || strings.Contains(s, `"cc_4xx_ratio":99`) {
		t.Fatalf("Caddy handler must render security_policies row values verbatim (25/80), got intent-projected values: %s", s)
	}
	if !strings.Contains(s, `"cc_4xx_count":25`) {
		t.Fatalf("Caddy handler lost CC 4xx count 25 from policy row: %s", s)
	}
}

// 红线 2：adminProtect 建标准策略行并绑定；面板守卫状态只读策略行与绑定，不读 intent 旁路。
func TestRedline_AdminProtectStandardPolicyRowAndGuardSource(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9201, "lb_redline_ap", "http", "ap-redline.example.test")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["10.8.0.0/16"]}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply adminProtect on: %v", err)
	}

	var policyID int
	err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')='adminProtect' AND enabled=1 ORDER BY id LIMIT 1`).Scan(&policyID)
	if err != nil {
		t.Fatalf("adminProtect must create an enabled security_policies row: %v", err)
	}
	var bindCnt int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, policyID).Scan(&bindCnt); err != nil || bindCnt == 0 {
		t.Fatalf("adminProtect policy row must be bound to sites (cnt=%d err=%v)", bindCnt, err)
	}
	snap := CurrentPanelGuardSnapshot()
	if !snap.Enabled {
		t.Fatalf("panel guard must be enabled when adminProtect policy row is enabled and bound: %+v", snap)
	}
	st := redlineScenarioStatus(t, models.SecurityScenarioAdminProtect)
	if !st.Enabled || len(st.PolicyIDs) == 0 {
		t.Fatalf("scenario view adminProtect must show enabled with policy_ids: %+v", st)
	}

	// 只改 intent（不改策略行与绑定）不应改变守卫：守卫权威源必须是策略行+绑定。
	intent.Enabled[models.SecurityScenarioAdminProtect] = false
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}
	if !CurrentPanelGuardSnapshot().Enabled {
		t.Fatal("panel guard must NOT follow intent directly; policy row + bindings are authoritative")
	}

	// 真正走场景关闭应用后，解绑与禁用同步，守卫与视图同步关闭。
	off := models.DefaultSecurityScenarioIntent()
	off.Enabled = redlineAllScenariosOff()
	off.Enabled[models.SecurityScenarioAdminProtect] = false
	if _, err := ApplySecurityScenarios(off, false, 1); err != nil {
		t.Fatalf("apply adminProtect off: %v", err)
	}
	if CurrentPanelGuardSnapshot().Enabled {
		t.Fatal("panel guard must be disabled after adminProtect scenario unbound via Apply")
	}
	if st := redlineScenarioStatus(t, models.SecurityScenarioAdminProtect); st.Enabled {
		t.Fatalf("adminProtect view still enabled after close Apply: %+v", st)
	}
}

// 红线 3：trustedProxy 由 security_policies 策略行的 enabled 与 policy_aux_config 驱动 Caddy server 配置。
func TestRedline_TrustedProxyPolicyRowDrivesCaddy(t *testing.T) {
	scenarioTestEnv(t)

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true,"ranges":["203.0.113.0/24"],"tp_headers":["X-Forwarded-For"]}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply trustedProxy on: %v", err)
	}

	var policyID int
	err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&policyID)
	if err != nil {
		t.Fatalf("trustedProxy must be stored as a security_policies row: %v", err)
	}
	fields, degraded := trustedProxyServerFields(db.DB)
	if fields == nil || degraded != "" {
		t.Fatalf("trustedProxyServerFields must render enabled row: fields=%v degraded=%q", fields, degraded)
	}

	// 直接改旧 global_config 开关列不应再影响渲染（策略行是唯一开关源）。
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if fields2, _ := trustedProxyServerFields(db.DB); fields2 == nil {
		t.Fatal("trustedProxy rendering must follow security_policies row enabled flag, not global_config.trusted_proxy_enabled")
	}

	// 场景关闭后策略行 enabled=0，渲染关闭且视图显示未启用。
	off := models.DefaultSecurityScenarioIntent()
	off.Enabled = redlineAllScenariosOff()
	off.Enabled[models.SecurityScenarioTrustedProxy] = false
	if _, err := ApplySecurityScenarios(off, false, 1); err != nil {
		t.Fatalf("apply trustedProxy off: %v", err)
	}
	if fields3, _ := trustedProxyServerFields(db.DB); fields3 != nil {
		t.Fatalf("trustedProxy must be disabled when policy row disabled, got %v", fields3)
	}
	if st := redlineScenarioStatus(t, models.SecurityScenarioTrustedProxy); st.Enabled {
		t.Fatalf("trustedProxy view must be disabled after close Apply: %+v", st)
	}
}

// 红线 4：hide_server_tokens 存进策略行字段 policy_aux_config，不再直写 global_config。
func TestRedline_HideServerTokensInPolicyAuxConfig(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9401, "lb_redline_dl", "http", "dl-redline.example.test")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioDataLeak] = true
	intent.LevelOverrides[models.SecurityScenarioDataLeak] = models.SecurityScenarioStrengthStandard
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":true}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply dataLeak: %v", err)
	}

	// 新列 policy_aux_config 必须落库；尚未加列时本查询会报错形成 RED。
	var aux string
	if err := db.DB.QueryRow(`SELECT COALESCE(policy_aux_config,'') FROM security_policies WHERE COALESCE(scenario_key,'') IN ('dataLeak','responseHeaders') AND COALESCE(policy_aux_config,'{}') LIKE '%hide_server_tokens%true%' LIMIT 1`).Scan(&aux); err != nil {
		t.Fatalf("dataLeak/responseHeaders policy row must carry hide_server_tokens in policy_aux_config: %v", err)
	}
	// 不再由场景直写 global_config.server_tokens_hidden 作为场景值载体。
	_, _ = db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=0 WHERE id=1`)
	// 策略行字段仍保持开启（Caddy 从策略行字段读取）。
	var stillTrue int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(policy_aux_config,'') LIKE '%hide_server_tokens%true%' AND COALESCE(scenario_key,'') IN ('dataLeak','responseHeaders')`).Scan(&stillTrue); err != nil || stillTrue == 0 {
		t.Fatalf("policy_aux_config hide_server_tokens lost: cnt=%d err=%v", stillTrue, err)
	}
}

// 红线 5：autoban 建标准黑名单策略行并绑定，页面开关与后台引擎开关同源一致。
func TestRedline_AutobanStandardPolicyRowAndSwitchConsistency(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9501, "lb_redline_ab", "http", "ab-redline.example.test")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioAutoban] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply autoban on: %v", err)
	}
	var policyID int
	err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')='autoban' AND enabled=1 ORDER BY id LIMIT 1`).Scan(&policyID)
	if err != nil {
		t.Fatalf("autoban must create enabled standard security_policies row: %v", err)
	}
	var bindCnt int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, policyID).Scan(&bindCnt)
	if bindCnt == 0 {
		t.Fatal("autoban policy row must be bound to in-scope sites")
	}
	if st := redlineScenarioStatus(t, models.SecurityScenarioAutoban); !st.Enabled || len(st.PolicyIDs) == 0 {
		t.Fatalf("autoban view must be enabled with policy_ids: %+v", st)
	}

	off := models.DefaultSecurityScenarioIntent()
	off.Enabled = redlineAllScenariosOff()
	off.Enabled[models.SecurityScenarioAutoban] = false
	if _, err := ApplySecurityScenarios(off, false, 1); err != nil {
		t.Fatalf("apply autoban off: %v", err)
	}
	if st := redlineScenarioStatus(t, models.SecurityScenarioAutoban); st.Enabled {
		t.Fatalf("autoban view must be disabled after close Apply: %+v", st)
	}
	var globalEnabled int
	_ = db.DB.QueryRow(`SELECT COALESCE(autoban_enabled,0) FROM global_config WHERE id=1`).Scan(&globalEnabled)
	if globalEnabled != 0 {
		t.Fatalf("autoban engine global enabled must be 0 after close, got %d", globalEnabled)
	}

	// 重开必须复用原托管策略行（关闭仅解绑保留行 enabled），不得因行被禁用而新建第二条同名行。
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("re-apply autoban on: %v", err)
	}
	var abTotal int
	var firstEnabledID int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='autoban'`).Scan(&abTotal)
	_ = db.DB.QueryRow(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')='autoban' AND enabled=1 ORDER BY id LIMIT 1`).Scan(&firstEnabledID)
	if abTotal != 1 || firstEnabledID != policyID {
		t.Fatalf("re-opening autoban must reuse original policy row #%d (got total=%d enabledID=%d)", policyID, abTotal, firstEnabledID)
	}
	if _, err := ApplySecurityScenarios(off, false, 1); err != nil {
		t.Fatalf("final close autoban: %v", err)
	}
}

// 红线 6：falsePositive 的 policy_ids 关联回承载排除规则的 webAttack 策略行。
func TestRedline_FalsePositivePolicyIDsLinkedToWebAttack(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9601, "lb_redline_wa", "http", "wa-redline.example.test")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Enabled[models.SecurityScenarioFalsePositive] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply webAttack+falsePositive: %v", err)
	}

	wa := redlineScenarioStatus(t, models.SecurityScenarioWebAttack)
	fp := redlineScenarioStatus(t, models.SecurityScenarioFalsePositive)
	if len(wa.PolicyIDs) == 0 || len(fp.PolicyIDs) == 0 {
		t.Fatalf("falsePositive policy_ids must reference the carrying webAttack rows: wa=%v fp=%v", wa.PolicyIDs, fp.PolicyIDs)
	}
	if fp.PolicyIDs[0] != wa.PolicyIDs[0] {
		t.Fatalf("falsePositive policy_ids (%v) must equal webAttack policy_ids (%v)", fp.PolicyIDs, wa.PolicyIDs)
	}
}

// 存量回填：老库开关开启但未建策略行时，启动迁移补齐策略行与绑定且幂等。
func TestRedline_StartupCarrierBackfillMigratesLegacyEnabledRows(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9701, "lb_redline_mig", "http", "mig-redline.example.test")
	_, _ = db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=1, trusted_proxy_strict=1, trusted_proxy_headers='[]', autoban_enabled=1, autoban_threshold=100, autoban_window_minutes=10, autoban_duration=30, autoban_scope='single' WHERE id=1`)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.5"]}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}
	if err := EnsureScenarioPolicyCarriersMigrated(context.Background()); err != nil {
		t.Fatalf("EnsureScenarioPolicyCarriersMigrated: %v", err)
	}
	if !CurrentPanelGuardSnapshot().Enabled {
		t.Fatal("backfill must create enabled+bound adminProtect row so guard turns on")
	}
	var tpEn, abEn int
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,0) FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy'`).Scan(&tpEn); err != nil || tpEn != 1 {
		t.Fatalf("trustedProxy row must be created enabled: en=%d err=%v", tpEn, err)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,0) FROM security_policies WHERE COALESCE(scenario_key,'')='autoban'`).Scan(&abEn); err != nil || abEn != 1 {
		t.Fatalf("autoban row must be created enabled: en=%d err=%v", abEn, err)
	}
	var apBefore int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='adminProtect'`).Scan(&apBefore)
	if err := EnsureScenarioPolicyCarriersMigrated(context.Background()); err != nil {
		t.Fatal(err)
	}
	var apAfter int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='adminProtect'`).Scan(&apAfter)
	if apAfter != apBefore {
		t.Fatalf("backfill must be idempotent: before=%d after=%d", apBefore, apAfter)
	}
}

func TestRedline_StartupCarrierBackfillSkipsEmptyAdminAddresses(t *testing.T) {
	scenarioTestEnv(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":[]}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}
	if err := EnsureScenarioPolicyCarriersMigrated(context.Background()); err != nil {
		t.Fatal(err)
	}
	var cnt int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='adminProtect'`).Scan(&cnt)
	if cnt != 0 || CurrentPanelGuardSnapshot().Enabled {
		t.Fatalf("empty allowed_addresses must NOT create adminProtect policy row (legacy guard was disabled too): cnt=%d", cnt)
	}
}

// CC 家族子场景单独开启（主卡 cc 关闭）时也须建立共享 CC 策略行并在关闭后同步关闭。
func TestRedline_CCSubScenarioAloneCreatesSharedPolicyRow(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9801, "lb_redline_prl", "http", "prl-redline.example.test")
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioPathRateLimit] = true
	intent.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"entries":[{"path_prefixes":["/prl-only/"],"window_sec":60,"max_requests":30,"action":"reject"}]}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply pathRateLimit alone: %v", err)
	}
	st := redlineScenarioStatus(t, models.SecurityScenarioPathRateLimit)
	if !st.Enabled || len(st.PolicyIDs) == 0 {
		t.Fatalf("pathRateLimit view must be enabled with shared policy_ids: %+v", st)
	}
	foundShared := false
	for _, pid := range st.PolicyIDs {
		var sk string
		var rules string
		if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(cc_path_rules,'[]') FROM security_policies WHERE id=?`, pid).Scan(&sk, &rules); err == nil && sk == models.SecurityScenarioCC && strings.Contains(rules, "pathratelimit") {
			foundShared = true
		}
	}
	if !foundShared {
		t.Fatalf("expected a shared scenario_key=cc policy row carrying pathratelimit rules, policy_ids=%v", st.PolicyIDs)
	}
	off := models.DefaultSecurityScenarioIntent()
	off.Enabled = redlineAllScenariosOff()
	if _, err := ApplySecurityScenarios(off, false, 1); err != nil {
		t.Fatalf("apply all off: %v", err)
	}
	if stAfter := redlineScenarioStatus(t, models.SecurityScenarioPathRateLimit); stAfter.Enabled {
		t.Fatalf("pathRateLimit view must be disabled after close, got %+v", stAfter)
	}
}
