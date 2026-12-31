package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 场景归位原生安全功能载体（2026-12-31 用户裁定）：场景只是原生安全功能的 UI 与模板，
// 真正生效由原生载体负责——受信代理归 Caddy 原生安全配置（global_config.trusted_proxy_*）与固定名单；
// 后台保护归平台自身安全功能（平台守卫中间件与 global_config 面板开关），不建网站策略行、不绑定业务网站；
// autoban/trustedProxy/adminProtect 在目录声明 global_only（不涉及单站覆盖假开关）；
// 自动封禁名单只由 autoban 自己的 stage1 黑名单策略行引用并承载响应三件套。

func countPoliciesByScenarioKey(t *testing.T, key string) int {
	t.Helper()
	var cnt int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')=?`, key).Scan(&cnt); err != nil {
		t.Fatalf("count policies scenario_key=%s: %v", key, err)
	}
	return cnt
}

func countBindingsByScenarioKey(t *testing.T, key string) int {
	t.Helper()
	var cnt int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE COALESCE(p.scenario_key,'')=?`, key).Scan(&cnt); err != nil {
		t.Fatalf("count bindings scenario_key=%s: %v", key, err)
	}
	return cnt
}

func TestNativeCarrier_TrustedProxyWritesGlobalConfigWithoutPolicyRow(t *testing.T) {
	scenarioTestEnv(t)
	// Given：全局原生受信代理初始为关闭、严格模式 false、旧请求头
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=0, trusted_proxy_strict=0, trusted_proxy_headers='["X-Old"]', trusted_proxy_range_refs='[]' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// When：在受信代理场景开启并设置严格模式与请求头（关闭内联 ranges 以免干扰固定名单断言）
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true,"ranges":["203.0.113.0/24"],"tp_headers":["X-Forwarded-For","X-Real-IP"]}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply trustedProxy on: %v", err)
	}
	// Then：不建任何 trustedProxy 策略行或绑定，原生 global_config 五列被写入，Caddy 渲染读原生列
	if cnt := countPoliciesByScenarioKey(t, models.SecurityScenarioTrustedProxy); cnt != 0 {
		t.Fatalf("trustedProxy must NOT create security_policies rows, got %d", cnt)
	}
	if cnt := countBindingsByScenarioKey(t, models.SecurityScenarioTrustedProxy); cnt != 0 {
		t.Fatalf("trustedProxy must NOT bind to business sites, got %d bindings", cnt)
	}
	tp, err := GetTrustedProxyConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !tp.Enabled || !tp.Strict {
		t.Fatalf("native global_config trusted_proxy enabled/strict must be true: %+v", tp)
	}
	if !strings.Contains(tp.HeadersJSON, "X-Forwarded-For") || !strings.Contains(tp.HeadersJSON, "X-Real-IP") {
		t.Fatalf("native global_config trusted_proxy_headers must contain configured headers, got %s", tp.HeadersJSON)
	}
	fields, degraded := trustedProxyServerFields(db.DB)
	if fields == nil || degraded != "" {
		t.Fatalf("trustedProxyServerFields must render from native global_config: fields=%v degraded=%s", fields, degraded)
	}
	// 原生列关闭即关闭（即使带外存在残留策略行 enabled=1 也不得优先于原生列）
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	_, _ = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key) VALUES ('stale tp row', 'off', 'stage0', 1, 'trustedProxy')`)
	if f2, _ := trustedProxyServerFields(db.DB); f2 != nil {
		t.Fatalf("trustedProxyServerFields must ignore policy rows and follow global_config only, got %v", f2)
	}
}

func TestNativeCarrier_TrustedProxyStartupMigrationReclaimsLegacyPolicyRow(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9401, "lb_tp_mig", "http", "tp-mig.example.test")
	// Given：旧版策略模型落地的 trustedProxy 策略行（带 policy_aux_config 参数）及业务网站绑定
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key, policy_aux_config, managed_hash)
		VALUES ('受信代理配置', 'off', 'stage0', 1, 'trustedProxy', '{"refs":[],"headers":["CF-Connecting-IP"],"strict":true}', 'oldhash')`)
	if err != nil {
		t.Fatal(err)
	}
	tpRowID, _ := res.LastInsertId()
	bindScenarioPolicy(t, "lb_tp_mig", int(tpRowID))
	if _, err := db.DB.Exec(`UPDATE global_config SET trusted_proxy_enabled=0, trusted_proxy_strict=0, trusted_proxy_headers='[]' WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// When：启动迁移
	if err := EnsureScenarioPolicyCarriersMigrated(context.Background()); err != nil {
		t.Fatalf("EnsureScenarioPolicyCarriersMigrated: %v", err)
	}
	// Then：策略行与绑定被清理，policy_aux_config 参数回迁原生 global_config 列
	if cnt := countPoliciesByScenarioKey(t, models.SecurityScenarioTrustedProxy); cnt != 0 {
		t.Fatalf("legacy trustedProxy policy row must be removed on startup migration, got %d", cnt)
	}
	if cnt := countBindingsByScenarioKey(t, models.SecurityScenarioTrustedProxy); cnt != 0 {
		t.Fatalf("legacy trustedProxy bindings must be removed, got %d", cnt)
	}
	tp, err := GetTrustedProxyConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !tp.Enabled || !tp.Strict || !strings.Contains(tp.HeadersJSON, "CF-Connecting-IP") {
		t.Fatalf("legacy policy_aux_config must be migrated into global_config without loss: %+v", tp)
	}
	// 幂等：再次执行不报错、不重复建行
	if err := EnsureScenarioPolicyCarriersMigrated(context.Background()); err != nil {
		t.Fatalf("second startup migration must be idempotent: %v", err)
	}
	if cnt := countPoliciesByScenarioKey(t, models.SecurityScenarioTrustedProxy); cnt != 0 {
		t.Fatalf("second migration must not create trustedProxy policy rows, got %d", cnt)
	}
}

func TestNativeCarrier_AdminProtectUsesPlatformGuardNotPolicyRows(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9411, "lb_ap_a", "http", "ap-a.example.test")
	seedScenarioSite(t, 9412, "lb_ap_b", "http", "ap-b.example.test")

	// Given：意图开启 adminProtect 并配置允许地址、独立子开关，同时预置旧的策略行+绑定残留
	legacyID := seedLegacyAdminProtectRow(t, "lb_ap_a")
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.0/24"],"mfa_write_guard":false,"mfa_lockout_enabled":true,"panel_tls_enabled":false}`)

	// When：应用场景
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply adminProtect on: %v", err)
	}
	// Then：不建也不保留任何 adminProtect 策略行与业务网站绑定
	if cnt := countPoliciesByScenarioKey(t, models.SecurityScenarioAdminProtect); cnt != 0 {
		t.Fatalf("adminProtect must have zero security_policies rows (legacy cleaned), got %d", cnt)
	}
	if cnt := countBindingsByScenarioKey(t, models.SecurityScenarioAdminProtect); cnt != 0 {
		t.Fatalf("adminProtect must have zero site bindings, got %d", cnt)
	}
	_ = legacyID

	// 面板守卫直接由平台原生事实驱动
	snap := CurrentPanelGuardSnapshot()
	if !snap.Enabled || snap.Observe {
		t.Fatalf("panel guard must be enabled in blocking mode: %+v", snap)
	}
	if !PanelGuardAllows(snap, "203.0.113.45:12345") {
		t.Fatalf("IP inside allowed CIDR must be allowed")
	}
	if PanelGuardAllows(snap, "198.51.100.7:12345") {
		t.Fatalf("IP outside allowed CIDR must NOT pass allow-list check")
	}
	if !PanelGuardAllows(snap, "127.0.0.1:12345") {
		t.Fatalf("loopback must always pass allow-list check")
	}

	// 面板子开关写 global_config：意图参数优先（mfa_write_guard=false 写入 0，mfa_lockout_enabled=true 写入 1）
	var mw, ml int
	if err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml); err != nil {
		t.Fatal(err)
	}
	if mw != 0 || ml != 1 {
		t.Fatalf("global_config mfa sub-switches mismatch: got mw=%d ml=%d, want 0/1", mw, ml)
	}

	// 观察档：mode_overrides 为 detection 时守卫快照 Observe=true，且允许函数只做名单判定（不掺 Observe 放行短路）
	intent.ModeOverrides[models.SecurityScenarioAdminProtect] = "detection"
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply adminProtect detection: %v", err)
	}
	snapObs := CurrentPanelGuardSnapshot()
	if !snapObs.Enabled || !snapObs.Observe {
		t.Fatalf("panel guard snapshot in detection mode must have Enabled=true, Observe=true: %+v", snapObs)
	}
	if PanelGuardAllows(snapObs, "198.51.100.7:12345") {
		t.Fatalf("PanelGuardAllows must be pure allow-list membership (Observe handled by caller/middleware)")
	}
}

func seedLegacyAdminProtectRow(t *testing.T, bindCaddyID string) int64 {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key, custom_rules, managed_hash)
		VALUES ('管理后台保护', 'custom_only', 'stage3', 1, 'adminProtect', '[{"id":1,"name":"legacy","enabled":true,"conditions":[{"target":"uri","operator":"starts_with","pattern":"/admin"}]}]', 'legacy')`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if bindCaddyID != "" {
		bindScenarioPolicy(t, bindCaddyID, int(id))
	}
	return id
}

func TestNativeCarrier_AdminProtectMasterSwitchControlsAllFourAndKeepsChildIntent(t *testing.T) {
	scenarioTestEnv(t)
	_, _ = db.DB.Exec(`UPDATE global_config SET mfa_write_guard=0, mfa_lockout_enabled=0, admin_tls_enabled=0 WHERE id=1`)

	// Given：总开关开启 + 子开关参数 true 已应用
	onIntent := models.DefaultSecurityScenarioIntent()
	onIntent.Enabled = redlineAllScenariosOff()
	onIntent.Enabled[models.SecurityScenarioAdminProtect] = true
	onIntent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.5"],"mfa_write_guard":true,"mfa_lockout_enabled":true,"panel_tls_enabled":false}`)
	if _, err := ApplySecurityScenarios(onIntent, false, 1); err != nil {
		t.Fatalf("apply adminProtect initial on: %v", err)
	}

	// When：像点击卡片总开关一样只把总开关关掉（不动 params）
	offIntent := onIntent
	offIntent.Enabled = redlineAllScenariosOff()
	offIntent.Enabled[models.SecurityScenarioAdminProtect] = false
	if _, err := ApplySecurityScenarios(offIntent, false, 1); err != nil {
		t.Fatalf("apply adminProtect master off: %v", err)
	}
	// Then：总开关关 → 三列强制写回 0，守卫 Enabled=false
	var mw, ml, tls int
	if err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0), COALESCE(admin_tls_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml, &tls); err != nil {
		t.Fatal(err)
	}
	if mw != 0 || ml != 0 || tls != 0 {
		t.Fatalf("master off must force all three global_config flags to 0, got %d/%d/%d", mw, ml, tls)
	}
	if CurrentPanelGuardSnapshot().Enabled {
		t.Fatalf("master off must disable panel guard")
	}
	// 但子开关自身配置意图不丢：视图 CurrentParams 展示的子开关值仍是意图设定的 true（供 UI 禁用态展示，重开即恢复）
	stOff := redlineScenarioStatus(t, models.SecurityScenarioAdminProtect)
	var cpOff map[string]any
	if err := json.Unmarshal(stOff.CurrentParams, &cpOff); err != nil {
		t.Fatal(err)
	}
	if cpOff["mfa_write_guard"] != true || cpOff["mfa_lockout_enabled"] != true {
		t.Fatalf("view CurrentParams must preserve intent child switch values (true/true) while master off, got %v", cpOff)
	}

	// When：再次只开卡片总开关（params 保留子开关设定，与点卡片总开关不动参数一致）
	onBare := models.DefaultSecurityScenarioIntent()
	onBare.Enabled = redlineAllScenariosOff()
	onBare.Enabled[models.SecurityScenarioAdminProtect] = true
	onBare.Params = onIntent.Params
	if _, err := ApplySecurityScenarios(onBare, false, 1); err != nil {
		t.Fatalf("apply adminProtect master back on (bare params): %v", err)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml); err != nil {
		t.Fatal(err)
	}
	if mw != 1 || ml != 1 {
		t.Fatalf("master back on with bare params must fall back to catalog default child switches or stored intent, got %d/%d", mw, ml)
	}
}

func TestNativeCarrier_GlobalOnlyCatalogAndAutobanIgnoresSingleSiteOverride(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9421, "lb_ab_a", "http", "ab-a.example.test")
	seedScenarioSite(t, 9422, "lb_ab_b", "http", "ab-b.example.test")

	// Then：目录 JSON 声明 global_only（autoban/trustedProxy/adminProtect 为 true，hotlink 为 false）
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	rawCat, _ := json.Marshal(view.Catalog)
	var catList []map[string]any
	if err := json.Unmarshal(rawCat, &catList); err != nil {
		t.Fatal(err)
	}
	gotGlobalOnly := map[string]bool{}
	for _, item := range catList {
		key, _ := item["key"].(string)
		goFlag, _ := item["global_only"].(bool)
		gotGlobalOnly[key] = goFlag
	}
	for _, k := range []string{"autoban", "trustedProxy", "adminProtect"} {
		if !gotGlobalOnly[k] {
			t.Fatalf("catalog entry %s must declare global_only=true, got %v", k, gotGlobalOnly)
		}
	}
	if gotGlobalOnly["hotlink"] {
		t.Fatalf("catalog entry hotlink must have global_only=false")
	}

	// Given：autoban 全局开启，单站 sites 里写了单站覆盖 autoban=false（全局场景不消费单站覆盖）
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioAutoban] = true
	intent.Sites["lb_ab_b"] = json.RawMessage(`{"enabled":{"autoban":false}}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply autoban: %v", err)
	}
	// Then：autoban 策略行绑定全部范围内站点（不受单站假开关覆盖影响）
	var boundB int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id
		WHERE b.rule_caddy_id='lb_ab_b' AND COALESCE(p.scenario_key,'')='autoban'`).Scan(&boundB); err != nil {
		t.Fatal(err)
	}
	if boundB != 1 {
		t.Fatalf("global-only autoban must remain bound on in-scope site lb_ab_b despite fake single-site override, bound=%d", boundB)
	}
}

func TestNativeCarrier_AutobanSinglePolicyOwnsListAndResponseWithDefaultRowYield(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9431, "lb_ab_resp", "http", "ab-resp.example.test")

	manualListID := lookupIPListIDByName(db.DefaultManualBlacklistListSeedName)
	if manualListID <= 0 {
		res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, created_at, updated_at) VALUES (?, '', '黑名单', '[]', datetime('now'), datetime('now'))`, db.DefaultManualBlacklistListSeedName)
		if err != nil {
			t.Fatal(err)
		}
		manualListID, _ = res.LastInsertId()
	}
	autobanListID := lookupIPListIDByName(db.AutobanPresetListName)
	if autobanListID <= 0 {
		res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system, created_at, updated_at) VALUES (?, '', '黑名单', '[]', 1, datetime('now'), datetime('now'))`, db.AutobanPresetListName)
		if err != nil {
			t.Fatal(err)
		}
		autobanListID, _ = res.LastInsertId()
	}

	// 插入历史预置默认行「自动封禁联动」（scenario_key=''、is_default_policy=1）并绑定到测试站
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key, is_default_policy, ip_acl_enabled, ip_acl_mode, ip_acl_list_refs)
		VALUES (?, 'blocking', 'stage1', 1, '', 1, 1, 'deny', ?)`, db.SecurityScenarioPolicyNameAutobanLinkage, jsonNumberList(int(autobanListID)))
	if err != nil {
		t.Fatal(err)
	}
	presetDefaultID, _ := res.LastInsertId()
	bindScenarioPolicy(t, "lb_ab_resp", int(presetDefaultID))

	// When：开启名单联动与自动封禁（自动封禁自定义拦截状态码与响应方式）
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioListLinkage] = true
	intent.Enabled[models.SecurityScenarioAutoban] = true
	intent.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"block_status_code":503,"block_response_mode":"json","autoban_threshold":120}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply listLinkage+autoban: %v", err)
	}

	// Then 1：手动黑名单策略行只引用手动黑名单名单，不再重复引用自动封禁名单
	var manualRefs string
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_list_refs,'[]') FROM security_policies WHERE COALESCE(scenario_key,'')='listLinkage' AND name=? ORDER BY id LIMIT 1`, db.SecurityScenarioPolicyNameManualBlacklist).Scan(&manualRefs); err != nil {
		t.Fatalf("manual blacklist policy row missing: %v", err)
	}
	if !strings.Contains(manualRefs, jsonNum(manualListID)) || strings.Contains(manualRefs, jsonNum(autobanListID)) {
		t.Fatalf("ManualBlacklist refs must contain ONLY manualListID (%d), got %s (autobanListID=%d)", manualListID, manualRefs, autobanListID)
	}

	// Then 2：autoban 自有 stage1 策略行引用自动封禁名单并承载自身的拦截状态码与响应方式
	var abRefs, abRespMode string
	var abStatus int
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_list_refs,'[]'), COALESCE(block_response_mode,'auto'), COALESCE(block_status_code,0)
		FROM security_policies WHERE COALESCE(scenario_key,'')='autoban' ORDER BY id LIMIT 1`).Scan(&abRefs, &abRespMode, &abStatus); err != nil {
		t.Fatalf("autoban policy row missing: %v", err)
	}
	if !strings.Contains(abRefs, jsonNum(autobanListID)) {
		t.Fatalf("autoban row must reference autobanListID %d, got %s", autobanListID, abRefs)
	}
	if abStatus != 503 || abRespMode != "json" {
		t.Fatalf("autoban row must carry its own block_status_code=503 and block_response_mode=json, got status=%d mode=%q", abStatus, abRespMode)
	}

	// Then 3：预置默认行「自动封禁联动」让位（行未物理删除，但该站绑定已解除避免重复拦截）
	var presetStillExists, presetBoundOnSite int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id=?`, presetDefaultID).Scan(&presetStillExists)
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=? AND rule_caddy_id='lb_ab_resp'`, presetDefaultID).Scan(&presetBoundOnSite)
	if presetStillExists != 1 {
		t.Fatalf("preset default policy row must NEVER be physically deleted, exists=%d", presetStillExists)
	}
	if presetBoundOnSite != 0 {
		t.Fatalf("preset default '自动封禁联动' row must yield binding on site covered by scenario autoban row, still bound=%d", presetBoundOnSite)
	}
}

func jsonNumberList(ids ...int) string {
	b, _ := json.Marshal(ids)
	return string(b)
}

func jsonNum(id int64) string {
	return strings.TrimSpace(jsonNumberList(int(id)))[1 : len(jsonNumberList(int(id)))-1]
}
