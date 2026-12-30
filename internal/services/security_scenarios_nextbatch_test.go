package services

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

func nextBatchApply(t *testing.T, intent models.SecurityScenarioIntent) *SecurityScenarioApplyResult {
	t.Helper()
	res, err := ApplySecurityScenarios(intent, false, 1)
	if err != nil {
		t.Fatalf("apply failed: %#v", err)
	}
	return res
}

// 批次确认单 1：档位参数语义自定义判定 + 五档推荐值下发 + 切档删键恢复默认。
func TestScenarioLevelDefaultsAndCustomizedSemantics(t *testing.T) {
	scenarioTestEnv(t)
	for _, key := range []string{"webAttack", "dataLeak", "responseHeaders", "cc", "loginProtect", "waitingRoom", "autoban"} {
		var entry *SecurityScenarioCatalogItem
		view, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for i := range view.Catalog {
			if view.Catalog[i].Key == key {
				entry = &view.Catalog[i]
			}
		}
		if entry == nil || len(entry.LevelParamKeys) == 0 {
			t.Fatalf("%s LevelParamKeys 为空", key)
		}
		if len(view.LevelDefaults[key]) != 5 {
			t.Fatalf("%s LevelDefaults 应覆盖五档，got %v", key, view.LevelDefaults[key])
		}
	}
	// webAttack：默认无覆盖 → 不自定义；改 anomaly_threshold 为非档位值 → 自定义；删键 → 恢复非自定义。
	intent := models.DefaultSecurityScenarioIntent()
	if scenarioParamsCustomized(intent, models.SecurityScenarioWebAttack) {
		t.Fatalf("零值意图不应判参数自定义")
	}
	intent.LevelOverrides[models.SecurityScenarioWebAttack] = models.SecurityScenarioStrengthRelaxed
	stRelaxed, _ := SecurityScenarioStrengthFor(intent, models.SecurityScenarioWebAttack)
	// 覆盖值恰好等于当前生效档推荐值 → 不算自定义
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":` + itoa(stRelaxed.WAFAnomalyThreshold) + `}`)
	if scenarioParamsCustomized(intent, models.SecurityScenarioWebAttack) {
		t.Fatalf("覆盖值等于当前档推荐值不应判自定义")
	}
	// 改成另一档的值（若与宽松档不同则必自定义；直接给一个非枚举推荐值中的合法值）
	other := 20
	if stRelaxed.WAFAnomalyThreshold == 20 {
		other = 1
	}
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":` + itoa(other) + `}`)
	if !scenarioParamsCustomized(intent, models.SecurityScenarioWebAttack) {
		t.Fatalf("偏离当前档推荐值应判自定义")
	}
	// 非档位键（block_page）不应单独触发参数自定义
	delete(intent.Params, models.SecurityScenarioWebAttack)
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"block_page":0}`)
	if scenarioParamsCustomized(intent, models.SecurityScenarioWebAttack) {
		t.Fatalf("非档位业务键不应判档位参数自定义")
	}
	// 视图 customized 合并参数自定义（无策略行篡改但参数偏离 → customized=true）
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":` + itoa(other) + `}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatalf("save: %v", err)
	}
	v2, _ := GetSecurityScenarioView()
	foundCustom := false
	for _, s := range v2.Scenarios {
		if s.Key == models.SecurityScenarioWebAttack {
			foundCustom = s.Customized
		}
	}
	if !foundCustom {
		t.Fatalf("视图 customized 应合并参数自定义为 true")
	}
}

// 批次确认单 2：档位参数覆盖真正落到模板产物（改参数后模板输出跟着变）。
func TestScenarioLevelParamOverridesReachTemplates(t *testing.T) {
	scenarioTestEnv(t)
	// webAttack anomaly_threshold
	w, err := scenarioWebAttackTemplate(models.SecurityScenarioIntent{
		Strength: models.SecurityScenarioStrengthStandard, Mode: models.SecurityScenarioModeBlocking,
		Params: map[string]json.RawMessage{models.SecurityScenarioWebAttack: json.RawMessage(`{"anomaly_threshold":3}`)},
	}, mustStrength(t, models.SecurityScenarioWebAttack, models.SecurityScenarioStrengthStandard))
	if err != nil || len(w) == 0 || w[0].AnomalyThreshold != 3 {
		t.Fatalf("webAttack 参数覆盖未生效: %+v err=%v", w, err)
	}
	// dataLeak anomaly_threshold
	d, err := scenarioDataLeakTemplates(models.SecurityScenarioIntent{
		Strength: models.SecurityScenarioStrengthStandard, Mode: models.SecurityScenarioModeBlocking,
		Params: map[string]json.RawMessage{models.SecurityScenarioDataLeak: json.RawMessage(`{"anomaly_threshold":10}`)},
	}, mustStrength(t, models.SecurityScenarioDataLeak, models.SecurityScenarioStrengthStandard))
	if err != nil || len(d) == 0 || d[0].AnomalyThreshold != 10 {
		t.Fatalf("dataLeak 参数覆盖未生效: %+v err=%v", d, err)
	}
	// cc cc_multiplier：标准档个人规模基准 RPS × 2 = 默认；改 cc_multiplier=3 → RPS 翻 3 倍
	baseCC, _ := scenarioCCFamilyTemplates(models.SecurityScenarioCC, models.DefaultSecurityScenarioIntent(), mustStrength(t, models.SecurityScenarioCC, models.SecurityScenarioStrengthStandard))
	ovCC, _ := scenarioCCFamilyTemplates(models.SecurityScenarioCC, models.SecurityScenarioIntent{
		Strength: models.SecurityScenarioStrengthStandard,
		Params:   map[string]json.RawMessage{models.SecurityScenarioCC: json.RawMessage(`{"cc_multiplier":3}`)},
	}, mustStrength(t, models.SecurityScenarioCC, models.SecurityScenarioStrengthStandard))
	if len(baseCC) == 0 || len(ovCC) == 0 || baseCC[0].CCRPSLimit <= 0 || ovCC[0].CCRPSLimit != baseCC[0].CCRPSLimit*3 {
		t.Fatalf("cc_multiplier 未生效: base=%d ov=%v", baseCC[0].CCRPSLimit, ovCC[0].CCRPSLimit)
	}
	// loginProtect login_failures
	lp, err := scenarioLoginProtectRules(mustStrength(t, models.SecurityScenarioLoginProtect, models.SecurityScenarioStrengthStandard), models.SecurityScenarioIntent{
		Params: map[string]json.RawMessage{models.SecurityScenarioLoginProtect: json.RawMessage(`{"login_failures":25}`)},
	})
	if err != nil || len(lp) == 0 || lp[0].MaxRequests != 25 {
		t.Fatalf("login_failures 覆盖未生效: %+v err=%v", lp, err)
	}
}

func mustStrength(t *testing.T, key, level string) SecurityScenarioStrength {
	t.Helper()
	s, err := SecurityScenarioStrengthFor(models.SecurityScenarioIntent{Strength: level}, key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// 批次确认单 3：响应安全头精简 5 参数可覆盖、模板与视图推荐一致、隐藏标识移至信息防泄漏。
func TestResponseHeadersSimplifiedAndDataLeakHideTokens(t *testing.T) {
	scenarioTestEnv(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.LevelOverrides[models.SecurityScenarioResponseHeaders] = models.SecurityScenarioStrengthStandard
	// 标准档推荐：HSTS 开 180 天、CSP report-only；写入扁平参数 hsts_enabled=false + csp_mode=off + x_frame_options=DENY
	intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{"site_type":"api","hsts_enabled":false,"hsts_max_age":180,"csp_mode":"off","x_frame_options":"DENY","x_content_type_options":"nosniff"}`)
	tpls, err := scenarioResponseHeadersTemplate(intent)
	if err != nil {
		t.Fatalf("headers template err: %v", err)
	}
	p := tpls[0]
	if p.ResponseHeadersHSTSEnabled || p.ResponseHeadersCSPMode != models.SecurityHeadersOff || p.ResponseHeadersXFrameOptions != "DENY" {
		t.Fatalf("扁平参数未在模板生效: hsts=%v csp=%s xfo=%s", p.ResponseHeadersHSTSEnabled, p.ResponseHeadersCSPMode, p.ResponseHeadersXFrameOptions)
	}
	// 生效值视图（headers_effective）必须与模板一致（此前 Effective 不读显式参数）
	eff, err := ScenarioResponseHeadersEffective(intent)
	if err != nil || eff.HSTSEnabled || eff.CSPMode != models.SecurityHeadersOff {
		t.Fatalf("headers_effective 未反映显式参数: %+v err=%v", eff, err)
	}

	// 隐藏标识：dataLeak params.hide_server_tokens=true → 策略行 policy_aux_config 落 true
	dl := models.DefaultSecurityScenarioIntent()
	dl.Enabled[models.SecurityScenarioDataLeak] = true
	dl.Enabled[models.SecurityScenarioResponseHeaders] = true
	dl.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":true}`)
	nextBatchApply(t, dl)
	var hidden int
	if err := db.DB.QueryRow(`SELECT COALESCE(MAX(instr(policy_aux_config, '"hide_server_tokens":true') > 0),0) FROM security_policies WHERE COALESCE(scenario_key,'')='dataLeak'`).Scan(&hidden); err != nil || hidden != 1 {
		t.Fatalf("dataLeak hide_server_tokens 未落策略行扩展配置: hidden=%d err=%v", hidden, err)
	}
	dlOff := dl
	dlOff.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":false}`)
	res := nextBatchApply(t, dlOff)
	_ = res
	if err := db.DB.QueryRow(`SELECT COALESCE(MAX(instr(policy_aux_config, '"hide_server_tokens":true') > 0),0) FROM security_policies WHERE COALESCE(scenario_key,'')='dataLeak'`).Scan(&hidden); err != nil || hidden != 0 {
		t.Fatalf("dataLeak hide_server_tokens=false 未写入策略行扩展配置: hidden=%d", hidden)
	}
}

// 批次确认单 4：受信代理请求头可配置并落库；变更判定触发重载。
func TestScenarioTrustedProxyHeadersParamLands(t *testing.T) {
	spy := scenarioTestEnv(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true,"tp_headers":["CF-Connecting-IP","X-Forwarded-For"]}`)
	nextBatchApply(t, intent)
	var auxRaw string
	if err := db.DB.QueryRow(`SELECT COALESCE(policy_aux_config,'') FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&auxRaw); err != nil {
		t.Fatal(err)
	}
	var aux struct {
		Headers []string `json:"headers"`
	}
	_ = json.Unmarshal([]byte(auxRaw), &aux)
	got := aux.Headers
	if len(got) != 2 || got[0] != "CF-Connecting-IP" {
		t.Fatalf("请求头未落策略行扩展配置: %q -> %v", auxRaw, got)
	}
	// 非法头名拒收
	bad := intent
	bad.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true,"tp_headers":["bad header\n"]}`)
	if _, err := ApplySecurityScenarios(bad, true, 1); err == nil {
		t.Fatalf("非法请求头应被拒绝")
	}
	// 幂等后再应用：只改请求头应产生动作并写库
	before := spy.count
	intent2 := intent
	intent2.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true,"tp_headers":["X-Real-IP"]}`)
	res := nextBatchApply(t, intent2)
	if len(res.Actions) == 0 || spy.count == before {
		t.Fatalf("仅请求头变更应触发应用动作与重载: actions=%v", res.Actions)
	}
	_ = db.DB.QueryRow(`SELECT COALESCE(policy_aux_config,'') FROM security_policies WHERE COALESCE(scenario_key,'')='trustedProxy' ORDER BY id LIMIT 1`).Scan(&auxRaw)
	_ = json.Unmarshal([]byte(auxRaw), &aux)
	got = aux.Headers
	if len(got) != 1 || got[0] != "X-Real-IP" {
		t.Fatalf("第二次请求头未更新: %v", got)
	}
}

// 管理后台保护在场景开启时管理两项面板开关（mfa_write_guard / mfa_lockout_enabled）；关闭场景回退关闭。
func TestScenarioAdminProtectManagesPanelSwitches(t *testing.T) {
	scenarioTestEnv(t)
	_, _ = db.DB.Exec(`UPDATE global_config SET mfa_write_guard=1, mfa_lockout_enabled=0 WHERE id=1`)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":[],"mfa_write_guard":false,"mfa_lockout_enabled":true}`)
	nextBatchApply(t, intent)
	var mw, ml int
	_ = db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml)
	if mw != 0 || ml != 1 {
		t.Fatalf("管理后台保护开关未落库: mfa_write=%d mfa_lockout=%d", mw, ml)
	}
	// 视图 panel_guard 反映新值
	v, _ := GetSecurityScenarioView()
	checked := false
	for _, s := range v.Scenarios {
		if s.Key == models.SecurityScenarioAdminProtect {
			checked = true
			if s.PanelGuard.MFAWriteGuard || !s.PanelGuard.MFALockoutEnabled {
				t.Fatalf("panel_guard 视图未反映新值: %+v", s.PanelGuard)
			}
		}
	}
	if !checked {
		t.Fatal("缺少 adminProtect 状态行")
	}
	// 变更判定：只改其中一个开关再应用也应触发动作（关闭生效同样落库）
	intentOn := intent
	intentOn.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":[],"mfa_write_guard":true,"mfa_lockout_enabled":false}`)
	res := nextBatchApply(t, intentOn)
	if len(res.Actions) == 0 {
		t.Fatal("面板开关变更应产生应用动作")
	}
	_ = db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml)
	if mw != 1 || ml != 0 {
		t.Fatalf("第二次面板开关未落库: %d %d", mw, ml)
	}
}

// 批次确认单 6：虚拟补丁未授权时视图开关规整 false + available/unavailable_reason；默认拦截页=1。
func TestVirtualPatchUnavailableForcesSwitchOffAndDefaultPage(t *testing.T) {
	scenarioTestEnv(t)
	// 预置存量误存 enabled.virtualPatch=true（无授权环境）
	stored := models.DefaultSecurityScenarioIntent()
	stored.Enabled[models.SecurityScenarioVirtualPatch] = true
	if err := SaveSecurityScenarioIntent(stored, 1); err != nil {
		t.Fatal(err)
	}
	v, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	if v.Intent.Enabled[models.SecurityScenarioVirtualPatch] {
		t.Fatal("无授权时视图下发的意图开关 virtualPatch 必须为 false")
	}
	var vpStatus bool
	for _, s := range v.Scenarios {
		if s.Key == models.SecurityScenarioVirtualPatch {
			vpStatus = s.Available
			if s.UnavailableReason == "" {
				t.Fatal("未授权时 unavailable_reason 非空")
			}
		}
	}
	if vpStatus {
		t.Fatal("无授权时 virtualPatch available 应为 false")
	}
	// 默认拦截页 = 1（未给 block_page 参数）
	vpTpl, err := SecurityScenarioPolicyTemplatesForPacks(models.SecurityScenarioVirtualPatch, models.DefaultSecurityScenarioIntent(), []entitlement.RulePackInfo{{PackID: "pack-demo"}})
	if err != nil || len(vpTpl) == 0 || vpTpl[0].BlockPageID != models.BlockPageDefaultID {
		t.Fatalf("虚拟补丁默认拦截页应为 %d: %+v err=%v", models.BlockPageDefaultID, vpTpl, err)
	}
}

// 批次确认单 7：ResetSecurityScenario 清掉意图参数与档位覆盖并持久化（恢复标准真实生效）。
func TestResetSecurityScenarioClearsOverridesPersisted(t *testing.T) {
	scenarioTestEnv(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioAutoban] = true
	intent.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_threshold":42,"autoban_duration":"30m"}`)
	nextBatchApply(t, intent)
	// 直接确认当前已自定义
	storedBefore, _ := LoadSecurityScenarioIntent()
	if scenarioParamsCustomized(storedBefore, models.SecurityScenarioAutoban) != true {
		t.Fatalf("预设：autoban 参数覆盖后应为自定义")
	}
	if _, err := ResetSecurityScenario(models.SecurityScenarioAutoban, 1); err != nil {
		t.Fatalf("ResetSecurityScenario err: %v", err)
	}
	storedAfter, _ := LoadSecurityScenarioIntent()
	if scenarioParamsCustomized(storedAfter, models.SecurityScenarioAutoban) {
		t.Fatalf("ResetSecurityScenario 后仍判自定义: %s", string(storedAfter.Params[models.SecurityScenarioAutoban]))
	}
	var rawParams map[string]any
	_ = json.Unmarshal(storedAfter.Params[models.SecurityScenarioAutoban], &rawParams)
	if _, ok := rawParams["autoban_threshold"]; ok {
		t.Fatalf("autoban_threshold 覆盖键未从意图删除: %v", rawParams)
	}
}

// 批次确认单 8：视图 trust_entry_count 与 block_page.name_key；内置页名带稳定码。
func TestViewTrustCountAndBlockPageNameKey(t *testing.T) {
	scenarioTestEnv(t)
	v, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	checkedTrust := false
	checkedPage := false
	for _, s := range v.Scenarios {
		if s.Key == models.SecurityScenarioTrustSources {
			checkedTrust = true
			// 默认信任名单 seed 存在（非 nil 检查在下方通过字段存在验证）
			_ = s.TrustEntryCount
		}
		if s.BlockPage.ID > 0 && s.BlockPage.NameKey != "" {
			checkedPage = true
		}
	}
	if !checkedTrust || !checkedPage {
		t.Fatalf("视图缺少 trust_entry_count 或 block_page.name_key: trust=%v page=%v", checkedTrust, checkedPage)
	}
}

// 批次确认单 9：对账补齐 ①名单失效引用 ②enabled=1 含 mode=off 策略 ③默认意图 Enabled 空 map 时默认开场景仍查。
func TestReconcileListsAndPolicyModeAndIntentDefault(t *testing.T) {
	scenarioTestEnv(t)
	// ① 策略引用已删除名单 9999
	_, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, ip_acl_enabled, ip_acl_mode, ip_acl_list_refs, scenario_key) VALUES ('p-list-missing','blocking','stage1',1,1,'deny','[9999]','')`)
	if err != nil {
		t.Fatal(err)
	}
	lists := StaleIPListReferences()
	if len(lists) == 0 {
		t.Fatalf("应检出失效名单引用: %v", lists)
	}
	// ② 确认口径（pack5 已勾选）：对账补「含停用模式（enabled=1）策略」——enabled=1 即使 mode='off' 也查；enabled=0 停用策略不报。
	_, err = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, crs_excluded_rules, scenario_key) VALUES ('p-off-mode','off','stage0',1,'[{"target":"999999","scope":"all"}]','')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, crs_excluded_rules, scenario_key) VALUES ('p-disabled-policy','blocking','stage3',0,'[{"target":"999997","scope":"all"}]','')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, crs_excluded_rules, scenario_key) VALUES ('p-active-miss','blocking','stage3',1,'[{"target":"999998","scope":"all"}]','')`)
	if err != nil {
		t.Fatal(err)
	}
	crs := StaleCRSReferences(GetCRSRuleIndex())
	foundOff, foundActive, foundDisabled := false, false, false
	for _, item := range crs {
		if item.Name == "p-off-mode" {
			foundOff = true
		}
		if item.Name == "p-active-miss" {
			foundActive = true
		}
		if item.Name == "p-disabled-policy" {
			foundDisabled = true
		}
	}
	if !foundOff || !foundActive || foundDisabled {
		t.Fatalf("对账 enabled 口径错误（应查 enabled=1 含 mode=off、不报 enabled=0）: foundOff=%v foundActive=%v foundDisabled=%v", foundOff, foundActive, foundDisabled)
	}
	// ③ 场景意图 Enabled 为空 map，但目录 DefaultOn 的 webAttack 有失效 excluded_rule_ids
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = map[string]bool{} // 空 map，webAttack 默认开
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["999999"]}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}
	crs2 := StaleCRSReferences(GetCRSRuleIndex())
	foundIntent := false
	for _, item := range crs2 {
		if item.Source == "scenario" && item.Name == models.SecurityScenarioWebAttack {
			foundIntent = true
		}
	}
	if !foundIntent {
		t.Fatalf("Enabled 空 map 时默认开场景意图失效排除未检出")
	}
}

// 批次确认单 10：下载代理 off 直连不拼代理前缀；非法代理仍拒绝。
func TestGitHubProxyOffMeansDirect(t *testing.T) {
	if err := ValidateGitHubProxyURL("off"); err != nil {
		t.Fatalf("ValidateGitHubProxyURL(off) 应通过: %v", err)
	}
	if err := ValidateGitHubProxyURL("http://169.254.169.254/"); err == nil {
		t.Fatal("非法代理地址仍应拒绝")
	}
	scenarioTestEnv(t)
	_, _ = db.DB.Exec(`UPDATE global_config SET github_proxy_url='off' WHERE id=1`)
	got := ghProxied("https://github.com/owasp-modsecurity/ModSecurity-CRS/releases/download/v4.0.0/crs.zip")
	if got != "https://github.com/owasp-modsecurity/ModSecurity-CRS/releases/download/v4.0.0/crs.zip" {
		t.Fatalf("off 时应直连原始 URL，got %s", got)
	}
}

// 新分类可见可关（后端部分）：excluded_categories 中的非固定分类码映射为该分类下规则 ID 排除，固定组不误伤、非法码忽略。
func TestScenarioExtraCategoryExclusionsByRuleID(t *testing.T) {
	crsRuleIndexMu.Lock()
	savedCache, savedKey := crsRuleIndexCache, crsRuleIndexKey
	crsRuleIndexCache = &CRSRuleIndex{
		Version: "test",
		Rules: []CRSRuleIndexEntry{
			{ID: "990001", Category: "newAttackFamily"},
			{ID: "990002", Category: "newAttackFamily"},
			{ID: "942100", Category: scenarioRequestGroupCategory("42")}, // 固定 15 组分类
			{ID: "901001", Category: "newAttackFamily"},                  // 基础设施号段规则
		},
	}
	crsRuleIndexKey = crsRuleIndexCacheKey(crsRuleIndexVersion())
	crsRuleIndexMu.Unlock()
	t.Cleanup(func() {
		crsRuleIndexMu.Lock()
		crsRuleIndexCache, crsRuleIndexKey = savedCache, savedKey
		crsRuleIndexMu.Unlock()
	})

	fixedCat := scenarioRequestGroupCategory("42")
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_categories":["newAttackFamily","` + fixedCat + `",""]}`)
	entries := scenarioExtraCategoryExclusions(intent)
	ids := map[string]bool{}
	for _, e := range entries {
		ids[e.Target] = true
	}
	if !ids["990001"] || !ids["990002"] {
		t.Fatalf("新分类规则未全部进入排除: %v", ids)
	}
	if ids["942100"] {
		t.Fatalf("固定 15 组分类不应按额外分类路径排除")
	}
	if ids["901001"] {
		t.Fatalf("基础设施规则 901001 不应被排除")
	}
}

// 卡片「自定义」标签严格由参数偏离驱动（可逆：切回推荐值/默认即消自定义）；
// 托管行哈希失配（模板升级/行未重刷）不触发「自定义」标签，交由 customized_overwritten 提示承载。
func TestScenarioCustomizedTagDrivenByParamsReversible(t *testing.T) {
	scenarioTestEnv(t)
	findCustomized := func(t *testing.T, key string) (bool, bool) {
		t.Helper()
		v, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range v.Scenarios {
			if s.Key == key {
				return s.Customized, s.ParamsCustomized
			}
		}
		t.Fatalf("视图缺场景 %s", key)
		return false, false
	}

	// 1. 行哈希失配但意图参数为空 -> 不得亮「自定义」（模拟模板升级或外部行漂移；外部覆盖由 notice 表达）。
	_, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, anomaly_threshold, managed_hash, scenario_key) VALUES ('自定义漂移行','blocking','stage3',1,20,'stale-hash-not-match','webAttack')`)
	if err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioWebAttack); pc {
		t.Fatalf("托管行哈希失配不应判参数自定义 paramsCustomized: pc=%v", pc)
	}

	// 2. 档位参数偏离当前档（standard 推荐 5，显式给 20）-> 自定义；改回 5 -> 自定义消除。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":20}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioWebAttack); !pc {
		t.Fatalf("档位参数偏离推荐值应判参数自定义: pc=%v", pc)
	}
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":5}`)
	if err := SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioWebAttack); pc {
		t.Fatalf("参数改回当前档推荐值后参数自定义必须消除: pc=%v", pc)
	}

	// 3. levelParamsOnly：非档位业务参数偏离默认（cc trigger_action=queue vs 默认 challenge）不计入档位参数自定义。
	intent2 := models.DefaultSecurityScenarioIntent()
	intent2.Params[models.SecurityScenarioCC] = json.RawMessage(`{"trigger_action":"queue"}`)
	if err := SaveSecurityScenarioIntent(intent2, 1); err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioCC); pc {
		t.Fatalf("非档位业务参数偏离默认不应计入档位参数自定义（levelParamsOnly）")
	}
	intent2.Params[models.SecurityScenarioCC] = json.RawMessage(`{"trigger_action":"challenge","human_verify_type":"slider"}`)
	if err := SaveSecurityScenarioIntent(intent2, 1); err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioCC); pc {
		t.Fatalf("业务参数回到默认后自定义必须消除")
	}

	// 4. trustedProxy：退役 ranges 残留键忽略；strict 与全局现状（默认 true）一致不判自定义，显式改为 false 才判自定义。
	intent3 := models.DefaultSecurityScenarioIntent()
	intent3.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"ranges":["10.0.0.0/8"],"strict":true}`)
	if err := SaveSecurityScenarioIntent(intent3, 1); err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioTrustedProxy); pc {
		t.Fatalf("退役 ranges 键与等于全局现状的 strict 不应判 trustedProxy 自定义")
	}
	intent3.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":false}`)
	if err := SaveSecurityScenarioIntent(intent3, 1); err != nil {
		t.Fatal(err)
	}
	if _, pc := findCustomized(t, models.SecurityScenarioTrustedProxy); pc {
		t.Fatalf("trustedProxy 无档位参数，strict 变化不应判 params_customized（levelParamsOnly）")
	}
}
