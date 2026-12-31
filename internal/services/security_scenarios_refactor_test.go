package services

// 场景防护重构批契约钉测：信任地址场景（阶段0+内置列表）、后台保护面板守卫、
// 每场景处置模式、拦截页设置项、地域爬虫豁免、CC 路径豁免、参数自定义标记。

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// ---- 目录 ----

func TestTrustSourcesCatalogEntry(t *testing.T) {
	entry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioTrustSources)
	if !ok {
		t.Fatalf("目录缺少 trustSources 条目")
	}
	if entry.Tab != models.SecurityScenarioTabAccess || !entry.DefaultOn || !entry.HasCard || !entry.SupportsTCP {
		t.Fatalf("trustSources 目录事实不符: %+v", entry)
	}
	if len(entry.Produces) != 1 || entry.Produces[0] != SecurityScenarioProduceAccessControl {
		t.Fatalf("trustSources Produces 应为 access_control: %+v", entry.Produces)
	}
	// 信任地址 = 固定名单的条目编辑（裁定 2026-12-28：不在场景里选引用名单）。
	if len(entry.Settings) != 2 || entry.Settings[0] != ScenarioSettingTrustEntries || entry.Settings[1] != ScenarioSettingTrustDetection {
		t.Fatalf("trustSources Settings 应为 [trust_entries trust_detection]: %+v", entry.Settings)
	}
}

func TestAdminProtectCatalogPanelGuard(t *testing.T) {
	entry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioAdminProtect)
	if !ok {
		t.Fatalf("目录缺少 adminProtect 条目")
	}
	if len(entry.Produces) != 1 || entry.Produces[0] != SecurityScenarioProducePanelGuard {
		t.Fatalf("adminProtect Produces 应为 panel_guard: %+v", entry.Produces)
	}
	for _, key := range entry.Settings {
		if key == ScenarioSettingAdminPaths {
			t.Fatalf("adminProtect 不应再有 admin_paths 设置键")
		}
	}
}

func TestBlockPageCatalogSettings(t *testing.T) {
	want := map[string]bool{
		models.SecurityScenarioWebAttack:      true,
		models.SecurityScenarioDataLeak:       true,
		models.SecurityScenarioSensitiveFiles: true,
		models.SecurityScenarioHotlink:        true,
		models.SecurityScenarioCSRF:           true,
		models.SecurityScenarioGeo:            true,
		models.SecurityScenarioThreatIntel:    true,
		models.SecurityScenarioPathRateLimit:  true,
		models.SecurityScenarioLoginProtect:   true,
		models.SecurityScenarioVirtualPatch:   true,
	}
	for key := range want {
		entry, _ := SecurityScenarioCatalogByKey(key)
		found := false
		for _, s := range entry.Settings {
			if s == ScenarioSettingBlockPage {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s 缺少 block_page 设置键", key)
		}
	}
	// cc 共享行拦截页归 cc 自身；等待室动作是排队无独立拦截页下拉；路径规则场景各有
	// 自己的 block_page 设置（经 scenarioPathRule.block_page_html 下发，不改共享行页）。
	for _, key := range []string{models.SecurityScenarioCC, models.SecurityScenarioWaitingRoom} {
		entry, _ := SecurityScenarioCatalogByKey(key)
		if key == models.SecurityScenarioCC {
			continue // cc 自身 Settings 仍保留 block_page（动作页缺省 + 可选覆盖）
		}
		for _, s := range entry.Settings {
			if s == ScenarioSettingBlockPage {
				t.Fatalf("场景 %s 不应携带 block_page", key)
			}
		}
	}
}

func TestGeoAndCCSettingsExpanded(t *testing.T) {
	geo, _ := SecurityScenarioCatalogByKey(models.SecurityScenarioGeo)
	has := func(entry SecurityScenarioCatalogEntry, key string) bool {
		for _, s := range entry.Settings {
			if s == key {
				return true
			}
		}
		return false
	}
	for _, key := range []string{ScenarioSettingGeoMode, ScenarioSettingCrawlerExempt, ScenarioSettingCrawlerEngines, ScenarioSettingRegions, ScenarioSettingBlockPage} {
		if !has(geo, key) {
			t.Fatalf("geo 缺少设置键 %s", key)
		}
	}
	cc, _ := SecurityScenarioCatalogByKey(models.SecurityScenarioCC)
	for _, key := range []string{ScenarioSettingExemptPaths, ScenarioSettingTriggerAction, ScenarioSettingHumanVerifyType} {
		if !has(cc, key) {
			t.Fatalf("cc 缺少设置键 %s", key)
		}
	}
}

func TestTrustSourcesDefaultParams(t *testing.T) {
	raw, ok := SecurityScenarioDefaultParams(models.SecurityScenarioTrustSources)
	if !ok {
		t.Fatalf("trustSources 应有默认参数")
	}
	var params struct {
		TrustListRefs []int64 `json:"trust_list_refs"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		t.Fatalf("默认参数形状不符: %v", err)
	}
	if len(params.TrustListRefs) != 0 {
		t.Fatalf("默认引用应为空数组")
	}
}

// ---- 每场景处置模式 ----

func TestScenarioEffectiveModeFor(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Mode = models.SecurityScenarioModeBlocking
	intent.ModeOverrides = map[string]string{models.SecurityScenarioCC: scenarioModeDetection}
	if got := scenarioEffectiveModeFor(intent, models.SecurityScenarioCC); got != scenarioModeDetection {
		t.Fatalf("cc 应取覆盖档 detection，得到 %s", got)
	}
	if got := scenarioEffectiveModeFor(intent, models.SecurityScenarioWebAttack); got != models.SecurityScenarioModeBlocking {
		t.Fatalf("未覆盖场景应继承全局 blocking，得到 %s", got)
	}
}

func TestTemplatesUsePerScenarioMode(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Mode = scenarioModeDetection
	intent.ModeOverrides = map[string]string{
		models.SecurityScenarioCC:        models.SecurityScenarioModeBlocking,
		models.SecurityScenarioWebAttack: scenarioModeDetection,
	}
	ccRows, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, intent, mustScenarioStrength(t, intent))
	if err != nil {
		t.Fatalf("cc 模板: %v", err)
	}
	for i, row := range ccRows {
		if !row.CCDetectEnabled {
			t.Fatalf("全局观察 + cc 覆盖拦截：第 %d 行 CC 检测应启用", i)
		}
		if row.BlockPageID == 0 {
			t.Fatalf("cc 覆盖拦截：第 %d 行应保留拦截页", i)
		}
	}
	webRows, err := scenarioWebAttackTemplate(intent, mustScenarioStrength(t, intent))
	if err != nil {
		t.Fatalf("webAttack 模板: %v", err)
	}
	if webRows[0].Mode != scenarioModeDetection {
		t.Fatalf("webAttack 覆盖观察应写 detection，得到 %s", webRows[0].Mode)
	}
}

func mustScenarioStrength(t *testing.T, intent models.SecurityScenarioIntent) SecurityScenarioStrength {
	t.Helper()
	strength, err := SecurityScenarioResolveStrength(intent)
	if err != nil {
		t.Fatalf("解析强度: %v", err)
	}
	return strength
}

// ---- 拦截页设置项 ----

func TestBlockPageTemplatePropagation(t *testing.T) {
	params := func(blockPage int) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"block_page": blockPage})
		return raw
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params = map[string]json.RawMessage{
		models.SecurityScenarioWebAttack: params(9001),
		models.SecurityScenarioCC:        params(9002),
	}
	webRows, err := scenarioWebAttackTemplate(intent, mustScenarioStrength(t, intent))
	if err != nil {
		t.Fatalf("webAttack 模板: %v", err)
	}
	if webRows[0].BlockPageID != 9001 {
		t.Fatalf("webAttack block_page 应贯通，得到 %d", webRows[0].BlockPageID)
	}
	ccRows, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, intent, mustScenarioStrength(t, intent))
	if err != nil {
		t.Fatalf("cc 模板: %v", err)
	}
	for i, row := range ccRows {
		if row.BlockPageID != 9002 {
			t.Fatalf("cc block_page 应写四条行，第 %d 行得到 %d", i, row.BlockPageID)
		}
	}
	// 缺键 = 场景默认（WAF=1、CC=9005）。
	plain := models.DefaultSecurityScenarioIntent()
	webRows2, err := scenarioWebAttackTemplate(plain, mustScenarioStrength(t, plain))
	if err != nil {
		t.Fatalf("webAttack 缺省模板: %v", err)
	}
	if webRows2[0].BlockPageID != models.BlockPageDefaultID {
		t.Fatalf("webAttack 缺省拦截页应为默认页，得到 %d", webRows2[0].BlockPageID)
	}
	ccRows2, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, plain, mustScenarioStrength(t, plain))
	if err != nil {
		t.Fatalf("cc 缺省模板: %v", err)
	}
	if ccRows2[0].BlockPageID != models.BlockPageHumanSliderID {
		t.Fatalf("cc 缺省拦截页应为滑块页，得到 %d", ccRows2[0].BlockPageID)
	}
}

// ---- 地域爬虫豁免 ----

func TestGeoCrawlerSettings(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"regions":         []string{"海外"},
		"mode":            "deny",
		"crawler_exempt":  true,
		"crawler_engines": []string{"googlebot", "bingbot"},
	})
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params = map[string]json.RawMessage{models.SecurityScenarioGeo: raw}
	rows, err := scenarioGeoTemplate(intent)
	if err != nil {
		t.Fatalf("geo 模板: %v", err)
	}
	if !rows[0].GeoIPCrawlerExempt {
		t.Fatalf("爬虫豁免应贯通")
	}
	var engines []string
	if err := json.Unmarshal(rows[0].GeoIPCrawlerEngines, &engines); err != nil {
		t.Fatalf("引擎清单 JSON: %v", err)
	}
	if len(engines) != 2 || engines[0] != "googlebot" {
		t.Fatalf("引擎清单应原样贯通: %v", engines)
	}
	badRaw, _ := json.Marshal(map[string]any{"crawler_exempt": true, "crawler_engines": []string{"no-such-engine"}})
	badIntent := models.DefaultSecurityScenarioIntent()
	badIntent.Params = map[string]json.RawMessage{models.SecurityScenarioGeo: badRaw}
	if _, err := scenarioGeoTemplate(badIntent); err == nil {
		t.Fatalf("未知引擎应报错")
	}
}

// ---- CC 路径豁免 ----

func TestCCExemptPaths(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"trigger_action": "challenge",
		"exempt_paths":   []string{"/api/whitelist", "/health"},
	})
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params = map[string]json.RawMessage{models.SecurityScenarioCC: raw}
	rows, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, intent, mustScenarioStrength(t, intent))
	if err != nil {
		t.Fatalf("cc 模板: %v", err)
	}
	for i, row := range rows {
		var paths []string
		if err := json.Unmarshal(row.HumanExemptPaths, &paths); err != nil {
			t.Fatalf("第 %d 行豁免路径 JSON: %v", i, err)
		}
		if len(paths) != 2 || paths[0] != "/api/whitelist" {
			t.Fatalf("第 %d 行豁免路径不符: %v", i, paths)
		}
	}
	badRaw, _ := json.Marshal(map[string]any{"exempt_paths": []string{"api"}})
	badIntent := models.DefaultSecurityScenarioIntent()
	badIntent.Params = map[string]json.RawMessage{models.SecurityScenarioCC: badRaw}
	if _, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, badIntent, mustScenarioStrength(t, badIntent)); err == nil {
		t.Fatalf("非 / 前缀豁免路径应报错")
	}
}

// ---- 信任地址场景 ----

func TestListLinkageTemplatesDropTrust(t *testing.T) {
	rows := scenarioListLinkageTemplates(false, false)
	if len(rows) != 1 || rows[0].Name != db.SecurityScenarioPolicyNameManualBlacklist {
		t.Fatalf("名单联动合并后应只产 1 条合并黑名单行，得到 %d 行", len(rows))
	}
	for _, row := range rows {
		if row.Name == db.SecurityScenarioPolicyNameTrustList {
			t.Fatalf("信任名单行不应再由名单联动产出")
		}
	}
}

func TestTrustSourcesTemplate(t *testing.T) {
	extraRefs, _ := json.Marshal(map[string]any{"trust_list_refs": []int64{99, 100}})
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params = map[string]json.RawMessage{models.SecurityScenarioTrustSources: extraRefs}
	rows, err := scenarioTrustSourcesTemplate(intent)
	if err != nil {
		t.Fatalf("trustSources 模板: %v", err)
	}
	if len(rows) != 1 || rows[0].PolicyType != models.PolicyTypeStage0 || !rows[0].IPWhitelistEnabled {
		t.Fatalf("trustSources 应产一条 stage0 信任行: %+v", rows)
	}
	var refs []int64
	if err := json.Unmarshal([]byte(rows[0].IPWhitelistRefs), &refs); err != nil {
		t.Fatalf("refs 应为数字 id 数组（字符串 refs 是已修缺陷）: %v", err)
	}
	if len(refs) != 2 || refs[0] != 99 {
		t.Fatalf("模板先写用户引用（内置名单 id 执行期前置）: %v", refs)
	}
}

// ---- 参数自定义标记 ----

func TestScenarioParamsCustomized(t *testing.T) {
	plain := models.DefaultSecurityScenarioIntent()
	if scenarioParamsCustomized(plain, models.SecurityScenarioCC) {
		t.Fatalf("缺参数不算自定义")
	}
	defaultParams, _ := SecurityScenarioDefaultParams(models.SecurityScenarioCC)
	withDefault := models.DefaultSecurityScenarioIntent()
	withDefault.Params = map[string]json.RawMessage{models.SecurityScenarioCC: defaultParams}
	if scenarioParamsCustomized(withDefault, models.SecurityScenarioCC) {
		t.Fatalf("与默认一致的参数不算自定义")
	}
	// 契约（2026-12-28 用户确认 badgeModel A）：自定义标签反映档位参数偏离当前档推荐值；非档位业务键不触发该标签。
	raw2, _ := json.Marshal(map[string]any{"cc_multiplier": 3})
	changed := models.DefaultSecurityScenarioIntent()
	changed.Params = map[string]json.RawMessage{models.SecurityScenarioCC: raw2}
	if !scenarioParamsCustomized(changed, models.SecurityScenarioCC) {
		t.Fatalf("档位参数偏离当前档推荐值应标记自定义")
	}
}

// ---- 数据库链路 ----

func TestApplyTrustSourcesEndToEnd(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7); err != nil {
		t.Fatalf("应用: %v", err)
	}
	// 内置信任名单行自动创建；信任策略行 refs = [内置 id]；行归属 trustSources。
	var listID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.DefaultTrustListSeedName).Scan(&listID); err != nil {
		t.Fatalf("内置信任名单应自动创建: %v", err)
	}
	var refs string
	var scenarioKey string
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_whitelist_refs,''), COALESCE(scenario_key,'') FROM security_policies WHERE name=? AND policy_type=?`,
		db.SecurityScenarioPolicyNameTrustList, models.PolicyTypeStage0).Scan(&refs, &scenarioKey); err != nil {
		t.Fatalf("信任策略行应存在: %v", err)
	}
	if scenarioKey != models.SecurityScenarioTrustSources {
		t.Fatalf("信任行应归属 trustSources，得到 %q", scenarioKey)
	}
	var parsed []int64
	if err := json.Unmarshal([]byte(refs), &parsed); err != nil {
		t.Fatalf("refs 必须是数字 id 数组: %v (%s)", err, refs)
	}
	if len(parsed) != 1 || parsed[0] != listID {
		t.Fatalf("refs 应为内置名单 id [%d]，得到 %s", listID, refs)
	}
	// 名单行归属场景（标注场景类型 + 禁止删除的前提）：新建路径必须直接写
	// scenario_key，不得依赖启动迁移回填——否则新实例第一次应用建出的名单不受
	// 禁删门保护。
	var listScenarioKey string
	if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_ip_lists WHERE id=?`, listID).Scan(&listScenarioKey); err != nil {
		t.Fatalf("读取内置信任名单归属: %v", err)
	}
	if listScenarioKey != models.SecurityScenarioTrustSources {
		t.Fatalf("内置信任名单应归属 trustSources，得到 %q", listScenarioKey)
	}
}

func TestApplyRetiresLegacyAdminProtectRow(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "site-a", "http", "a.example.com")
	seedScenarioLegacyPolicy(t, 10, db.SecurityScenarioPolicyNameAdminProtect, models.SecurityScenarioAdminProtect, models.PolicyTypeStage3, true)
	if _, err := db.DB.Exec(`INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('site-a', 10, 0)`); err != nil {
		t.Fatalf("seed binding: %v", err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("应用: %v", err)
	}
	var remaining int
	var bound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE id=10`).Scan(&remaining); err != nil {
		t.Fatalf("查旧策略行残留: %v", err)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=10`).Scan(&bound); err != nil {
		t.Fatalf("查残留绑定: %v", err)
	}
	// 后台保护归平台自身安全功能（面板中间件），不经 Caddy 策略引擎：旧策略行与绑定均清理为零。
	if remaining != 0 || bound != 0 {
		t.Fatalf("后台保护旧策略行与绑定必须清理为零（remaining=%d bound=%d）", remaining, bound)
	}
}
