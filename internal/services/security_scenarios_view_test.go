package services

// 场景防护视图层测试（GET /security/scenarios 的数据组装）：字段名与契约
// 逐项对表（DS-SN 契约与 local://scenario-api-contract.md 同源）、「已启用」
// 推导（autoban 看全局配置、falsePositive 看排除种子规则、CC 家族按贡献、
// 站点规则按内嵌规则）、规模的手动/自动来源、TCP 站点 unsupported 清单。

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// jsonKeysOf 把任意 JSON 对象的键集取出（契约对表用键集而非逐字段反射——
// JSON wire 形态才是接口契约面）。
func jsonKeysOf(t *testing.T, raw []byte) map[string]struct{} {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("decode json object: %v (raw=%s)", err, raw)
	}
	keys := make(map[string]struct{}, len(obj))
	for k := range obj {
		keys[k] = struct{}{}
	}
	return keys
}

func assertKeySet(t *testing.T, where string, got map[string]struct{}, want []string) {
	t.Helper()
	wantSet := make(map[string]struct{}, len(want))
	for _, k := range want {
		wantSet[k] = struct{}{}
		if _, ok := got[k]; !ok {
			t.Fatalf("%s 缺键 %q", where, k)
		}
	}
	if len(got) != len(wantSet) {
		t.Fatalf("%s 键数=%d, want %d（多键/漂移）: got=%v", where, len(got), len(wantSet), got)
	}
}

// 契约键清单（一经发布不得改；与结构体 json 标签逐一对应）。
var scenarioViewContractKeys = map[string][]string{
	"catalog[]":                     {"key", "tab", "default_on", "has_card", "produces", "settings", "shares_policy_with", "supports_tcp", "has_strength", "has_mode", "has_trigger_action", "default_params", "false_positive_categories", "sensitive_file_categories", "level_param_keys"},
	"intent":                        {"strength", "strength_overrides", "mode", "mode_overrides", "level_overrides", "scope", "enabled", "customize_allowed", "params", "sites"},
	"intent.scope":                  {"all", "excluded"},
	"strength":                      {"level", "waf_anomaly_threshold", "request_groups", "autoban_enabled", "autoban_profile", "cc_multiplier", "login_failures", "waiting_room_multiplier", "autoban_threshold", "autoban_duration", "autoban_escalation", "autoban_counting", "error_rate_codes", "error_rate_count"},
	"strength_levels[]":             {"level", "waf_anomaly_threshold", "request_groups", "autoban_enabled", "autoban_profile", "cc_multiplier", "login_failures", "waiting_room_multiplier", "autoban_threshold", "autoban_duration", "autoban_escalation", "autoban_counting", "error_rate_codes", "error_rate_count"},
	"scales[]":                      {"key", "window", "min_requests", "rps_limit", "ratio_4xx", "count_4xx", "ua_threshold", "session_anomaly", "max_active", "queue_capacity", "queue_ttl_minutes"},
	"scenarios[]":                   {"key", "enabled", "customized", "params_customized", "policy_ids", "site_count", "site_total", "site_in_scope", "scale_effective", "headers_effective", "block_page", "panel_guard", "threat_lists", "available", "unavailable_reason", "trust_entry_count", "current_params", "blacklist_list_id"},
	"scenarios[].block_page":        {"id", "name", "content_type", "response_mode", "name_key"},
	"scenarios[].panel_guard":       {"mfa_write_guard", "mfa_lockout_enabled", "admin_tls_enabled"},
	"scenarios[].scale_effective[]": {"window", "min_requests", "rps_limit", "ratio_4xx", "count_4xx", "ua_threshold", "session_anomaly", "max_active", "queue_capacity", "queue_ttl_minutes"},
	"scenarios[].headers_effective": {"hsts_enabled", "hsts_max_age", "csp_mode", "csp_template", "frame_ancestors", "hide_server_tokens"},
	"sites[]":                       {"site_id", "caddy_id", "name", "protocol", "domain", "scale", "scale_source", "requests_per_second", "protected_count", "bound", "unsupported"},
	"conflicts[]":                   {"code", "scenario", "site_id", "policy_id", "detail"},
}

// TestSecurityScenarioView_jsonShapeMatchesContract 形状序列化：视图整树
// marshal 后逐层对表（键名、档位序、目录全量、空集合为 [] 不为 null）。
func TestSecurityScenarioView_jsonShapeMatchesContract(t *testing.T) {
	setupIsolatedDB(t)
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatalf("marshal view: %v", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	assertKeySet(t, "view", jsonKeysOf(t, raw), []string{
		"catalog", "intent", "strength", "strength_levels", "scales", "scenarios", "sites", "conflicts", "level_defaults_by_level", "hsts_max_age_options",
	})

	// catalog：16 条、目录序、契约键集、代表条目的事实值。
	var catalog []map[string]json.RawMessage
	if err := json.Unmarshal(root["catalog"], &catalog); err != nil {
		t.Fatalf("decode catalog: %v", err)
	}
	if len(catalog) != len(securityScenarioCatalog) {
		t.Fatalf("catalog=%d, want %d", len(catalog), len(securityScenarioCatalog))
	}
	for i, item := range catalog {
		assertKeySet(t, "catalog[]", jsonKeysOf(t, scenarioViewJSON(t, item)), scenarioViewContractKeys["catalog[]"])
		var entry struct {
			Key              string   `json:"key"`
			Tab              string   `json:"tab"`
			DefaultOn        bool     `json:"default_on"`
			HasCard          bool     `json:"has_card"`
			Produces         []string `json:"produces"`
			Settings         []string `json:"settings"`
			SharesPolicyWith string   `json:"shares_policy_with"`
			SupportsTCP      bool     `json:"supports_tcp"`
		}
		if err := json.Unmarshal(scenarioViewJSON(t, item), &entry); err != nil {
			t.Fatalf("decode catalog[%d]: %v", i, err)
		}
		source := securityScenarioCatalog[i]
		if entry.Key != source.Key {
			t.Fatalf("catalog[%d].key=%q, want %q（目录序）", i, entry.Key, source.Key)
		}
		if entry.Tab != source.Tab || entry.DefaultOn != source.DefaultOn || entry.HasCard != source.HasCard ||
			entry.SharesPolicyWith != source.SharesPolicyWith || entry.SupportsTCP != source.SupportsTCP {
			t.Fatalf("catalog[%d] 事实漂移: %+v vs %+v", i, entry, source)
		}
		// JSON 往返把 nil 切片变成空切片：按内容比对（nil 与 [] 等价）。
		if !equalStringSlices(entry.Produces, source.Produces) || !equalStringSlices(entry.Settings, source.Settings) {
			t.Fatalf("catalog[%d] produces/settings 漂移: %+v vs %+v", i, entry, source)
		}
	}

	// intent：零值意图=标准档+拦截+全站范围；集合为 {} 非 null。
	assertKeySet(t, "intent", jsonKeysOf(t, root["intent"]), scenarioViewContractKeys["intent"])
	var intent models.SecurityScenarioIntent
	if err := json.Unmarshal(root["intent"], &intent); err != nil {
		t.Fatalf("decode intent: %v", err)
	}
	if intent.Strength != models.SecurityScenarioStrengthStandard || intent.Mode != models.SecurityScenarioModeBlocking {
		t.Fatalf("intent 档位=%q mode=%q, want standard/blocking", intent.Strength, intent.Mode)
	}
	if intent.Scope == nil || !intent.Scope.All || intent.Scope.Excluded == nil {
		t.Fatalf("intent.scope=%+v, want all=true+空排除集", intent.Scope)
	}
	var scope map[string]json.RawMessage
	if err := json.Unmarshal(root["intent"], &scope); err != nil {
		t.Fatalf("decode intent map: %v", err)
	}
	assertKeySet(t, "intent.scope", jsonKeysOf(t, scope["scope"]), scenarioViewContractKeys["intent.scope"])

	// strength 与 strength_levels：键集、五档序、标准档数值事实。
	assertKeySet(t, "strength", jsonKeysOf(t, root["strength"]), scenarioViewContractKeys["strength"])
	var strength SecurityScenarioStrengthItem
	if err := json.Unmarshal(root["strength"], &strength); err != nil {
		t.Fatalf("decode strength: %v", err)
	}
	if strength.Level != models.SecurityScenarioStrengthStandard || strength.WAFAnomalyThreshold != 5 ||
		strength.CCMultiplier != 1 || strength.LoginFailures != 10 || strength.WaitingRoomMultiplier != 1 ||
		!strength.AutobanEnabled || strength.AutobanProfile != SecurityScenarioAutobanProfileStandard {
		t.Fatalf("标准档事实漂移: %+v", strength)
	}
	var levels []map[string]json.RawMessage
	if err := json.Unmarshal(root["strength_levels"], &levels); err != nil {
		t.Fatalf("decode strength_levels: %v", err)
	}
	wantLevelOrder := []string{
		models.SecurityScenarioStrengthRelaxed, models.SecurityScenarioStrengthLenient,
		models.SecurityScenarioStrengthStandard, models.SecurityScenarioStrengthStrict,
		models.SecurityScenarioStrengthTightest,
	}
	if len(levels) != len(wantLevelOrder) {
		t.Fatalf("strength_levels=%d, want 5", len(levels))
	}
	for i, item := range levels {
		assertKeySet(t, "strength_levels[]", jsonKeysOf(t, scenarioViewJSON(t, item)), scenarioViewContractKeys["strength_levels[]"])
		var level struct {
			Level string `json:"level"`
		}
		_ = json.Unmarshal(scenarioViewJSON(t, item), &level)
		if level.Level != wantLevelOrder[i] {
			t.Fatalf("strength_levels[%d].level=%q, want %q（档位序）", i, level.Level, wantLevelOrder[i])
		}
	}

	// scales：四档序 + 单节点基准事实（ccRecommend.ts SINGLE_NODE 同源）。
	var scales []map[string]json.RawMessage
	if err := json.Unmarshal(root["scales"], &scales); err != nil {
		t.Fatalf("decode scales: %v", err)
	}
	wantScaleOrder := []string{
		models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness,
		models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI,
	}
	if len(scales) != len(wantScaleOrder) {
		t.Fatalf("scales=%d, want 4", len(scales))
	}
	for i, item := range scales {
		assertKeySet(t, "scales[]", jsonKeysOf(t, scenarioViewJSON(t, item)), scenarioViewContractKeys["scales[]"])
		var scale struct {
			Key             string `json:"key"`
			Window          int    `json:"window"`
			MinRequests     int    `json:"min_requests"`
			RPSLimit        int    `json:"rps_limit"`
			Ratio4xx        int    `json:"ratio_4xx"`
			Count4xx        int    `json:"count_4xx"`
			UAThreshold     int    `json:"ua_threshold"`
			SessionAnomaly  bool   `json:"session_anomaly"`
			MaxActive       int    `json:"max_active"`
			QueueCapacity   int    `json:"queue_capacity"`
			QueueTTLMinutes int    `json:"queue_ttl_minutes"`
		}
		if err := json.Unmarshal(scenarioViewJSON(t, item), &scale); err != nil {
			t.Fatalf("decode scale[%d]: %v", i, err)
		}
		if scale.Key != wantScaleOrder[i] {
			t.Fatalf("scales[%d].key=%q, want %q（档位序）", i, scale.Key, wantScaleOrder[i])
		}
		base, err := SecurityScenarioScaleProfileFor(scale.Key, 1)
		if err != nil {
			t.Fatalf("profile %s: %v", scale.Key, err)
		}
		if scale.Window != base.Window || scale.MinRequests != base.MinRequests || scale.RPSLimit != base.RPSLimit ||
			scale.Ratio4xx != base.Ratio4xx || scale.Count4xx != base.Count4xx || scale.UAThreshold != base.UAThreshold ||
			scale.SessionAnomaly != base.SessionAnomaly || scale.MaxActive != base.MaxActive ||
			scale.QueueCapacity != base.QueueCapacity || scale.QueueTTLMinutes != base.QueueTTLMinutes {
			t.Fatalf("scales[%d] 基准漂移: %+v vs %+v", i, scale, base)
		}
	}

	// scenarios：16 条、目录序、policy_ids 为 [] 非 null（空库）。
	var scenarios []map[string]json.RawMessage
	if err := json.Unmarshal(root["scenarios"], &scenarios); err != nil {
		t.Fatalf("decode scenarios: %v", err)
	}
	if len(scenarios) != len(securityScenarioCatalog) {
		t.Fatalf("scenarios=%d, want %d", len(scenarios), len(securityScenarioCatalog))
	}
	for i, item := range scenarios {
		assertKeySet(t, "scenarios[]", jsonKeysOf(t, scenarioViewJSON(t, item)), scenarioViewContractKeys["scenarios[]"])
		var seHolder struct {
			ScaleEffective []json.RawMessage `json:"scale_effective"`
		}
		if err := json.Unmarshal(scenarioViewJSON(t, item), &seHolder); err != nil {
			t.Fatalf("scenarios[%d].scale_effective: %v", i, err)
		}
		for _, eff := range seHolder.ScaleEffective {
			assertKeySet(t, "scenarios[].scale_effective[]", jsonKeysOf(t, eff), scenarioViewContractKeys["scenarios[].scale_effective[]"])
		}
		var heHolder struct {
			HeadersEffective json.RawMessage `json:"headers_effective"`
		}
		if err := json.Unmarshal(scenarioViewJSON(t, item), &heHolder); err != nil {
			t.Fatalf("scenarios[%d].headers_effective: %v", i, err)
		}
		assertKeySet(t, "scenarios[].headers_effective", jsonKeysOf(t, heHolder.HeadersEffective), scenarioViewContractKeys["scenarios[].headers_effective"])
		var bpHolder struct {
			BlockPage json.RawMessage `json:"block_page"`
		}
		if err := json.Unmarshal(scenarioViewJSON(t, item), &bpHolder); err != nil {
			t.Fatalf("scenarios[%d].block_page: %v", i, err)
		}
		assertKeySet(t, "scenarios[].block_page", jsonKeysOf(t, bpHolder.BlockPage), scenarioViewContractKeys["scenarios[].block_page"])
		var pgHolder struct {
			PanelGuard json.RawMessage `json:"panel_guard"`
		}
		if err := json.Unmarshal(scenarioViewJSON(t, item), &pgHolder); err != nil {
			t.Fatalf("scenarios[%d].panel_guard: %v", i, err)
		}
		assertKeySet(t, "scenarios[].panel_guard", jsonKeysOf(t, pgHolder.PanelGuard), scenarioViewContractKeys["scenarios[].panel_guard"])
		if string(item["policy_ids"]) != "[]" {
			t.Fatalf("scenarios[%d].policy_ids=%s, want []（空集非 null）", i, item["policy_ids"])
		}
	}
	// sites：空集合为 [] 非 null。
	if string(root["sites"]) != "[]" {
		t.Fatalf("sites=%s, want []（空集非 null）", root["sites"])
	}
	// conflicts：零冲突恒 []（buildScenarioConflicts 零值非 nil，前端按数组迭代）。
	if string(root["conflicts"]) != "[]" {
		t.Fatalf("conflicts=%s, want []（空集非 null）", root["conflicts"])
	}
}

func scenarioViewJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return raw
}

// equalStringSlices 内容比对（nil 与空切片等价——JSON 往返语义）。
func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func scenarioViewStatus(view *SecurityScenarioView, key string) *SecurityScenarioStatus {
	for i := range view.Scenarios {
		if view.Scenarios[i].Key == key {
			return &view.Scenarios[i]
		}
	}
	return nil
}

// TestSecurityScenarioView_enabledDerivation 「已启用」只从绑定事实推导：
//   - autoban：全局配置 Enabled；
//   - falsePositive：webAttack 行规则排除含两枚种子规则之一；
//   - cc：绑定了启用 CC 行；家族成员按贡献（路径规则 id 前缀/等待室名额）；
//   - hotlink/csrf：绑定的站点规则行内含稳定名内嵌规则。
//
// 新建站点的 lb_rules.id 恒为 NULL（主键迁移前的历史列，表结构注释禁止新消费）：
// 装载现状不得读它，否则任何有站点的实例取视图都是 500。
func TestSecurityScenarioView_siteRowsWithNullLegacyID(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id, name, protocol, domain, listen_port, enabled)
		VALUES ('lb-new-shape', 'new-shape', 'http', 'new.example.test', 8080, 1)`); err != nil {
		t.Fatalf("seed new-shape site: %v", err)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("新建形态的站点必须能装载: %v", err)
	}
	if len(view.Sites) != 1 || view.Sites[0].CaddyID != "lb-new-shape" || view.Sites[0].SiteID == 0 {
		t.Fatalf("站点视图不符: %+v", view.Sites)
	}
}

func TestSecurityScenarioView_enabledDerivation(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-view-a", "http", "view-a.example.test")
	seedScenarioSite(t, 2, "lb-view-tcp", "tcp", "view-tcp.example.test")

	// 空库：全部场景未启用。
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("empty view: %v", err)
	}
	for _, key := range SecurityScenarioCatalogKeys() {
		if status := scenarioViewStatus(view, key); status.Enabled {
			t.Fatalf("空库场景 %s enabled=true, want false", key)
		}
	}

	// autoban：全局配置开启即事实启用（无策略行）。
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_enabled=1 WHERE id=1`); err != nil {
		t.Fatalf("enable autoban: %v", err)
	}
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("autoban view: %v", err)
	}
	if status := scenarioViewStatus(view, models.SecurityScenarioAutoban); !status.Enabled {
		t.Fatal("autoban_enabled=1 但视图 enabled=false")
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_enabled=0 WHERE id=1`); err != nil {
		t.Fatalf("disable autoban: %v", err)
	}

	// falsePositive：webAttack 行（启用）排除集含种子规则 920273。
	seedScenarioLegacyPolicy(t, 101, "WAF 请求防护", models.SecurityScenarioWebAttack, "stage3", true)
	if _, err := db.DB.Exec(`UPDATE security_policies SET crs_excluded_rules='["920273"]' WHERE id=101`); err != nil {
		t.Fatalf("seed exclusions: %v", err)
	}
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("falsePositive view: %v", err)
	}
	if status := scenarioViewStatus(view, models.SecurityScenarioFalsePositive); !status.Enabled {
		t.Fatal("排除集含 920273 但 falsePositive enabled=false")
	}
	if _, err := db.DB.Exec(`UPDATE security_policies SET crs_excluded_rules='[]' WHERE id=101`); err != nil {
		t.Fatalf("clear exclusions: %v", err)
	}
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("falsePositive clear view: %v", err)
	}
	if status := scenarioViewStatus(view, models.SecurityScenarioFalsePositive); status.Enabled {
		t.Fatal("排除集清空后 falsePositive 仍 enabled=true")
	}

	// cc 家族：绑定 CC 行 → cc 启用；行内路径规则 id 前缀 → 对应成员启用；
	// queue_config 名额 >0 → 等待室启用。
	seedScenarioLegacyPolicy(t, 102, "基础 CC 防护", models.SecurityScenarioCC, "stage2", true)
	if _, err := db.DB.Exec(`UPDATE security_policies SET cc_path_rules='[{"id":"loginprotect-x","path_prefixes":["/login"],"window_sec":600,"max_requests":10,"action":"reject"}]' WHERE id=102`); err != nil {
		t.Fatalf("seed path rules: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE security_policies SET queue_config='{"max_active":100,"capacity":1000,"ttl_minutes":10}' WHERE id=102`); err != nil {
		t.Fatalf("seed queue config: %v", err)
	}
	bindScenarioPolicy(t, "lb-view-a", 102)
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("cc family view: %v", err)
	}
	if status := scenarioViewStatus(view, models.SecurityScenarioCC); !status.Enabled || status.SiteCount != 1 {
		t.Fatalf("cc status=%+v, want enabled + site_count=1", status)
	}
	for _, key := range []string{models.SecurityScenarioLoginProtect, models.SecurityScenarioWaitingRoom} {
		if status := scenarioViewStatus(view, key); !status.Enabled {
			t.Fatalf("家族成员 %s 按贡献应启用", key)
		}
		if got := scenarioViewStatus(view, key).PolicyIDs; len(got) != 1 || got[0] != 102 {
			t.Fatalf("家族成员 %s policy_ids=%v, want [102]（共用 cc 行）", key, got)
		}
	}
	for _, key := range []string{models.SecurityScenarioPathRateLimit, models.SecurityScenarioErrorRateLimit} {
		if status := scenarioViewStatus(view, key); status.Enabled {
			t.Fatalf("家族成员 %s 无贡献却 enabled=true", key)
		}
	}

	// hotlink/csrf：绑定的站点规则行内含稳定名内嵌规则。
	seedScenarioLegacyPolicy(t, 103, "站点规则 view-a.example.test", models.SecurityScenarioSiteRule, "stage3", true)
	if _, err := db.DB.Exec(`UPDATE security_policies SET custom_rules='[{"id":1,"name":"scenario.hotlink","enabled":true,"action":"block","score":5,"conditions":[]}]' WHERE id=103`); err != nil {
		t.Fatalf("seed site rule: %v", err)
	}
	bindScenarioPolicy(t, "lb-view-a", 103)
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("siteRule view: %v", err)
	}
	if status := scenarioViewStatus(view, models.SecurityScenarioHotlink); !status.Enabled {
		t.Fatal("站点规则含 scenario.hotlink 但 hotlink enabled=false")
	}
	if status := scenarioViewStatus(view, models.SecurityScenarioCSRF); status.Enabled {
		t.Fatal("站点规则无 scenario.csrf 却 csrf enabled=true")
	}
}

// TestSecurityScenarioView_scaleSources 规模的手动与自动来源：意图 sites 指定
// 档位 → scale_source=manual；未指定 → 按 7 天流量自动估计（零流量=personal）。
func TestSecurityScenarioView_scaleSources(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-scale-a", "http", "scale-a.example.test")
	seedScenarioSite(t, 2, "lb-scale-b", "http", "scale-b.example.test")

	intent := models.DefaultSecurityScenarioIntent()
	raw, err := json.Marshal(map[string]any{"scale": models.SecurityScenarioScaleAPI})
	if err != nil {
		t.Fatalf("marshal site params: %v", err)
	}
	intent.Sites["lb-scale-a"] = raw
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save intent: %v", err)
	}

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	if len(view.Sites) != 2 {
		t.Fatalf("sites=%d, want 2", len(view.Sites))
	}
	byCaddy := map[string]SecurityScenarioSiteView{}
	for _, site := range view.Sites {
		byCaddy[site.CaddyID] = site
	}
	manual, ok := byCaddy["lb-scale-a"]
	if !ok {
		t.Fatal("站点 lb-scale-a 缺席视图")
	}
	if manual.Scale != models.SecurityScenarioScaleAPI || manual.ScaleSource != ScenarioScaleSourceManual {
		t.Fatalf("手动规模站点=%+v, want scale=api source=manual", manual)
	}
	auto := byCaddy["lb-scale-b"]
	if auto.Scale != models.SecurityScenarioScalePersonal || auto.ScaleSource != ScenarioScaleSourceAuto {
		t.Fatalf("自动规模站点=%+v, want scale=personal source=auto（零流量回落）", auto)
	}
	if auto.RequestsPerSecond != 0 {
		t.Fatalf("零流量 rps=%v, want 0", auto.RequestsPerSecond)
	}
}

// TestSecurityScenarioView_unsupportedSites TCP 站点列出全部协议不支持场景键
// （目录 SupportsTCP=false 的全集）、启用 TLS 的 HTTP 站点为空集（协议维度矩阵；
// 无 TLS 站点遇 HSTS 开启时的不支持判定由 TestScenarioViewUnsupportedMatchesHTTPTLSSkipRules 覆盖）。
func TestSecurityScenarioView_unsupportedSites(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-unsup-http", "http", "unsup.example.test")
	seedScenarioSite(t, 2, "lb-unsup-tcp", "tcp", "unsup-tcp.example.test")
	if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id=?`, "lb-unsup-http"); err != nil {
		t.Fatalf("enable tls on http fixture site: %v", err)
	}

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	var wantTCPUnsupported []string
	for _, entry := range securityScenarioCatalog {
		if !entry.SupportsTCP {
			wantTCPUnsupported = append(wantTCPUnsupported, entry.Key)
		}
	}
	sort.Strings(wantTCPUnsupported)
	for _, site := range view.Sites {
		got := append([]string{}, site.Unsupported...)
		sort.Strings(got)
		if site.Protocol == "tcp" {
			if !reflect.DeepEqual(got, wantTCPUnsupported) {
				t.Fatalf("TCP 站点 unsupported=%v, want %v", got, wantTCPUnsupported)
			}
		} else if len(got) != 0 {
			t.Fatalf("HTTP 站点 unsupported=%v, want 空", got)
		}
	}
}

// 站点生效数（裁定 2026-12-28）：每个场景条目带「全部站点数」与「范围内站点数」，
// 前端据此显示「生效 N / 范围内 M」与「已排除 K」。site_count 的语义不变
// （已绑定该场景策略的站点数=生效数）。
func TestSecurityScenarioView_siteTotalsFollowScope(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-tot-a", "http", "tot-a.example.test")
	seedScenarioSite(t, 2, "lb-tot-b", "http", "tot-b.example.test")
	seedScenarioSite(t, 3, "lb-tot-c", "tcp", "tot-c.example.test")
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	status := scenarioViewStatus(view, models.SecurityScenarioWebAttack)
	if status.SiteTotal != 3 || status.SiteInScope != 3 {
		t.Fatalf("未排除时 total/in_scope 应为 3/3，得到 %d/%d", status.SiteTotal, status.SiteInScope)
	}
	// 排除一个站点：总数不变，范围内减一。
	intent.Scope = &models.SecurityScenarioScope{All: true, Excluded: []string{"lb-tot-b"}}
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply excluded: %v", err)
	}
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view excluded: %v", err)
	}
	status = scenarioViewStatus(view, models.SecurityScenarioWebAttack)
	if status.SiteTotal != 3 || status.SiteInScope != 2 {
		t.Fatalf("排除 1 个后 total/in_scope 应为 3/2，得到 %d/%d", status.SiteTotal, status.SiteInScope)
	}
	// 边界：全部排除 → 范围内 0，生效数也为 0（不再有站点绑定）。
	intent.Scope = &models.SecurityScenarioScope{All: true, Excluded: []string{"lb-tot-a", "lb-tot-b", "lb-tot-c"}}
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply all excluded: %v", err)
	}
	view, err = GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view all excluded: %v", err)
	}
	status = scenarioViewStatus(view, models.SecurityScenarioWebAttack)
	if status.SiteInScope != 0 || status.SiteCount != 0 {
		t.Fatalf("全部排除后 in_scope/site_count 应为 0/0，得到 %d/%d", status.SiteInScope, status.SiteCount)
	}
}

// 场景条目带「该场景生效强度档下的四档推荐值」：CC 的推荐值 = 规模基准 × 该
// 场景生效档的倍率（场景档位覆盖优先于全局档），由后端与模板同一缩放函数产出，
// 前端只显示不重算。只对 CC 家族 / 等待室产出，其余场景为空。
func TestSecurityScenarioView_scaleEffectiveFollowsScenarioLevel(t *testing.T) {
	scenarioTestEnv(t)
	pick := func(level string) (cc, wr, other []SecurityScenarioScaleEffective) {
		intent := models.DefaultSecurityScenarioIntent()
		if level != "" {
			intent.LevelOverrides[models.SecurityScenarioCC] = level
		}
		if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
			t.Fatalf("save intent: %v", err)
		}
		view, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for _, sc := range view.Scenarios {
			switch sc.Key {
			case models.SecurityScenarioCC:
				cc = sc.ScaleEffective
			case models.SecurityScenarioWaitingRoom:
				wr = sc.ScaleEffective
			case models.SecurityScenarioWebAttack:
				other = sc.ScaleEffective
			}
		}
		return
	}
	at := func(items []SecurityScenarioScaleEffective, key string) SecurityScenarioScaleEffective {
		for i, p := range scenarioScaleOrder {
			if p == key {
				return items[i]
			}
		}
		t.Fatalf("scale %s missing", key)
		return SecurityScenarioScaleEffective{}
	}
	// 全局档 = 标准（×1）：生效值 = 规模基准。
	cc, wr, other := pick("")
	if len(cc) != 4 || len(wr) != 4 {
		t.Fatalf("cc/waitingRoom 应各有 4 档生效值: cc=%d wr=%d", len(cc), len(wr))
	}
	if len(other) != 0 {
		t.Fatalf("不消费规模档的场景应为空: webAttack=%d", len(other))
	}
	base, _ := SecurityScenarioScaleProfileFor(models.SecurityScenarioScaleBusiness, 1)
	std := at(cc, models.SecurityScenarioScaleBusiness)
	if std.RPSLimit != base.RPSLimit || std.Window != base.Window || std.Ratio4xx != base.Ratio4xx ||
		std.Count4xx != base.Count4xx || std.UAThreshold != base.UAThreshold || std.SessionAnomaly != base.SessionAnomaly {
		t.Fatalf("标准档 CC 生效值应等于基准: got %+v base %+v", std, base)
	}
	if stdWr := at(wr, models.SecurityScenarioScaleBusiness); stdWr.MaxActive != base.MaxActive {
		t.Fatalf("标准档等待室名额应等于基准: got %d want %d", stdWr.MaxActive, base.MaxActive)
	}
	// CC 场景覆盖为宽松（×2）：只有 CC 的速率阈值翻倍；窗口 / 比例 / 次数 / UA 不缩放
	//（与 CC 家族模板同口径）；等待室不受 CC 覆盖影响（它继承全局档）。
	cc2, wr2, _ := pick(models.SecurityScenarioStrengthRelaxed)
	loose := at(cc2, models.SecurityScenarioScaleBusiness)
	if loose.RPSLimit != scenarioScaledThreshold(base.RPSLimit, 2) {
		t.Fatalf("宽松档 CC 速率应为基准×2: got %d want %d", loose.RPSLimit, scenarioScaledThreshold(base.RPSLimit, 2))
	}
	if loose.Window != base.Window || loose.Ratio4xx != base.Ratio4xx || loose.Count4xx != base.Count4xx || loose.UAThreshold != base.UAThreshold {
		t.Fatalf("窗口/比例/次数/UA 不随强度缩放: got %+v", loose)
	}
	if at(wr2, models.SecurityScenarioScaleBusiness).MaxActive != base.MaxActive {
		t.Fatalf("等待室不应受 CC 场景覆盖影响")
	}
}

// 响应安全头的生效参数行由后端产出（前端不持有「档位 → HSTS/CSP」映射）：
// 按该场景生效档位与站点类型给出 HSTS 开关 / 有效期 / CSP 模式 / 嵌入限制 /
// 是否隐藏服务器标识；其余场景为零值。
func TestSecurityScenarioView_headersEffectiveFromBackend(t *testing.T) {
	scenarioTestEnv(t)
	pick := func(level, siteType string) SecurityScenarioHeadersEffectiveJSON {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Params[models.SecurityScenarioResponseHeaders] = json.RawMessage(`{"site_type":"` + siteType + `"}`)
		if level != "" {
			intent.LevelOverrides[models.SecurityScenarioResponseHeaders] = level
		}
		if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
			t.Fatalf("save intent: %v", err)
		}
		view, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for _, sc := range view.Scenarios {
			if sc.Key == models.SecurityScenarioResponseHeaders {
				return sc.HeadersEffective
			}
		}
		t.Fatalf("responseHeaders missing")
		return SecurityScenarioHeadersEffectiveJSON{}
	}
	std := pick(models.SecurityScenarioStrengthStandard, "general")
	if !std.HSTSEnabled || std.HSTSMaxAge != 15552000 || std.CSPMode != models.SecurityHeadersCSPReportOnly ||
		std.CSPTemplate != models.ResponseHeadersCSPTemplateGeneral || std.FrameAncestors != "same-origin" {
		t.Fatalf("标准档 general 生效值: %+v", std)
	}
	api := pick(models.SecurityScenarioStrengthStandard, "api")
	if api.CSPTemplate != models.ResponseHeadersCSPTemplateAPI || api.FrameAncestors != "none" {
		t.Fatalf("标准档 api 生效值: %+v", api)
	}
	strict := pick(models.SecurityScenarioStrengthTightest, "static")
	if strict.HSTSMaxAge != 63072000 || strict.CSPMode != models.SecurityHeadersCSPEnforce || strict.CSPTemplate != models.ResponseHeadersCSPTemplateStatic {
		t.Fatalf("严格档 static 生效值: %+v", strict)
	}
	loose := pick(models.SecurityScenarioStrengthRelaxed, "general")
	if loose.HSTSEnabled || loose.CSPMode != models.SecurityHeadersOff {
		t.Fatalf("宽松档应不开 HSTS / CSP: %+v", loose)
	}
	// 其它场景零值（前端按场景键取，不消费的场景为零值不渲染）。
	intent := models.DefaultSecurityScenarioIntent()
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save: %v", err)
	}
	view, _ := GetSecurityScenarioView()
	for _, sc := range view.Scenarios {
		if sc.Key != models.SecurityScenarioResponseHeaders && sc.HeadersEffective != (SecurityScenarioHeadersEffectiveJSON{}) {
			t.Fatalf("非 responseHeaders 场景应为零值: %s %+v", sc.Key, sc.HeadersEffective)
		}
	}
}

// 卡片「拦截页 · 拦截方式」由后端产出：按场景生效的拦截页（显式 block_page 参数优先，
// 否则该场景托管行的 BlockPageID，再否则内置默认页）给出页名、内容类型短名与响应
// 方式（auto / html / json）；没有拦截行为的场景为零值。
func TestSecurityScenarioView_blockPageEffective(t *testing.T) {
	scenarioTestEnv(t)
	pick := func(key string) SecurityScenarioBlockPageEffective {
		view, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for _, sc := range view.Scenarios {
			if sc.Key == key {
				return sc.BlockPage
			}
		}
		t.Fatalf("scenario %s missing", key)
		return SecurityScenarioBlockPageEffective{}
	}
	// 威胁情报（有拦截行为、未显式选页）：默认页 + 自适应。
	ti := pick(models.SecurityScenarioThreatIntel)
	if ti.ID != models.BlockPageDefaultID || ti.Name == "" || ti.ContentType != "html" || ti.ResponseMode != "auto" {
		t.Fatalf("threatIntel 默认拦截页: %+v", ti)
	}
	// 显式选一个 JSON 页 → 内容类型 json。
	var jsonPage int
	if err := db.DB.QueryRow(`SELECT id FROM security_block_pages WHERE content_type LIKE 'application/json%' LIMIT 1`).Scan(&jsonPage); err != nil || jsonPage == 0 {
		t.Logf("实例无 JSON 拦截页，跳过 json 分支: %v", err)
	} else {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"block_page":` + strconv.Itoa(jsonPage) + `}`)
		if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
			t.Fatalf("save: %v", err)
		}
		if got := pick(models.SecurityScenarioThreatIntel); got.ID != jsonPage || got.ContentType != "json" {
			t.Fatalf("显式 json 页: %+v", got)
		}
	}
	// 无拦截行为的场景（信任地址只放行）零值。
	if got := pick(models.SecurityScenarioTrustSources); got != (SecurityScenarioBlockPageEffective{}) {
		t.Fatalf("trustSources 不应有拦截页: %+v", got)
	}
}

// 目录条目带默认参数（= SecurityScenarioDefaultParams）：前端设置弹框的兜底值只能
// 从这里取，不得自己写数字（前端曾兜底 window_sec=600 而后端默认 60，打开弹框点
// 一次确定就把行为改掉）。无默认登记的场景为空对象（非 null）。
func TestSecurityScenarioView_catalogCarriesDefaultParams(t *testing.T) {
	scenarioTestEnv(t)
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	for _, item := range view.Catalog {
		if item.DefaultParams == nil {
			t.Fatalf("catalog[%s].default_params 不得为 null", item.Key)
		}
		def, ok := SecurityScenarioDefaultParams(item.Key)
		if !ok {
			if string(item.DefaultParams) != "{}" {
				t.Fatalf("catalog[%s] 无默认登记应为 {}: %s", item.Key, item.DefaultParams)
			}
			continue
		}
		var buf1, buf2 bytes.Buffer
		if json.Compact(&buf1, item.DefaultParams) != nil || json.Compact(&buf2, def) != nil {
			t.Fatalf("compact %s", item.Key)
		}
		if buf1.String() != buf2.String() {
			t.Fatalf("catalog[%s].default_params 与 DefaultParams 不同源:\n got %s\nwant %s", item.Key, buf1.String(), buf2.String())
		}
	}
}

// 受信代理的「已启用」事实 = global_config.trusted_proxy_enabled（全局配置型场景，
// 与自动封禁同形），不是站点绑定。实测：应用成功后视图曾报 false。
func TestSecurityScenarioView_trustedProxyEnabledFromGlobalConfig(t *testing.T) {
	scenarioTestEnv(t)
	enabledOf := func() bool {
		view, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for _, sc := range view.Scenarios {
			if sc.Key == models.SecurityScenarioTrustedProxy {
				return sc.Enabled
			}
		}
		t.Fatal("trustedProxy missing")
		return false
	}
	if enabledOf() {
		t.Fatal("未启用时视图应为 false")
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioTrustedProxy] = true
	intent.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"ranges":["10.0.0.0/8"],"strict":false}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !enabledOf() {
		t.Fatal("应用后视图必须报 enabled=true（事实来自 global_config）")
	}
	intent.Enabled[models.SecurityScenarioTrustedProxy] = false
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply off: %v", err)
	}
	if enabledOf() {
		t.Fatal("关闭后视图必须报 false")
	}
}

// 管理后台保护卡并入「安全与访问」三项的只读状态（并入显示，开关仍独立）：视图在
// adminProtect 条目上带 mfa_write_guard / mfa_lockout_enabled / admin_tls_enabled 三个
// 事实，其余场景为零值。
func TestSecurityScenarioView_adminProtectCarriesPanelGuardFacts(t *testing.T) {
	scenarioTestEnv(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET mfa_write_guard=1, mfa_lockout_enabled=1 WHERE id=1`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("view: %v", err)
	}
	var got *SecurityScenarioPanelGuardFacts
	for i := range view.Scenarios {
		if view.Scenarios[i].Key == models.SecurityScenarioAdminProtect {
			got = &view.Scenarios[i].PanelGuard
		} else if view.Scenarios[i].PanelGuard != (SecurityScenarioPanelGuardFacts{}) {
			t.Fatalf("非 adminProtect 场景应为零值: %s %+v", view.Scenarios[i].Key, view.Scenarios[i].PanelGuard)
		}
	}
	if got == nil {
		t.Fatal("adminProtect missing")
	}
	if !got.MFAWriteGuard || !got.MFALockoutEnabled {
		t.Fatalf("应带 mfa_write_guard / mfa_lockout_enabled 事实: %+v", *got)
	}
}

// 响应安全头的生效参数带「隐藏服务器标识」：显式 hide_server_tokens 参数优先，否则取
// global_config.server_tokens_hidden 现状——弹框开关显示的是真实生效值。
func TestSecurityScenarioView_hideServerTokensCarriesCurrentParams(t *testing.T) {
	// 契约（2026-12-28 确认单第 3 项）：隐藏标识归属信息防泄漏，当前生效初值经 scenarios[dataLeak].current_params.hide_server_tokens 下发。
	scenarioTestEnv(t)
	pick := func(params string) bool {
		intent := models.DefaultSecurityScenarioIntent()
		if params != "" {
			intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(params)
		}
		if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
			t.Fatalf("save: %v", err)
		}
		view, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for _, sc := range view.Scenarios {
			if sc.Key == models.SecurityScenarioDataLeak {
				var cp struct {
					HideServerTokens bool `json:"hide_server_tokens"`
				}
				if json.Unmarshal(sc.CurrentParams, &cp) != nil {
					t.Fatal("current_params 解析失败")
				}
				return cp.HideServerTokens
			}
		}
		t.Fatal("dataLeak missing")
		return false
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=1 WHERE id=1`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if !pick("") {
		t.Fatal("无显式参数时应取全局列现状（true）")
	}
	if pick(`{"hide_server_tokens":false}`) {
		t.Fatal("显式 false 必须优先于全局列")
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=0 WHERE id=1`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if pick("") {
		t.Fatal("全局列为假时生效值应为假")
	}
}
