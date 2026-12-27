package services

// 场景防护视图层测试（GET /security/scenarios 的数据组装）：字段名与契约
// 逐项对表（DS-SN 契约与 local://scenario-api-contract.md 同源）、「已启用」
// 推导（autoban 看全局配置、falsePositive 看排除种子规则、CC 家族按贡献、
// 站点规则按内嵌规则）、规模的手动/自动来源、TCP 站点 unsupported 清单。

import (
	"encoding/json"
	"reflect"
	"sort"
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
	"catalog[]":         {"key", "tab", "default_on", "has_card", "produces", "settings", "shares_policy_with", "supports_tcp", "has_strength", "has_mode", "has_trigger_action"},
	"intent":            {"strength", "strength_overrides", "mode", "mode_overrides", "level_overrides", "scope", "enabled", "customize_allowed", "params", "sites"},
	"intent.scope":      {"all", "excluded"},
	"strength":          {"level", "waf_anomaly_threshold", "request_groups", "autoban_enabled", "autoban_profile", "cc_multiplier", "login_failures", "waiting_room_multiplier", "autoban_threshold", "autoban_duration", "autoban_escalation", "autoban_counting"},
	"strength_levels[]": {"level", "waf_anomaly_threshold", "request_groups", "autoban_enabled", "autoban_profile", "cc_multiplier", "login_failures", "waiting_room_multiplier", "autoban_threshold", "autoban_duration", "autoban_escalation", "autoban_counting"},
	"scales[]":          {"key", "window", "min_requests", "rps_limit", "ratio_4xx", "count_4xx", "ua_threshold", "session_anomaly", "max_active", "queue_capacity", "queue_ttl_minutes"},
	"scenarios[]":       {"key", "enabled", "customized", "params_customized", "policy_ids", "site_count", "site_total", "site_in_scope"},
	"sites[]":           {"site_id", "caddy_id", "name", "protocol", "domain", "scale", "scale_source", "requests_per_second", "protected_count", "bound", "unsupported"},
	"conflicts[]":       {"code", "scenario", "site_id", "policy_id", "detail"},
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
		"catalog", "intent", "strength", "strength_levels", "scales", "scenarios", "sites", "conflicts",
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

// TestSecurityScenarioView_unsupportedSites TCP 站点列出全部不支持场景键
// （目录 SupportsTCP=false 的全集）、HTTP 站点为空集。
func TestSecurityScenarioView_unsupportedSites(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-unsup-http", "http", "unsup.example.test")
	seedScenarioSite(t, 2, "lb-unsup-tcp", "tcp", "unsup-tcp.example.test")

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
