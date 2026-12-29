package services

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 开关即事实（重设计一期）：视图下发的意图必须就是应用时采用的意图。
//
// 两条缺陷的共用根因：存储的意图只含「用户改过的项」，视图原样下发，而
// 应用时按「缺键=目录默认」补齐——两个口径。没被用户动过的场景，页面上
// 显示关、实际是目录默认。

// TestSecurityScenarioView_intentSwitchesMatchApply 已有意图（用过场景页）：
// 视图下发的开关覆盖全部场景且 = 应用采用的集合——缺的键补成目录默认，
// 用户显式设置的键保持原值。
func TestSecurityScenarioView_intentSwitchesMatchApply(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-switch-a", "http", "switch-a.example.test")
	// 用过页面：用户显式关掉了目录默认开的 Web 攻击防护，其余没动过。
	stored := models.DefaultSecurityScenarioIntent()
	stored.Enabled = map[string]bool{models.SecurityScenarioWebAttack: false}
	if err := SaveSecurityScenarioIntent(stored, 1); err != nil {
		t.Fatalf("seed intent: %v", err)
	}

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	if view.Intent.Enabled[models.SecurityScenarioWebAttack] {
		t.Fatalf("用户显式关闭的 Web 攻击防护被改写为开")
	}
	want := scenarioEffectiveEnabled(stored)
	for key, on := range want {
		got, ok := view.Intent.Enabled[key]
		if !ok {
			t.Fatalf("视图意图缺场景 %s 的开关：页面上无从显示，应用却按 %v 采用", key, on)
		}
		if got != on {
			t.Fatalf("场景 %s：页面开关=%v，应用采用=%v", key, got, on)
		}
	}
}

// TestSecurityScenarioView_zeroIntentStaysRecommendedIntent 全新实例（没有意图
// 也没有绑定）：页面显示推荐组合——每个开关 = 目录默认，与应用采用的集合
// 逐项相同。
func TestSecurityScenarioView_zeroIntentStaysRecommendedIntent(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-zero-a", "http", "zero-a.example.test")

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	want := scenarioEffectiveEnabled(models.DefaultSecurityScenarioIntent())
	for key, on := range want {
		if got := view.Intent.Enabled[key]; got != on {
			t.Fatalf("全新实例 场景 %s：页面开关=%v，推荐组合=%v", key, got, on)
		}
	}
}

// TestSecurityScenarioView_intentInitializedFromLegacyBindings 存量部署（已有
// 策略绑定、从未用过场景页）：开关按现有绑定事实初始化——已绑的开、没绑的
// 关；不能按目录默认显示（否则首次应用会把现状改写成推荐组合）。
func TestSecurityScenarioView_intentInitializedFromLegacyBindings(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-legacy-a", "http", "legacy-a.example.test")
	// 已绑：地域拦截（目录默认关）；未绑：Web 攻击防护（目录默认开）。
	seedScenarioLegacyPolicy(t, 7, "地域拦截", models.SecurityScenarioGeo, "access_control", true)
	bindScenarioPolicy(t, "lb-legacy-a", 7)

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	if !view.Intent.Enabled[models.SecurityScenarioGeo] {
		t.Fatalf("地域拦截已绑定现有站点，开关必须显示为开")
	}
	if view.Intent.Enabled[models.SecurityScenarioWebAttack] {
		t.Fatalf("Web 攻击防护没有任何现有绑定，开关必须显示为关")
	}
}

// TestSecurityScenarioView_intentInitializedAutobanFromConfig 自动封禁没有策略
// 行：开关按全局配置的启用位初始化，卡片上的标签与开关一致。
func TestSecurityScenarioView_intentInitializedAutobanFromConfig(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-autoban-a", "http", "autoban-a.example.test")
	stored, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("load autoban: %v", err)
	}
	stored.Enabled = true
	if err := SetAutobanConfig(stored); err != nil {
		t.Fatalf("seed autoban: %v", err)
	}

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	status := scenarioViewStatus(view, models.SecurityScenarioAutoban)
	if status == nil || !status.Enabled {
		t.Fatalf("自动封禁已启用，状态应为已启用")
	}
	if !view.Intent.Enabled[models.SecurityScenarioAutoban] {
		t.Fatalf("自动封禁卡片：标签=已启用，开关=%v", view.Intent.Enabled[models.SecurityScenarioAutoban])
	}
}

// TestSecurityScenarioApply_firstApplyKeepsLegacyIntent 开关即事实的落点：存量
// 部署在未改动任何开关的情况下应用，已绑的地域拦截不得被解绑。
func TestSecurityScenarioApply_firstApplyKeepsLegacyIntent(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb-keep-a", "http", "keep-a.example.test")
	seedScenarioLegacyPolicy(t, 7, "地域拦截", models.SecurityScenarioGeo, "access_control", true)
	bindScenarioPolicy(t, "lb-keep-a", 7)

	// 用户进页面看到现状后直接点应用：前端提交的就是视图下发的那份意图。
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	if _, err := ApplySecurityScenarios(view.Intent, false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var bound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb-keep-a' AND policy_id=7`).Scan(&bound); err != nil {
		t.Fatalf("count bindings: %v", err)
	}
	if bound != 1 {
		t.Fatalf("未改动开关的首次应用解绑了现有的地域拦截（剩余绑定=%d）", bound)
	}
}

// TestSecurityScenarioApplyTCPGeo TCP 站点支持地域访问限制（重设计一期，用户
// 原话「我想给tcp规则开启地域访问规则……怎么办」）。引擎侧 L4 安全路由逐策略
// 消费 GeoIP（l4_security_render.go ⑤ 段）、绑定能力门也放行——此前只是场景
// 目录把地域标成了不支持 TCP。应用后：绑定真的建立，且不再给「不支持」提示。
func TestSecurityScenarioApplyTCPGeo(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_tcp-geo", "tcp", "")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = map[string]bool{models.SecurityScenarioGeo: true}
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	bound := scenarioBoundPolicyIDs(t, "lb_tcp-geo")
	geoRows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioGeo)
	if len(geoRows) == 0 {
		t.Fatalf("地域场景启用后应有托管策略行")
	}
	if !bound[int64(geoRows[0])] {
		t.Fatalf("TCP 站点必须绑定地域托管策略（bound=%v geo=%d）", bound, geoRows[0])
	}
	for _, n := range res.Notices {
		if n.Code == ScenarioNoticeUnsupportedSite && n.Scenario == models.SecurityScenarioGeo {
			t.Fatalf("地域对 TCP 站点不再是不支持项，不应给 unsupported_site 提示")
		}
	}
}

// TestSecurityScenarioApplyTCPGeo_rendersL4GeoipRoute 衔接实证（配置生成的验证
// 终点是引擎接受）：场景应用落库的策略行经 TCP 站点渲染后，L4 路由里确实有
// 地域匹配器——「应用写了绑定」与「引擎真的执行地域判定」两端接得上。
func TestSecurityScenarioApplyTCPGeo_rendersL4GeoipRoute(t *testing.T) {
	stubSecurityLibsAvailable(t)
	oldDir := IPListDataDir
	IPListDataDir = t.TempDir()
	t.Cleanup(func() { IPListDataDir = oldDir })
	ResetIPListProjectionStateForTest()
	t.Cleanup(ResetIPListProjectionStateForTest)
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_tcp-render", "tcp", "")

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = map[string]bool{models.SecurityScenarioGeo: true}
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply: %v", err)
	}

	// 用生产同款入口取该站点绑定的策略，走真实 TCP 渲染。
	server, err := buildTCPServer(l4SecTestRule("lb_tcp-render"), &tcpSecurityRenderInput{policies: GetSecurityPoliciesForRule("lb_tcp-render")})
	if err != nil {
		t.Fatalf("buildTCPServer: %v", err)
	}
	routes, ok := server["routes"].([]interface{})
	if !ok || len(routes) < 2 {
		t.Fatalf("routes=%d, want ≥2（地域 + 兜底）", len(routes))
	}
	for _, r := range routes[:len(routes)-1] {
		for _, set := range l4SecRouteMatchers(t, r) {
			if geo, ok := set["lb_geoip"].(map[string]interface{}); ok {
				mode, _ := geo["mode"].(string)
				countries, _ := geo["countries"].([]string)
				// 引擎契约（caddyl4sec geoip.go Provision）：mode 省略或 "deny" = 拒绝模式，
				// 渲染侧在拒绝模式下省略该字段以保持字节稳定。
				if (mode == "" || mode == "deny") && len(countries) > 0 {
					return // 地域匹配器已进入 TCP 站点的 L4 路由
				}
				t.Fatalf("lb_geoip 形态不符: mode=%q countries=%v", mode, countries)
			}
		}
	}
	t.Fatalf("TCP 站点渲染结果里没有 lb_geoip 匹配器: %#v", routes)
}

// TestSecurityScenarioView_tcpSupportedSet TCP 站点的「不支持项」= 目录里
// SupportsTCP=false 的场景；地域必须在支持面里。
func TestSecurityScenarioView_tcpSupportedSet(t *testing.T) {
	setupIsolatedDB(t)
	seedScenarioSite(t, 1, "lb_tcp-view", "tcp", "")
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("build view: %v", err)
	}
	if len(view.Sites) != 1 {
		t.Fatalf("sites=%d, want 1", len(view.Sites))
	}
	for _, s := range view.Sites[0].Unsupported {
		if s == models.SecurityScenarioGeo {
			t.Fatalf("TCP 站点的「不支持项」仍含地域访问限制: %v", view.Sites[0].Unsupported)
		}
	}
}

// TestSecurityScenarioApplySiteOverrides 站点级配置：继承全局，可覆盖开关。
//   - 存储：intent.sites[站点].enabled 只记与全局不同的项；无覆盖的站点不写 enabled；scale 键保留。
//   - 应用：每站点用「全局开关叠站点覆盖」决定绑定；被全局关闭、站点强制开的场景照常绑定。
//   - TCP 不支持的仍跳过并提示。
func TestSecurityScenarioApplySiteOverrides(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_so_a", "http", "so-a.test")
	seedScenarioSite(t, 2, "lb_so_b", "http", "so-b.test")
	seedScenarioSite(t, 3, "lb_so_tcp", "tcp", "")

	// 全局：地域关；站点 A 强制开地域，站点 B 跟随全局；A 同时保留手动规模。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = map[string]bool{
		models.SecurityScenarioWebAttack: true, models.SecurityScenarioSensitiveFiles: true,
		models.SecurityScenarioThreatIntel: true, models.SecurityScenarioFalsePositive: true, models.SecurityScenarioListLinkage: true,
		models.SecurityScenarioCC: true,
	}
	intent.Params = map[string]json.RawMessage{}
	intent.Sites = map[string]json.RawMessage{
		"lb_so_a": json.RawMessage(`{"scale":"business","enabled":{"geo":true}}`),
		"lb_so_b": json.RawMessage(`{"scale":"personal","enabled":{"cc":false}}`),
	}
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	// 目标：A 绑定地域（全局关、站点强制开）；B 不绑定地域（跟随全局）。
	boundA := scenarioBoundPolicyIDs(t, "lb_so_a")
	geoRows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioGeo)
	if len(geoRows) == 0 {
		t.Fatalf("地域场景在站点 A 强制开，应有托管策略行")
	}
	if !boundA[int64(geoRows[0])] {
		t.Fatalf("站点 A 强制开地域，应绑定地域托管策略（bound=%v）", boundA)
	}
	if scenarioBoundPolicyIDs(t, "lb_so_b")[int64(geoRows[0])] {
		t.Fatalf("站点 B 跟随全局（地域关），不应绑定地域托管策略")
	}

	// 目标：B 只强制关卡 1（cc），但卡 2（errorRateLimit 异常行为限制）跟随全局仍开启：
	// B 仍需绑定共享 CC 行跑卡 2，但 B 的 Caddy lb_human 产物中速率判据必须为 0、4xx 判据保留；A 速率判据正常。
	for id := range scenarioBoundPolicyIDs(t, "lb_so_b") {
		if row := scenarioPolicyRowByID(t, id); row.ScenarioKey == models.SecurityScenarioCC {
			goto bSharedRowChecked
		}
	}
	t.Fatalf("站点 B 卡 2（异常行为限制）仍开启，应绑定共享 CC 策略行")
bSharedRowChecked:
	hB := buildHumanHandler("lb_so_b", GetSecurityPoliciesForRule("lb_so_b"))
	if hB == nil {
		t.Fatalf("站点 B 应发射 lb_human handler（卡 2 开启）")
	}
	if rps, _ := hB["cc_rps_limit"].(int); rps != 0 {
		t.Fatalf("站点 B 关卡 1 后引擎产物 cc_rps_limit 应为 0（速率判据关闭），实际 %v", hB["cc_rps_limit"])
	}
	if r4, _ := hB["cc_4xx_ratio"].(int); r4 <= 0 {
		t.Fatalf("站点 B 卡 2 开启时引擎产物 cc_4xx_ratio 应保留正值，实际 %v", hB["cc_4xx_ratio"])
	}
	hA := buildHumanHandler("lb_so_a", GetSecurityPoliciesForRule("lb_so_a"))
	if hA == nil {
		t.Fatalf("站点 A 应发射 lb_human handler")
	}
	if rpsA, _ := hA["cc_rps_limit"].(int); rpsA <= 0 {
		t.Fatalf("站点 A 未关卡 1，引擎产物 cc_rps_limit 应大于 0，实际 %v", hA["cc_rps_limit"])
	}

	// 追加：站点 B 把卡 1 与卡 2 同时强制关 → 不再绑定任何 CC 策略行。
	intentB := intent
	intentB.Sites["lb_so_b"] = json.RawMessage(`{"scale":"personal","enabled":{"cc":false,"errorRateLimit":false}}`)
	if _, err := ApplySecurityScenarios(intentB, false, 8); err != nil {
		t.Fatalf("apply double-off override: %v", err)
	}
	for id := range scenarioBoundPolicyIDs(t, "lb_so_b") {
		if row := scenarioPolicyRowByID(t, id); row.ScenarioKey == models.SecurityScenarioCC {
			t.Fatalf("站点 B 同时关闭卡 1 与卡 2 后，不应再绑定 CC 策略 #%d", id)
		}
	}
	ccBound := false
	for id := range boundA {
		if scenarioPolicyRowByID(t, id).ScenarioKey == models.SecurityScenarioCC {
			ccBound = true
		}
	}
	if !ccBound {
		t.Fatalf("站点 A 跟随全局（CC 开），应绑定 CC 策略")
	}

	// 回归：规范化保留 scale 与 enabled 两键，且不把无覆盖的站点写成 enabled:{}。
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	var a struct {
		Scale   string          `json:"scale"`
		Enabled map[string]bool `json:"enabled"`
	}
	if err := json.Unmarshal(stored.Sites["lb_so_a"], &a); err != nil {
		t.Fatalf("站点 A 条目形状: %v", err)
	}
	if a.Scale != "business" || !a.Enabled["geo"] {
		t.Fatalf("站点 A 条目应保留 scale 与 enabled 差异项: %s", stored.Sites["lb_so_a"])
	}
	// 回归：TCP 站点即使被强制开内容防护也不绑定（不支持），并给提示。
	intent.Sites["lb_so_tcp"] = json.RawMessage(`{"enabled":{"webAttack":true}}`)
	res, err = ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("apply with tcp override: %v", err)
	}
	for id := range scenarioBoundPolicyIDs(t, "lb_so_tcp") {
		if row := scenarioPolicyRowByID(t, id); row.ScenarioKey == models.SecurityScenarioWebAttack {
			t.Fatalf("TCP 站点不支持内容防护，强制开也不应绑定")
		}
	}
	if !scenarioHasNotice(res, ScenarioNoticeUnsupportedSite) {
		t.Fatalf("TCP 站点强制开不支持的场景应给 unsupported_site 提示")
	}

	// 畸形：未知场景键 → 参数无效；空覆盖 → 条目清掉 enabled。
	bad := models.DefaultSecurityScenarioIntent()
	bad.Sites = map[string]json.RawMessage{"lb_so_a": json.RawMessage(`{"enabled":{"nope":true}}`)}
	if _, err := ApplySecurityScenarios(bad, false, 7); err == nil {
		t.Fatalf("未知场景键应报参数无效")
	}
	bad.Sites = map[string]json.RawMessage{"lb_so_a": json.RawMessage(`{"enabled":{}}`)}
	if _, err := ApplySecurityScenarios(bad, false, 7); err != nil {
		t.Fatalf("空覆盖应被接受: %v", err)
	}
	stored, _ = LoadSecurityScenarioIntent()
	if strings.Contains(string(stored.Sites["lb_so_a"]), "enabled") {
		t.Fatalf("空覆盖不应留下 enabled 键: %s", stored.Sites["lb_so_a"])
	}
}

// TestSecurityScenarioApplyGeoMode 地域访问的两种模式：拦截所选（deny）/ 仅允许所选（allow）。
// 模板照设置项的 mode 写策略；缺省仍是拦截所选；regions 照常生效；未知模式拒。
func TestSecurityScenarioApplyGeoMode(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_geo_mode", "http", "geo-mode.test")

	geoRow := func(t *testing.T) *models.SecurityPolicy {
		t.Helper()
		rows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioGeo)
		if len(rows) == 0 {
			t.Fatalf("地域场景启用后应有托管策略行")
		}
		return scenarioPolicyRowByID(t, rows[0])
	}

	// 回归：缺省 = 拦截所选（deny），地区 = 默认。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = map[string]bool{models.SecurityScenarioGeo: true}
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply default: %v", err)
	}
	if row := geoRow(t); row.GeoIPMode != "deny" {
		t.Fatalf("缺省模式应为 deny，得到 %q", row.GeoIPMode)
	}

	// 目标：仅允许所选（allow）落到托管策略。
	intent.Params = map[string]json.RawMessage{
		models.SecurityScenarioGeo: json.RawMessage(`{"mode":"allow","regions":["中国"]}`),
	}
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply allow: %v", err)
	}
	row := geoRow(t)
	if row.GeoIPMode != "allow" {
		t.Fatalf("模式应为 allow，得到 %q", row.GeoIPMode)
	}
	var regions []string
	if err := json.Unmarshal(row.GeoIPCountries, &regions); err != nil || len(regions) != 1 || regions[0] != "中国" {
		t.Fatalf("地区清单应为 [中国]，得到 %s", row.GeoIPCountries)
	}
	// allow 模式的地区清单为空 = 全拒，写侧必须拦下。
	intent.Params[models.SecurityScenarioGeo] = json.RawMessage(`{"mode":"allow","regions":[]}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err == nil {
		t.Fatalf("allow 模式地区清单为空应报参数无效（否则等于全拒）")
	}

	// 畸形：未知模式。
	intent.Params[models.SecurityScenarioGeo] = json.RawMessage(`{"mode":"whatever","regions":["中国"]}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err == nil {
		t.Fatalf("未知模式应报参数无效")
	}
}

// TestSecurityScenarioApplySiteOverrideUnbindsExisting 站点级强制关必须解绑「已经绑上」的托管策略。
// 真实使用顺序：先全局开并应用 → 再给某个站点强制关 → 应用。此前只有「全局关」会解绑，
// 站点强制关只是不再新建绑定，已绑的行留在站点上（隔离实例实证：动作为空、绑定仍在）。
func TestSecurityScenarioApplySiteOverrideUnbindsExisting(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_ou_a", "http", "ou-a.test")
	seedScenarioSite(t, 2, "lb_ou_b", "http", "ou-b.test")

	// 第一次应用：推荐组合（CC 开、地域关），两站点都绑上 CC 与威胁情报。
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	ccRows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)
	if len(ccRows) == 0 {
		t.Fatalf("CC 场景应有托管策略行")
	}
	boundCC := func(caddyID string) []int64 {
		var out []int64
		for id := range scenarioBoundPolicyIDs(t, caddyID) {
			if row := scenarioPolicyRowByID(t, id); row.ScenarioKey == models.SecurityScenarioCC {
				out = append(out, id)
			}
		}
		return out
	}
	if len(boundCC("lb_ou_a")) == 0 || len(boundCC("lb_ou_b")) == 0 {
		t.Fatalf("首次应用后两站点都应绑定 CC")
	}

	// 第二次应用：站点 B 强制关 CC（全局仍开）。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Sites = map[string]json.RawMessage{"lb_ou_b": json.RawMessage(`{"enabled":{"cc":false}}`)}
	res, err := ApplySecurityScenarios(intent, false, 7)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}

	// 目标：B 的 CC 绑定被解绑，动作清单里有对应的 unbind。
	if got := boundCC("lb_ou_b"); len(got) != 0 {
		t.Fatalf("站点 B 强制关 CC 后仍绑着 CC 策略 %v", got)
	}
	found := false
	for _, a := range res.Actions {
		if a.Op == ScenarioActionUnbind && a.Scenario == models.SecurityScenarioCC && a.SiteID == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("动作清单应有站点 B 的 unbind cc：%+v", res.Actions)
	}
	// 回归：A 不受影响；B 的其它场景（威胁情报）绑定保留。
	if len(boundCC("lb_ou_a")) == 0 {
		t.Fatalf("站点 A 跟随全局，CC 绑定不应被解")
	}
	boundB := scenarioBoundPolicyIDs(t, "lb_ou_b")
	tiRows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioThreatIntel)
	if len(tiRows) == 0 || !boundB[int64(tiRows[0])] {
		t.Fatalf("站点 B 的威胁情报绑定应保留（bound=%v）", boundB)
	}

	// 回归：多选位场景同样生效——站点 A 强制关敏感文件防护后解绑。
	intent.Sites["lb_ou_a"] = json.RawMessage(`{"enabled":{"sensitiveFiles":false}}`)
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("third apply: %v", err)
	}
	sfRows := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioSensitiveFiles)
	if len(sfRows) == 0 || scenarioBoundPolicyIDs(t, "lb_ou_a")[int64(sfRows[0])] {
		t.Fatalf("站点 A 强制关敏感文件防护后应解绑")
	}
	if !scenarioBoundPolicyIDs(t, "lb_ou_b")[int64(sfRows[0])] {
		t.Fatalf("站点 B 跟随全局，敏感文件防护绑定应保留")
	}

	// 回归：选回跟随全局 → 恢复绑定。
	intent.Sites = map[string]json.RawMessage{}
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("fourth apply: %v", err)
	}
	if len(boundCC("lb_ou_b")) == 0 {
		t.Fatalf("取消站点覆盖后 B 应重新绑定 CC")
	}
}
