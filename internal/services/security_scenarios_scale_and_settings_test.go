package services

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func scenarioSettingsHas(t *testing.T, scenarioKey, setting string) bool {
	t.Helper()
	entry, ok := SecurityScenarioCatalogByKey(scenarioKey)
	if !ok {
		t.Fatalf("目录中找不到场景 %s", scenarioKey)
	}
	for _, s := range entry.Settings {
		if s == setting {
			return true
		}
	}
	return false
}

func sortedKeysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// 拦截响应三件套声明集合必须严格等于「后端模板/引擎真实消费」的场景集合：
//   - block_response_mode：8 个非 stage2 策略行场景 + 3 个路径规则场景（引擎 lbhuman 读 block_response_mode）+ autoban（写名单拦截行）；
//   - block_status_code：8 个普通策略行场景 + autoban（路径规则 reject 固定 429，不消费该键，不得声明假下拉）；
//   - 路径规则场景的拦截状态码固定 429（lbhuman/pathrule.go），弹框提示文案需体现。
func TestScenarioCatalog_blockSettingsMatchEngineConsumption(t *testing.T) {
	gotResp := map[string]bool{}
	gotCode := map[string]bool{}
	gotPage := map[string]bool{}
	for _, entry := range securityScenarioCatalog {
		for _, s := range entry.Settings {
			switch s {
			case ScenarioSettingBlockResponseMode:
				gotResp[entry.Key] = true
			case ScenarioSettingBlockStatusCode:
				gotCode[entry.Key] = true
			case ScenarioSettingBlockPage:
				gotPage[entry.Key] = true
			}
		}
	}
	wantResp := map[string]bool{}
	for _, k := range []string{
		models.SecurityScenarioWebAttack, models.SecurityScenarioDataLeak, models.SecurityScenarioSensitiveFiles,
		models.SecurityScenarioHotlink, models.SecurityScenarioCSRF, models.SecurityScenarioGeo,
		models.SecurityScenarioThreatIntel, models.SecurityScenarioVirtualPatch,
		models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect, models.SecurityScenarioCC,
		models.SecurityScenarioAutoban,
	} {
		wantResp[k] = true
	}
	wantCode := map[string]bool{}
	for _, k := range []string{
		models.SecurityScenarioWebAttack, models.SecurityScenarioDataLeak, models.SecurityScenarioSensitiveFiles,
		models.SecurityScenarioHotlink, models.SecurityScenarioCSRF, models.SecurityScenarioGeo,
		models.SecurityScenarioThreatIntel, models.SecurityScenarioVirtualPatch, models.SecurityScenarioAutoban,
	} {
		wantCode[k] = true
	}
	if !reflect.DeepEqual(sortedKeysOf(gotResp), sortedKeysOf(wantResp)) {
		t.Errorf("声明 block_response_mode 的场景 = %v，want %v", sortedKeysOf(gotResp), sortedKeysOf(wantResp))
	}
	if !reflect.DeepEqual(sortedKeysOf(gotCode), sortedKeysOf(wantCode)) {
		t.Errorf("声明 block_status_code 的场景 = %v，want %v（路径规则固定 429 不得声明）", sortedKeysOf(gotCode), sortedKeysOf(wantCode))
	}
	for _, k := range []string{models.SecurityScenarioAutoban, models.SecurityScenarioCC, models.SecurityScenarioPathRateLimit, models.SecurityScenarioDataLeak} {
		if !gotPage[k] {
			t.Errorf("场景 %s 应声明 block_page", k)
		}
	}

	// 策略行类拦截设置落库到策略行：autoban 与 dataLeak 必须真生效（防假设置）。
	seedPageID := 777
	scenarioTestEnv(t)
	if _, err := db.DB.Exec(`INSERT INTO security_block_pages (id, name, content, content_type, is_default, is_builtin) VALUES (?, ?, ?, 'text/html; charset=utf-8', 0, 0)`, seedPageID, "ab-page", "<p>ab-block</p>"); err != nil {
		t.Fatalf("seed block page: %v", err)
	}

	autoIntent := models.DefaultSecurityScenarioIntent()
	autoParams, _ := json.Marshal(map[string]any{
		"block_response_mode": "json",
		"block_status_code":   503,
		"block_page":          seedPageID,
	})
	autoIntent.Params[models.SecurityScenarioAutoban] = autoParams
	autoIntent.Enabled[models.SecurityScenarioAutoban] = true
	// 自动封禁是独立的 stage1 黑名单策略行，响应三件套写自身行；手动黑名单合并行不混用自动封禁响应参数。
	abTemplates, errAB := SecurityScenarioPolicyTemplates(models.SecurityScenarioAutoban, autoIntent)
	if errAB != nil || len(abTemplates) != 1 {
		t.Fatalf("自动封禁策略行模板生成失败: n=%d err=%v", len(abTemplates), errAB)
	}
	abRow := abTemplates[0]
	if abRow.BlockPageID != seedPageID || abRow.BlockStatusCode != 503 || abRow.BlockResponseMode != "json" {
		t.Errorf("自动封禁拦截设置未应用到自动封禁自有策略行: got BlockPageID=%d BlockStatusCode=%d BlockResponseMode=%q，want %d/503/json",
			abRow.BlockPageID, abRow.BlockStatusCode, abRow.BlockResponseMode, seedPageID)
	}
	listRows, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioListLinkage, autoIntent)
	if err != nil || len(listRows) == 0 {
		t.Fatalf("名单拦截行模板生成失败: n=%d err=%v", len(listRows), err)
	}
	if listRows[0].BlockStatusCode != 0 || listRows[0].BlockResponseMode == "json" {
		t.Errorf("手动名单合并行不应被自动封禁响应参数污染: BlockStatusCode=%d BlockResponseMode=%q", listRows[0].BlockStatusCode, listRows[0].BlockResponseMode)
	}

	dlIntent := models.DefaultSecurityScenarioIntent()
	dlParams, _ := json.Marshal(map[string]any{"block_status_code": 503, "block_response_mode": "html"})
	dlIntent.Params[models.SecurityScenarioDataLeak] = dlParams
	dlRows, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioDataLeak, dlIntent)
	if err != nil || len(dlRows) == 0 {
		t.Fatalf("dataLeak 模板生成失败: n=%d err=%v", len(dlRows), err)
	}
	if dlRows[0].BlockStatusCode != 503 || dlRows[0].BlockResponseMode != "html" {
		t.Errorf("dataLeak 拦截响应未生效: got status=%d mode=%q，want 503/html", dlRows[0].BlockStatusCode, dlRows[0].BlockResponseMode)
	}
}

// 路径规则场景的 block_response_mode 真实写入 CCPathRules（正对照：证明补声明后绝非假控件）。
func TestScenarioTemplates_pathRulesConsumeBlockResponseMode(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	for _, tc := range []struct {
		key    string
		params map[string]any
	}{
		{models.SecurityScenarioPathRateLimit, map[string]any{
			"entries":             []map[string]any{{"path_prefixes": []string{"/api/"}, "window_sec": 10, "max_requests": 5, "action": "reject"}},
			"block_response_mode": "json",
		}},
		{models.SecurityScenarioLoginProtect, map[string]any{"block_response_mode": "json"}},
	} {
		b, _ := json.Marshal(tc.params)
		in := intent
		in.Params = map[string]json.RawMessage{}
		for k, v := range intent.Params {
			in.Params[k] = v
		}
		in.Params[tc.key] = b
		pols, err := SecurityScenarioPolicyTemplates(tc.key, in)
		if err != nil || len(pols) == 0 {
			t.Fatalf("%s 模板生成失败: %v", tc.key, err)
		}
		var rules []map[string]any
		if err := json.Unmarshal(pols[0].CCPathRules, &rules); err != nil || len(rules) == 0 {
			t.Fatalf("%s CCPathRules 解析失败: %v raw=%s", tc.key, err, pols[0].CCPathRules)
		}
		if rules[0]["block_response_mode"] != "json" {
			t.Errorf("%s 路径规则 block_response_mode = %v，want json", tc.key, rules[0]["block_response_mode"])
		}
	}

	// 异常行为限制与 CC 共享同一策略，不再独立声明/写入路径级 block_response_mode（回退共享策略拦截响应）。
	erIn := models.DefaultSecurityScenarioIntent()
	erIn.Params = map[string]json.RawMessage{models.SecurityScenarioErrorRateLimit: json.RawMessage(`{"block_response_mode":"json"}`)}
	erPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioErrorRateLimit, erIn)
	if err != nil || len(erPols) == 0 {
		t.Fatalf("errorRateLimit 模板生成失败: %v", err)
	}
	var erRules []map[string]any
	if err := json.Unmarshal(erPols[0].CCPathRules, &erRules); err != nil || len(erRules) == 0 {
		t.Fatalf("errorRateLimit CCPathRules 解析失败: %v", err)
	}
	if v, ok := erRules[0]["block_response_mode"]; ok && v != "" {
		t.Errorf("errorRateLimit 路径规则不得覆盖独立 block_response_mode: %v", v)
	}
}

// CC 默认参数不得预填规模阈值覆盖键：留空时各规模行取各自基准（4xx 比例 90/80/80/0），
// 一旦被默认键预填（如 cc_4xx_ratio=80），会把 API 档原本的 0% 覆盖成 80%。
func TestScenarioCatalog_ccDefaultParamsFollowScaleBaseline(t *testing.T) {
	raw, ok := SecurityScenarioDefaultParams(models.SecurityScenarioCC)
	if !ok {
		t.Fatal("cc 应有默认参数")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"cc_window_sec", "cc_4xx_ratio", "cc_ua_threshold", "cc_min_requests", "cc_4xx_count", "cc_queue_wait_sec"} {
		if _, exists := m[k]; exists {
			t.Errorf("cc 默认参数不应预填覆盖键 %s（否则留空跟随规模基准失效）", k)
		}
	}

	// 合并默认参数后模板产出四行阈值应保留各规模基准差异。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioCC] = raw
	strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, intent, strength)
	if err != nil || len(rows) != 4 {
		t.Fatalf("cc 模板生成失败: n=%d err=%v", len(rows), err)
	}
	wantRatios := []int{80, 80, 80, 80}
	for i, want := range wantRatios {
		if rows[i].CC4xxRatio != want {
			t.Errorf("第 %d 档 CC4xxRatio = %d，want %d（强度档矩阵基准）", i, rows[i].CC4xxRatio, want)
		}
	}
}

// 规模实际生效值只对 CC 主场景产出（含强度倍率与显式覆盖后的真值），不再对其它 CC 场景返回误导性静态表。
func TestScenarioScaleEffective_onlyCCReturnsRealMergedThresholds(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.LevelOverrides[models.SecurityScenarioCC] = models.SecurityScenarioStrengthRelaxed // 倍率 ×2
	intent.Enabled[models.SecurityScenarioCC] = true
	intent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"cc_window_sec":12,"cc_4xx_ratio":70}`)

	items := scenarioScaleEffectiveItems(intent, models.SecurityScenarioCC)
	if len(items) != 4 {
		t.Fatalf("cc scale_effective 长度 = %d，want 4", len(items))
	}
	wantRPS := []int{40, 80, 240, 200} // (20/40/120/100) × 2
	for i, it := range items {
		if it.RPSLimit != wantRPS[i] {
			t.Errorf("第 %d 档 RPSLimit = %d，want %d", i, it.RPSLimit, wantRPS[i])
		}
		if it.Window != 12 {
			t.Errorf("第 %d 档 Window = %d，want 12（卡 1 显式窗口覆盖反映在预览）", i, it.Window)
		}
		if it.Ratio4xx != 70 {
			t.Errorf("第 %d 档 Ratio4xx = %d，want 70（卡 2 显式比例覆盖反映在合并预览）", i, it.Ratio4xx)
		}
	}
	if anomItems := scenarioScaleEffectiveItems(intent, models.SecurityScenarioErrorRateLimit); len(anomItems) != 0 {
		t.Errorf("合并后 errorRateLimit 不应再单独返回预览项，got %d 项", len(anomItems))
	}

	for _, key := range []string{
		models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect,
		models.SecurityScenarioWaitingRoom,
		models.SecurityScenarioWebAttack, models.SecurityScenarioAutoban,
	} {
		if got := scenarioScaleEffectiveItems(intent, key); len(got) != 0 {
			t.Errorf("场景 %s 不应再返回 CC 通用规模表数据，实际 %d 项", key, len(got))
		}
	}
}

// Given 指标库近 7 天与窗口外请求行；When 读取场景视图；Then sites[].requests_7d 只含近 7 天请求总数并与均摊 RPS 同源。
func TestSecurityScenarioView_sitesExposeRequests7D(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	seedScenarioSite(t, 1, "lb-req-a", "http", "req-a.example.test")
	seedScenarioSite(t, 2, "lb-req-b", "http", "req-b.example.test")

	today := time.Now()
	d1 := today.AddDate(0, 0, -1).Format("2006-01-02")
	d2 := today.AddDate(0, 0, -3).Format("2006-01-02")
	oldDate := today.AddDate(0, 0, -10).Format("2006-01-02")
	rows := []struct {
		rule string
		date string
		n    int64
	}{
		{"lb-req-a", d1, 700000},
		{"lb-req-a", d2, 450000},
		{"lb-req-a", oldDate, 999999},
	}
	for _, r := range rows {
		if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta, logged_delta) VALUES (?, ?, ?, 0, 0)`, r.rule, r.date, r.n); err != nil {
			t.Fatalf("seed metrics_daily_agg: %v", err)
		}
	}

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("GetSecurityScenarioView: %v", err)
	}
	rawView, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Sites []map[string]any `json:"sites"`
	}
	if err := json.Unmarshal(rawView, &wire); err != nil {
		t.Fatal(err)
	}
	byCaddy := map[string]map[string]any{}
	for _, s := range wire.Sites {
		byCaddy[s["caddy_id"].(string)] = s
	}
	a, ok := byCaddy["lb-req-a"]
	if !ok {
		t.Fatal("缺少站点 lb-req-a")
	}
	if got, exists := a["requests_7d"]; !exists || got.(float64) != 1150000 {
		t.Fatalf("lb-req-a requests_7d = %v (exists=%v)，want 1150000（近 7 天总请求，不含 10 天前）", got, exists)
	}
	if got := a["requests_per_second"].(float64); got <= 0 {
		t.Fatalf("lb-req-a requests_per_second = %v，want > 0（与 7 天总量同源）", got)
	}
	if b := byCaddy["lb-req-b"]; b["requests_7d"] == nil || b["requests_7d"].(float64) != 0 {
		t.Fatalf("无流量站点 requests_7d = %v，want 0", b["requests_7d"])
	}
}
