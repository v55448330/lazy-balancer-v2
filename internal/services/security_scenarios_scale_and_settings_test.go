package services

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// Given CC 家族 5 个场景与非 CC 家族场景；When 读取规模生效基准；Then 仅 CC 家族 5 个场景返回四档参数。
func TestScenarioScaleEffective_coversAllCCFamilyMembers(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	ccFamily := []string{
		models.SecurityScenarioCC, models.SecurityScenarioPathRateLimit, models.SecurityScenarioLoginProtect,
		models.SecurityScenarioErrorRateLimit, models.SecurityScenarioWaitingRoom,
	}
	for _, key := range ccFamily {
		items := scenarioScaleEffectiveItems(intent, key)
		if len(items) != 4 {
			t.Errorf("场景 %s scale_effective 长度=%d，want 4（CC 家族全部按规模绑定策略行）", key, len(items))
			continue
		}
		for i, it := range items {
			if it.Window <= 0 || it.RPSLimit <= 0 {
				t.Errorf("场景 %s 第 %d 档速率参数无效: %+v", key, i, it)
			}
		}
	}
	for _, key := range []string{models.SecurityScenarioWebAttack, models.SecurityScenarioVirtualPatch, models.SecurityScenarioGeo} {
		if items := scenarioScaleEffectiveItems(intent, key); len(items) != 0 {
			t.Errorf("非 CC 家族场景 %s 不应返回规模生效参数，实际 %d 项", key, len(items))
		}
	}
}

// Given 场景目录 Settings；When 检查 block_response_mode 声明集合与虚拟补丁模板输出；Then 8 个消费场景全部声明且虚拟补丁模板写出 BlockResponseMode。
func TestScenarioCatalog_blockResponseModeSettingsMatchConsumption(t *testing.T) {
	want := map[string]bool{
		models.SecurityScenarioWebAttack:      true,
		models.SecurityScenarioDataLeak:       true,
		models.SecurityScenarioSensitiveFiles: true,
		models.SecurityScenarioHotlink:        true,
		models.SecurityScenarioCSRF:           true,
		models.SecurityScenarioGeo:            true,
		models.SecurityScenarioThreatIntel:    true,
		models.SecurityScenarioVirtualPatch:   true,
	}
	got := map[string]bool{}
	for _, entry := range securityScenarioCatalog {
		for _, s := range entry.Settings {
			if s == ScenarioSettingBlockResponseMode {
				got[entry.Key] = true
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		gotKeys, wantKeys := []string{}, []string{}
		for k := range got {
			gotKeys = append(gotKeys, k)
		}
		for k := range want {
			wantKeys = append(wantKeys, k)
		}
		sort.Strings(gotKeys)
		sort.Strings(wantKeys)
		t.Errorf("Settings 声明 block_response_mode 的场景 = %v，want %v（只声明给模板真实消费它的非 stage2 场景）", gotKeys, wantKeys)
	}

	// 模板真实生效：虚拟补丁与其它消费场景显式指定 json 时，生成的策略行 BlockResponseMode 必须为 json。
	raw, err := json.Marshal(map[string]any{"block_response_mode": "json"})
	if err != nil {
		t.Fatal(err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioVirtualPatch] = raw
	packs := []entitlement.RulePackInfo{{PackID: "pack-test"}}
	pols, err := SecurityScenarioPolicyTemplatesForPacks(models.SecurityScenarioVirtualPatch, intent, packs)
	if err != nil {
		t.Fatalf("virtualPatch 模板生成失败: %v", err)
	}
	if len(pols) != 1 {
		t.Fatalf("virtualPatch 模板行数 = %d，want 1", len(pols))
	}
	if pols[0].BlockResponseMode != "json" {
		t.Errorf("virtualPatch 模板 BlockResponseMode = %q，want json（改了拦截响应必须在生成策略时生效）", pols[0].BlockResponseMode)
	}

	// 正对照：webAttack / geo 既有消费场景保持生效。
	for _, key := range []string{models.SecurityScenarioWebAttack, models.SecurityScenarioGeo} {
		in := models.DefaultSecurityScenarioIntent()
		in.Params[key] = raw
		ps, err := SecurityScenarioPolicyTemplates(key, in)
		if err != nil || len(ps) == 0 {
			t.Fatalf("%s 模板生成异常: n=%d err=%v", key, len(ps), err)
		}
		found := false
		for _, p := range ps {
			if p.BlockResponseMode == "json" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s 模板未写出 block_response_mode=json: %+v", key, ps)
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
	// 窗口为近 7 天（scenarioStatsWindowDays），d1/d2 在窗口内，oldDate 10 天前在窗口外。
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
