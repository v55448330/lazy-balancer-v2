package services

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// TestCSRFMethodsDefaultMigration 钉死：运行时归一化（Apply / 导入 / 新草稿）绝不改写用户
// 显式提交的 csrf.methods（含 {GET,HEAD} 与 {HEAD,GET}，无论 IntentVersion 是 0 还是当前版本）；
// 旧默认 {GET,HEAD} → POST/PUT/PATCH/DELETE 的迁移只在读侧迁移旧版存储 JSON（无 intent_version 键）
// 时发生一次，带 intent_version 的存储意图不再重写。
func TestCSRFMethodsDefaultMigration(t *testing.T) {
	cases := []struct {
		name    string
		methods []string
	}{
		{"explicit get head kept", []string{"GET", "HEAD"}},
		{"explicit head get order kept", []string{"HEAD", "GET"}},
		{"custom post get kept", []string{"POST", "GET"}},
		{"custom get only kept", []string{"GET"}},
		{"custom post put kept", []string{"POST", "PUT"}},
	}
	for _, ver := range []int{0, 3} {
		for _, tc := range cases {
			raw, err := json.Marshal(map[string]any{
				"methods":    tc.methods,
				"strictness": "session_cookie",
			})
			if err != nil {
				t.Fatal(err)
			}
			in := models.SecurityScenarioIntent{
				IntentVersion: ver,
				Params:        map[string]json.RawMessage{"csrf": raw},
			}
			out, err := normalizeScenarioIntent(in)
			if err != nil {
				t.Fatalf("normalizeScenarioIntent error: %v", err)
			}
			var got map[string]any
			if err := json.Unmarshal(out.Params["csrf"], &got); err != nil {
				t.Fatalf("unmarshal csrf params: %v", err)
			}
			rawMethods, ok := got["methods"].([]any)
			if !ok {
				t.Fatalf("methods missing or wrong type: %#v", got["methods"])
			}
			gotMethods := make([]string, 0, len(rawMethods))
			for _, m := range rawMethods {
				gotMethods = append(gotMethods, m.(string))
			}
			if !reflect.DeepEqual(gotMethods, tc.methods) {
				t.Fatalf("IntentVersion=%d %s: methods = %v, want %v", ver, tc.name, gotMethods, tc.methods)
			}
			if got["strictness"] != "session_cookie" {
				t.Fatalf("strictness key lost: %#v", got["strictness"])
			}
		}
	}

	scenarioTestEnv(t)
	legacyNoVer := `{"enabled":{"csrf":true},"params":{"csrf":{"methods":["GET","HEAD"],"strictness":"session_cookie"}}}`
	if _, err := db.DB.Exec(`INSERT INTO security_scenario_state (id,state,updated_by,updated_at) VALUES (1,?,1,'2026-01-01 00:00:00')
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at`, legacyNoVer); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	var lm map[string]any
	if err := json.Unmarshal(loaded.Params["csrf"], &lm); err != nil {
		t.Fatal(err)
	}
	arr, _ := lm["methods"].([]any)
	gotList := []string{}
	for _, v := range arr {
		gotList = append(gotList, v.(string))
	}
	if !reflect.DeepEqual(gotList, []string{"POST", "PUT", "PATCH", "DELETE"}) {
		t.Fatalf("legacy !hasVer load migration methods=%v, want [POST PUT PATCH DELETE]", gotList)
	}
}

// TestScenarioScopeSharedFixture 前后端共享夹具对拍：Go 侧 scenarioSiteEnabledFor
// 对同一组「全局开关 + 单站覆盖」输入的判定必须与 JSON 夹具期望一致（前端测试读同一文件对拍）。
func TestScenarioScopeSharedFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/scenario_scope_cases.json")
	if err != nil {
		t.Fatalf("read shared fixture: %v", err)
	}
	var fixture struct {
		Scenario string `json:"scenario"`
		Cases    []struct {
			Name        string           `json:"name"`
			GlobalOn    bool             `json:"globalOn"`
			SiteEnabled map[string]*bool `json:"siteEnabled"`
			WantEnabled map[string]bool  `json:"wantEnabled"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("parse shared fixture: %v", err)
	}
	if len(fixture.Cases) == 0 {
		t.Fatal("shared fixture must contain cases")
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			global := map[string]bool{fixture.Scenario: tc.GlobalOn}
			sites := map[string]json.RawMessage{}
			if len(tc.SiteEnabled) > 0 {
				for caddyID, val := range tc.SiteEnabled {
					if val == nil {
						continue
					}
					raw, err := json.Marshal(map[string]map[string]bool{"enabled": {fixture.Scenario: *val}})
					if err != nil {
						t.Fatal(err)
					}
					sites[caddyID] = raw
				}
			}
			intent := models.SecurityScenarioIntent{Enabled: map[string]bool{fixture.Scenario: tc.GlobalOn}, Sites: sites}
			got := scenarioSiteEnabledFor(intent, "caddy-a", global)[fixture.Scenario]
			if want, ok := tc.WantEnabled["caddy-a"]; ok && got != want {
				t.Fatalf("caddy-a enabled = %v, want %v", got, want)
			}
			// 全站点逐一验证（caddy-a 与 caddy-b 分别过同一个函数）
			for caddyID := range tc.WantEnabled {
				if caddyID == "caddy-a" {
					continue
				}
				gotS := scenarioSiteEnabledFor(intent, caddyID, global)[fixture.Scenario]
				if gotS != tc.WantEnabled[caddyID] {
					t.Fatalf("%s enabled = %v, want %v", caddyID, gotS, tc.WantEnabled[caddyID])
				}
			}
		})
	}
}
