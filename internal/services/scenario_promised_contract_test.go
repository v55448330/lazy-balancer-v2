package services

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"lazy-balancer-v2/internal/models"
)

// TestCSRFMethodsDefaultMigration 钉死：存量显式保存为旧默认 {GET,HEAD} 的 csrf.methods
// 在归一化时迁移到 POST/PUT/PATCH/DELETE；用户自定义过的其它组合（含 POST+GET 或仅 GET）
// 一律保留不改写。
func TestCSRFMethodsDefaultMigration(t *testing.T) {
	cases := []struct {
		name    string
		methods []string
		want    []string
	}{
		{"legacy get head", []string{"GET", "HEAD"}, []string{"POST", "PUT", "PATCH", "DELETE"}},
		{"legacy head get order independent", []string{"HEAD", "GET"}, []string{"POST", "PUT", "PATCH", "DELETE"}},
		{"custom post get kept", []string{"POST", "GET"}, []string{"POST", "GET"}},
		{"custom get only kept", []string{"GET"}, []string{"GET"}},
		{"custom post put kept", []string{"POST", "PUT"}, []string{"POST", "PUT"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"methods":    tc.methods,
				"strictness": "session_cookie",
			})
			if err != nil {
				t.Fatal(err)
			}
			in := models.SecurityScenarioIntent{
				Params: map[string]json.RawMessage{"csrf": raw},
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
			if !reflect.DeepEqual(gotMethods, tc.want) {
				t.Fatalf("methods = %v, want %v", gotMethods, tc.want)
			}
			if got["strictness"] != "session_cookie" {
				t.Fatalf("strictness key lost: %#v", got["strictness"])
			}
		})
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
