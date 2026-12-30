package services

import (
	"encoding/json"
	"reflect"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// TestScenarioSwitchGating_dataLeakHideTokensFollowSwitch 验证隐藏标识严格随信息防泄漏场景开关：
// 开关状态存于策略行 policy_aux_config；开启且参数为真时绑定行开启，关闭解绑后不再存在开启绑定行。
func TestScenarioSwitchGating_dataLeakHideTokensFollowSwitch(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_sg_dl", "http", "sg-dl.example.test")
	readGlobal := func() bool {
		var v bool
		if err := db.DB.QueryRow(`SELECT COALESCE(MAX(instr(p.policy_aux_config, '"hide_server_tokens":true') > 0),0) FROM security_policies p WHERE COALESCE(p.scenario_key,'')='dataLeak' AND EXISTS (SELECT 1 FROM security_policy_bindings b WHERE b.policy_id=p.id)`).Scan(&v); err != nil {
			t.Fatalf("read policy_aux_config hide_server_tokens: %v", err)
		}
		return v
	}
	applyDL := func(enabled bool, params string, levelOv string) {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioDataLeak] = enabled
		if params != "" {
			intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(params)
		}
		if levelOv != "" {
			intent.LevelOverrides[models.SecurityScenarioDataLeak] = levelOv
		}
		if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
			t.Fatalf("apply dataLeak(enabled=%v): %v", enabled, err)
		}
	}

	// Given 场景开启且手改开启隐藏标识，When 应用，Then 全局列开启。
	applyDL(true, `{"hide_server_tokens":true}`, "")
	if !readGlobal() {
		t.Fatal("开启场景并开启隐藏标识后全局列应为 true")
	}
	// When 关闭场景开关但参数里仍带显式 true，Then 全局列必须回退 false（开关优先于参数）。
	applyDL(false, `{"hide_server_tokens":true}`, "")
	if readGlobal() {
		t.Fatal("场景关闭时不得因参数显式 true 继续开启全局隐藏标识")
	}
	// Given 全局列已为 true，When 场景关闭且带非空档位覆盖，Then 仍回退 false。
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=1 WHERE id=1`); err != nil {
		t.Fatalf("seed global: %v", err)
	}
	applyDL(false, `{}`, "standard")
	if readGlobal() {
		t.Fatal("场景关闭时非空 level_overrides 不得把全局隐藏标识对齐为开启")
	}
	// Given 全局列为 true 且意图无参数，When 直接关闭场景并应用，Then 同样回退 false（先开后关最常见顺序）。
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=1 WHERE id=1`); err != nil {
		t.Fatalf("seed global 2: %v", err)
	}
	applyDL(false, "", "")
	if readGlobal() {
		t.Fatal("关闭已生效的信息防泄漏场景后隐藏标识必须写回 false")
	}
}

// TestScenarioSwitchGating_adminProtectSwitchesFollowSwitch 验证管理后台保护的
// 允许地址、MFA 写验证与登录失败锁定严格随场景开关：关场景三项全停。
func TestScenarioSwitchGating_adminProtectSwitchesFollowSwitch(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_admin_g", "https", "admin-g.test")
	readGlobal := func() (int, int) {
		var mw, ml int
		if err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml); err != nil {
			t.Fatalf("read panel switches: %v", err)
		}
		return mw, ml
	}
	applyAP := func(enabled bool, params string) {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioAdminProtect] = enabled
		if params != "" {
			intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(params)
		}
		if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
			t.Fatalf("apply adminProtect(enabled=%v): %v", enabled, err)
		}
	}

	// Given 场景关闭，When 弹框草稿显式带 true 参数并应用，Then 两个全局列都不得写入开启。
	applyAP(false, `{"allowed_addresses":["10.0.0.0/8"],"mfa_write_guard":true,"mfa_lockout_enabled":true}`)
	if mw, ml := readGlobal(); mw != 0 || ml != 0 {
		t.Fatalf("场景关闭时不得写入面板开关，实际 mw=%d ml=%d", mw, ml)
	}
	if CurrentPanelGuardSnapshot().Enabled {
		t.Fatal("场景关闭时面板守卫 Enabled 必须为 false")
	}

	// Given 场景开启且开启两个开关，When 应用，Then 持久层开启。
	applyAP(true, `{"allowed_addresses":["10.0.0.0/8"],"mfa_write_guard":true,"mfa_lockout_enabled":true}`)
	if mw, ml := readGlobal(); mw != 1 || ml != 1 {
		t.Fatalf("场景开启且参数为 true 时应生效，实际 mw=%d ml=%d", mw, ml)
	}

	// When 关闭场景且不重复传开关参数，Then 已生效的两个全局开关必须被收回为 0（覆盖真实使用顺序）。
	applyAP(false, `{"allowed_addresses":["10.0.0.0/8"]}`)
	if mw, ml := readGlobal(); mw != 0 || ml != 0 {
		t.Fatalf("关闭已生效的管理后台保护场景后两个面板开关必须回退 0，实际 mw=%d ml=%d", mw, ml)
	}
}

// TestScenarioSwitchGating_caddyDeletesServerAndPoweredBy 验证隐藏标识的引擎配置同时删除
// Server 与 X-Powered-By 两个指纹响应头。
func TestScenarioSwitchGating_caddyDeletesServerAndPoweredBy(t *testing.T) {
	h, err := responseSecurityHeadersHandler(SingleRuleConfig{CaddyID: "lb_tokens_test"}, true)
	if err != nil {
		t.Fatalf("build headers handler: %v", err)
	}
	if h == nil {
		t.Fatal("hideServer=true 时必须生成 headers handler")
	}
	resp, _ := h["response"].(map[string]interface{})
	got, _ := resp["delete"].([]string)
	want := []string{"Server", "X-Powered-By"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("隐藏标识删除响应头 = %#v, want %#v", got, want)
	}
}

// TestScenarioSwitchGating_adminProtectTLSFollowsSwitch 验证面板强制 HTTPS 配置受管理后台保护场景开关控制：
// 场景开启时按场景面板开关期望参数生效，场景关闭时强制回退关闭且不生效。
func TestScenarioSwitchGating_adminProtectTLSFollowsSwitch(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_admin_tls_g", "https", "admin-tls-g.test")
	readTLS := func() int {
		var v int
		if err := db.DB.QueryRow(`SELECT COALESCE(admin_tls_enabled,0) FROM global_config WHERE id=1`).Scan(&v); err != nil {
			t.Fatalf("read admin_tls_enabled: %v", err)
		}
		return v
	}
	applyAP := func(enabled bool, params string) {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioAdminProtect] = enabled
		if params != "" {
			intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(params)
		}
		if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
			t.Fatalf("apply adminProtect(enabled=%v, params=%s): %v", enabled, params, err)
		}
	}

	// Seed global panel TLS currently on.
	if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// 1. Scenario OFF with explicit panel_tls_enabled=true must force global admin_tls_enabled=0.
	applyAP(false, `{"allowed_addresses":["10.0.0.0/8"],"panel_tls_enabled":true}`)
	if got := readTLS(); got != 0 {
		t.Fatalf("场景关闭时面板强制 HTTPS 必须关闭（回退 0），实际 admin_tls_enabled=%d", got)
	}

	// 2. Scenario ON with panel_tls_enabled=true turns global TLS on.
	applyAP(true, `{"allowed_addresses":["10.0.0.0/8"],"panel_tls_enabled":true}`)
	if got := readTLS(); got != 1 {
		t.Fatalf("场景开启且面板 HTTPS 参数开启时 admin_tls_enabled 应为 1，实际 %d", got)
	}

	// 3. Scenario ON with panel_tls_enabled=false turns global TLS off while scenario stays on.
	applyAP(true, `{"allowed_addresses":["10.0.0.0/8"],"panel_tls_enabled":false}`)
	if got := readTLS(); got != 0 {
		t.Fatalf("场景开启但面板 HTTPS 参数关闭时 admin_tls_enabled 应为 0，实际 %d", got)
	}

	// 4. Turn ON then OFF scenario with no params: global column reverts to 0.
	applyAP(true, `{"panel_tls_enabled":true}`)
	applyAP(false, "")
	if got := readTLS(); got != 0 {
		t.Fatalf("先开后关场景后 admin_tls_enabled 必须回退 0，实际 %d", got)
	}

	// 5. Malformed params while scenario OFF still fail closed to 0.
	if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	applyAP(false, `{broken-json`)
	if got := readTLS(); got != 0 {
		t.Fatalf("畸形参数下关闭场景仍须保证 admin_tls_enabled=0，实际 %d", got)
	}
}
