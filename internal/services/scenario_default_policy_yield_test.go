package services

import (
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 存量预置默认行（is_default_policy=1、scenario_key=''、enabled=1）在场景 apply 让位契约：
// 预置「基础响应安全头」行名称的 DefaultPolicyScenarioKey 归「信息防泄漏」（历史归属），
// 但 response_headers 单选槽由「响应安全头」场景承接——场景绑定落地后同事务解绑旧预置行绑定，
// 保证同站 response_headers 绑定唯一有效，不触发 ValidateResponseHeaderBindingInvariants
// 重复绑定失败；策略行本身保留且不删不改托管标识，用户自建行（is_default_policy=0）绝不让位。

func TestScenarioApplyPresetDefaultYield_ResponseHeadersLegacyRowReleasesBinding(t *testing.T) {
	countRHBindings := func(t *testing.T, caddyID string) int {
		t.Helper()
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b
			JOIN security_policies p ON p.id=b.policy_id
			WHERE b.rule_caddy_id=? AND p.policy_type=?`, caddyID, models.PolicyTypeResponseHeaders).Scan(&n); err != nil {
			t.Fatalf("count response_headers bindings: %v", err)
		}
		return n
	}

	t.Run("legacy_empty_key_preset_yields_to_response_headers_scenario", func(t *testing.T) {
		scenarioTestEnv(t)
		seedScenarioSite(t, 1, "lb_rh_yield", "http", "rh-yield.test")
		// HTTPS 站点在规则表中 protocol 仍为 http、enable_tls=1。
		if _, err := db.DB.Exec(`UPDATE lb_rules SET enable_tls=1 WHERE caddy_id='lb_rh_yield'`); err != nil {
			t.Fatalf("enable site tls: %v", err)
		}

		// Given 存量收敛态预置默认行：is_default_policy=1、scenario_key=''、enabled=1，已绑定到站点
		if _, err := db.DB.Exec(`INSERT INTO security_policies
			(id, name, description, mode, policy_type, enabled, scenario_key, managed_hash, is_default_policy,
			 response_headers_x_content_type_options, response_headers_referrer_policy, response_headers_x_frame_options)
			VALUES (9101, ?, '[默认规则] 响应安全头基线', 'off', ?, 1, '', '', 1, ?, ?, ?)`,
			db.SecurityScenarioPolicyNameDataLeakHeaders, models.PolicyTypeResponseHeaders,
			models.SecurityHeadersNosniff, "strict-origin-when-cross-origin", "SAMEORIGIN"); err != nil {
			t.Fatalf("insert preset default row: %v", err)
		}
		bindScenarioPolicy(t, "lb_rh_yield", 9101)
		if err := ValidateResponseHeaderBindingInvariants(db.DB, ""); err != nil {
			t.Fatalf("pre-apply invariant must hold: %v", err)
		}

		// When 开启并应用「响应安全头」场景
		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioResponseHeaders] = true
		res, err := ApplySecurityScenarios(intent, false, 7)
		// Then Apply 成功、旧预置行绑定被解绑、同站 response_headers 绑定恰 1 条且不变量通过
		if err != nil || res == nil || !res.Applied {
			t.Fatalf("apply responseHeaders should succeed, res=%+v err=%v", res, err)
		}
		var presetBindings int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, "lb_rh_yield", 9101).Scan(&presetBindings); err != nil {
			t.Fatalf("count preset bindings: %v", err)
		}
		if presetBindings != 0 {
			t.Errorf("yieldable preset default row #9101 binding must be released on %s, still bound (%d)", "lb_rh_yield", presetBindings)
		}
		if got := countRHBindings(t, "lb_rh_yield"); got != 1 {
			t.Errorf("site %s must end up with exactly 1 response_headers binding, got %d", "lb_rh_yield", got)
		}
		var rowExists, isDefault int
		var scenarioKey string
		if err := db.DB.QueryRow(`SELECT COUNT(*), COALESCE(MAX(is_default_policy),0), COALESCE(MAX(scenario_key),'') FROM security_policies WHERE id=9101`).Scan(&rowExists, &isDefault, &scenarioKey); err != nil {
			t.Fatalf("check preset row identity: %v", err)
		}
		if rowExists != 1 || isDefault != 1 || scenarioKey != "" {
			t.Errorf("preset policy row must be kept untouched (row kept, not converted to managed): exists=%d is_default=%d scenario_key=%q", rowExists, isDefault, scenarioKey)
		}
		if invErr := ValidateResponseHeaderBindingInvariants(db.DB, ""); invErr != nil {
			t.Errorf("ValidateResponseHeaderBindingInvariants must pass after scenario apply (Caddy config render gate): %v", invErr)
		}
	})

	t.Run("user_custom_response_headers_row_never_yields", func(t *testing.T) {
		scenarioTestEnv(t)
		seedScenarioSite(t, 2, "lb_rh_custom", "http", "rh-custom.test")
		if _, err := db.DB.Exec(`INSERT INTO security_policies
			(id, name, description, mode, policy_type, enabled, scenario_key, managed_hash, is_default_policy)
			VALUES (9201, '我的自定义响应头', '用户自建', 'off', ?, 1, '', '', 0)`, models.PolicyTypeResponseHeaders); err != nil {
			t.Fatalf("insert user custom policy: %v", err)
		}
		bindScenarioPolicy(t, "lb_rh_custom", 9201)

		intent := models.DefaultSecurityScenarioIntent()
		intent.Enabled[models.SecurityScenarioResponseHeaders] = true
		if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
			t.Fatalf("apply: %v", err)
		}
		if got := countRHBindings(t, "lb_rh_custom"); got != 1 {
			t.Fatalf("custom policy slot occupied: response_headers bindings=%d, want 1 (scenario skipped)", got)
		}
		var customBound int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=9201`, "lb_rh_custom").Scan(&customBound); err != nil || customBound != 1 {
			t.Fatalf("user custom policy binding must never be released: count=%d err=%v", customBound, err)
		}
		if invErr := ValidateResponseHeaderBindingInvariants(db.DB, ""); invErr != nil {
			t.Fatalf("invariant must hold: %v", invErr)
		}
	})
}
