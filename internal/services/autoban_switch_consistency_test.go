package services

import (
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

const autobanSwitchSyncCaddyID = "lb_ab_switch_sync_site"

func setupAutobanSwitchSyncEnv(t *testing.T) (*autobanConvergeSpy, *int) {
	t.Helper()
	scenarioTestEnv(t)
	spy := installAutobanConvergeSpy(t, func() (IPListProjectionOutcome, error) { return ProjectionFallback, nil })
	sceneReloads := new(int)
	oldSceneReloader := securityScenarioReloader
	securityScenarioReloader = func() error { *sceneReloads++; return nil }
	t.Cleanup(func() { securityScenarioReloader = oldSceneReloader })

	clearPending := func() {
		autobanMu.Lock()
		autobanReloadPending = false
		autobanMu.Unlock()
	}
	clearPending()
	t.Cleanup(clearPending)

	seedScenarioSite(t, 41, autobanSwitchSyncCaddyID, "http", "ab-switch-sync.example.test")
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id, host, port, weight, enabled, protocol) VALUES (?,?,?,1,1,'http')`, autobanSwitchSyncCaddyID, "127.0.0.1", 19441); err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	applySceneAutobanForSwitch(t, true)
	return spy, sceneReloads
}

func applySceneAutobanForSwitch(t *testing.T, enabled bool) {
	t.Helper()
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioAutoban] = enabled
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply scenario autoban=%v: %v", enabled, err)
	}
}

func setEventAutobanForSwitch(t *testing.T, enabled bool) {
	t.Helper()
	cfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read autoban config: %v", err)
	}
	cfg.Enabled = enabled
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("event page SetAutobanConfig(enabled=%v): %v", enabled, err)
	}
}

func TestSetAutobanConfig_AppliesCaddyConfigOnToggle(t *testing.T) {
	spy, sceneReloads := setupAutobanSwitchSyncEnv(t)
	if cfg, err := GetAutobanConfig(); err != nil || !cfg.Enabled {
		t.Fatalf("precondition: initial autoban should be enabled (cfg=%+v err=%v)", cfg, err)
	}

	// 关闭：即使名单无增删/到期变化，引擎配置也须收到新配置下发。
	spy.reloads, *sceneReloads, spy.refreshes = 0, 0, 0
	setEventAutobanForSwitch(t, false)
	if got := spy.reloads + *sceneReloads; got < 1 {
		t.Errorf("关闭自动封禁后 Caddy 配置重载/应用回调次数=%d (autobanReloads=%d sceneReloads=%d projections=%d), want >=1；Caddy 仍在跑旧策略",
			got, spy.reloads, *sceneReloads, spy.refreshes)
	}

	// 重新开启：同样必须触发一次配置应用。
	spy.reloads, *sceneReloads, spy.refreshes = 0, 0, 0
	setEventAutobanForSwitch(t, true)
	if got := spy.reloads + *sceneReloads; got < 1 {
		t.Errorf("重新开启自动封禁后 Caddy 配置重载/应用回调次数=%d (autobanReloads=%d sceneReloads=%d projections=%d), want >=1；引擎不会重新加载封禁策略",
			got, spy.reloads, *sceneReloads, spy.refreshes)
	}
}

func assertAutobanAllSourcesMatch(t *testing.T, want bool, stage string) {
	t.Helper()
	cfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("GetAutobanConfig: %v", err)
	}
	if cfg.Enabled != want {
		t.Errorf("%s: 事件页开关(global autoban_enabled / GetAutobanConfig)=%v, want %v", stage, cfg.Enabled, want)
	}

	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("GetSecurityScenarioView: %v", err)
	}
	if got := view.Intent.Enabled[models.SecurityScenarioAutoban]; got != want {
		t.Errorf("%s: 场景意图开关 view.Intent.Enabled[autoban]=%v, want %v（跨页开关状态分裂）", stage, got, want)
	}
	for _, s := range view.Scenarios {
		if s.Key == models.SecurityScenarioAutoban && s.Enabled != want {
			t.Errorf("%s: 场景卡片启用标签 scenarios[autoban].Enabled=%v, want %v", stage, s.Enabled, want)
		}
	}

	var boundEnabled int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies p
		JOIN security_policy_bindings b ON b.policy_id = p.id
		WHERE b.rule_caddy_id = ? AND COALESCE(p.scenario_key,'') = ? AND COALESCE(p.enabled,0) = 1`,
		autobanSwitchSyncCaddyID, models.SecurityScenarioAutoban).Scan(&boundEnabled); err != nil {
		t.Fatalf("count bound enabled autoban policies: %v", err)
	}
	if got := boundEnabled > 0; got != want {
		t.Errorf("%s: 引擎有效引用面（启用且绑定到站点）含 autoban 策略=%v (rows=%d), want %v", stage, got, boundEnabled, want)
	}
}

func TestAutobanSwitch_CrossPageEntriesStayConsistent(t *testing.T) {
	t.Run("场景页关闭后从事件页开启", func(t *testing.T) {
		setupAutobanSwitchSyncEnv(t)
		applySceneAutobanForSwitch(t, false)
		assertAutobanAllSourcesMatch(t, false, "场景页关闭后")

		setEventAutobanForSwitch(t, true)
		assertAutobanAllSourcesMatch(t, true, "事件页开启后")
	})

	t.Run("场景页开启后从事件页关闭", func(t *testing.T) {
		setupAutobanSwitchSyncEnv(t)
		setEventAutobanForSwitch(t, false)
		assertAutobanAllSourcesMatch(t, false, "事件页关闭后")
	})
}
