package services

import (
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/wafiplist"
)

func autobanObsAllOffIntent() models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled = map[string]bool{}
	for _, k := range SecurityScenarioCatalogKeys() {
		in.Enabled[k] = false
	}
	return in
}

func autobanObsPrecheckDecision(t *testing.T, pols []*models.SecurityPolicy, caddyID, clientIP, host string) (bool, int) {
	t.Helper()
	directives := mustDirectives(buildIPPrecheckDirectives(pols, caddyID))
	waf := newPrecheckBehaviorWAF(t, directives)
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection(clientIP, 23456, "127.0.0.1", 443)
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	tx.AddRequestHeader("Host", host)
	it := tx.ProcessRequestHeaders()
	if it != nil {
		return true, it.Status
	}
	return false, 0
}

func TestSecurityScenarioAutoban_ObserveModeDoesNotBlockExistingBans(t *testing.T) {
	for _, variant := range []string{"global_mode", "mode_override"} {
		t.Run(variant, func(t *testing.T) {
			// Given：自动封禁先在拦截档生效，系统自动封禁名单内已存在一条未到期封禁 IP。
			stubSecurityLibsAvailable(t)
			oldDir := IPListDataDir
			oldPrefix := wafiplist.AllowedPathPrefix
			IPListDataDir = t.TempDir()
			wafiplist.AllowedPathPrefix = IPListDataDir + string(filepath.Separator)
			t.Cleanup(func() {
				IPListDataDir = oldDir
				wafiplist.AllowedPathPrefix = oldPrefix
			})
			ResetIPListProjectionStateForTest()
			t.Cleanup(ResetIPListProjectionStateForTest)
			scenarioTestEnv(t)
			seedScenarioSite(t, 51, "lb_ab_obs_guard", "http", "ab-obs-guard.test")

			base := autobanObsAllOffIntent()
			base.Enabled[models.SecurityScenarioAutoban] = true
			if _, err := ApplySecurityScenarios(base, false, 1); err != nil {
				t.Fatalf("apply blocking autoban: %v", err)
			}
			var sysListID int64
			if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=1`, AutobanPresetListName).Scan(&sysListID); err != nil {
				t.Fatalf("find system autoban list: %v", err)
			}
			if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`, `[{"value":"203.0.113.66","remark":"existing-ban"}]`, sysListID); err != nil {
				t.Fatal(err)
			}
			ResetIPListProjectionStateForTest()

			baselineBlocked, baselineStatus := autobanObsPrecheckDecision(t, GetSecurityPoliciesForRule("lb_ab_obs_guard"), "lb_ab_obs_guard", "203.0.113.66", "ab-obs-guard.test")
			if !baselineBlocked {
				t.Fatalf("前置夹具不成立：拦截档下阶段 1 预检未拦截名单内既有封禁 IP（blocked=%v status=%d）", baselineBlocked, baselineStatus)
			}

			// When：分别经全局 mode=detection 与 mode_overrides.autoban=detection 切入观察档并应用。
			obs := base
			obs.ModeOverrides = map[string]string{}
			if variant == "global_mode" {
				obs.Mode = scenarioModeDetection
			} else {
				obs.ModeOverrides[models.SecurityScenarioAutoban] = scenarioModeDetection
			}
			if _, err := ApplySecurityScenarios(obs, false, 1); err != nil {
				t.Fatalf("apply observation autoban: %v", err)
			}

			// Then：观察档只停止新增封禁（dry_run=1）且不硬拦名单内既有 IP；名单数据本身保留不丢。
			var dryRun int
			if err := db.DB.QueryRow(`SELECT COALESCE(autoban_dry_run,0) FROM global_config WHERE id=1`).Scan(&dryRun); err != nil {
				t.Fatal(err)
			}
			if dryRun != 1 {
				t.Errorf("观察档 global_config.autoban_dry_run=%d，期望 1", dryRun)
			}
			var entries string
			if err := db.DB.QueryRow(`SELECT COALESCE(entries,'') FROM security_ip_lists WHERE id=?`, sysListID).Scan(&entries); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(entries, "203.0.113.66") {
				t.Errorf("观察档下自动封禁名单丢失既有封禁条目（entries=%s），切观察不应清空名单数据", entries)
			}

			pols := GetSecurityPoliciesForRule("lb_ab_obs_guard")
			abIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioAutoban)
			if len(abIDs) != 1 {
				t.Fatalf("自动封禁托管策略行数=%d，期望 1", len(abIDs))
			}
			for _, p := range pols {
				if p != nil && int64(p.ID) == abIDs[0] && p.IPACLEnabled {
					t.Errorf("观察档下自动封禁托管策略行 #%d 仍 IPACLEnabled=true（观察档应关闭该拦截 ACL 开关）", abIDs[0])
				}
			}

			bannedBlocked, bannedStatus := autobanObsPrecheckDecision(t, pols, "lb_ab_obs_guard", "203.0.113.66", "ab-obs-guard.test")
			if bannedBlocked {
				t.Errorf("观察档不一致：autoban_dry_run=1 但真实 Coraza 阶段 1 预检仍对既有封禁 IP 203.0.113.66 硬拦截（status=%d）", bannedStatus)
			}
			cleanBlocked, _ := autobanObsPrecheckDecision(t, pols, "lb_ab_obs_guard", "203.0.113.99", "ab-obs-guard.test")
			if cleanBlocked {
				t.Errorf("对照失败：非名单 IP 203.0.113.99 在观察档下也被阶段 1 预检拦截")
			}

			// Then（可逆恢复）：切回拦截档后策略行 ACL 重新启用，保留的既有封禁 IP 恢复拦截。
			back := base
			back.Mode = models.SecurityScenarioModeBlocking
			back.ModeOverrides = map[string]string{}
			if _, err := ApplySecurityScenarios(back, false, 1); err != nil {
				t.Fatalf("re-apply blocking autoban: %v", err)
			}
			if err := db.DB.QueryRow(`SELECT COALESCE(autoban_dry_run,0) FROM global_config WHERE id=1`).Scan(&dryRun); err != nil {
				t.Fatal(err)
			}
			polsBack := GetSecurityPoliciesForRule("lb_ab_obs_guard")
			aclRestored := false
			for _, p := range polsBack {
				if p != nil && int64(p.ID) == abIDs[0] && p.IPACLEnabled {
					aclRestored = true
				}
			}
			if dryRun != 0 || !aclRestored {
				t.Errorf("切回拦截档未恢复自动封禁 ACL：dry_run=%d aclEnabled=%v", dryRun, aclRestored)
			}
			restoredBlocked, _ := autobanObsPrecheckDecision(t, polsBack, "lb_ab_obs_guard", "203.0.113.66", "ab-obs-guard.test")
			if !restoredBlocked {
				t.Errorf("切回拦截档后既有封禁 IP 203.0.113.66 未恢复阶段 1 预检拦截（名单条目应已保留）")
			}
		})
	}
}
