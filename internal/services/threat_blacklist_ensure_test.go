package services

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestEnsureThreatBlacklistListCreatesAndClaimsManualList(t *testing.T) {
	scenarioTestEnv(t)
	// 全新库或尚未创建手动黑名单名单的环境：只启用威胁情报场景写入时也必须建出共享黑名单并归属场景。
	if _, err := db.DB.Exec(`DELETE FROM security_ip_lists WHERE name IN (?, ?)`,
		db.DefaultManualBlacklistListSeedName, db.DefaultThreatExtraListSeedName); err != nil {
		t.Fatal(err)
	}
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	manualID := int64(0)
	autobanID := int64(0)
	extraID := int64(0)
	writes := []*scenarioPlanPolicyWrite{{
		scenarioKey: models.SecurityScenarioThreatIntel,
		policy:      models.SecurityPolicy{Name: db.SecurityScenarioPolicyNameThreatIntel, PolicyType: "stage1"},
	}}
	ensureListsForWritesTx(tx, writes, 1, &manualID, &autobanID, &extraID)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	var scenarioKey string
	if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_ip_lists WHERE name=?`, db.DefaultManualBlacklistListSeedName).Scan(&scenarioKey); err != nil {
		t.Fatalf("只启用威胁情报也必须创建共享手动黑名单名单: %v", err)
	}
	if scenarioKey != models.SecurityScenarioThreatIntel {
		t.Fatalf("共享黑名单名单 scenario_key = %q, want threatIntel（禁删保护与快捷弹框场景标签）", scenarioKey)
	}
	if manualID <= 0 {
		t.Fatalf("回填 manualID 必须为正数 id，实得 %d", manualID)
	}
	var extraCount int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=?`, db.DefaultThreatExtraListSeedName).Scan(&extraCount); err != nil {
		t.Fatal(err)
	}
	if extraCount != 0 {
		t.Fatalf("已废弃的额外地址名单不应再被新建，count=%d", extraCount)
	}
}

func TestScenarioViewUnsupportedMatchesHTTPTLSSkipRules(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 901, "site-http-plain", "http", "plain.example.com")
	seedScenarioSite(t, 902, "site-tcp", "tcp", "tcp.example.com")

	hasUnsupported := func(key string) (bool, bool) {
		v, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatalf("view: %v", err)
		}
		for _, st := range v.Sites {
			if st.CaddyID != "site-http-plain" {
				continue
			}
			for _, u := range st.Unsupported {
				if u == key {
					return true, st.EnableTLS
				}
			}
			return false, st.EnableTLS
		}
		t.Fatal("missing seeded http site in view")
		return false, false
	}

	// HSTS 开（standard 档默认开 HSTS）：无 TLS 站点不能绑开 HSTS 的安全头策略，视图须标不支持且 enable_tls=false。
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled[models.SecurityScenarioResponseHeaders] = true
	if err := SaveSecurityScenarioIntent(in, 1); err != nil {
		t.Fatal(err)
	}
	uns, enableTLS := hasUnsupported(models.SecurityScenarioResponseHeaders)
	if enableTLS {
		t.Fatal("seeded plain HTTP site must have enable_tls=false")
	}
	if !uns {
		t.Fatal("开 HSTS 时无 TLS 站点必须与 apply 跳过绑定规则同源，出现在 sites[].unsupported 中")
	}

	// HSTS 关：无 TLS 站点仍可绑定并只下发非 HSTS 头，不应标为不支持。
	in.Params[models.SecurityScenarioResponseHeaders], _ = json.Marshal(map[string]any{"hsts_enabled": false})
	if err := SaveSecurityScenarioIntent(in, 1); err != nil {
		t.Fatal(err)
	}
	uns, _ = hasUnsupported(models.SecurityScenarioResponseHeaders)
	if uns {
		t.Fatal("HSTS 关闭时无 TLS 站点可正常绑定非 HSTS 头，不得标不支持")
	}
}
