package services

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/wafiplist"
)

func TestScenarioSiteScale_ManualModeUnlistedNewSiteUsesManualTier(t *testing.T) {
	// Given: 专业版 traffic_autotune 权益已开通，CC 规模方式为 manual；已有站点 lb_existing 已写入手动档 business，
	// 之后新建的 HTTP 站点 lb_new 尚无逐站 Sites 覆盖，流量预估为 personal。
	stubAutotuneLicense(t, true)
	intent := models.DefaultSecurityScenarioIntent()
	ccParams, err := json.Marshal(map[string]any{"scale_mode": "manual"})
	if err != nil {
		t.Fatal(err)
	}
	intent.Params[models.SecurityScenarioCC] = ccParams
	intent.Sites["lb_existing"] = json.RawMessage(`{"scale":"business"}`)
	est := scenarioTrafficEstimate{Scale: models.SecurityScenarioScalePersonal, RPS: 20, Available: true}

	// When: 计算未单独覆盖的新站点 lb_new 的生效规模与来源。
	scale, source, _, err := scenarioSiteScale(scenarioSite{CaddyID: "lb_new"}, intent, est)
	if err != nil {
		t.Fatalf("scenarioSiteScale new site: %v", err)
	}
	// Then: 按手动规模档生效（manual/business），不得退回自动预估 auto/personal。
	if source != ScenarioScaleSourceManual || scale != models.SecurityScenarioScaleBusiness {
		t.Errorf("scale_mode=manual 下未单独覆盖的新站点应继承手动档 manual/business，实际 scale=%s source=%s", scale, source)
	}

	// When: 站点单独显式指定手动档 api。
	intent.Sites["lb_override"] = json.RawMessage(`{"scale":"api"}`)
	scOverride, srcOverride, _, err := scenarioSiteScale(scenarioSite{CaddyID: "lb_override"}, intent, est)
	// Then: 单独显式覆盖优先于共享手动默认档。
	if err != nil || scOverride != models.SecurityScenarioScaleAPI || srcOverride != ScenarioScaleSourceManual {
		t.Errorf("站点单独显式 scale=api 应优先，实际 scale=%s source=%s err=%v", scOverride, srcOverride, err)
	}

	// When（对照）: scale_mode=smart 且持自动预估权益时，未指定站点走自动预估。
	smartParams, _ := json.Marshal(map[string]any{"scale_mode": "smart"})
	intent.Params[models.SecurityScenarioCC] = smartParams
	scSmart, srcSmart, _, err := scenarioSiteScale(scenarioSite{CaddyID: "lb_smart"}, intent, est)
	// Then: smart 模式仍返回 auto/personal。
	if err != nil || scSmart != models.SecurityScenarioScalePersonal || srcSmart != ScenarioScaleSourceAuto {
		t.Errorf("scale_mode=smart 对照应走 auto/personal，实际 scale=%s source=%s err=%v", scSmart, srcSmart, err)
	}
}

func TestSimulateRuleSecurity_ACLAllowMemberExemptsGeoIPLikeEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	oldDir := IPListDataDir
	oldPrefix := wafiplist.AllowedPathPrefix
	IPListDataDir = t.TempDir()
	wafiplist.AllowedPathPrefix = IPListDataDir + string(filepath.Separator)
	ResetIPListProjectionStateForTest()
	t.Cleanup(func() {
		ResetIPListProjectionStateForTest()
		IPListDataDir = oldDir
		wafiplist.AllowedPathPrefix = oldPrefix
	})

	// Given: 策略 973 同配 ACL allow 交集与 GeoIP 拒绝 US；975 纯 ACL allow；974 纯 GeoIP deny；976 ACL allow 叠加显式黑名单。
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,geoip_mode,geoip_countries) VALUES (973,'允许加地域','off','stage1',1,'[]',1,'allow','["203.0.113.0/24"]','deny','["United States"]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,geoip_mode,geoip_countries) VALUES (974,'仅地域拒绝','off','stage1',1,'[]','deny','["United States"]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,geoip_mode,geoip_countries) VALUES (975,'仅允许名单','off','stage1',1,'[]',1,'allow','["203.0.113.0/24"]','off','[]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,ip_blacklist,geoip_mode,geoip_countries) VALUES (976,'允许加黑名单','off','stage1',1,'[]',1,'allow','["203.0.113.0/24"]','["203.0.113.77"]','deny','["United States"]')`)
	oldLoc := siteTestLocOf
	siteTestLocOf = func(string) string { return "United States" }
	t.Cleanup(func() { siteTestLocOf = oldLoc })

	ctx := siteTestCtx(t)
	p973 := policyByID(t, 973)
	p974 := policyByID(t, 974)
	p975 := policyByID(t, 975)
	p976 := policyByID(t, 976)
	locHdr := map[string]string{"X-LB-GeoIP-Loc": "United States"}

	t.Run("single_policy_allow_member_passes_like_engine", func(t *testing.T) {
		// When: allow 交集内来源 203.0.113.5 命中 United States。
		ip := "203.0.113.5"
		pre := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p973}, "r1", ctx))
		preInter, preIDs := runEngineDirectives(t, pre, sampleRequest{Method: "GET", URI: "/", ClientIP: ip, Headers: locHdr}, "")
		polInter, _ := runPolicyEngine(t, p973, false, sampleRequest{Method: "GET", URI: "/", ClientIP: ip, Headers: locHdr}, "")
		sim := mustSimulate(t, ctx, []*models.SecurityPolicy{p973}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: ip})

		// Then: 真实预检与策略引擎均放行，模拟器也判 passed。
		if preInter || polInter {
			t.Fatalf("线上引擎应放行交集内来源，但 preInter=%v(precheckIDs=%v) polInter=%v", preInter, preIDs, polInter)
		}
		if sim.Outcome != "passed" {
			t.Errorf("ACL allow 交集内来源 %s 线上放行，模拟应为 passed，实际 outcome=%s blockedBy=%s policies=%+v", ip, sim.Outcome, sim.BlockedBy, sim.Policies)
		}
	})

	t.Run("cross_policy_allow_member_passes_like_engine", func(t *testing.T) {
		// When: 策略 975 提供 allow 交集、策略 974 配 GeoIP 拒绝，交集内来源 203.0.113.5。
		ip := "203.0.113.5"
		pre := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p975, p974}, "r1", ctx))
		preInter, preIDs := runEngineDirectives(t, pre, sampleRequest{Method: "GET", URI: "/", ClientIP: ip, Headers: locHdr}, "")
		sim := mustSimulate(t, ctx, []*models.SecurityPolicy{p975, p974}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: ip})

		// Then: 线上预检放行，模拟同样判 passed。
		if preInter {
			t.Fatalf("跨策略 allow 交集豁免应放行，实际预检中断 ids=%v", preIDs)
		}
		if sim.Outcome != "passed" {
			t.Errorf("跨策略 allow 交集内来源 %s 线上放行，模拟应为 passed，实际 outcome=%s blockedBy=%s policies=%+v", ip, sim.Outcome, sim.BlockedBy, sim.Policies)
		}
	})

	t.Run("non_member_still_blocked_by_geoip", func(t *testing.T) {
		// When（对照）: 不在任何 allow 名单内的来源 198.51.100.9 命中 GeoIP deny。
		ip := "198.51.100.9"
		pre := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p974}, "r1", ctx))
		preInter, _ := runEngineDirectives(t, pre, sampleRequest{Method: "GET", URI: "/", ClientIP: ip, Headers: locHdr}, "")
		sim := mustSimulate(t, ctx, []*models.SecurityPolicy{p974}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: ip})

		// Then: 线上与模拟一致拦截。
		if !preInter || sim.Outcome != "blocked" {
			t.Errorf("非 allow 成员应被地域拦截：preInter=%v sim.Outcome=%s", preInter, sim.Outcome)
		}
	})

	t.Run("blacklist_member_still_blocked_before_exemption", func(t *testing.T) {
		// When（边界对照）: 同时在 allow 名单与显式黑名单中的来源 203.0.113.77。
		ip := "203.0.113.77"
		pre := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p976}, "r1", ctx))
		preInter, _ := runEngineDirectives(t, pre, sampleRequest{Method: "GET", URI: "/", ClientIP: ip, Headers: locHdr}, "")
		sim := mustSimulate(t, ctx, []*models.SecurityPolicy{p976}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: ip})

		// Then: 黑名单先于 allow 豁免执行，两侧均拦截。
		if !preInter || sim.Outcome != "blocked" {
			t.Errorf("显式黑名单命中应先于 allow 豁免拦截：preInter=%v sim.Outcome=%s", preInter, sim.Outcome)
		}
	})
}
