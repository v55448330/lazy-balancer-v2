package services

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

func p3w3_10RunPrecheck(t *testing.T, directives, clientIP, uri, method string, headers map[string]string) bool {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(withoutAuditDirectives(directives)))
	if err != nil {
		t.Fatalf("precheck directives rejected: %v", err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(clientIP, 8080, "127.0.0.1", 80)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "site.test")
	for k, v := range headers {
		tx.AddRequestHeader(k, v)
	}
	return tx.ProcessRequestHeaders() != nil
}

func p3w3_10CustomHitCount(rules []SiteTestRuleHit) int {
	n := 0
	for _, r := range rules {
		if r.IsCustom {
			n++
		}
	}
	return n
}

func TestP3SimPrecheckBlocksBeforeEarlierCustomRules(t *testing.T) {
	t.Run("blacklist_on_later_policy", func(t *testing.T) {
		setupIsolatedDB(t)
		seedSiteTestSite(t)
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_blacklist) VALUES (9501,'后位黑名单策略','off','stage1',1,'[]','["203.0.113.9"]')`)
		pA := policyByID(t, 1)
		pB := policyByID(t, 9501)
		ctx := siteTestCtx(t)
		req := CustomRuleSampleRequest{Method: "POST", URI: "/admin", ClientIP: "203.0.113.9"}

		precheck := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{pA, pB}, "r1", ctx))
		if !p3w3_10RunPrecheck(t, precheck, req.ClientIP, req.URI, req.Method, nil) {
			t.Fatal("premise failed: real IP precheck did not interrupt the request")
		}

		res := mustSimulate(t, ctx, []*models.SecurityPolicy{pA, pB}, req)
		if res.Outcome != "blocked" || res.BlockedBy != pB.Name || res.Policies[1].Status != SiteTestStatusHit || p3w3_10CustomHitCount(res.Policies[0].Rules) != 0 {
			t.Errorf("precheck block must win before any policy custom rules: got outcome=%s blocked_by=%q pA_status=%s pA_custom_hits=%d pB_status=%s, want blocked_by=%q pB_status=hit and zero custom rule hits on policy A",
				res.Outcome, res.BlockedBy, res.Policies[0].Status, p3w3_10CustomHitCount(res.Policies[0].Rules), res.Policies[1].Status, pB.Name)
		}
	})

	t.Run("geoip_on_later_policy", func(t *testing.T) {
		setupIsolatedDB(t)
		seedSiteTestSite(t)
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,geoip_mode,geoip_countries) VALUES (9502,'后位地域策略','off','stage1',1,'[]','deny','["United States"]')`)
		oldLoc := siteTestLocOf
		siteTestLocOf = func(string) string { return "United States" }
		t.Cleanup(func() { siteTestLocOf = oldLoc })

		pA := policyByID(t, 1)
		pB := policyByID(t, 9502)
		ctx := siteTestCtx(t)
		req := CustomRuleSampleRequest{Method: "POST", URI: "/admin", ClientIP: "203.0.113.10"}

		precheck := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{pA, pB}, "r1", ctx))
		if !p3w3_10RunPrecheck(t, precheck, req.ClientIP, req.URI, req.Method, map[string]string{"X-LB-GeoIP-Loc": "United States"}) {
			t.Fatal("premise failed: real GeoIP precheck chain did not interrupt the request")
		}

		res := mustSimulate(t, ctx, []*models.SecurityPolicy{pA, pB}, req)
		if res.Outcome != "blocked" || res.BlockedBy != pB.Name || res.Policies[1].Status != SiteTestStatusHit || p3w3_10CustomHitCount(res.Policies[0].Rules) != 0 {
			t.Errorf("GeoIP precheck block must win before any policy custom rules: got outcome=%s blocked_by=%q pA_status=%s pA_custom_hits=%d pB_status=%s, want blocked_by=%q pB_status=hit and zero custom rule hits on policy A",
				res.Outcome, res.BlockedBy, res.Policies[0].Status, p3w3_10CustomHitCount(res.Policies[0].Rules), res.Policies[1].Status, pB.Name)
		}
	})
}

func TestP3SimPrecheckOrderControl(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_blacklist) VALUES (9503,'后位黑名单策略','off','stage1',1,'[]','["203.0.113.9"]')`)
	pA := policyByID(t, 1)
	pB := policyByID(t, 9503)
	ctx := siteTestCtx(t)

	t.Run("later_blacklist_miss_lets_custom_rule_block", func(t *testing.T) {
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{pA, pB}, CustomRuleSampleRequest{Method: "POST", URI: "/admin", ClientIP: "198.51.100.7"})
		if res.Outcome != "blocked" || res.BlockedBy != pA.Name || res.Policies[0].Status != SiteTestStatusHit || res.Policies[1].Status != SiteTestStatusNotExecuted {
			t.Fatalf("expected policy A custom rule block with policy B not_executed: got outcome=%s blocked_by=%q statuses=%s,%s",
				res.Outcome, res.BlockedBy, res.Policies[0].Status, res.Policies[1].Status)
		}
	})

	t.Run("first_policy_precheck_block_still_first", func(t *testing.T) {
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{pB, pA}, CustomRuleSampleRequest{Method: "POST", URI: "/admin", ClientIP: "203.0.113.9"})
		if res.Outcome != "blocked" || res.BlockedBy != pB.Name || res.Policies[0].Status != SiteTestStatusHit || res.Policies[1].Status != SiteTestStatusNotExecuted {
			t.Fatalf("expected first policy precheck block with second policy not_executed: got outcome=%s blocked_by=%q statuses=%s,%s",
				res.Outcome, res.BlockedBy, res.Policies[0].Status, res.Policies[1].Status)
		}
	})
}
