package services

import (
	"testing"

	"lazy-balancer-v2/internal/models"
)

func p3w3_10SimHasRuleID(rules []SiteTestRuleHit, id int) bool {
	for _, r := range rules {
		if r.RuleID == id {
			return true
		}
	}
	return false
}

func TestP3SimCustomRulesStopEvaluatingAfterBlockInterrupt(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	cond := `[{"target":"uri","operator":"contains","pattern":"admin"}]`
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (320,'先拦截','block','and',?)`, cond)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (321,'后记录','log','and',?)`, cond)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (341,'先拦后记策略','blocking','waf',1,'[320,321]')`)

	p := policyByID(t, 341)
	req := CustomRuleSampleRequest{Method: "GET", URI: "/admin", ClientIP: "203.0.113.9"}
	engInter, engIDs := runPolicyEngine(t, p, false, sampleRequest{Method: req.Method, URI: req.URI, ClientIP: req.ClientIP}, "")
	if !engInter || !matchedRule(engIDs, 10320) || matchedRule(engIDs, 10321) {
		t.Fatalf("premise failed: engine matched ids=%v interrupted=%v, want 10320 only and interrupted", engIDs, engInter)
	}

	res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, req)
	if res.Outcome != "blocked" || !p3w3_10SimHasRuleID(res.Policies[0].Rules, 10320) || p3w3_10SimHasRuleID(res.Policies[0].Rules, 10321) {
		t.Errorf("rules after block interrupt must not be evaluated or reported as hit: got outcome=%s rules=%+v, want rule 10320 only (rule 10321 absent)",
			res.Outcome, res.Policies[0].Rules)
	}
}

func TestP3SimCustomRulesNonInterruptingControl(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	cond := `[{"target":"uri","operator":"contains","pattern":"admin"}]`
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (318,'先记录','log','and',?)`, cond)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (320,'后拦截','block','and',?)`, cond)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (342,'先记后拦策略','blocking','waf',1,'[318,320]')`)
	p := policyByID(t, 342)
	ctx := siteTestCtx(t)

	t.Run("log_before_block_still_listed", func(t *testing.T) {
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/admin", ClientIP: "203.0.113.9"})
		if res.Outcome != "blocked" || !p3w3_10SimHasRuleID(res.Policies[0].Rules, 10318) || !p3w3_10SimHasRuleID(res.Policies[0].Rules, 10320) {
			t.Fatalf("log rule evaluated before block must be listed together with block rule: outcome=%s rules=%+v", res.Outcome, res.Policies[0].Rules)
		}
	})

	t.Run("missed_rules_report_no_hit", func(t *testing.T) {
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/public", ClientIP: "203.0.113.9"})
		if res.Outcome != "passed" || len(res.Policies[0].Rules) != 0 {
			t.Fatalf("non-matching request should pass with no rule hits: outcome=%s rules=%+v", res.Outcome, res.Policies[0].Rules)
		}
	})
}
