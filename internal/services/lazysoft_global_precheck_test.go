package services

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// 托管 IP 情报是主节点下发的全局 HTTP 防护输入：无需逐策略引用也进入每条规则的
// 预检；同一条规则上的信任仍然只豁免该规则，不能扩散到其它规则。
func TestBuildIPPrecheckDirectives_globalManagedFeedAndPerRuleTrust(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	// Given only the managed feed and no policy reference. Then every HTTP precheck emits it,
	// including a rule with no bound security policy at all.
	chain, err := buildHTTPHandleChain(
		SingleRuleConfig{CaddyID: "lb_global", Protocol: "http", ListenPort: 80, GlobalRequestBodyMaxSizeMB: 128, HealthCheckInterval: 10, HealthCheckTimeout: 2, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2},
		[]UpstreamConfig{{Host: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true}},
		&securityPolicyContext{securityLibsOK: true},
	)
	if err != nil {
		t.Fatalf("build policy-free HTTP rule: %v", err)
	}
	chainJSON, err := json.Marshal(chain)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(chainJSON), "Managed Defense Service IP feed") {
		t.Fatalf("policy-free HTTP rule did not receive the global precheck: %s", chainJSON)
	}
	directives := mustDirectives(buildIPPrecheckDirectives(nil, "lb_global"))
	if !strings.Contains(directives, `"id:14,phase:1,deny`) {
		t.Fatalf("global managed feed is missing from an unreferenced HTTP precheck:\n%s", directives)
	}
	ids, interrupted := runEngineTxMatchedRuleIDs(t, directives, "203.0.113.9")
	if !interrupted || !matchedIDsContain(ids, 14) {
		t.Fatalf("managed source must be denied in precheck: ids=%v interrupted=%v", ids, interrupted)
	}

	// When this rule trusts the source, the global deny is evaluated as detection-only.
	trust := &models.SecurityPolicy{
		Name: "per-rule trust", Mode: "blocking", PolicyType: models.PolicyTypeStage2,
		IPWhitelistEnabled: true, IPWhitelist: json.RawMessage(`["203.0.113.9"]`),
	}
	trustedDirectives := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{trust}, "lb_trusted"))
	trustedIDs, trustedInterrupted := runEngineTxMatchedRuleIDs(t, trustedDirectives, "203.0.113.9")
	if trustedInterrupted || !matchedIDsContain(trustedIDs, 14) {
		t.Fatalf("per-rule trust must retain detection without blocking: ids=%v interrupted=%v", trustedIDs, trustedInterrupted)
	}

	// A different rule without that trust is still blocked: trust did not become global.
	otherIDs, otherInterrupted := runEngineTxMatchedRuleIDs(t,
		mustDirectives(buildIPPrecheckDirectives(nil, "lb_other")), "203.0.113.9")
	if !otherInterrupted || !matchedIDsContain(otherIDs, 14) {
		t.Fatalf("trust leaked to another rule: ids=%v interrupted=%v", otherIDs, otherInterrupted)
	}

	// Existing allow-mode global exemption still bypasses the managed feed on this rule.
	allow := &models.SecurityPolicy{
		Name: "allow mode", Mode: "blocking", PolicyType: models.PolicyTypeStage2,
		IPACLEnabled: true, IPACLMode: "allow", IPACLList: `["203.0.113.9"]`,
	}
	allowDirectives := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{allow}, "lb_allow"))
	if !strings.Contains(allowDirectives, `"id:14,phase:1,deny`) {
		t.Fatalf("allow-mode regression shape lost the managed feed:\n%s", allowDirectives)
	}
	if _, allowInterrupted := runEngineTxMatchedRuleIDs(t, allowDirectives, "203.0.113.9"); allowInterrupted {
		t.Fatal("the rule's existing global allow exemption must bypass the managed feed")
	}

	// Losing entitlement suppresses the paid global feed without breaking config rendering.
	entitlement.SetProvider(nil)
	if got := mustDirectives(buildIPPrecheckDirectives(nil, "lb_community")); got != "" {
		t.Fatalf("community rendering must not retain the paid feed:\n%s", got)
	}
}

func TestBuildIPPrecheckDirectives_globalManagedFeedFailsVisibleWhenSnapshotIsLost(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".iplist", ".iplist.fast"} {
		if err := os.Remove(filepath.Join(wafDir, "threat-lazysoft_tier1"+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if _, err := buildIPPrecheckDirectives(nil, "lb_lost"); err == nil {
		t.Fatal("a non-empty last-known-good feed whose files disappeared must not fail open")
	}
}
