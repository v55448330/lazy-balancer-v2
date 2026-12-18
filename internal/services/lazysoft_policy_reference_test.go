package services

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// Lazy 地址库只通过策略的既有 IP ACL 名单引用生效。安装内容本身不得给未绑定、
// 未引用的 HTTP 规则增加全局预检；绑定 deny 策略后则由该策略的 ACL 链拦截。
func TestBuildIPPrecheckDirectives_lazyAddressLibraryRequiresBoundPolicyReference(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}

	// Given an installed Lazy address library but no policy reference.
	// When an unbound HTTP rule is rendered. Then no global managed deny is emitted.
	unbound, err := buildHTTPHandleChain(
		SingleRuleConfig{CaddyID: "lb_unbound", Protocol: "http", ListenPort: 80, GlobalRequestBodyMaxSizeMB: 128, HealthCheckInterval: 10, HealthCheckTimeout: 2, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2},
		[]UpstreamConfig{{Host: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true}},
		&securityPolicyContext{securityLibsOK: true},
	)
	if err != nil {
		t.Fatalf("render unbound rule: %v", err)
	}
	encoded, err := json.Marshal(unbound)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "id:14") || strings.Contains(string(encoded), "Managed Defense Service IP feed") {
		t.Fatalf("installed content must not create a global precheck: %s", encoded)
	}
	if got := mustDirectives(buildIPPrecheckDirectives(nil, "lb_unbound")); got != "" {
		t.Fatalf("unreferenced precheck must be empty, got:\n%s", got)
	}

	// Given a bound deny policy referencing the installed tier-1 list.
	var listID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.CommercialSystemLists()[0].Name).Scan(&listID); err != nil {
		t.Fatal(err)
	}
	const policyID = 41
	policy := &models.SecurityPolicy{
		ID: policyID, Name: "lazy-tier1", Mode: "blocking", PolicyType: models.PolicyTypeStage1, AnomalyThreshold: 5,
		IPACLEnabled: true, IPACLMode: "deny", IPACLList: `[]`, IPACLListRefs: fmt.Sprintf(`[%d]`, listID),
		IPBlacklist: json.RawMessage(`[]`), IPWhitelist: json.RawMessage(`[]`), CRSRuleGroups: json.RawMessage(`[]`),
		CRSExcludedRules: json.RawMessage(`[]`), CustomRules: json.RawMessage(`[]`), GeoIPCountries: json.RawMessage(`[]`),
	}
	resolvePolicyIPListRefs([]*models.SecurityPolicy{policy}, db.DB)
	directives := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{policy}, "lb_bound"))
	wantID := aclPrecheckRuleBase + policyID
	if !strings.Contains(directives, fmt.Sprintf(`"id:%d,phase:1,deny`, wantID)) {
		t.Fatalf("bound policy ACL rule %d missing:\n%s", wantID, directives)
	}
	if strings.Contains(directives, "id:14") {
		t.Fatalf("policy reference must use the existing ACL renderer, not global id:14:\n%s", directives)
	}
	bound, err := buildHTTPHandleChain(
		SingleRuleConfig{CaddyID: "lb_bound", Protocol: "http", ListenPort: 80, GlobalRequestBodyMaxSizeMB: 128, HealthCheckInterval: 10, HealthCheckTimeout: 2, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2},
		[]UpstreamConfig{{Host: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true}},
		&securityPolicyContext{securityLibsOK: true, policyByRule: map[string][]*models.SecurityPolicy{"lb_bound": {policy}}},
	)
	if err != nil {
		t.Fatalf("render bound rule: %v", err)
	}
	boundJSON, err := json.Marshal(bound)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(boundJSON), fmt.Sprintf(`id:%d`, wantID)) || strings.Contains(string(boundJSON), "id:14") {
		t.Fatalf("bound rule did not use its policy ACL chain: %s", boundJSON)
	}

	// When the real Coraza engine evaluates a listed source. Then the policy ACL denies it.
	ids, interrupted := runEngineTxMatchedRuleIDs(t, directives, "203.0.113.9")
	if !interrupted || !matchedIDsContain(ids, wantID) {
		t.Fatalf("policy reference did not deny through the existing ACL chain: ids=%v interrupted=%v", ids, interrupted)
	}
}
