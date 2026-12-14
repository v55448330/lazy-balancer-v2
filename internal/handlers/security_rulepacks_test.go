package handlers

// 策略的商业规则包选择（PUT /security/policies/:id/rule-packs）：只对内容防护
//（WAF）阶段策略开放；非空选择需要专业版授权；写入即递增集群版本并重新下发
// 配置；详情接口回带选择；清空永远允许。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

func seedRulePackPolicy(t *testing.T, name, policyType string) int64 {
	t.Helper()
	result, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,policy_type,human_verify_mode,enabled) VALUES (?,?,?,'off',1)`,
		name, "blocking", policyType)
	if err != nil {
		t.Fatalf("seed policy %s: %v", name, err)
	}
	id, _ := result.LastInsertId()
	return id
}

func rulePackRouter(h *Handlers) *gin.Engine {
	router := gin.New()
	router.PUT("/security/policies/:id/rule-packs", h.UpdateSecurityPolicyRulePacks)
	router.GET("/security/policies/:id", h.GetSecurityPolicy)
	return router
}

func storedRulePackRefs(t *testing.T, policyID int64) string {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?`, policyID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func clusterVersionForTest(t *testing.T) int64 {
	t.Helper()
	var version int64
	if err := db.DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

func useProEntitlementForRulePacks(t *testing.T) {
	t.Helper()
	rec := &recordingEntitlement{fingerprint: "fp:test", token: "tok-1"}
	entitlement.SetProvider(rec)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
}

func TestUpdateSecurityPolicyRulePacks_writesSelectionBumpsClusterVersionAndFeedsDetail(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := rulePackRouter(h)
	wafID := seedRulePackPolicy(t, "waf-pack", "stage3")
	useProEntitlementForRulePacks(t)
	before := clusterVersionForTest(t)
	refs := `[{"pack_id":"cve-virtual-patches","detection_only":true}]`

	code, data, message := licenseCall(t, router, http.MethodPut, fmt.Sprintf("/security/policies/%d/rule-packs", wafID), `{"rule_pack_refs":`+refs+`}`)
	if code != http.StatusOK {
		t.Fatalf("update rule packs: %d %v", code, message)
	}
	if selections, ok := data["rule_pack_refs"].([]any); !ok || len(selections) != 1 {
		t.Fatalf("应回带规范化后的选择: %v", data["rule_pack_refs"])
	}
	if data["config_reloaded"] != true {
		t.Fatalf("写入后应重新下发配置: %v", data)
	}
	if got := storedRulePackRefs(t, wafID); !strings.Contains(got, "cve-virtual-patches") {
		t.Fatalf("库值未写入: %q", got)
	}
	if got := clusterVersionForTest(t); got != before+1 {
		t.Fatalf("规则包选择是同步列，写入应递增集群版本: %d → %d", before, got)
	}

	// 详情回带选择。
	code, data, message = licenseCall(t, router, http.MethodGet, fmt.Sprintf("/security/policies/%d", wafID), "")
	if code != http.StatusOK {
		t.Fatalf("detail: %d %v", code, message)
	}
	policy := nested(t, data, "policy")
	if selections, ok := policy["rule_pack_refs"].([]any); !ok || len(selections) != 1 {
		t.Fatalf("详情应回带 rule_pack_refs: %v", policy["rule_pack_refs"])
	}

	// 清空：社区版也允许（停用授权后不留死配置）。
	code, data, message = licenseCall(t, router, http.MethodPut, fmt.Sprintf("/security/policies/%d/rule-packs", wafID), `{"rule_pack_refs":[]}`)
	if code != http.StatusOK {
		t.Fatalf("clear: %d %v", code, message)
	}
	if got := storedRulePackRefs(t, wafID); got != "[]" {
		t.Fatalf("清空后库值应为 []: %q", got)
	}
}

func TestUpdateSecurityPolicyRulePacks_refusesWhatItMust(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := rulePackRouter(h)
	wafID := seedRulePackPolicy(t, "waf-pack", "stage3")
	ipID := seedRulePackPolicy(t, "ip-only", "stage1")
	nonEmpty := `{"rule_pack_refs":[{"pack_id":"pack-a"}]}`
	path := func(id int64) string { return fmt.Sprintf("/security/policies/%d/rule-packs", id) }

	cases := map[string]struct {
		arrange  func(t *testing.T)
		path     string
		body     string
		wantCode int
		wantKey  string
	}{
		"策略不存在":      {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(999999), body: nonEmpty, wantCode: http.StatusNotFound, wantKey: "security.policyNotFound"},
		"ID 非规范数字":   {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: "/security/policies/5.0/rule-packs", body: nonEmpty, wantCode: http.StatusBadRequest, wantKey: "security.policyIdInvalid"},
		"非 WAF 阶段策略": {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(ipID), body: nonEmpty, wantCode: http.StatusBadRequest, wantKey: "security.rulePackNeedWafPolicy"},
		"社区版写非空选择":   {arrange: func(t *testing.T) { useCommunityEntitlement(t) }, path: path(wafID), body: nonEmpty, wantCode: http.StatusForbidden, wantKey: "security.rulePackProFeatureRequired"},
		"载荷不是选择数组":   {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(wafID), body: `{"rule_pack_refs":{"pack_id":"x"}}`, wantCode: http.StatusBadRequest, wantKey: "security.rulePackRefsInvalid"},
		"载荷夹带未知字段":   {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(wafID), body: `{"rule_pack_refs":[{"pack_id":"a","rules":[]}]}`, wantCode: http.StatusBadRequest, wantKey: "security.rulePackRefsInvalid"},
		"从节点（主节点写门）": {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t); demoteNode(t) }, path: path(wafID), body: nonEmpty, wantCode: http.StatusForbidden, wantKey: "cluster."},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.arrange(t)
			before := clusterVersionForTest(t)
			code, _, message := licenseCall(t, router, http.MethodPut, tc.path, tc.body)
			if code != tc.wantCode || !strings.HasPrefix(message[0], tc.wantKey) {
				t.Fatalf("应 %d %s…，实际 %d %v", tc.wantCode, tc.wantKey, code, message)
			}
			if clusterVersionForTest(t) != before || storedRulePackRefs(t, wafID) != "[]" {
				t.Fatal("被拒绝的请求不得写库或递增集群版本")
			}
		})
	}
}
