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
	"lazy-balancer-v2/internal/services"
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
	// 持云端凭据的在线节点：商业规则包进入策略以云服务已开启为前提。
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("enable cloud services: %v", err)
	}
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
	// 应用经事务内收尾下发：成功分支即「已提交且已下发」——不再有独立
	// config_reloaded 布尔（渲染拒绝走 400 未保存键，传输失败走退化 200）。
	if _, present := data["config_reloaded"]; present {
		t.Fatalf("成功响应不得再携带 config_reloaded 布尔（收尾语义分三态）: %v", data)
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

func TestUpdateSecurityPolicyRulePacks_validatesAndPersistsOnlyIPListIDs(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := rulePackRouter(h)
	policyID := seedRulePackPolicy(t, "managed-list-policy", "stage3")
	useProEntitlementForRulePacks(t)
	customID := seedHandlerIPList(t, "managed-custom", `[{"value":"198.51.100.9","remark":""}]`)
	builtinResult, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,entries,system) VALUES ('managed-builtin','[]',1)`)
	if err != nil {
		t.Fatal(err)
	}
	builtinID, _ := builtinResult.LastInsertId()
	path := fmt.Sprintf("/security/policies/%d/rule-packs", policyID)
	body := func(listID int64) string {
		return fmt.Sprintf(`{"rule_pack_refs":[{"pack_id":"pack-a","excluded_rules":[{"rule_id":"98101","listRefs":[%d]}]}]}`, listID)
	}
	cases := map[string]struct {
		listID     int64
		wantReason string
	}{
		"不存在":  {listID: 424242, wantReason: "不存在的 IP 列表"},
		"内置名单": {listID: builtinID, wantReason: "内置"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			before := clusterVersionForTest(t)
			code, _, message := licenseCall(t, router, http.MethodPut, path, body(tc.listID))
			if code != http.StatusBadRequest || !strings.HasPrefix(message[0], "security.rulePackRefsInvalid") || !strings.Contains(strings.Join(message, " "), tc.wantReason) {
				t.Fatalf("status=%d message=%v, want stable rulePackRefsInvalid with reason %q", code, message, tc.wantReason)
			}
			if clusterVersionForTest(t) != before || storedRulePackRefs(t, policyID) != "[]" {
				t.Fatal("rejected references must not write or bump cluster version")
			}
		})
	}

	code, _, message := licenseCall(t, router, http.MethodPut, path, body(customID))
	if code != http.StatusOK {
		t.Fatalf("valid custom list status=%d message=%v", code, message)
	}
	want := fmt.Sprintf(`[{"pack_id":"pack-a","excluded_rules":[{"rule_id":"98101","listRefs":[%d]}]}]`, customID)
	if got := storedRulePackRefs(t, policyID); got != want {
		t.Fatalf("stored refs=%q, want IDs only %q", got, want)
	}
}

func TestDeleteIPList_blockedByManagedRuleExclusionListRef(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := rulePackRouter(h)
	router.DELETE("/security/ip-lists/:id", h.DeleteIPList)
	listID := seedHandlerIPList(t, "managed-delete-guard", `[{"value":"198.51.100.9","remark":""}]`)
	refs := fmt.Sprintf(`[{"pack_id":"pack-a","excluded_rules":[{"rule_id":"98101","listRefs":[%d]}]}]`, listID)
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,enabled,rule_pack_refs) VALUES ('managed-ref','blocking',1,?)`, refs); err != nil {
		t.Fatal(err)
	}
	referenceView, err := loadIPListRefPolicies()
	if err != nil {
		t.Fatal(err)
	}
	if policies := referenceView[listID]; len(policies) != 1 || policies[0].Name != "managed-ref" {
		t.Fatalf("managed exclusion must appear in list reference view: %+v", policies)
	}

	response := deleteRequest(t, router, fmt.Sprintf("/security/ip-lists/%d", listID))
	if response.Code != http.StatusConflict {
		t.Fatalf("referenced managed exclusion list deletion status=%d body=%s, want 409", response.Code, response.Body.String())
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
		"显式空 IP 作用域": {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(wafID), body: `{"rule_pack_refs":[{"pack_id":"a","excluded_rules":[{"rule_id":"98101","client_ip":""}]}]}`, wantCode: http.StatusBadRequest, wantKey: "security.rulePackRefsInvalid"},
		"显式空名单作用域":   {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(wafID), body: `{"rule_pack_refs":[{"pack_id":"a","excluded_rules":[{"rule_id":"98101","listRefs":[]}]}]}`, wantCode: http.StatusBadRequest, wantKey: "security.rulePackRefsInvalid"},
		"显式空路径作用域":   {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(wafID), body: `{"rule_pack_refs":[{"pack_id":"a","excluded_rules":[{"rule_id":"98101","path_prefix":""}]}]}`, wantCode: http.StatusBadRequest, wantKey: "security.rulePackRefsInvalid"},
		"第二个 IP 非法":  {arrange: func(t *testing.T) { useProEntitlementForRulePacks(t) }, path: path(wafID), body: `{"rule_pack_refs":[{"pack_id":"a","excluded_rules":[{"rule_id":"98101","client_ip":"192.0.2.1,bad-ip"}]}]}`, wantCode: http.StatusBadRequest, wantKey: "security.rulePackRefsInvalid"},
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
