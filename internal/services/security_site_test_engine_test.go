package services

// 策略测试面板（模拟请求）与真实引擎的对照钉测：本策略白名单命中时引擎进入
// DetectionOnly——ACL deny（id:2）/ 黑名单（id:4）仍被求值、命中仅记录不中断；
// ACL 命中规则的 skipAfter 使本段其后规则（黑名单）不再求值。面板
// siteTestPolicyHit 的命中明细必须与真实事务的 MatchedRules 同形（单策略引擎
// 形状与 IP 预检形状各一份对照）。

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

// siteTestTrustMatrixPolicy 白名单 + ACL deny + 黑名单三面同时命中同一来源的
// 策略（isTrustHit 形参控制白名单开关，供负对照用）。
func siteTestTrustMatrixPolicy(withTrust bool) *models.SecurityPolicy {
	trust := json.RawMessage(`["203.0.113.9"]`)
	if !withTrust {
		trust = json.RawMessage(`[]`)
	}
	return &models.SecurityPolicy{
		Name: "信任矩阵", Mode: "blocking", AnomalyThreshold: 5, PolicyType: models.PolicyTypeStage2,
		IPWhitelistEnabled: withTrust, IPWhitelist: trust,
		IPACLEnabled: true, IPACLMode: "deny", IPACLList: `["203.0.113.9"]`,
		IPBlacklist: json.RawMessage(`["203.0.113.9"]`),
	}
}

// runEngineTxMatchedRuleIDs 真实 coraza 事务：返回命中规则 id 清单与是否中断。
// 环境依赖行过滤与 compileForEngineGate 同源。
func runEngineTxMatchedRuleIDs(t *testing.T, directives, clientIP string) ([]int, bool) {
	t.Helper()
	var kept []string
	for _, line := range strings.Split(directives, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SecAuditLog ") || strings.HasPrefix(trimmed, "SecAuditLogType ") ||
			strings.HasPrefix(trimmed, "Include ") || strings.HasPrefix(trimmed, "SecRuleUpdateActionById ") {
			continue
		}
		kept = append(kept, line)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(strings.Join(kept, "\n")))
	if err != nil {
		t.Fatalf("coraza 拒绝渲染指令: %v\n%s", err, strings.Join(kept, "\n"))
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection(clientIP, 44444, "127.0.0.1", 80)
	tx.ProcessURI("/", "GET", "HTTP/1.1")
	it := tx.ProcessRequestHeaders()
	ids := make([]int, 0, len(tx.MatchedRules()))
	for _, m := range tx.MatchedRules() {
		ids = append(ids, m.Rule().ID())
	}
	return ids, it != nil
}

func matchedIDsContain(ids []int, want int) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// 引擎事实（单策略形状）：白名单命中 + ACL deny 命中 → id:2 仅记录、不中断；
// skipAfter 跳到段尾标记 → 黑名单 id:4 不再求值、不出现在命中明细。
func TestSiteTestEngineShape_trustAclDenyLogsOnlyAndSkipsBlacklist(t *testing.T) {
	p := siteTestTrustMatrixPolicy(true)
	ids, interrupted := runEngineTxMatchedRuleIDs(t,
		mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "lb_sitetest")), "203.0.113.9")
	if interrupted {
		t.Fatalf("白名单命中时引擎不得中断请求: %v", ids)
	}
	if !matchedIDsContain(ids, 2) {
		t.Fatalf("ACL deny 规则 id:2 必须被求值并仅记录: %v", ids)
	}
	if matchedIDsContain(ids, 4) {
		t.Fatalf("id:2 命中的 skipAfter 必须使黑名单 id:4 不再求值: %v", ids)
	}
}

// 引擎事实（单策略形状）：白名单命中 + 黑名单命中（无 ACL）→ id:4 仅记录、
// 不中断。
func TestSiteTestEngineShape_trustBlacklistLogsOnly(t *testing.T) {
	p := siteTestTrustMatrixPolicy(true)
	p.IPACLEnabled = false
	ids, interrupted := runEngineTxMatchedRuleIDs(t,
		mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "lb_sitetest")), "203.0.113.9")
	if interrupted {
		t.Fatalf("白名单命中时引擎不得中断请求: %v", ids)
	}
	if !matchedIDsContain(ids, 4) {
		t.Fatalf("黑名单规则 id:4 必须被求值并仅记录: %v", ids)
	}
}

// 引擎事实（单策略形状）：白名单命中 + ACL 允许模式（来源不在允许名单=否定
// 算子命中）→ id:2 仅记录、不中断；skipAfter 同样使黑名单 id:4 不再求值。
func TestSiteTestEngineShape_trustAclAllowOnlyLogsOnlyAndSkipsBlacklist(t *testing.T) {
	p := siteTestTrustMatrixPolicy(true)
	p.IPACLMode = "allow"
	p.IPACLList = `["198.51.100.1"]`
	ids, interrupted := runEngineTxMatchedRuleIDs(t,
		mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "lb_sitetest")), "203.0.113.9")
	if interrupted {
		t.Fatalf("白名单命中时引擎不得中断请求（允许模式否定算子）: %v", ids)
	}
	if !matchedIDsContain(ids, 2) {
		t.Fatalf("允许模式否定算子规则 id:2 必须被求值并仅记录: %v", ids)
	}
	if matchedIDsContain(ids, 4) {
		t.Fatalf("id:2 命中的 skipAfter 必须使黑名单 id:4 不再求值: %v", ids)
	}
}

// 负对照：无白名单时同一来源被 ACL deny 真实中断（证明上面的「仅记录」来自
// DetectionOnly 而不是规则没发射）。
func TestSiteTestEngineShape_noTrustDenyInterrupts(t *testing.T) {
	p := siteTestTrustMatrixPolicy(false)
	ids, interrupted := runEngineTxMatchedRuleIDs(t,
		mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "lb_sitetest")), "203.0.113.9")
	if !interrupted {
		t.Fatalf("无白名单时 ACL deny 必须真实中断: %v", ids)
	}
}

// 引擎事实（IP 预检形状）：信任并集 DetectionOnly 后逐策略 ACL deny 链仅记录、
// skipAfter 使黑名单链不再求值。
func TestSiteTestEngineShape_precheckTrustAclDenySkipsBlacklist(t *testing.T) {
	p := siteTestTrustMatrixPolicy(true)
	p.ID = 42
	aclID, ok := encodeACLPrecheckRuleID(p.ID)
	if !ok {
		t.Fatalf("策略 %d ACL 预检链 id 编码失败", p.ID)
	}
	blID, ok := encodeBlacklistPrecheckRuleID(p.ID)
	if !ok {
		t.Fatalf("策略 %d 黑名单预检链 id 编码失败", p.ID)
	}
	ids, interrupted := runEngineTxMatchedRuleIDs(t,
		mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p}, "lb_sitetest")), "203.0.113.9")
	if interrupted {
		t.Fatalf("预检信任并集命中时不得中断请求: %v", ids)
	}
	if !matchedIDsContain(ids, aclID) {
		t.Fatalf("预检 ACL deny 链必须被求值并仅记录: %v", ids)
	}
	if matchedIDsContain(ids, blID) {
		t.Fatalf("ACL 链命中的 skipAfter 必须使黑名单链不再求值: %v", ids)
	}
}

// 面板对照：siteTestPolicyHit 的命中明细必须与引擎真实命中同形——白名单命中
// 时 ACL deny / 黑名单「仅记录」命中不得漏显；ACL 命中（skipAfter）后黑名单
// 不再出现。总体结果仍因白名单保持放行（blocked=false）。
func TestSiteTestPanel_trustHitsMatchEngineRuleLog(t *testing.T) {
	// 形状一：白名单 + ACL deny + 黑名单同时命中 → 引擎只记 id:2（skipAfter）。
	p := siteTestTrustMatrixPolicy(true)
	d := siteTestPolicyHit(p, "203.0.113.9", "", false)
	if d.blocked {
		t.Fatalf("白名单命中时面板不得判中断: %+v", d.hits)
	}
	if got := siteTestHitNames(d.hits); len(got) != 2 || got[0] != "policy_whitelist" || got[1] != "acl_deny" {
		t.Fatalf("白名单+ACL deny+黑名单同时命中时命中明细=%v, want [policy_whitelist acl_deny]（与引擎 MatchedRules 同形）", got)
	}

	// 形状二：白名单 + 黑名单命中（无 ACL）→ 黑名单「仅记录」必须出现在明细。
	noACL := siteTestTrustMatrixPolicy(true)
	noACL.IPACLEnabled = false
	d2 := siteTestPolicyHit(noACL, "203.0.113.9", "", false)
	if d2.blocked {
		t.Fatalf("白名单命中时面板不得判中断: %+v", d2.hits)
	}
	if got := siteTestHitNames(d2.hits); len(got) != 2 || got[0] != "policy_whitelist" || got[1] != "blacklist" {
		t.Fatalf("白名单+黑名单同时命中时命中明细=%v, want [policy_whitelist blacklist]", got)
	}

	// 形状三：白名单 + ACL 允许模式（来源不在允许名单）+ 黑名单 → 引擎只记
	// id:2（否定算子命中，skipAfter），面板明细为 acl_allow_only。
	allowOnly := siteTestTrustMatrixPolicy(true)
	allowOnly.IPACLMode = "allow"
	allowOnly.IPACLList = `["198.51.100.1"]`
	d3 := siteTestPolicyHit(allowOnly, "203.0.113.9", "", false)
	if d3.blocked {
		t.Fatalf("白名单命中时面板不得判中断（允许模式）: %+v", d3.hits)
	}
	if got := siteTestHitNames(d3.hits); len(got) != 2 || got[0] != "policy_whitelist" || got[1] != "acl_allow_only" {
		t.Fatalf("白名单+允许模式否定算子+黑名单同时命中时命中明细=%v, want [policy_whitelist acl_allow_only]", got)
	}

	// 仅记录命中的形态：Disruptive=false、无状态码（中断形状才带 403）。
	for _, hit := range append(append(append([]SiteTestRuleHit{}, d.hits...), d2.hits...), d3.hits...) {
		if hit.Name == "acl_deny" || hit.Name == "acl_allow_only" || hit.Name == "blacklist" {
			if hit.Disruptive || hit.Status != 0 {
				t.Fatalf("白名单命中下的 %s 必须是仅记录形态: %+v", hit.Name, hit)
			}
		}
	}
}

func siteTestHitNames(hits []SiteTestRuleHit) []string {
	names := make([]string, 0, len(hits))
	for _, hit := range hits {
		names = append(names, hit.Name)
	}
	return names
}
