package handlers

// 商业规则包选择的写入必须过「只有可渲染配置可落库」的同一咽喉点：渲染拒绝
//（授权能力无法渲染已安装包）不得落库、不得递增集群版本，响应返回真实错误；
// 不允许「先提交再应用、失败只回 200 config_reloaded=false」的半截语义。

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

// failingIncludesEntitlement 已安装包存在但渲染必败（生成阶段拒绝）。
type failingIncludesEntitlement struct {
	entitledEntitlementForTests
}

func (failingIncludesEntitlement) RulePackIncludes(entitlement.RulePackSelection) ([]string, error) {
	return nil, errors.New("injected installed-pack render failure")
}

func TestUpdateSecurityPolicyRulePacks_renderRejectionMustNotCommitOrAdvanceClusterVersion(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := rulePackRouter(h)
	policyID := seedRulePackPolicy(t, "render-gate", "stage3")
	// 渲染只有经「规则 → 绑定 → 策略」路径才会展开规则包 include：绑定一条
	// 启用规则，让生成阶段真正消费这份选择。
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_render_gate','render-gate','http','render-gate.test',8443,1)`); err != nil {
		t.Fatal(err)
	}
	// 无启用上游的规则整条跳过渲染（WAF 指令随之不展开）：补一条启用上游。
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES ('lb_render_gate','127.0.0.1',9000,1,1,'http')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_render_gate',?)`, policyID); err != nil {
		t.Fatal(err)
	}
	useProEntitlementForRulePacks(t)
	entitlement.SetProvider(failingIncludesEntitlement{})
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	// CRS/IP2Region 缺库时整条安全链不渲染（规则包 include 随之不消费）：
	// 播种最小库形态让生成阶段真正走到规则包渲染。
	libsDir := t.TempDir()
	crsDir := filepath.Join(libsDir, "crs")
	if err := os.MkdirAll(filepath.Join(crsDir, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(crsDir, "rules", "REQUEST-901-INITIALIZATION.conf"), []byte("# fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	xdb := filepath.Join(libsDir, "ip2region.xdb")
	if err := os.WriteFile(xdb, []byte("xdb"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(services.SetSecurityLibsDirsForTest(crsDir, xdb))

	before := clusterVersionForTest(t)
	code, data, message := licenseCall(t, router, http.MethodPut,
		"/security/policies/"+strconv.FormatInt(policyID, 10)+"/rule-packs",
		`{"rule_pack_refs":[{"pack_id":"installed-but-unrenderable"}]}`)
	if code != http.StatusBadRequest || len(message) == 0 || message[0] != "security.caddyValidationFailedNotSaved" {
		t.Fatalf("渲染拒绝必须 400 且携带未保存稳定键: code=%d message=%v data=%v", code, message, data)
	}
	if got := storedRulePackRefs(t, policyID); got != "[]" {
		t.Fatalf("渲染拒绝不得落库: %q", got)
	}
	if got := clusterVersionForTest(t); got != before {
		t.Fatalf("渲染拒绝不得递增集群版本: %d → %d", before, got)
	}
}
