package handlers

// 策略编辑改变了可绑定形态（携带 CC 防护/WAF 特征）后，必须当场收口它在该次
// 更新前已绑定的 TCP 规则——TCP 规则在 L4 不支持这类能力。此前清理只在 TCP 规则
// 保存/启用/复制、导入与启动迁移时触发，REST/MCP 把已绑 TCP 规则的策略改成
// 携带 CC/WAF 的形态后，绑定一直残留到下一次无关写入（审计也落在那条操作上）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func securityPolicyShapeRouter(h *Handlers) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set("user_id", 42)
		c.Set("username", "tester")
		c.Next()
	})
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.PUT("/security/policies/:id", h.UpdateSecurityPolicy)
	router.POST("/security/policies/:id/bind", h.BindRuleToPolicy)
	return router
}

// waitPolicyAuditDetailContaining 等「action/resource」审计里出现含 needle 的明细。
func waitPolicyAuditDetailContaining(t *testing.T, action, resource, needle string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var found string
		rows, err := db.AuditDB.Query(`SELECT COALESCE(detail,'') FROM audit_log WHERE action=? AND resource=? ORDER BY id`, action, resource)
		if err != nil {
			t.Fatalf("audit query: %v", err)
		}
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			if strings.Contains(d, needle) {
				found = d
			}
		}
		rows.Close()
		if found != "" {
			return found
		}
		if time.Now().After(deadline) {
			t.Fatalf("3s 内未等到 %s/%s 审计明细含 %q", action, resource, needle)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func bindPolicyForShapeTest(t *testing.T, router *gin.Engine, policyID int, rule string) {
	t.Helper()
	rec := postJSON(t, router, "/security/policies/"+strconv.Itoa(policyID)+"/bind", map[string]any{"rule_caddy_id": rule})
	if rec.Code != http.StatusOK {
		t.Fatalf("bind policy %d → %s: %d %s", policyID, rule, rec.Code, rec.Body.String())
	}
}

func createStage1ACLPolicy(t *testing.T, router *gin.Engine, name string) int {
	t.Helper()
	return createTestPolicy(t, router, map[string]any{
		"name": name, "policy_type": "stage1", "enabled": true,
		"ip_acl_enabled": true, "ip_acl_mode": "deny", "ip_acl_list": `["203.0.113.0/24"]`,
	})
}

// 显式类型切换：stage1 ACL 策略已绑 TCP 规则 → 改为 stage3 + WAF 拦截模式。
func TestUpdateSecurityPolicy_prunesTCPBindingsOnTypeSwitch(t *testing.T) {
	h, _, _ := newAuditRuleHandlers(t, 0)
	router := securityPolicyShapeRouter(h)
	seedTCPRuleForExplicitInput(t, "lb_pol_tcp", 19131, true, "weighted_round_robin", "")
	seedAuditRule(t, "lb_pol_http", "pol-http", "pol.example.test", 19181, true, "manual", false)
	seedAuditUpstream(t, "lb_pol_http")
	p := createStage1ACLPolicy(t, router, "pol-acl")
	// Given 策略同时绑定一条 TCP 规则与一条 HTTP 规则
	bindPolicyForShapeTest(t, router, p, "lb_pol_tcp")
	bindPolicyForShapeTest(t, router, p, "lb_pol_http")

	// When 策略改为携带 WAF 的形态
	rec := putJSON(t, router, "/security/policies/"+strconv.Itoa(p), map[string]any{"policy_type": "stage3", "mode": "blocking"})
	if rec.Code != http.StatusOK {
		t.Fatalf("type switch PUT: %d %s", rec.Code, rec.Body.String())
	}

	// Then TCP 规则上的绑定当场解除，审计归因到这次策略更新
	if bound := queryBoundPolicyIDs(t, "lb_pol_tcp"); len(bound) != 0 {
		t.Fatalf("TCP 规则绑定=%v, want 空（策略已携带 WAF，L4 不支持）", bound)
	}
	detail := waitPolicyAuditDetailContaining(t, "更新", "安全策略", "已解除 1 条")
	if !strings.Contains(detail, "TCP") {
		t.Fatalf("审计明细=%q 应说明解除的是 TCP 规则绑定", detail)
	}
	// 审计点名被解除绑定的 TCP 规则：绑定行已删，事后只能从这里知道是哪条规则失去了防护
	if !strings.Contains(detail, "lb_pol_tcp") || strings.Contains(detail, "lb_pol_http") {
		t.Fatalf("审计明细=%q 应点名受影响的 TCP 规则 lb_pol_tcp（且不含未受影响的 HTTP 规则）", detail)
	}
	// 响应披露解除条数（REST/MCP 调用方不必翻审计日志）
	if got := policyTCPBindingsDropped(t, rec.Body.Bytes()); got != 1 {
		t.Fatalf("响应 data.tcp_bindings_dropped=%v, want 1", got)
	}
	// 回归形状：HTTP 规则上的绑定不受影响（WAF 适用于 HTTP）
	if bound := queryBoundPolicyIDs(t, "lb_pol_http"); len(bound) != 1 || bound[0] != p {
		t.Fatalf("HTTP 规则绑定=%v, want [%d]（不受策略形态变更影响）", bound, p)
	}
}

// 零特征空壳策略可绑 TCP（绑定门按内容判定）；随后启用 WAF 模式=同一收口。
func TestUpdateSecurityPolicy_prunesTCPBindingsOnWAFEnable(t *testing.T) {
	h, _, _ := newAuditRuleHandlers(t, 0)
	router := securityPolicyShapeRouter(h)
	seedTCPRuleForExplicitInput(t, "lb_pol_shell", 19132, true, "weighted_round_robin", "")
	shell := createTestPolicy(t, router, map[string]any{"name": "pol-shell", "policy_type": "stage3", "mode": "off", "enabled": true})
	bindPolicyForShapeTest(t, router, shell, "lb_pol_shell")

	// When 面板编辑器对 stage3 空壳的正常保存形态：启用 WAF 拦截
	rec := putJSON(t, router, "/security/policies/"+strconv.Itoa(shell), map[string]any{"policy_type": "stage3", "mode": "blocking"})
	if rec.Code != http.StatusOK {
		t.Fatalf("waf enable PUT: %d %s", rec.Code, rec.Body.String())
	}

	// Then
	if bound := queryBoundPolicyIDs(t, "lb_pol_shell"); len(bound) != 0 {
		t.Fatalf("TCP 规则绑定=%v, want 空", bound)
	}
	waitPolicyAuditDetailContaining(t, "更新", "安全策略", "已解除 1 条")
}

// 回归形状：不改变可绑定形态的编辑（改描述）不动 TCP 绑定，审计不出现解除记录；
// 已带阶段 0/1 特征的策略「只加 WAF」的朴素形态仍被单职化门 400 拒绝。
func TestUpdateSecurityPolicy_keepsTCPBindingsWhenShapeUnchanged(t *testing.T) {
	h, _, _ := newAuditRuleHandlers(t, 0)
	router := securityPolicyShapeRouter(h)
	seedTCPRuleForExplicitInput(t, "lb_pol_keep", 19133, true, "weighted_round_robin", "")
	p := createStage1ACLPolicy(t, router, "pol-keep")
	bindPolicyForShapeTest(t, router, p, "lb_pol_keep")

	// When 只改描述
	rec := putJSON(t, router, "/security/policies/"+strconv.Itoa(p), map[string]any{"description": "仅改描述"})
	if rec.Code != http.StatusOK {
		t.Fatalf("description PUT: %d %s", rec.Code, rec.Body.String())
	}
	// Then TCP 绑定保留
	if bound := queryBoundPolicyIDs(t, "lb_pol_keep"); len(bound) != 1 || bound[0] != p {
		t.Fatalf("TCP 规则绑定=%v, want [%d]（形态未变不得解除）", bound, p)
	}
	if got := policyTCPBindingsDropped(t, rec.Body.Bytes()); got != 0 {
		t.Fatalf("形态未变时响应 data.tcp_bindings_dropped=%v, want 0", got)
	}
	// 畸形：朴素形态（阶段 0/1 特征策略只加 WAF 模式）被 400 拒绝，绑定不动
	naive := putJSON(t, router, "/security/policies/"+strconv.Itoa(p), map[string]any{"mode": "blocking"})
	if naive.Code != http.StatusBadRequest {
		t.Fatalf("朴素形态 PUT status=%d, want 400（单职化门）body=%s", naive.Code, naive.Body.String())
	}
	if bound := queryBoundPolicyIDs(t, "lb_pol_keep"); len(bound) != 1 || bound[0] != p {
		t.Fatalf("被拒绝的更新后 TCP 规则绑定=%v, want [%d]", bound, p)
	}
}

// policyTCPBindingsDropped 读策略更新响应 data.tcp_bindings_dropped。
func policyTCPBindingsDropped(t *testing.T, body []byte) float64 {
	t.Helper()
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode policy response %s: %v", body, err)
	}
	v, _ := out.Data["tcp_bindings_dropped"].(float64)
	return v
}

// 启用 CC 防护=同一收口，且以渲染载体为门（human_verify_mode 非 off 才有
// lb_human）：带载体打开 CC 检测=携带 L4 不支持的能力，绑定裁剪+审计留痕；
// 无载体形态（human off）写侧归一 cc=off——策略实际仍是零特征，绑定保留、
// 零裁剪（孤立 cc 位不再宣称 CC 防护）。
func TestUpdateSecurityPolicy_prunesTCPBindingsOnCarrierCCEnable(t *testing.T) {
	h, _, _ := newAuditRuleHandlers(t, 0)
	router := securityPolicyShapeRouter(h)
	seedTCPRuleForExplicitInput(t, "lb_pol_cc", 19134, true, "weighted_round_robin", "")
	shell := createTestPolicy(t, router, map[string]any{"name": "pol-cc", "policy_type": "stage3", "mode": "off", "enabled": true})
	bindPolicyForShapeTest(t, router, shell, "lb_pol_cc")

	// When 无载体形态打开 CC 检测（终态 human=off）
	rec := putJSON(t, router, "/security/policies/"+strconv.Itoa(shell), map[string]any{"cc_detect_enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("carrier-less cc PUT: %d %s", rec.Code, rec.Body.String())
	}

	// Then：cc 被归一为 off，绑定保留、零裁剪
	if bound := queryBoundPolicyIDs(t, "lb_pol_cc"); len(bound) != 1 {
		t.Fatalf("TCP 规则绑定=%v, want 1（无载体形态不构成 CC 能力，绑定不得裁剪）", bound)
	}
	if got := policyTCPBindingsDropped(t, rec.Body.Bytes()); got != 0 {
		t.Fatalf("无载体形态响应 data.tcp_bindings_dropped=%v, want 0", got)
	}
	var ccEnabled int
	if err := db.DB.QueryRow(`SELECT cc_detect_enabled FROM security_policies WHERE id=?`, shell).Scan(&ccEnabled); err != nil {
		t.Fatal(err)
	}
	if ccEnabled != 0 {
		t.Fatalf("无载体形态 cc_detect_enabled=%d, want 0（写侧归一为一致形态）", ccEnabled)
	}

	// When 带载体打开 CC 检测（human=force + cc=true）
	recarrier := putJSON(t, router, "/security/policies/"+strconv.Itoa(shell), map[string]any{"cc_detect_enabled": true, "human_verify_mode": "force"})
	if recarrier.Code != http.StatusOK {
		t.Fatalf("carrier cc PUT: %d %s", recarrier.Code, recarrier.Body.String())
	}

	// Then：构成 L4 不支持能力，绑定裁剪 + 审计留痕
	if bound := queryBoundPolicyIDs(t, "lb_pol_cc"); len(bound) != 0 {
		t.Fatalf("TCP 规则绑定=%v, want 空（策略已启用带载体的 CC 防护）", bound)
	}
	if got := policyTCPBindingsDropped(t, recarrier.Body.Bytes()); got != 1 {
		t.Fatalf("响应 data.tcp_bindings_dropped=%v, want 1", got)
	}
	waitPolicyAuditDetailContaining(t, "更新", "安全策略", "已解除 1 条")
}

// 审计点名的规则清单：最多 20 条（与迁移审计 formatMigrationRuleIDs 同上限），超出
// 只点名前 20 条并写总数；空清单不产生片段。
func TestFormatAuditRuleIDList_capsAtTwenty(t *testing.T) {
	if got := formatAuditRuleIDList(nil); got != "" {
		t.Fatalf("空清单=%q, want 空", got)
	}
	if got := formatAuditRuleIDList([]string{"lb_a", "lb_b"}); got != "lb_a、lb_b" {
		t.Fatalf("清单=%q, want lb_a、lb_b", got)
	}
	ids := make([]string, 22)
	for i := range ids {
		ids[i] = fmt.Sprintf("lb_r%02d", i)
	}
	want := strings.Join(ids[:20], "、") + " 等 22 条"
	if got := formatAuditRuleIDList(ids); got != want {
		t.Fatalf("22 条清单=%q, want %q", got, want)
	}
}
