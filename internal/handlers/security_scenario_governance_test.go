package handlers

// 场景防护治理门与「复制为自建策略」（计划第 4 节治理门表格）：
//   - 托管（scenario_key 非空）且未开「允许自定义」：改参数 / 启用 / 停用拒绝；
//   - 已开「允许自定义」：改参数 / 启用 / 停用放行；删除与解绑仍一律拒绝；
//   - 删除 / 解绑（单个解绑 / 批量绑定含解绑 / 原子替换去掉托管项）一律拒绝；
//   - 自建策略（scenario_key=''）全操作不受影响（回归形态）；
//   - POST /security/policies/:id/duplicate：任意策略复制为自建（身份两列清空、
//     不带绑定、返回新策略详情）；不存在 404（既有未找到口径）。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func scenarioGovernanceRouter(t *testing.T) *gin.Engine {
	t.Helper()
	h := newFakeCaddyHandlers(t)
	router := gin.New()
	router.PUT("/security/policies/:id", h.UpdateSecurityPolicy)
	router.DELETE("/security/policies/:id", h.DeleteSecurityPolicy)
	router.POST("/security/policies/:id/bind", h.BindRuleToPolicy)
	router.DELETE("/security/policies/:id/bind/:caddy_id", h.UnbindRuleFromPolicy)
	router.POST("/security/policies/:id/bindings/bulk", h.BulkUpdatePolicyBindings)
	router.PUT("/security/rules/:caddy_id/policies", h.SetRuleSecurityPolicies)
	router.POST("/security/policies/batch-bind", h.BatchBindSecurityPolicies)
	router.POST("/security/policies/:id/split", h.SplitSecurityPolicy)
	router.POST("/security/policies/:id/duplicate", h.DuplicateSecurityPolicy)
	router.PUT("/security/policies/:id/rule-packs", h.UpdateSecurityPolicyRulePacks)
	return router
}

func seedScenarioPolicyOfType(t *testing.T, name, scenarioKey, policyType string) int64 {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key, managed_hash)
		VALUES (?, 'off', ?, 1, ?, ?)`, name, policyType, scenarioKey, scenarioKey+"-hash")
	if err != nil {
		t.Fatalf("seed %q policy: %v", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestScenarioPolicyGate_rulePacksMatrix 规则包选择是托管策略参数面（计划 1a 节
// 归场景链管理）：锁定拒绝（含清空——统一口径）、允许自定义放行（空选择走
// 「清空永远允许」无需授权）、自建策略不受影响。
func TestScenarioPolicyGate_rulePacksMatrix(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	const key = "webAttack"
	locked := seedScenarioPolicyOfType(t, "托管 WAF 策略", key, "stage3")
	custom := seedScenarioPolicyOfType(t, "允许自定义的 WAF 策略", key, "stage3")
	plain := seedScenarioPolicyOfType(t, "自建 WAF 策略", "", "stage3")

	// 锁定：非空与清空统一拒绝，参数点名场景键与策略 id。
	wantScenarioLocked(t, "规则包锁定拒绝", putJSON(t, router, fmt.Sprintf("/security/policies/%d/rule-packs", locked), map[string]any{"rule_pack_refs": []map[string]any{{"pack_id": "cve-virtual-patches", "detection_only": true}}}), key, locked)
	wantScenarioLocked(t, "规则包清空锁定拒绝", putJSON(t, router, fmt.Sprintf("/security/policies/%d/rule-packs", locked), map[string]any{"rule_pack_refs": []any{}}), key, locked)

	// 允许自定义：清空路径无需专业版权限即 200（门已放行）。
	setScenarioCustomizeAllowed(t, key, true)
	if rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d/rule-packs", custom), map[string]any{"rule_pack_refs": []any{}}); rec.Code != http.StatusOK {
		t.Fatalf("允许自定义清空规则包: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	// 自建策略：同样放行（回归形态）。
	if rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d/rule-packs", plain), map[string]any{"rule_pack_refs": []any{}}); rec.Code != http.StatusOK {
		t.Fatalf("自建清空规则包: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

func seedScenarioPolicyRow(t *testing.T, name, scenarioKey string) int64 {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key, managed_hash)
		VALUES (?, 'off', 'stage1', 1, ?, ?)`, name, scenarioKey, scenarioKey+"-hash")
	if err != nil {
		t.Fatalf("seed policy %q: %v", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func seedGovernanceRule(t *testing.T, caddyID string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id, name, protocol, domain, listen_port, enabled)
		VALUES (?, '治理门规则', 'http', 'gov.example.com', 8081, 1)`, caddyID); err != nil {
		t.Fatalf("seed rule %s: %v", caddyID, err)
	}
}

func seedGovernanceBinding(t *testing.T, ruleCaddyID string, policyID int64) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES (?, ?, 1)`, ruleCaddyID, policyID); err != nil {
		t.Fatalf("seed binding %s->%d: %v", ruleCaddyID, policyID, err)
	}
}

func setScenarioCustomizeAllowed(t *testing.T, scenarioKey string, allowed bool) {
	t.Helper()
	state := fmt.Sprintf(`{"customize_allowed":{"%s":%t}}`, scenarioKey, allowed)
	if _, err := db.DB.Exec(`UPDATE security_scenario_state SET state=? WHERE id=1`, state); err != nil {
		t.Fatalf("write scenario intent: %v", err)
	}
}

func patchJSON(t *testing.T, router *gin.Engine, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(recorder, req)
	return recorder
}

type governanceResponse struct {
	Code          int      `json:"code"`
	MessageKey    string   `json:"message_key"`
	MessageParams []string `json:"message_params"`
	Data          struct {
		ID     int64 `json:"id"`
		Policy *struct {
			ID          int64  `json:"id"`
			Name        string `json:"name"`
			ScenarioKey string `json:"scenario_key"`
			ManagedHash string `json:"managed_hash"`
		} `json:"policy"`
		Bindings []string `json:"bindings"`
	} `json:"data"`
}

func decodeGovernanceResponse(t *testing.T, recorder *httptest.ResponseRecorder) governanceResponse {
	t.Helper()
	var resp governanceResponse
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response %s: %v", recorder.Body.String(), err)
	}
	return resp
}

func wantScenarioLocked(t *testing.T, stage string, recorder *httptest.ResponseRecorder, scenarioKey string, policyID int64) {
	t.Helper()
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("%s: status=%d body=%s, want 400", stage, recorder.Code, recorder.Body.String())
	}
	resp := decodeGovernanceResponse(t, recorder)
	if resp.MessageKey != "security.scenarioPolicyLocked" {
		t.Fatalf("%s: message_key=%q, want security.scenarioPolicyLocked", stage, resp.MessageKey)
	}
	if len(resp.MessageParams) != 2 || resp.MessageParams[0] != scenarioKey || resp.MessageParams[1] != fmt.Sprint(policyID) {
		t.Fatalf("%s: message_params=%v, want [场景键, 策略 id]", stage, resp.MessageParams)
	}
}

func countBindingsOf(t *testing.T, policyID int64) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, policyID).Scan(&n); err != nil {
		t.Fatalf("count bindings of %d: %v", policyID, err)
	}
	return n
}

// TestScenarioPolicyGate_lockedMatrix 锁定列：改参数 / 启用 / 停用 / 删除 /
// 单个解绑 / 批量含解绑 / 原子替换全部拒绝（删除与解绑与「允许自定义」无关）。
func TestScenarioPolicyGate_lockedMatrix(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	const key = "webAttack"
	managed := seedScenarioPolicyRow(t, "托管策略", key)
	other := seedScenarioPolicyRow(t, "自建策略", "")
	seedGovernanceRule(t, "lb_gov1")
	seedGovernanceBinding(t, "lb_gov1", managed)
	seedGovernanceBinding(t, "lb_gov1", other)
	setScenarioCustomizeAllowed(t, key, false)

	wantScenarioLocked(t, "改参数", putJSON(t, router, fmt.Sprintf("/security/policies/%d", managed), map[string]any{"name": "改名"}), key, managed)
	wantScenarioLocked(t, "停用", putJSON(t, router, fmt.Sprintf("/security/policies/%d", managed), map[string]any{"enabled": false}), key, managed)
	wantScenarioLocked(t, "启用", putJSON(t, router, fmt.Sprintf("/security/policies/%d", managed), map[string]any{"enabled": true}), key, managed)
	wantScenarioLocked(t, "删除", deleteRequest(t, router, fmt.Sprintf("/security/policies/%d", managed)), key, managed)
	wantScenarioLocked(t, "单个解绑", deleteRequest(t, router, fmt.Sprintf("/security/policies/%d/bind/lb_gov1", managed)), key, managed)
	wantScenarioLocked(t, "批量含解绑", postJSON(t, router, fmt.Sprintf("/security/policies/%d/bindings/bulk", managed), map[string]any{"unbind": []string{"lb_gov1"}}), key, managed)
	wantScenarioLocked(t, "原子替换", putJSON(t, router, "/security/rules/lb_gov1/policies", map[string]any{"policy_ids": []int{int(other)}}), key, managed)
	wantScenarioLocked(t, "拆分托管行", postJSON(t, router, fmt.Sprintf("/security/policies/%d/split", managed), map[string]any{}), key, managed)

	// 批量绑定 replace 模式去掉托管项同属解绑，拒绝；参数点名首个命中的托管绑定。
	wantScenarioLocked(t, "批量绑定 replace 去托管", postJSON(t, router, "/security/policies/batch-bind", map[string]any{"rule_ids": []string{"lb_gov1"}, "policy_ids": []int{int(other)}, "mode": "replace"}), key, managed)
}

// TestScenarioPolicyGate_customizeAllowedMatrix 允许自定义列：改参数 / 启用 /
// 停用放行；删除与解绑仍一律拒绝。
func TestScenarioPolicyGate_customizeAllowedMatrix(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	const key = "cc"
	managed := seedScenarioPolicyRow(t, "托管 CC 策略", key)
	other := seedScenarioPolicyRow(t, "自建策略", "")
	seedGovernanceRule(t, "lb_gov2")
	seedGovernanceBinding(t, "lb_gov2", managed)
	seedGovernanceBinding(t, "lb_gov2", other)
	setScenarioCustomizeAllowed(t, key, true)

	if rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", managed), map[string]any{"name": "自定义改名"}); rec.Code != http.StatusOK {
		t.Fatalf("改参数: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", managed), map[string]any{"enabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("停用: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", managed), map[string]any{"enabled": true}); rec.Code != http.StatusOK {
		t.Fatalf("启用: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	wantScenarioLocked(t, "删除仍拒绝", deleteRequest(t, router, fmt.Sprintf("/security/policies/%d", managed)), key, managed)
	wantScenarioLocked(t, "单个解绑仍拒绝", deleteRequest(t, router, fmt.Sprintf("/security/policies/%d/bind/lb_gov2", managed)), key, managed)
	wantScenarioLocked(t, "批量含解绑仍拒绝", postJSON(t, router, fmt.Sprintf("/security/policies/%d/bindings/bulk", managed), map[string]any{"unbind": []string{"lb_gov2"}}), key, managed)
	wantScenarioLocked(t, "原子替换去托管仍拒绝", putJSON(t, router, "/security/rules/lb_gov2/policies", map[string]any{"policy_ids": []int{int(other)}}), key, managed)

	// 托管项保留在提交集内的原子替换不是解绑，放行。
	if rec := putJSON(t, router, "/security/rules/lb_gov2/policies", map[string]any{"policy_ids": []int{int(other), int(managed)}}); rec.Code != http.StatusOK {
		t.Fatalf("原子替换保留托管项: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	// 批量绑定 replace 保留托管项 → 放行；bulk 只绑不解 → 放行。
	if rec := postJSON(t, router, "/security/policies/batch-bind", map[string]any{"rule_ids": []string{"lb_gov2"}, "policy_ids": []int{int(other), int(managed)}, "mode": "replace"}); rec.Code != http.StatusOK {
		t.Fatalf("批量绑定保留托管项: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, router, fmt.Sprintf("/security/policies/%d/bindings/bulk", managed), map[string]any{"bind": []string{"lb_gov2"}}); rec.Code != http.StatusOK {
		t.Fatalf("批量只绑不解: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

// TestScenarioPolicyGate_selfBuiltUnaffected 回归形态：自建策略全操作不受治理门影响。
func TestScenarioPolicyGate_selfBuiltUnaffected(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	plain := seedScenarioPolicyRow(t, "普通自建策略", "")
	other := seedScenarioPolicyRow(t, "另一自建策略", "")
	seedGovernanceRule(t, "lb_gov3")
	seedGovernanceBinding(t, "lb_gov3", plain)
	ops := []struct {
		stage string
		run   func() *httptest.ResponseRecorder
	}{
		{"改参数", func() *httptest.ResponseRecorder {
			return putJSON(t, router, fmt.Sprintf("/security/policies/%d", plain), map[string]any{"name": "自建改名"})
		}},
		{"停用", func() *httptest.ResponseRecorder {
			return putJSON(t, router, fmt.Sprintf("/security/policies/%d", plain), map[string]any{"enabled": false})
		}},
		{"单个解绑", func() *httptest.ResponseRecorder {
			return deleteRequest(t, router, fmt.Sprintf("/security/policies/%d/bind/lb_gov3", plain))
		}},
		{"批量含解绑", func() *httptest.ResponseRecorder {
			return postJSON(t, router, fmt.Sprintf("/security/policies/%d/bindings/bulk", plain), map[string]any{"unbind": []string{"lb_gov3"}})
		}},
		{"原子替换", func() *httptest.ResponseRecorder {
			return putJSON(t, router, "/security/rules/lb_gov3/policies", map[string]any{"policy_ids": []int{int(other)}})
		}},
		{"删除", func() *httptest.ResponseRecorder {
			return deleteRequest(t, router, fmt.Sprintf("/security/policies/%d", plain))
		}},
	}
	for _, op := range ops {
		if rec := op.run(); rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s, want 200", op.stage, rec.Code, rec.Body.String())
		}
	}
}

// TestDuplicateSecurityPolicy_copiesManagedAsSelfBuilt 目标形态：托管策略复制出
// 自建副本——身份两列清空、无绑定、可编辑可删除，源行与绑定原样保留。
func TestDuplicateSecurityPolicy_copiesManagedAsSelfBuilt(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	managed := seedScenarioPolicyRow(t, "托管策略", "webAttack")
	seedGovernanceRule(t, "lb_dup1")
	seedGovernanceBinding(t, "lb_dup1", managed)

	recorder := postJSON(t, router, fmt.Sprintf("/security/policies/%d/duplicate", managed), map[string]any{})
	if recorder.Code != http.StatusOK {
		t.Fatalf("duplicate status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	resp := decodeGovernanceResponse(t, recorder)
	if resp.Data.Policy == nil {
		t.Fatalf("duplicate 响应缺新策略详情: %s", recorder.Body.String())
	}
	if resp.Data.Policy.Name != "托管策略（副本）" {
		t.Fatalf("副本名=%q, want 托管策略（副本）", resp.Data.Policy.Name)
	}
	if resp.Data.Policy.ScenarioKey != "" || resp.Data.Policy.ManagedHash != "" {
		t.Fatalf("副本身份列未清空: scenario_key=%q managed_hash=%q", resp.Data.Policy.ScenarioKey, resp.Data.Policy.ManagedHash)
	}
	if len(resp.Data.Bindings) != 0 {
		t.Fatalf("副本携带绑定: %v, want 空", resp.Data.Bindings)
	}
	newID := resp.Data.Policy.ID
	if newID == 0 || newID == managed {
		t.Fatalf("新策略 id=%d", newID)
	}
	if got := countBindingsOf(t, newID); got != 0 {
		t.Fatalf("副本绑定数=%d, want 0", got)
	}
	var dbScenarioKey, dbManagedHash string
	if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(managed_hash,'') FROM security_policies WHERE id=?`, newID).Scan(&dbScenarioKey, &dbManagedHash); err != nil {
		t.Fatalf("read copy row: %v", err)
	}
	if dbScenarioKey != "" || dbManagedHash != "" {
		t.Fatalf("副本库内身份列=%q/%q, want 空", dbScenarioKey, dbManagedHash)
	}
	// 目标形态：副本可编辑、可删除。
	if rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", newID), map[string]any{"name": "副本改名"}); rec.Code != http.StatusOK {
		t.Fatalf("副本编辑: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if rec := deleteRequest(t, router, fmt.Sprintf("/security/policies/%d", newID)); rec.Code != http.StatusOK {
		t.Fatalf("副本删除: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	// 源行身份与绑定不受影响。
	var srcKey string
	if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_policies WHERE id=?`, managed).Scan(&srcKey); err != nil {
		t.Fatalf("read source row: %v", err)
	}
	if srcKey != "webAttack" {
		t.Fatalf("源行 scenario_key=%q, want webAttack", srcKey)
	}
	if got := countBindingsOf(t, managed); got != 1 {
		t.Fatalf("源行绑定数=%d, want 1", got)
	}
}

// TestDuplicateSecurityPolicy_selfBuiltAndMissing 自建策略可复制；不存在的策略
// 返回既有未找到口径。
func TestDuplicateSecurityPolicy_selfBuiltAndMissing(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	plain := seedScenarioPolicyRow(t, "自建策略", "")
	if rec := postJSON(t, router, fmt.Sprintf("/security/policies/%d/duplicate", plain), map[string]any{}); rec.Code != http.StatusOK {
		t.Fatalf("自建复制 status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	recorder := postJSON(t, router, "/security/policies/999/duplicate", map[string]any{})
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("missing status=%d body=%s, want 404", recorder.Code, recorder.Body.String())
	}
	if resp := decodeGovernanceResponse(t, recorder); resp.MessageKey != "security.policyNotFound" {
		t.Fatalf("missing message_key=%q, want security.policyNotFound", resp.MessageKey)
	}
}

// TestDuplicateSecurityPolicy_longNameTruncated 命名口径：源名超长时截断基名再
// 加「（副本）」，总长不突破策略名上限（与规则复制同一惯例）。
func TestDuplicateSecurityPolicy_longNameTruncated(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := scenarioGovernanceRouter(t)
	longName := make([]rune, securityNameMaxRunes)
	for i := range longName {
		longName[i] = '长'
	}
	policy := seedScenarioPolicyRow(t, string(longName), "")
	recorder := postJSON(t, router, fmt.Sprintf("/security/policies/%d/duplicate", policy), map[string]any{})
	if recorder.Code != http.StatusOK {
		t.Fatalf("duplicate status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	resp := decodeGovernanceResponse(t, recorder)
	name := []rune(resp.Data.Policy.Name)
	if len(name) != securityNameMaxRunes {
		t.Fatalf("副本名长度=%d, want %d", len(name), securityNameMaxRunes)
	}
	if suffix := name[len(name)-4:]; string(suffix) != "（副本）" {
		t.Fatalf("副本名尾=%q, want （副本）", string(suffix))
	}
}
