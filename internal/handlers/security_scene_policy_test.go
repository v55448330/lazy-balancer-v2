package handlers

// 场景防护批次 A 写侧门禁：cc_path_rules / queue_config（阶段 2 CC 防护族）与
// crs_direction（阶段 3 CRS 族）三列的写侧校验、阶段门、互斥组合与 JSON 回读。

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

const sceneValidPathRules = `[{"id":"login","path_prefixes":["/api/login"],"methods":["GET","POST"],"window_sec":60,"max_requests":100,"status_codes":[401,403],"action":"challenge"}]`
const sceneValidQueueConfig = `{"max_active":50,"capacity":200,"ttl_minutes":10}`

func sceneResponseKey(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		MessageKey string `json:"message_key"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("unmarshal response %s: %v", body, err)
	}
	return resp.MessageKey
}

func sceneGetPolicyDetail(t *testing.T, router *gin.Engine, id int) map[string]any {
	t.Helper()
	recorder := getRequest(t, router, fmt.Sprintf("/security/policies/%d", id))
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET detail status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Data struct {
			Policy map[string]any `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	return resp.Data.Policy
}

// sceneAssertJSONEq 详情字段比较：JSON 文本列以字符串下发（与 human_exempt_paths
// 同族契约），数组/对象原样下发的列走 Raw 分支。
func sceneAssertJSONEq(t *testing.T, name, want string, got any) {
	t.Helper()
	var gotText string
	switch v := got.(type) {
	case string:
		gotText = v
	default:
		gotRaw, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("marshal detail %s: %v", name, err)
		}
		gotText = string(gotRaw)
	}
	var gotBuf, wantBuf bytes.Buffer
	if json.Compact(&gotBuf, []byte(gotText)) != nil || json.Compact(&wantBuf, []byte(want)) != nil {
		t.Fatalf("compact %s failed", name)
	}
	if gotBuf.String() != wantBuf.String() {
		t.Fatalf("detail %s=%s, want %s", name, gotBuf.String(), wantBuf.String())
	}
}

func TestScenePolicy_createAcceptsSceneFieldsAndRoundTrips(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	// 阶段 2：CC 族两列（路径规则 + 等待室）。
	if rec := postJSON(t, router, "/security/policies", map[string]any{
		"name": "场景CC", "policy_type": "stage2", "human_verify_mode": "auto",
		"cc_path_rules": sceneValidPathRules,
		"queue_config":  sceneValidQueueConfig}); rec.Code != http.StatusOK {
		t.Fatalf("create stage2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	policy := sceneGetPolicyDetail(t, router, 1)
	sceneAssertJSONEq(t, "cc_path_rules", sceneValidPathRules, policy["cc_path_rules"])
	sceneAssertJSONEq(t, "queue_config", sceneValidQueueConfig, policy["queue_config"])
	if got, _ := policy["crs_direction"].(string); got != "both" {
		t.Fatalf("stage2 crs_direction=%v, want both（阶段外归零）", policy["crs_direction"])
	}
	// 阶段 3：CRS 方向。
	if rec := postJSON(t, router, "/security/policies", map[string]any{
		"name": "场景WAF", "policy_type": "stage3", "mode": "blocking", "crs_direction": "response"}); rec.Code != http.StatusOK {
		t.Fatalf("create stage3 status=%d body=%s", rec.Code, rec.Body.String())
	}
	policy = sceneGetPolicyDetail(t, router, 2)
	if got, _ := policy["crs_direction"].(string); got != "response" {
		t.Fatalf("stage3 crs_direction=%v, want response", policy["crs_direction"])
	}
	sceneAssertJSONEq(t, "stage3 cc_path_rules", "[]", policy["cc_path_rules"])
	sceneAssertJSONEq(t, "stage3 queue_config", "{}", policy["queue_config"])
}

func TestScenePolicy_createDefaultsWhenFieldsOmitted(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	if rec := postJSON(t, router, "/security/policies", map[string]any{"name": "缺省场景列"}); rec.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rec.Code, rec.Body.String())
	}
	policy := sceneGetPolicyDetail(t, router, 1)
	if got, _ := policy["crs_direction"].(string); got != "both" {
		t.Fatalf("crs_direction=%v, want both", policy["crs_direction"])
	}
	sceneAssertJSONEq(t, "cc_path_rules", "[]", policy["cc_path_rules"])
	sceneAssertJSONEq(t, "queue_config", "{}", policy["queue_config"])
}

func TestScenePolicy_createRejectsInvalidPayloads(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	cases := []struct {
		name    string
		payload map[string]any
		wantKey string
	}{
		{"路径规则超50条", map[string]any{"name": "超量", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": buildScenePathRules(51)}, "security.ccPathRulesLimit"},
		{"id形态非法", map[string]any{"name": "坏id", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"Bad ID","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"id重复", map[string]any{"name": "重复id", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"},{"id":"login","path_prefixes":["/b"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"路径前缀超8个", map[string]any{"name": "前缀超量", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/1","/2","/3","/4","/5","/6","/7","/8","/9"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"前缀不以斜杠开头", map[string]any{"name": "前缀形态", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["api/login"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"路径前缀为空", map[string]any{"name": "前缀空", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":[],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"方法不在枚举", map[string]any{"name": "坏方法", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["TRACE"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"窗口越下界", map[string]any{"name": "窗口0", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":0,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"窗口越上界", map[string]any{"name": "窗口大", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":86401,"max_requests":10,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"次数越下界", map[string]any{"name": "次数0", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":0,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"次数越上界", map[string]any{"name": "次数大", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":100001,"status_codes":[401],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"状态码越下界", map[string]any{"name": "状态码399", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[399],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"状态码越上界", map[string]any{"name": "状态码500", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[500],"action":"challenge"}]`}, "security.ccPathRuleInvalid"},
		{"动作非法", map[string]any{"name": "坏动作", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `[{"id":"login","path_prefixes":["/a"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"ban"}]`}, "security.ccPathRuleInvalid"},
		{"载荷非JSON", map[string]any{"name": "坏载荷", "policy_type": "stage2", "human_verify_mode": "auto",
			"cc_path_rules": `not-json`}, "security.ccPathRuleInvalid"},
		{"等待室capacity为0", map[string]any{"name": "容量0", "policy_type": "stage2", "human_verify_mode": "auto",
			"queue_config": `{"max_active":10,"capacity":0,"ttl_minutes":5}`}, "security.ccQueueConfigInvalid"},
		{"等待室ttl越下界", map[string]any{"name": "ttl0", "policy_type": "stage2", "human_verify_mode": "auto",
			"queue_config": `{"max_active":10,"capacity":5,"ttl_minutes":0}`}, "security.ccQueueConfigInvalid"},
		{"等待室ttl越上界", map[string]any{"name": "ttl大", "policy_type": "stage2", "human_verify_mode": "auto",
			"queue_config": `{"max_active":10,"capacity":5,"ttl_minutes":1441}`}, "security.ccQueueConfigInvalid"},
		{"等待室负值", map[string]any{"name": "负值", "policy_type": "stage2", "human_verify_mode": "auto",
			"queue_config": `{"max_active":-1,"capacity":5,"ttl_minutes":5}`}, "security.ccQueueConfigInvalid"},
		{"等待室capacity越上界", map[string]any{"name": "capacity大", "policy_type": "stage2", "human_verify_mode": "auto",
			"queue_config": `{"max_active":10,"capacity":1000001,"ttl_minutes":5}`}, "security.ccQueueConfigInvalid"},
		{"等待室载荷非JSON", map[string]any{"name": "坏queue", "policy_type": "stage2", "human_verify_mode": "auto",
			"queue_config": `not-json`}, "security.ccQueueConfigInvalid"},
		{"方向非法", map[string]any{"name": "坏方向", "policy_type": "stage3", "mode": "blocking", "crs_direction": "inbound"}, "security.invalidCrsDirection"},
		{"方向request与响应检查互斥", map[string]any{"name": "互斥", "policy_type": "stage3", "mode": "blocking",
			"crs_direction": "request", "waf_check_response": true}, "security.crsDirectionResponseCheckConflict"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := postJSON(t, router, "/security/policies", tc.payload)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", recorder.Code, recorder.Body.String())
			}
			if key := sceneResponseKey(t, recorder.Body.Bytes()); key != tc.wantKey {
				t.Fatalf("message_key=%s, want %s", key, tc.wantKey)
			}
		})
	}
}

func TestScenePolicy_updateStageAndComboGates(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	// 阶段 3 基线：方向 both、响应检查关。
	if rec := postJSON(t, router, "/security/policies", map[string]any{
		"name": "基线", "policy_type": "stage3", "mode": "blocking"}); rec.Code != http.StatusOK {
		t.Fatalf("seed status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 阶段 3 提交 CC 族两列 → 阶段外显式生效 400。
	if rec := putJSON(t, router, "/security/policies/1", map[string]any{
		"cc_path_rules": sceneValidPathRules}); rec.Code != http.StatusBadRequest {
		t.Fatalf("stage3 cc_path_rules status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// 方向 request（响应检查关）合法。
	if rec := putJSON(t, router, "/security/policies/1", map[string]any{"crs_direction": "request"}); rec.Code != http.StatusOK {
		t.Fatalf("direction update status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 库内方向已为 request：再开响应检查 → 互斥 400。
	combo := putJSON(t, router, "/security/policies/1", map[string]any{"waf_check_response": true})
	if combo.Code != http.StatusBadRequest {
		t.Fatalf("combo via stored direction status=%d body=%s, want 400", combo.Code, combo.Body.String())
	}
	if key := sceneResponseKey(t, combo.Body.Bytes()); key != "security.crsDirectionResponseCheckConflict" {
		t.Fatalf("combo key=%s", key)
	}
	// 响应检查开着时提交方向 request → 同门 400。
	if rec := putJSON(t, router, "/security/policies/1", map[string]any{"crs_direction": "both"}); rec.Code != http.StatusOK {
		t.Fatalf("direction both status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, "/security/policies/1", map[string]any{"waf_check_response": true}); rec.Code != http.StatusOK {
		t.Fatalf("waf response on status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, "/security/policies/1", map[string]any{"crs_direction": "request"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("combo via stored waf flag status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// 阶段 1 策略：场景列属阶段外 → 显式提交 400（含无显式类型的部分更新）。
	if rec := postJSON(t, router, "/security/policies", map[string]any{
		"name": "访问控制", "policy_type": "stage1", "ip_acl_enabled": true, "ip_acl_mode": "deny",
		"ip_acl_list": `["198.51.100.9"]`}); rec.Code != http.StatusOK {
		t.Fatalf("seed stage1 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, "/security/policies/2", map[string]any{
		"cc_path_rules": json.RawMessage(sceneValidPathRules)}); rec.Code != http.StatusBadRequest {
		t.Fatalf("stage1 cc_path_rules status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, "/security/policies/2", map[string]any{"crs_direction": "response"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("stage1 crs_direction status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// 阶段 2 策略：CC 族两列可写；crs_direction 属阶段 3 族 → 400。
	if rec := postJSON(t, router, "/security/policies", map[string]any{
		"name": "CC防护", "policy_type": "stage2", "human_verify_mode": "auto"}); rec.Code != http.StatusOK {
		t.Fatalf("seed stage2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, "/security/policies/3", map[string]any{
		"cc_path_rules": sceneValidPathRules,
		"queue_config":  sceneValidQueueConfig}); rec.Code != http.StatusOK {
		t.Fatalf("stage2 scene update status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(t, router, "/security/policies/3", map[string]any{"crs_direction": "response"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("stage2 crs_direction status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	policy := sceneGetPolicyDetail(t, router, 3)
	sceneAssertJSONEq(t, "stage2 roundtrip cc_path_rules", sceneValidPathRules, policy["cc_path_rules"])
	sceneAssertJSONEq(t, "stage2 roundtrip queue_config", sceneValidQueueConfig, policy["queue_config"])
}

// buildScenePathRules 生成 n 条 id 唯一、其余字段合法的路径规则载荷（只让
// 「条数」越过上限，其余维度不参与）。
func buildScenePathRules(n int) string {
	entries := make([]string, 0, n)
	for i := range n {
		entries = append(entries, fmt.Sprintf(`{"id":"rule%02d","path_prefixes":["/p"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}`, i))
	}
	return "[" + strings.Join(entries, ",") + "]"
}
