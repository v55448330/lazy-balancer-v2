package handlers

// TCP 绑定能力门的拒绝契约：拒绝事实走稳定 message_key + 参数（信封路径
// bind / PUT——展示文案归前端词条），批量与拆分路径的分项 reason 是数据
// 字符串，携带目录渲染后的同一文案（单源，不维护第二份中文）。响应安全头
// 策略被拒时文案必须如实点名响应安全头，不得只说「CC 防护/WAF」。

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func seedTCPGateResponsePolicy(t *testing.T, name string) int {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, enabled, policy_type, response_headers_x_content_type_options)
		VALUES (?, 'off', 1, 'response_headers', 'nosniff')`, name)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	return int(id)
}

func TestTCPBindingGate_rejectsResponseHeaderPolicyWithStableKey(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newL4GateRouter(t)
	seedTCPRule(t, "lb_tcp_gate_rh")
	policyID := seedTCPGateResponsePolicy(t, "gate-rh-policy")

	// 信封路径：bind / PUT → 400 + 稳定键 + 参数（策略名、策略 id）
	for _, entry := range []string{"bind", "put"} {
		rec := l4GateBind(t, router, entry, policyID, "lb_tcp_gate_rh")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("entry=%s status=%d body=%s, want 400", entry, rec.Code, rec.Body.String())
		}
		var out struct {
			MessageKey    string   `json:"message_key"`
			MessageParams []string `json:"message_params"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("entry=%s decode: %v body=%s", entry, err, rec.Body.String())
		}
		if out.MessageKey != "security.tcpPolicyCapabilityUnsupported" {
			t.Fatalf("entry=%s message_key=%q, want security.tcpPolicyCapabilityUnsupported（拒绝事实必须带稳定键）body=%s", entry, out.MessageKey, rec.Body.String())
		}
		if len(out.MessageParams) != 2 || out.MessageParams[0] != "gate-rh-policy" || out.MessageParams[1] != strconv.Itoa(policyID) {
			t.Fatalf("entry=%s params=%v, want [策略名, 策略id]", entry, out.MessageParams)
		}
	}
}

func TestTCPBindingGate_bulkAndBatchCarryTruthfulReason(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newL4GateRouter(t)
	seedTCPRule(t, "lb_tcp_gate_rh2")
	policyID := seedTCPGateResponsePolicy(t, "gate-rh-policy-2")

	// bulk：400 分项文案必须点名响应安全头（旧文案只说 CC 防护/WAF，误导排障）
	rec := l4GateBind(t, router, "bulk", policyID, "lb_tcp_gate_rh2")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "响应安全头") {
		t.Fatalf("bulk status=%d body=%s, want 400 且文案点名响应安全头", rec.Code, rec.Body.String())
	}

	// batch：skipped 分项 reason 携带同一单源文案
	rec = l4GateBind(t, router, "batch", policyID, "lb_tcp_gate_rh2")
	if !strings.Contains(rec.Body.String(), "响应安全头") {
		t.Fatalf("batch skipped reason 必须点名响应安全头: %s", rec.Body.String())
	}
}
