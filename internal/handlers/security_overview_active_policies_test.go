package handlers

// active_policies 的特征口径与响应安全头策略对齐：PolicyTypeFeatures 已把
// 非默认响应头配置纳入 GResponse，总览计数谓词必须同集合——否则只配响应
// 安全头的部署被计为 0 条活跃策略（该字段界面已退役，仅 API 兼容，但口径
// 仍必须如实）。三种形状：启用且非默认=计入；禁用=不计；显式响应类型但
// 全部 off=不计。

import (
	"encoding/json"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func seedResponseHeaderPolicy(t *testing.T, name string, enabled int, xContentType string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, enabled, policy_type, response_headers_x_content_type_options)
		VALUES (?, 'off', ?, 'response_headers', ?)`, name, enabled, xContentType); err != nil {
		t.Fatal(err)
	}
}

func activePoliciesFromOverview(t *testing.T) int {
	t.Helper()
	router := newSecurityEventsRouter(t)
	recorder := getRequest(t, router, "/security/overview")
	if recorder.Code != http.StatusOK {
		t.Fatalf("overview status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Code int                     `json:"code"`
		Data models.SecurityOverview `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, recorder.Body.String())
	}
	return resp.Data.ActivePolicies
}

func TestGetSecurityOverview_activePoliciesCountsResponseHeaderPolicies(t *testing.T) {
	setupSecurityPolicyTestDB(t)

	// 启用且非默认响应头 → 计入
	seedResponseHeaderPolicy(t, "rh-on", 1, "nosniff")
	if got := activePoliciesFromOverview(t); got != 1 {
		t.Fatalf("active_policies=%d, want 1（启用且非默认响应头策略必须计入）", got)
	}
}

func TestGetSecurityOverview_activePoliciesSkipsDisabledAndEmptyResponsePolicies(t *testing.T) {
	setupSecurityPolicyTestDB(t)

	// 禁用的响应策略与「显式响应类型但全部 off」都不得计入
	seedResponseHeaderPolicy(t, "rh-disabled", 0, "nosniff")
	seedResponseHeaderPolicy(t, "rh-empty", 1, "off")
	if got := activePoliciesFromOverview(t); got != 0 {
		t.Fatalf("active_policies=%d, want 0（禁用与全 off 的响应策略不计）", got)
	}
}
