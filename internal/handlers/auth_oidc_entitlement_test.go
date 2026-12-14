package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

// 授权能力在处理器测试里的两种形态。
//
// 处理器包测试默认在「专业版特性全部可用」的环境下运行：既有的 OIDC 等用例表达的是
// 已授权状态下的行为。从节点上限保持社区取值——上限本身的用例显式设回目标值，
// 其余多节点流程用例经夹具放开，二者都不受本默认值影响。
// 门控用例经 useCommunityEntitlement 显式切回社区版权限。

type entitledEntitlementForTests struct{}

func (entitledEntitlementForTests) Status() entitlement.Status {
	return entitlement.Status{
		Edition: "pro", Active: true, ActivationSupported: true,
		Features: slices.Clone(entitlement.AllFeatures), MaxSlaveNodes: entitlement.CommunitySlaveNodeLimit,
	}
}
func (entitledEntitlementForTests) FeatureEnabled(feature string) bool {
	return slices.Contains(entitlement.AllFeatures, feature)
}
func (entitledEntitlementForTests) SlaveNodeLimit() int { return entitlement.CommunitySlaveNodeLimit }
func (entitledEntitlementForTests) Fingerprint() string { return "test-fingerprint" }
func (entitledEntitlementForTests) Activate(json.RawMessage) (entitlement.Status, error) {
	return entitlement.Status{}, entitlement.ErrNotSupported
}
func (entitledEntitlementForTests) ImportOffline(json.RawMessage) (entitlement.OfflineSummary, error) {
	return entitlement.OfflineSummary{}, entitlement.ErrNotSupported
}
func (entitledEntitlementForTests) Deactivate() error { return entitlement.ErrNotSupported }
func (entitledEntitlementForTests) AgentToken() string {
	return ""
}
func (entitledEntitlementForTests) InstallRulePack([]byte) (entitlement.RulePackInfo, error) {
	return entitlement.RulePackInfo{}, entitlement.ErrNotSupported
}
func (entitledEntitlementForTests) RulePackCatalog() []entitlement.RulePackInfo { return nil }
func (entitledEntitlementForTests) RulePackIncludes(entitlement.RulePackSelection) ([]string, error) {
	return nil, nil
}

// useCommunityEntitlement 让用例在社区版权限下运行，结束后恢复处理器包的测试默认值。
func useCommunityEntitlement(t *testing.T) {
	t.Helper()
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
}

// storeUsableOIDCConfig 绕过保存端点直接落一份完整可用的 OIDC 配置：
// 库值可经导入、备份还原或集群快照带入，门控必须在「配置齐全」时依然成立。
func storeUsableOIDCConfig(t *testing.T, idp *mockIdP) {
	t.Helper()
	_, err := saveOIDCConfigWithIssuerMigration(context.Background(), OIDCConfig{
		Enabled: true, Issuer: idp.issuer, ClientID: "test-client", ClientSecret: "super-secret-123", DisplayName: "Corp SSO",
	}, "")
	if err != nil {
		t.Fatalf("直接落 OIDC 配置: %v", err)
	}
}

func doOIDCRequest(t *testing.T, router http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body == "" {
		reader = strings.NewReader("")
	} else {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func responseData(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var resp struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应 %s: %v", rec.Body.String(), err)
	}
	var data map[string]any
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		t.Fatalf("解析 data %s: %v", string(resp.Data), err)
	}
	return data
}

// Given 社区版权限，且库里有一份完整可用的 OIDC 配置
// When  读取状态、发起登录、回调、保存或测试配置
// Then  状态如实报告不可用，登录与回调带回稳定键跳回前端，写入口 403；
//
//	读取与删除仍可用（管理员可清理遗留配置）
func TestOIDC_gate_communityBuildRefusesSSO(t *testing.T) {
	useCommunityEntitlement(t)
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	storeUsableOIDCConfig(t, idp)

	rec := doOIDCRequest(t, router, http.MethodGet, "/api/v1/auth/oidc/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status: %d %s", rec.Code, rec.Body.String())
	}
	if data := responseData(t, rec); data["enabled"] != false || data["pro_feature"] != true {
		t.Fatalf("社区版权限下状态应报告不可用，实际 %v", data)
	}

	rec = doOIDCRequest(t, router, http.MethodGet, "/api/v1/auth/oidc/login", "")
	loc, err := url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || err != nil {
		t.Fatalf("login: %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if !strings.Contains(loc.Fragment, "oidc_error=auth.oidcProFeatureRequired") {
		t.Fatalf("登录应带稳定键回登录页，实际 %s", loc.Fragment)
	}

	rec = doOIDCRequest(t, router, http.MethodGet, "/api/v1/auth/oidc/callback?code=x&state=y", "")
	loc, err = url.Parse(rec.Header().Get("Location"))
	if rec.Code != http.StatusFound || err != nil || !strings.Contains(loc.Fragment, "error=auth.oidcProFeatureRequired") {
		t.Fatalf("回调应带稳定键回前端，实际 %d %s", rec.Code, rec.Header().Get("Location"))
	}

	for _, attempt := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/settings/oidc", `{"enabled":true}`},
		{http.MethodPost, "/api/v1/settings/oidc/test", ""},
	} {
		rec = doOIDCRequest(t, router, attempt.method, attempt.path, attempt.body)
		var resp struct {
			MessageKey string `json:"message_key"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if rec.Code != http.StatusForbidden || resp.MessageKey != "auth.oidcProFeatureRequired" {
			t.Fatalf("%s %s: %d key=%q，应为 403 auth.oidcProFeatureRequired", attempt.method, attempt.path, rec.Code, resp.MessageKey)
		}
	}

	rec = doOIDCRequest(t, router, http.MethodGet, "/api/v1/settings/oidc", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("读取配置应仍可用: %d %s", rec.Code, rec.Body.String())
	}
	if data := responseData(t, rec); data["pro_feature_available"] != false || data["issuer"] != idp.issuer {
		t.Fatalf("读取应报告特性不可用并如实回显配置，实际 %v", data)
	}

	rec = doOIDCRequest(t, router, http.MethodDelete, "/api/v1/settings/oidc", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("删除遗留配置应仍可用: %d %s", rec.Code, rec.Body.String())
	}
}

// Given 专业版权限（处理器包测试默认值），库里有一份完整可用的 OIDC 配置
// When  读取状态、保存配置
// Then  与门控之前一致：状态报告已启用，保存成功
func TestOIDC_gate_entitledBuildKeepsSSO(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	storeUsableOIDCConfig(t, idp)

	rec := doOIDCRequest(t, router, http.MethodGet, "/api/v1/auth/oidc/status", "")
	data := responseData(t, rec)
	if rec.Code != http.StatusOK || data["enabled"] != true || data["display_name"] != "Corp SSO" || data["pro_feature"] != nil {
		t.Fatalf("专业版权限下状态应报告已启用，实际 %d %v", rec.Code, data)
	}

	rec = doOIDCRequest(t, router, http.MethodPut, "/api/v1/settings/oidc", `{"display_name":"Renamed SSO"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("专业版权限下应可保存: %d %s", rec.Code, rec.Body.String())
	}
	rec = doOIDCRequest(t, router, http.MethodGet, "/api/v1/settings/oidc", "")
	if data := responseData(t, rec); data["pro_feature_available"] != true || data["display_name"] != "Renamed SSO" {
		t.Fatalf("读取应报告特性可用并回显新值，实际 %v", data)
	}
}
