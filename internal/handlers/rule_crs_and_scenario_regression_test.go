package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestListCRSRulesServerSideCategoryFilterAndFullCategories(t *testing.T) {
	withIsolatedGlobal(t)
	oldDir := crsRulesDir
	dir := t.TempDir()
	names := []string{
		"REQUEST-942-APPLICATION-ATTACK-SQLI-a.conf",
		"REQUEST-942-APPLICATION-ATTACK-SQLI-b.conf",
		"REQUEST-942-APPLICATION-ATTACK-SQLI-c.conf",
		"REQUEST-930-APPLICATION-ATTACK-LFI-a.conf",
		"REQUEST-930-APPLICATION-ATTACK-LFI-b.conf",
		"REQUEST-930-APPLICATION-ATTACK-LFI-c.conf",
		"REQUEST-930-APPLICATION-ATTACK-LFI-d.conf",
		"REQUEST-941-XSS-a.conf",
		"REQUEST-932-RCE-a.conf",
		"REQUEST-920-PROTOCOL-a.conf",
		"REQUEST-921-PROTOCOL-b.conf",
		"REQUEST-933-PHP-a.conf",
		"REQUEST-934-GENERIC-a.conf",
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("# test rule"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	crsRulesDir = dir
	t.Cleanup(func() { crsRulesDir = oldDir })

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/security/crs/rules", (&Handlers{}).ListCRSRules)

	get := func(query string) (int, []map[string]any, int, []string, string) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/crs/rules?"+query, nil))
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		msg, _ := body["message"].(string)
		data, _ := body["data"].(map[string]any)
		if data == nil {
			return rec.Code, nil, 0, nil, msg
		}
		rawRules, _ := data["rules"].([]any)
		rules := make([]map[string]any, 0, len(rawRules))
		for _, r := range rawRules {
			if m, ok := r.(map[string]any); ok {
				rules = append(rules, m)
			}
		}
		total, _ := data["total"].(float64)
		rawCats, _ := data["categories"].([]any)
		cats := make([]string, 0, len(rawCats))
		for _, c := range rawCats {
			if s, ok := c.(string); ok {
				cats = append(cats, s)
			}
		}
		return rec.Code, rules, int(total), cats, msg
	}

	code, rules, total, cats, _ := get("category=ruleset.sqli&page_size=2&page=1")
	if code != http.StatusOK {
		t.Fatalf("category filter status=%d, want 200", code)
	}
	if total != 3 || len(rules) != 2 {
		t.Fatalf("sqli 过滤 total=%d len=%d, 期望 total=3 len=2", total, len(rules))
	}
	for _, r := range rules {
		if r["category"] != "ruleset.sqli" {
			t.Fatalf("过滤结果混入非 sqli 分类: %+v", r)
		}
	}
	catSet := map[string]bool{}
	for _, c := range cats {
		catSet[c] = true
	}
	for _, want := range []string{"ruleset.sqli", "ruleset.lfi", "ruleset.xss", "ruleset.rce"} {
		if !catSet[want] {
			t.Errorf("响应 categories 未包含全库分类 %q（实际 %v）", want, cats)
		}
	}

	// 第二页不串分类且 total 保持过滤后总数
	code, page2, total2, _, _ := get("category=ruleset.sqli&page_size=2&page=2")
	if code != http.StatusOK || total2 != 3 || len(page2) != 1 || page2[0]["category"] != "ruleset.sqli" {
		t.Fatalf("sqli 第二页异常: code=%d total=%d rows=%+v", code, total2, page2)
	}

	// 分类与 search 叠加先过滤再分页
	_, _, searchTotal, _, _ := get("category=ruleset.sqli&search=SQLI-a")
	if searchTotal != 1 {
		t.Errorf("category+search 叠加 total=%d, 期望 1", searchTotal)
	}

	// 未命中或非法分类返回空集而非 500
	code, rulesNone, totalNone, _, _ := get("category=ruleset.not-exists&page_size=10")
	if code != http.StatusOK || totalNone != 0 || len(rulesNone) != 0 {
		t.Errorf("未知分类应返回 200 空集: code=%d total=%d", code, totalNone)
	}

	// 不带 category 时全库分页行为不变
	_, _, allTotal, _, _ := get("page_size=10")
	if allTotal != len(names) {
		t.Errorf("无 category 时 total=%d, 期望 %d", allTotal, len(names))
	}
}

func TestStaleGeoReferencesJSONLowercaseKeysForFrontend(t *testing.T) {
	withIsolatedGlobal(t)
	setupSecurityPolicyTestDB(t)
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, enabled, policy_type, geoip_mode, geoip_countries)
		VALUES ('仅允许旧国', 'blocking', 1, 'security', 'allow', '["OldlandMissingRegion"]')`); err != nil {
		t.Fatal(err)
	}
	stale := services.StaleGeoReferences(&services.IP2RegionRegionTree{Countries: []string{"India"}})
	if len(stale) == 0 || stale[0].Entry != "OldlandMissingRegion" {
		t.Fatalf("测试种子未产生预期失效地域引用: %+v", stale)
	}
	raw, err := json.Marshal(gin.H{"geo": stale})
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Geo []map[string]json.RawMessage `json:"geo"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Geo) == 0 {
		t.Fatal("序列化后 geo 为空")
	}
	var entry string
	var policies []string
	if err := json.Unmarshal(decoded.Geo[0]["entry"], &entry); err != nil || entry != "OldlandMissingRegion" {
		t.Errorf("geo[0] 缺少小写 entry 键或值不符: raw=%s err=%v", string(raw), err)
	}
	if err := json.Unmarshal(decoded.Geo[0]["policies"], &policies); err != nil || len(policies) != 1 || policies[0] != "仅允许旧国" {
		t.Errorf("geo[0] 缺少小写 policies 键或值不符: raw=%s err=%v", string(raw), err)
	}
	if _, bad := decoded.Geo[0]["Entry"]; bad {
		t.Errorf("geo[0] 仍含大写 Entry 键: %s", string(raw))
	}
	if _, bad := decoded.Geo[0]["Policies"]; bad {
		t.Errorf("geo[0] 仍含大写 Policies 键: %s", string(raw))
	}
}

func TestScenarioApplyCaddyRejectedConfigRollsBackInsteadOfDegradedCommit(t *testing.T) {
	newCaddyStub := func(t *testing.T, loadStatus int32, loadCalls *atomic.Int32) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/config/":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"apps":{"old":true}}`))
			case r.Method == http.MethodPost && r.URL.Path == "/load":
				code := atomic.LoadInt32(&loadStatus)
				if loadCalls != nil {
					loadCalls.Add(1)
				}
				if code >= 400 {
					w.WriteHeader(int(code))
					_, _ = w.Write([]byte(`{"error":"caddy rejected candidate config"}`))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			default:
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("admin_4xx_rejects_before_commit", func(t *testing.T) {
		env := newScenarioEndpointsEnv(t)
		srv := newCaddyStub(t, 400, nil)
		cs := services.NewCaddyService(srv.URL)
		cs.SetCLIValidatorForTest(func([]byte) error { return nil })
		env.h.caddyService = cs

		rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{"enabled":{"webAttack":true}}}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("Caddy /load 4xx 应返回 400 并回滚，实际 status=%d body=%s", rec.Code, rec.Body.String())
		}
		resp := decodeEnvelope(t, rec)
		if resp.MessageKey != "security.caddyValidationFailedNotSaved" {
			t.Errorf("message_key=%q, want security.caddyValidationFailedNotSaved", resp.MessageKey)
		}
		if n := policyRowCount(t); n != 0 {
			t.Errorf("被拒绝配置落库 %d 行托管策略, 期望 0（DB 未回滚）", n)
		}
	})

	t.Run("cli_reject_never_loads_and_rolls_back", func(t *testing.T) {
		env := newScenarioEndpointsEnv(t)
		var loads atomic.Int32
		srv := newCaddyStub(t, 200, &loads)
		cs := services.NewCaddyService(srv.URL)
		cs.SetCLIValidatorForTest(func([]byte) error { return errors.New("caddy validate: invalid directive") })
		env.h.caddyService = cs

		rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{"enabled":{"webAttack":true}}}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("CLI validate 拒绝应返回 400，实际 status=%d body=%s", rec.Code, rec.Body.String())
		}
		if got := loads.Load(); got != 0 {
			t.Errorf("CLI 预检已拒绝却仍调用 /load %d 次, 期望 0", got)
		}
		if n := policyRowCount(t); n != 0 {
			t.Errorf("CLI 拒绝后落库 %d 行策略, 期望 0", n)
		}
	})

	t.Run("unvalidated_transport_failure_rolls_back_not_saved", func(t *testing.T) {
		env := newScenarioEndpointsEnv(t)
		srv := newCaddyStub(t, 503, nil)
		cs := services.NewCaddyService(srv.URL)
		cs.SetCLIValidatorForTest(func([]byte) error { return services.ErrCLIValidatorUnavailable })
		env.h.caddyService = cs

		rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{"enabled":{"webAttack":true}}}`)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("CLI 不可用 + /load 失败必须回滚返回 500，实际 status=%d body=%s", rec.Code, rec.Body.String())
		}
		resp := decodeEnvelope(t, rec)
		if resp.MessageKey != "security.caddyUnvalidatedApplyRolledBack" && resp.MessageKey != "security.caddyUnvalidatedApplyRollbackFailed" {
			t.Errorf("message_key=%q, 期望未验证应用回滚键", resp.MessageKey)
		}
		if n := policyRowCount(t); n != 0 {
			t.Errorf("未验证传输失败后仍提交落库 %d 行策略, 期望 0", n)
		}
	})
}

func TestScenarioResetCaddyRejectedConfigRollsBack(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	// 先成功应用一次（使用默认 reloader 桩）
	rec1 := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{"enabled":{"webAttack":true}}}`)
	if rec1.Code != http.StatusOK {
		t.Fatalf("初始应用失败: status=%d body=%s", rec1.Code, strings.TrimSpace(rec1.Body.String()))
	}
	beforeCount := policyRowCount(t)
	if _, err := db.DB.Exec(`UPDATE security_policies SET anomaly_threshold=1 WHERE scenario_key='webAttack'`); err != nil {
		t.Fatal(err)
	}

	cs := services.NewCaddyService("http://127.0.0.1:1")
	cs.SetCLIValidatorForTest(func([]byte) error { return errors.New("cli reject on reset") })
	env.h.caddyService = cs

	rec := env.do(t, http.MethodPost, "/security/scenarios/webAttack/reset", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("恢复标准时 Caddy 拒绝应返回 400，实际 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if n := policyRowCount(t); n != beforeCount {
		t.Fatalf("恢复标准拒绝后策略行数变化 %d→%d", beforeCount, n)
	}
}
