package handlers

// allow: SIZE_OK — security-domain handler regression tests (pagination clamp,
// binding rule existence).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// TestListSecurityEvents_hugePageDoesNot500 验证超大 page 参数被 clamp，
// (page-1)*pageSize 不再整数溢出为负 OFFSET。
func TestListSecurityEvents_hugePageDoesNot500(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityR26Router(t)
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time, rule_caddy_id, policy_id, client_ip, method, uri, event_type, rule_triggered, rule_msg, action)
		VALUES ('2026-08-17 10:00:00', 'lb_pg', 1, '203.0.113.9', 'GET', '/a', 'waf', '942100', 'SQL Injection', 'blocked')`); err != nil {
		t.Fatalf("seed event: %v", err)
	}

	// When：page 为 int64 最大值
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/security/events?page=9223372036854775807", nil)
	router.ServeHTTP(recorder, req)

	// Then：200 空页而非 500（page 钳到上限 1000，OFFSET 恒在合法范围）
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Events []json.RawMessage `json:"events"`
			Total  int               `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if resp.Code != 0 || resp.Data.Total != 1 || len(resp.Data.Events) != 0 {
		t.Fatalf("response=%s, want code 0 total 1 events empty", recorder.Body.String())
	}
}

// TestListCRSRules_hugePageDoesNot500 验证超大 page 参数被 clamp，
// allRules[start:end] 不再越界 panic。
func TestListCRSRules_hugePageDoesNot500(t *testing.T) {
	withIsolatedGlobal(t)
	oldDir := crsRulesDir
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "REQUEST-901-INITIALIZATION.conf"), []byte("# stub"), 0o644); err != nil {
		t.Fatal(err)
	}
	crsRulesDir = dir
	t.Cleanup(func() { crsRulesDir = oldDir })
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/security/crs/rules", (&Handlers{}).ListCRSRules)

	// When：page 为 int64 最大值
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/security/crs/rules?page=9223372036854775807", nil)
	router.ServeHTTP(recorder, req)

	// Then：200 空列表而非 panic（clamp 后 start=total）
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Rules []json.RawMessage `json:"rules"`
			Total int               `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	if resp.Code != 0 || resp.Data.Total != 1 || len(resp.Data.Rules) != 0 {
		t.Fatalf("response=%s, want code 0 total 1 rules empty", recorder.Body.String())
	}
}

// TestBindRuleToPolicy_rejectsMissingRule 验证绑定前校验规则真实存在。
func TestBindRuleToPolicy_rejectsMissingRule(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	policyID := createTestPolicy(t, router, map[string]any{"name": "存在策略", "mode": "blocking", "enabled": true})

	// When：绑定一个不存在的规则 id
	recorder := postJSON(t, router, "/security/policies/"+strconv.Itoa(policyID)+"/bind", map[string]any{"rule_caddy_id": "lb_ghost"})

	// Then：400 拒绝且无悬挂绑定写入
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("bind status=%d body=%s, want 400", recorder.Code, recorder.Body.String())
	}
	var count int
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id='lb_ghost'").Scan(&count); err != nil {
		t.Fatalf("count bindings: %v", err)
	}
	if count != 0 {
		t.Fatalf("dangling binding written for missing rule")
	}
}

// TestBindRuleToPolicy_concurrentRuleDeleteLeavesNoDanglingBinding 并发驱动真实
// BindRuleToPolicy 绑定路由与 DeleteRule 删除路由：存在性检查与写入、绑定清理与
// 规则删除各自在同一写事务内提交，任何交错都不会留下悬挂绑定。
func TestBindRuleToPolicy_concurrentRuleDeleteLeavesNoDanglingBinding(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"apps":{"http":{"servers":{}}}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(fakeCaddy.Close)
	h := &Handlers{
		cfg:            &config.Config{CaddyAdminURL: fakeCaddy.URL},
		caddyService:   services.NewCaddyService(fakeCaddy.URL),
		clusterService: services.NewClusterService(db.DB, ""),
	}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.POST("/security/policies/:id/bind", h.BindRuleToPolicy)
	router.DELETE("/rules/:caddy_id", h.DeleteRule)

	policyID := createTestPolicy(t, router, map[string]any{"name": "并发策略", "mode": "blocking", "enabled": true})
	bindPath := "/security/policies/" + strconv.Itoa(policyID) + "/bind"
	type routeResult struct {
		side string
		code int
		body string
	}
	danglingCount := func() int {
		var n int
		err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b LEFT JOIN lb_rules r ON b.rule_caddy_id = r.caddy_id WHERE r.caddy_id IS NULL`).Scan(&n)
		if err != nil {
			t.Fatalf("count dangling bindings: %v", err)
		}
		return n
	}

	for i := range 15 {
		caddyID := fmt.Sprintf("lb_race_%d", i)
		if _, err := db.DB.Exec("INSERT INTO lb_rules (caddy_id, name, domain, protocol, listen_port, enabled, tls_source) VALUES (?, 'race-rule', ?, 'http', ?, 1, 'manual')",
			caddyID, fmt.Sprintf("race%d.example.test", i), 18000+i); err != nil {
			t.Fatalf("round %d: seed rule: %v", i, err)
		}
		if _, err := db.DB.Exec("INSERT INTO upstreams (rule_id, host, port, weight, enabled, protocol) VALUES (?, '127.0.0.1', 9000, 1, 1, 'http')", caddyID); err != nil {
			t.Fatalf("round %d: seed upstream: %v", i, err)
		}
		rulePath := "/rules/" + caddyID
		rawBind, err := json.Marshal(map[string]any{"rule_caddy_id": caddyID})
		if err != nil {
			t.Fatalf("round %d: marshal bind body: %v", i, err)
		}

		// 两端 goroutine 经同步屏障同时发起真实路由请求，结果经 channel 回主 goroutine 判定
		start := make(chan struct{})
		var ready sync.WaitGroup
		ready.Add(2)
		results := make(chan routeResult, 2)
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, bindPath, bytes.NewReader(rawBind))
			request.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, request)
			results <- routeResult{side: "bind", code: recorder.Code, body: recorder.Body.String()}
		}()
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, rulePath, nil))
			results <- routeResult{side: "delete", code: recorder.Code, body: recorder.Body.String()}
		}()
		ready.Wait()
		close(start)
		first, second := <-results, <-results

		for _, r := range []routeResult{first, second} {
			switch r.side {
			case "bind":
				// 竞争下两态均合法：规则尚在→200 绑定成功；已被删→400 拒绝
				if r.code != http.StatusOK && r.code != http.StatusBadRequest {
					t.Fatalf("round %d: bind status=%d body=%s", i, r.code, r.body)
				}
			case "delete":
				if r.code != http.StatusOK {
					t.Fatalf("round %d: DeleteRule status=%d body=%s", i, r.code, r.body)
				}
			}
		}
		if n := danglingCount(); n != 0 {
			t.Fatalf("round %d: %d dangling binding(s) after concurrent rule delete", i, n)
		}
	}
}
