package handlers

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// TestDeleteCustomRuleRace_immediateTxBlocksConcurrentPolicyEnable
// 并发驱动真实自定义规则删除与策略启用路由：引用检查与删除在写事务内串行，
// 已启用策略绝不能引用已被删除的自定义规则。
func TestDeleteCustomRuleRace_immediateTxBlocksConcurrentPolicyEnable(t *testing.T) {
	// Given a custom rule referenced only by a disabled policy (delete allowed)
	setupSecurityPolicyTestDB(t)
	h := newFakeCaddyHandlers(t)
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.PUT("/security/policies/:id", h.UpdateSecurityPolicy)
	router.DELETE("/security/custom-rules/:id", h.DeleteSecurityCustomRule)

	for i := range 15 {
		res, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('竞态规则', '[]', 'block', 5, 1)`)
		if err != nil {
			t.Fatalf("seed custom rule: %v", err)
		}
		ruleID, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		policyID := createTestPolicy(t, router, map[string]any{
			"name": "竞态策略-" + strconv.Itoa(i), "mode": "blocking", "enabled": false, "custom_rules": fmt.Sprintf("[%d]", ruleID),
		})
		rulePath := "/security/custom-rules/" + strconv.FormatInt(ruleID, 10)
		policyPath := "/security/policies/" + strconv.Itoa(policyID)

		start := make(chan struct{})
		var ready sync.WaitGroup
		ready.Add(2)
		results := make(chan string, 2)
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, rulePath, nil))
			results <- fmt.Sprintf("delete:%d", recorder.Code)
		}()
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPut, policyPath, strings.NewReader(`{"enabled":true}`))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, req)
			results <- fmt.Sprintf("enable:%d", recorder.Code)
		}()
		ready.Wait()
		close(start)
		first, second := <-results, <-results

		for _, r := range []string{first, second} {
			if r != "delete:200" && r != "delete:409" && r != "enable:200" && r != "enable:400" {
				t.Fatalf("round %d: unexpected route result %s", i, r)
			}
		}
		var ruleRows int
		if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_custom_rules WHERE id=?", ruleID).Scan(&ruleRows); err != nil {
			t.Fatal(err)
		}
		if ruleRows == 0 {
			var raw string
			err := db.DB.QueryRow("SELECT COALESCE(custom_rules,'[]') FROM security_policies WHERE id=? AND enabled=1", policyID).Scan(&raw)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				t.Fatal(err)
			}
			var ids []int
			if err == nil {
				_ = json.Unmarshal([]byte(raw), &ids)
			}
			for _, rid := range ids {
				if rid == int(ruleID) {
					t.Fatalf("round %d: enabled policy references deleted custom rule %d (delete=%s enable=%s)", i, ruleID, first, second)
				}
			}
		}
	}
}

// TestDeleteBlockPageRace_immediateTxBlocksConcurrentPolicyEnable
// 并发驱动真实拦截页删除与策略启用路由：引用 COUNT 检查与删除同事务，
// 已启用策略绝不能引用已被删除的拦截页。
func TestDeleteBlockPageRace_immediateTxBlocksConcurrentPolicyEnable(t *testing.T) {
	// Given a block page referenced only by a disabled policy (delete allowed)
	setupSecurityPolicyTestDB(t)
	h := newFakeCaddyHandlers(t)
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.PUT("/security/policies/:id", h.UpdateSecurityPolicy)
	router.DELETE("/security/block-pages/:id", h.DeleteSecurityBlockPage)

	for i := range 15 {
		res, err := db.DB.Exec(`INSERT INTO security_block_pages (name, content, is_default, is_builtin) VALUES ('竞态页面', '<html></html>', 0, 0)`)
		if err != nil {
			t.Fatalf("seed block page: %v", err)
		}
		pageID, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		policyID := createTestPolicy(t, router, map[string]any{
			"name": "竞态页面策略-" + strconv.Itoa(i), "mode": "blocking", "enabled": false, "block_page_id": int(pageID),
		})
		pagePath := "/security/block-pages/" + strconv.FormatInt(pageID, 10)
		policyPath := "/security/policies/" + strconv.Itoa(policyID)

		start := make(chan struct{})
		var ready sync.WaitGroup
		ready.Add(2)
		results := make(chan string, 2)
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, pagePath, nil))
			results <- fmt.Sprintf("delete:%d", recorder.Code)
		}()
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPut, policyPath, strings.NewReader(`{"enabled":true}`))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, req)
			results <- fmt.Sprintf("enable:%d", recorder.Code)
		}()
		ready.Wait()
		close(start)
		first, second := <-results, <-results

		for _, r := range []string{first, second} {
			if r != "delete:200" && r != "delete:409" && r != "enable:200" && r != "enable:400" {
				t.Fatalf("round %d: unexpected route result %s", i, r)
			}
		}
		var pages int
		if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_block_pages WHERE id=?", pageID).Scan(&pages); err != nil {
			t.Fatal(err)
		}
		if pages == 0 {
			var enabledRefs int
			if err := db.DB.QueryRow("SELECT COUNT(*) FROM security_policies WHERE id=? AND enabled=1 AND block_page_id=?", policyID, pageID).Scan(&enabledRefs); err != nil {
				t.Fatal(err)
			}
			if enabledRefs != 0 {
				t.Fatalf("round %d: enabled policy references deleted block page %d (delete=%s enable=%s)", i, pageID, first, second)
			}
		}
	}
}

// routedFakeConnector 返回一个按查询内容路由的假 db.DB：不同查询注入不同的
// 行集行为（Scan 失败 / 迭代失败 / 正常），用于注入 ListSecurityPolicies 与
// GetAllSecurityBindings 的循环故障。
type routedFakeConnector struct {
	rowsByKind map[string]driver.Rows
}

func (c routedFakeConnector) Connect(context.Context) (driver.Conn, error) {
	return routedFakeConn{rowsByKind: c.rowsByKind}, nil
}

func (routedFakeConnector) Driver() driver.Driver { return routedFakeDriver{} }

type routedFakeDriver struct{}

func (routedFakeDriver) Open(string) (driver.Conn, error) { return routedFakeConn{}, nil }

type routedFakeConn struct{ rowsByKind map[string]driver.Rows }

func (routedFakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("unexpected prepare")
}

func (routedFakeConn) Close() error { return nil }

func (routedFakeConn) Begin() (driver.Tx, error) { return nil, errors.New("no tx") }

func (c routedFakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	for sub, rows := range c.rowsByKind {
		if strings.Contains(query, sub) {
			return rows, nil
		}
	}
	return &fakeQueryRows{}, nil
}

// fakeQueryRows 是注入用的假行集：依次返回 values 中的行，之后（可选）先空转
// failAfter 次再返回 err（模拟迭代中途失败，只有 rows.Err() 能发现）。

// fakeDB 用 routedFakeConnector 构造假库，并在 cleanup 时关闭。
func fakeDB(t *testing.T, rowsByKind map[string]driver.Rows) {
	t.Helper()
	fake := sql.OpenDB(routedFakeConnector{rowsByKind: rowsByKind})
	t.Cleanup(func() { _ = fake.Close() })
	orig := db.DB
	db.DB = fake
	t.Cleanup(func() { db.DB = orig })
}

// TestListSecurityPolicies_bindingRowsScanFailureReturns500 验证绑定计数循环的
// Scan 失败使列表显式返回 500，而不是忽略错误以 200 返回。
func TestListSecurityPolicies_bindingRowsScanFailureReturns500(t *testing.T) {
	// Given a db whose binding-count query delivers a non-integer policy_id
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	fakeDB(t, map[string]driver.Rows{
		"GROUP BY": &fakeQueryRows{values: [][]driver.Value{{[]byte("bad"), int64(1)}}},
	})

	// When the policy list is requested
	recorder := getRequest(t, router, "/security/policies")

	// Then the binding scan failure surfaces as 500
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", recorder.Code, recorder.Body.String())
	}
}

// TestListSecurityPolicies_policyRowsIterationFailureReturns500 验证策略行循环的
// rows.Err() 使列表显式返回 500，而不是「空/部分列表 + 200」。
func TestListSecurityPolicies_policyRowsIterationFailureReturns500(t *testing.T) {
	// Given a db whose policy query fails mid-iteration（第一步即失败）
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	fakeDB(t, map[string]driver.Rows{
		"GROUP BY":                     &fakeQueryRows{},
		"FROM security_policies ORDER": &fakeQueryRows{err: errors.New("注入的策略行迭代失败")},
	})

	// When the policy list is requested
	recorder := getRequest(t, router, "/security/policies")

	// Then the iteration error surfaces as 500 instead of an empty/partial list + 200
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", recorder.Code, recorder.Body.String())
	}
}

// TestGetAllSecurityBindings_scanFailureSkipsZeroValueBinding 验证单行 Scan 失败
// 时跳过该行而非写入零值绑定（policy_id=0/mode="" 会把规则错误呈现为
// 「已绑定到空策略」）。
func TestGetAllSecurityBindings_scanFailureSkipsZeroValueBinding(t *testing.T) {
	// Given one binding row whose policy_id cannot scan and one healthy row
	setupSecurityPolicyTestDB(t)
	router := securityR29Router(t)
	router.GET("/security/bindings", (&Handlers{}).GetAllSecurityBindings)
	fakeDB(t, map[string]driver.Rows{
		"FROM security_policy_bindings b JOIN": &fakeQueryRows{values: [][]driver.Value{
			{"lb_bad", []byte("bad"), "坏策略", "blocking", int64(1), int64(0), int64(403), int64(0)},
			{"lb_ok", int64(7), "好策略", "blocking", int64(1), int64(3), int64(451), int64(0)},
		}},
	})

	// When all bindings are requested
	recorder := getRequest(t, router, "/security/bindings")

	// Then the bad row is skipped and only the healthy binding is returned
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", recorder.Code, recorder.Body.String())
	}
	var resp struct {
		Code int `json:"code"`
		Data map[string][]struct {
			PolicyID int `json:"policy_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse bindings response: %v", err)
	}
	if resp.Code != 0 {
		t.Fatalf("code=%d body=%s", resp.Code, recorder.Body.String())
	}
	if len(resp.Data) != 1 {
		t.Fatalf("bindings=%+v, want only the healthy row（坏行不得写入零值绑定）", resp.Data)
	}
	entries, ok := resp.Data["lb_ok"]
	if !ok || len(entries) != 1 || entries[0].PolicyID != 7 {
		t.Fatalf("lb_ok=%+v, want single entry policy_id=7", entries)
	}
}

// TestGetAllSecurityBindings_iterationFailureReturns500 验证绑定循环的 rows.Err()
// 使接口显式返回 500，而不是「部分绑定 + 200」。
func TestGetAllSecurityBindings_iterationFailureReturns500(t *testing.T) {
	// Given a binding query that fails mid-iteration（一行之后迭代报错）
	setupSecurityPolicyTestDB(t)
	router := securityR29Router(t)
	router.GET("/security/bindings", (&Handlers{}).GetAllSecurityBindings)
	fakeDB(t, map[string]driver.Rows{
		"FROM security_policy_bindings b JOIN": &fakeQueryRows{
			values: [][]driver.Value{{"lb_ok", int64(7), "好策略", "blocking", int64(1), int64(0), int64(3), int64(451)}},
			err:    errors.New("注入的绑定迭代失败"),
		},
	})

	// When all bindings are requested
	recorder := getRequest(t, router, "/security/bindings")

	// Then the iteration error surfaces as 500 instead of a partial map + 200
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", recorder.Code, recorder.Body.String())
	}
}
