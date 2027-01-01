package handlers

import (
	"context"
	"database/sql"
	"database/sql/driver"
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

// openNoBusyWaitDB 打开与当前测试库同文件、busy_timeout=0 的独立连接：
// 写锁被持有时写操作立即返回 SQLITE_BUSY（不等待），用作确定性交错屏障。
// 驱动 DSN 的 _txlock=immediate 让事务一开始就持写锁——写锁来源是 DSN 选项，
// 与 sql.LevelSerializable 无关。
func openNoBusyWaitDB(t *testing.T) *sql.DB {
	t.Helper()
	rows, err := db.DB.Query(`PRAGMA database_list`)
	if err != nil {
		t.Fatalf("database_list: %v", err)
	}
	defer rows.Close()
	path := ""
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			t.Fatalf("scan database_list: %v", err)
		}
		if name == "main" {
			path = file
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate database_list: %v", err)
	}
	if path == "" {
		t.Fatal("main database file not found")
	}
	conn, err := sql.Open("sqlite", path+"?_txlock=immediate&_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatalf("open no-busy-wait connection: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.Ping(); err != nil {
		t.Fatalf("ping no-busy-wait connection: %v", err)
	}
	return conn
}

// TestBindDeleteRace_immediateTxBlocksConcurrentDelete 并发驱动真实绑定与策略删除
// 路由：存在性校验与写入在写事务内串行，任何交错都不会留下指向已删策略的悬挂绑定。
func TestBindDeleteRace_immediateTxBlocksConcurrentDelete(t *testing.T) {
	// Given a rule eligible for binding and a fresh policy per round
	setupSecurityPolicyTestDB(t)
	h := newFakeCaddyHandlers(t)
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.POST("/security/policies/:id/bind", h.BindRuleToPolicy)
	router.DELETE("/security/policies/:id", h.DeleteSecurityPolicy)

	for i := range 15 {
		policyID := createTestPolicy(t, router, map[string]any{"name": fmt.Sprintf("竞态策略-%d", i), "mode": "blocking", "enabled": true})
		caddyID := fmt.Sprintf("lb_race_%d", i)
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id, name, protocol, listen_port) VALUES (?, '竞态规则', 'http', 8081)`, caddyID); err != nil {
			t.Fatalf("seed rule: %v", err)
		}
		policyPath := "/security/policies/" + strconv.Itoa(policyID)

		// 两端 goroutine 经同步屏障同时进入真实路由（绑定 vs 删除策略）
		start := make(chan struct{})
		var ready sync.WaitGroup
		ready.Add(2)
		results := make(chan string, 2)
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, policyPath+"/bind", strings.NewReader(fmt.Sprintf(`{"rule_caddy_id":%q}`, caddyID)))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, req)
			results <- fmt.Sprintf("bind:%d", recorder.Code)
		}()
		go func() {
			ready.Done()
			<-start
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, httptest.NewRequest(http.MethodDelete, policyPath, nil))
			results <- fmt.Sprintf("delete:%d", recorder.Code)
		}()
		ready.Wait()
		close(start)
		first, second := <-results, <-results

		for _, r := range []string{first, second} {
			if r != "bind:200" && r != "bind:404" && r != "delete:200" {
				t.Fatalf("round %d: unexpected route result %s", i, r)
			}
		}
		// And no dangling binding survives the interleave
		var dangling int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b LEFT JOIN security_policies p ON p.id=b.policy_id WHERE p.id IS NULL`).Scan(&dangling); err != nil {
			t.Fatalf("count dangling: %v", err)
		}
		if dangling != 0 {
			t.Fatalf("dangling bindings=%d, want 0", dangling)
		}
	}
}

// failingMetricsConnector 返回一个每次查询都失败的 *sql.DB，用于注入
// metrics 库故障。
type failingMetricsConnector struct{}

func (failingMetricsConnector) Connect(context.Context) (driver.Conn, error) {
	return failingMetricsConn{}, nil
}

func (failingMetricsConnector) Driver() driver.Driver { return failingMetricsDriver{} }

type failingMetricsDriver struct{}

func (failingMetricsDriver) Open(string) (driver.Conn, error) { return failingMetricsConn{}, nil }

type failingMetricsConn struct{}

func (failingMetricsConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("注入的 metrics 库查询失败")
}

func (failingMetricsConn) Close() error { return nil }

func (failingMetricsConn) Begin() (driver.Tx, error) {
	return nil, errors.New("注入的 metrics 库查询失败")
}

// TestGetSecurityOverview_metricsDBErrorReturns500 验证 metrics 库查询失败时
// 安全总览显式返回 500，而不是静默给出全零「无攻击」面板。
func TestGetSecurityOverview_metricsDBErrorReturns500(t *testing.T) {
	// Given a working security DB but a failing metrics store
	setupSecurityPolicyTestDB(t)
	router := newSecurityEventsRouter(t)
	broken := sql.OpenDB(failingMetricsConnector{})
	t.Cleanup(func() { _ = broken.Close() })
	orig := db.MetricsDB
	db.MetricsDB = broken
	t.Cleanup(func() { db.MetricsDB = orig })

	// When the overview is requested while the metrics store is down
	recorder := getRequest(t, router, "/security/overview")

	// Then it fails loudly instead of returning an all-zero "no attacks" dashboard
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "安全总览查询失败") {
		t.Fatalf("body=%s, want explicit overview failure message", recorder.Body.String())
	}
}

// TestListSecurityEvents_scanErrorReturns500 验证行 Scan 失败时事件列表显式
// 返回 500，而不是把部分零值的事件行当作真实事件返回。
func TestListSecurityEvents_scanErrorReturns500(t *testing.T) {
	// Given a metrics row whose anomaly_score cannot scan into int
	// （SQLite 动态类型下向 INTEGER 列写入了文本）
	setupSecurityPolicyTestDB(t)
	router := newSecurityEventsRouter(t)
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time, client_ip, method, uri, action, anomaly_score)
		VALUES ('2099-01-01 00:00:00', '192.0.2.1', 'GET', '/bad', 'blocked', 'not-a-number')`); err != nil {
		t.Fatalf("seed bogus event: %v", err)
	}

	// When the events list is requested
	recorder := getRequest(t, router, "/security/events")

	// Then the scan failure surfaces as 500 instead of a zero-valued event row
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s, want 500", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "安全事件查询失败") {
		t.Fatalf("body=%s, want explicit query failure message", recorder.Body.String())
	}
}
