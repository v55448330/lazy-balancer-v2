package handlers

// 响应安全头策略更新门的查询数契约：两轮门（更新前 + 终态重推断后复核）是
// 有意设计，保留；但门内「每条绑定规则一次冲突点查」的 N+1 必须收敛——
// 绑定 B 条规则时每轮门只允许常数次查询，不得随 B 线性增长（全部发生在
// 全局写锁内的写事务上）。本测试用计数假驱动钉住：100 条绑定 → 恰好 2 次
// 查询（绑定目标装载 1 次 + 冲突集合查询 1 次）。

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

type gateQueryCountConn struct{ queries *int }

func (c gateQueryCountConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("gate query-count fixture: Prepare not used")
}
func (c gateQueryCountConn) Close() error              { return nil }
func (c gateQueryCountConn) Begin() (driver.Tx, error) { return gateQueryCountTx{}, nil }

func (c gateQueryCountConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	*c.queries++
	if strings.Contains(query, "LEFT JOIN lb_rules") {
		// 绑定目标装载：返回 100 条（规则, enable_tls=1）
		cols := []string{"rule_caddy_id", "enable_tls"}
		rows := make([][]driver.Value, 0, 100)
		for i := range 100 {
			rows = append(rows, []driver.Value{fmt.Sprintf("lb_qc_%03d", i), int64(1)})
		}
		return &gateQueryCountRows{cols: cols, rows: rows}, nil
	}
	// 冲突集合查询：无冲突行（EOF）
	return &gateQueryCountRows{cols: []string{"rule_caddy_id", "id", "name"}}, nil
}

type gateQueryCountConnector struct{ queries *int }

func (c gateQueryCountConnector) Connect(context.Context) (driver.Conn, error) {
	return gateQueryCountConn{queries: c.queries}, nil
}

func (c gateQueryCountConnector) Open(string) (driver.Conn, error) {
	return gateQueryCountConn{queries: c.queries}, nil
}

func (c gateQueryCountConnector) Driver() driver.Driver {
	return gateQueryCountDriver{queries: c.queries}
}

type gateQueryCountDriver struct{ queries *int }

func (d gateQueryCountDriver) Open(string) (driver.Conn, error) {
	return gateQueryCountConn{queries: d.queries}, nil
}

type gateQueryCountTx struct{}

func (gateQueryCountTx) Commit() error   { return nil }
func (gateQueryCountTx) Rollback() error { return nil }

type gateQueryCountRows struct {
	cols []string
	rows [][]driver.Value
}

func (r *gateQueryCountRows) Columns() []string { return r.cols }
func (r *gateQueryCountRows) Close() error      { return nil }
func (r *gateQueryCountRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

func TestResponseHeaderPolicyUpdateGate_queryCountConstantInBindings(t *testing.T) {
	queries := 0
	db := sql.OpenDB(gateQueryCountConnector{&queries})
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })

	conflict, tlsRule, gateErr := responseHeaderPolicyUpdateGate(ctx, tx, "5", models.ResponseHeaderPolicyValues{})
	if gateErr != nil {
		t.Fatalf("gate: %v", gateErr)
	}
	if conflict != nil {
		t.Fatalf("无冲突夹具不应报冲突: %+v", conflict)
	}
	if tlsRule != "" {
		t.Fatalf("HSTS 关闭时不应报 TLS 规则: %s", tlsRule)
	}
	if queries != 2 {
		t.Fatalf("100 条绑定下门内查询数=%d, want 2（目标装载 + 冲突集合查询；逐规则点查的 N+1 必须收敛）", queries)
	}
}
