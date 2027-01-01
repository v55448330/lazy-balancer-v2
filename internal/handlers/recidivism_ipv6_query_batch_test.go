package handlers

// 「累犯前科」IPv6 页富化的批量查询契约：一页 50 个 IPv6 /64 身份的近 24h 事件命中
// 统计必须走批量聚合（针对 security_events 的查询数为常数次而非每身份 1 次），
// 且每个身份的命中次数与最近事件时间精确对应（不串段、不含超窗或邻段干扰行）。

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

var (
	recidivismCountDriverOnce sync.Once
	recidivismCountBaseDriver driver.Driver
	recidivismEventQueryCount atomic.Int64
)

const recidivismCountDriverName = "sqlite_recidivism_event_counter_p2y"

func recidivismIsSecurityEventSelect(query string) bool {
	q := strings.ToLower(query)
	return strings.Contains(q, "from security_events") || strings.Contains(q, "join security_events")
}

type recidivismCountDriver struct{}

func (recidivismCountDriver) Open(name string) (driver.Conn, error) {
	c, err := recidivismCountBaseDriver.Open(name)
	if err != nil {
		return nil, err
	}
	return &recidivismCountConn{Conn: c}, nil
}

type recidivismCountConn struct {
	driver.Conn
}

func (c *recidivismCountConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if cp, ok := c.Conn.(driver.ConnPrepareContext); ok {
		st, err := cp.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &recidivismCountStmt{Stmt: st, query: query}, nil
	}
	st, err := c.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &recidivismCountStmt{Stmt: st, query: query}, nil
}

func (c *recidivismCountConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if recidivismIsSecurityEventSelect(query) {
		recidivismEventQueryCount.Add(1)
	}
	if q, ok := c.Conn.(driver.QueryerContext); ok {
		return q.QueryContext(ctx, query, args)
	}
	st, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return st.Query(recidivismNamedValuesToValues(args))
}

func (c *recidivismCountConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if e, ok := c.Conn.(driver.ExecerContext); ok {
		return e.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *recidivismCountConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.Conn.(driver.ConnBeginTx); ok {
		return bt.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

type recidivismCountStmt struct {
	driver.Stmt
	query string
}

func (s *recidivismCountStmt) Query(args []driver.Value) (driver.Rows, error) {
	if recidivismIsSecurityEventSelect(s.query) {
		recidivismEventQueryCount.Add(1)
	}
	return s.Stmt.Query(args)
}

func (s *recidivismCountStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if recidivismIsSecurityEventSelect(s.query) {
		recidivismEventQueryCount.Add(1)
	}
	if qs, ok := s.Stmt.(driver.StmtQueryContext); ok {
		return qs.QueryContext(ctx, args)
	}
	return s.Stmt.Query(recidivismNamedValuesToValues(args))
}

func recidivismNamedValuesToValues(args []driver.NamedValue) []driver.Value {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		out[i] = a.Value
	}
	return out
}

// Given metrics 库预置一页 50 个 IPv6 /64 身份各自的近 24h 漂移地址事件（另含超 24h 旧事件与邻段干扰事件）
// When 请求 GET /security/autoban/recidivism?page=1&page_size=50
// Then 50 行返回且各身份 hits_24h / last_event_at 精确匹配，对 security_events 的 SELECT 次数不超过 3 次（非逐身份 N+1）
func TestGetAutobanRecidivism_ipv6EnrichmentBatchesEventQueries(t *testing.T) {
	router := newAutobanRecidivismRouter(t)
	if db.MetricsDB == nil {
		t.Fatal("测试环境 metrics 句柄为空")
	}

	var file string
	var seq int
	var name string
	rows, err := db.MetricsDB.Query(`PRAGMA database_list`)
	if err != nil {
		t.Fatalf("读取 metrics 库文件路径: %v", err)
	}
	for rows.Next() {
		if err := rows.Scan(&seq, &name, &file); err != nil {
			rows.Close()
			t.Fatalf("解析 database_list: %v", err)
		}
		if name == "main" {
			break
		}
	}
	rows.Close()
	if file == "" {
		t.Fatal("metrics main 库文件路径为空")
	}

	probeDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("打开驱动探测库: %v", err)
	}
	baseDriver := probeDB.Driver()
	probeDB.Close()

	recidivismCountDriverOnce.Do(func() {
		recidivismCountBaseDriver = baseDriver
		sql.Register(recidivismCountDriverName, recidivismCountDriver{})
	})

	countedDB, err := sql.Open(recidivismCountDriverName, file)
	if err != nil {
		t.Fatalf("打开计数 metrics 句柄: %v", err)
	}
	countedDB.SetMaxOpenConns(3)
	if err := countedDB.Ping(); err != nil {
		countedDB.Close()
		t.Fatalf("ping 计数 metrics 句柄: %v", err)
	}
	oldMetrics := db.MetricsDB
	db.MetricsDB = countedDB
	t.Cleanup(func() {
		db.MetricsDB = oldMetrics
		_ = countedDB.Close()
	})

	// 预置 50 个 IPv6 /64 身份（offense_count 互异，排序确定）。
	expectedHits := make(map[string]int, 50)
	for i := range 50 {
		identity := fmt.Sprintf("2001:db8:%x::", 0x100+i)
		if _, err := db.DB.Exec(`INSERT INTO autoban_recidivism (identity, offense_count, last_ban_at, escalated_duration) VALUES (?, ?, '2026-12-20 08:00:00', '24h')`, identity, 100+i); err != nil {
			t.Fatalf("插入累犯身份 %s: %v", identity, err)
		}
		expectedHits[identity] = i%5 + 1
	}

	evTime := time.Now().UTC().Add(-time.Hour).Format("2006-01-02 15:04:05")
	oldTime := time.Now().UTC().Add(-25 * time.Hour).Format("2006-01-02 15:04:05")
	var seedSQL strings.Builder
	seedSQL.WriteString(`INSERT INTO security_events (client_ip, event_time) VALUES `)
	args := make([]any, 0, 800)
	firstRow := true
	appendEvent := func(ip, ts string) {
		if !firstRow {
			seedSQL.WriteByte(',')
		}
		firstRow = false
		seedSQL.WriteString(`(?, ?)`)
		args = append(args, ip, ts)
	}
	for i := range 50 {
		want := expectedHits[fmt.Sprintf("2001:db8:%x::", 0x100+i)]
		for j := range want {
			ip := fmt.Sprintf("2001:db8:%x::%d", 0x100+i, j+1)
			if j%2 == 1 {
				ip = fmt.Sprintf("2001:db8:%x:0:abcd::%d", 0x100+i, j+1)
			}
			appendEvent(ip, evTime)
		}
	}
	// 干扰项：身份 0 段内超 24h 旧事件、不属于任何页内身份的邻段事件。
	appendEvent("2001:db8:100::dead", oldTime)
	appendEvent("2001:db8:9999::1", evTime)
	if _, err := db.MetricsDB.Exec(seedSQL.String(), args...); err != nil {
		t.Fatalf("批量插入安全事件: %v", err)
	}

	recidivismEventQueryCount.Store(0)
	rowsOut := getRecidivismEnrichRows(t, router, "?hide_permanent=false&page=1&page_size=50")
	queryCount := recidivismEventQueryCount.Load()

	if len(rowsOut) != 50 {
		t.Fatalf("返回行数=%d，期望 50", len(rowsOut))
	}
	seen := make(map[string]bool, 50)
	for _, r := range rowsOut {
		seen[r.Identity] = true
		want, ok := expectedHits[r.Identity]
		if !ok {
			t.Errorf("返回了非预期身份 %s", r.Identity)
			continue
		}
		if r.Hits24h != want {
			t.Errorf("身份 %s 的 hits_24h=%d，期望 %d（串段/超窗混入或漏计）", r.Identity, r.Hits24h, want)
		}
		if r.LastEventAt != evTime {
			t.Errorf("身份 %s 的 last_event_at=%q，期望 %q", r.Identity, r.LastEventAt, evTime)
		}
	}
	for identity := range expectedHits {
		if !seen[identity] {
			t.Errorf("身份 %s 未出现在第一页结果中", identity)
		}
	}
	if queryCount > 3 {
		t.Fatalf("50 个 IPv6 身份的一页富化对 security_events 执行了 %d 次查询（期望批量聚合 ≤3 次，非每身份 1 次 LIKE 扫描）", queryCount)
	}
}
