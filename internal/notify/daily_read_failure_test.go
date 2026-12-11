package notify

// 日报用户枚举读中断回归门：DeliverDailyForAll 的候选用户枚举迭代真实中止时
// （读失败/连接断开），截断的名单不得静默消费——受影响用户当天收不到日报且
// 零留痕，与「无人启用日报」无法区分。必须按「各节点统计读取中断」同口径
// taskLogWarn 留痕。
// 失败注入（R-14）：驱动层真实机制——本测试用自己的连接器直开真实 sqlite
// 连接（go1.27 的 sql.Conn.Raw 是持有期回调语义，无法把底层连接带出持有窗，
// 故不走池内 Raw），只有候选用户枚举的 Rows 注入「第二步真实关闭底层连接」，
// 读错误按 database/sql 原样上浮为 Rows.Err()（非 EOF 的 lasterr 逐字返回）。
// DDL 为本域最小面（users/通道/投递/日报配置）：枚举与落行只触这四表，
// 其余采集面（metrics/审计/节点统计等）缺表按既有口径留痕降级、不失败。

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlite "github.com/glebarez/go-sqlite"

	"lazy-balancer-v2/internal/db"
)

// 枚举查询前缀锚（与生产 SQL 同形）：只有候选用户枚举的 Rows 注入「第二步断连」。
const dailyUserQueryAnchor = "SELECT c.uid FROM ("

// interruptRows 第一步真实读出一行；第二步先真实关闭底层连接（迭代真实中止），
// 再按 database/sql 的连接断开哨兵 ErrBadConn 上浮（Rows.Err() 逐字返回）。
// 该驱动在连接关闭后继续 step 会段错误（vdbe 已随连接释放），且 Rows.Close
// 不幂等（重复 finalize 段错误）——关闭顺序固定「先 finalize 行、再断连接」，
// 两个关闭各自一次性。
type interruptRows struct {
	driver.Rows
	conn       *interruptConn
	arm        *atomic.Bool
	step       int
	rowsClosed bool
}

func (r *interruptRows) Next(dest []driver.Value) error {
	r.step++
	if r.step == 1 {
		return r.Rows.Next(dest)
	}
	r.teardown()
	return driver.ErrBadConn
}

// teardown 先 finalize 行再断连接（都只执行一次），迭代即真实中止。
func (r *interruptRows) teardown() {
	if !r.rowsClosed {
		r.rowsClosed = true
		_ = r.Rows.Close()
	}
	if r.conn != nil {
		_ = r.conn.Close()
	}
}

func (r *interruptRows) Close() error {
	r.teardown()
	if r.conn != nil && r.conn.closed {
		// 连接已真实关闭：按断连哨兵上浮——database/sql 以 rowsi.Close() 的
		// 返回值喂 releaseConn，回 nil 会把死连接放回池复用（prepareV2 段错误）。
		return driver.ErrBadConn
	}
	return nil
}

// interruptConn 只拦截 Query 路径为候选用户枚举包一层断连 Rows，其余全部透传
// （Prepare/Begin/BeginTx 直通内层真实连接）。Close 一次性守卫（底层驱动
// conn.Close 不可重入）。武装位一键一次性：未武装时枚举查询原样透传
// （对照腿=健康枚举）。
type interruptConn struct {
	driver.Conn
	arm    *atomic.Bool
	closed bool
}

func (c *interruptConn) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	return c.Conn.Close()
}

// IsValid 池级双保险：连接已真实关闭即无效，database/sql 不得复用（丢弃）。
func (c *interruptConn) IsValid() bool { return !c.closed }

func (c *interruptConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rows, err := qc.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(query, dailyUserQueryAnchor) && c.arm.CompareAndSwap(true, false) {
		return &interruptRows{Rows: rows, conn: c, arm: c.arm}, nil
	}
	return rows, nil
}

func (c *interruptConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if b, ok := c.Conn.(driver.ConnBeginTx); ok {
		return b.BeginTx(ctx, opts)
	}
	return c.Conn.Begin()
}

// dailyInterruptConnector 每次新连接直开一个真实 sqlite 连接再包断连语义；
// 连接全部属于本测试（不进任何池，收尾由 wrapper.Close 统一关闭）。
type dailyInterruptConnector struct {
	drv  driver.Driver
	dsn  string
	arm  atomic.Bool
	mu   sync.Mutex
	live []driver.Conn
}

func (c *dailyInterruptConnector) Connect(ctx context.Context) (driver.Conn, error) {
	raw, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.live = append(c.live, raw)
	c.mu.Unlock()
	return &interruptConn{Conn: raw, arm: &c.arm}, nil
}

func (c *dailyInterruptConnector) Driver() driver.Driver { return c.drv }

func captureNotifyLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var mu sync.Mutex
	var buf bytes.Buffer
	log.SetOutput(&lockedWriter{mu: &mu, w: &buf})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &buf
}

func seedDailyDeliverableUser(t *testing.T, database *sql.DB, id int64) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO users (id, username, is_enabled) VALUES (?, ?, 1)`, id, "u"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES (?, ?, 'webhook', 'w', '{"url":"http://127.0.0.1:1"}', 1)`, id, id); err != nil {
		t.Fatal(err)
	}
}

func TestDeliverDailyForAll_enumerationInterruptLeavesTrail(t *testing.T) {
	connector := &dailyInterruptConnector{drv: new(sqlite.Driver), dsn: t.TempDir() + "/daily.db"}
	wrapper := sql.OpenDB(connector)
	t.Cleanup(func() { _ = wrapper.Close() })
	old := db.DB
	db.DB = wrapper
	t.Cleanup(func() { db.DB = old })
	// 采集面单源接法（与 delivery_semantics_test 同形）：MetricsDB 指向本测试库，
	// 缺表按既有口径留痕降级（scanDailyCount/TopRule/峰值窗全路径可容错）。
	oldMetrics := db.MetricsDB
	db.MetricsDB = wrapper
	t.Cleanup(func() { db.MetricsDB = oldMetrics })
	for _, ddl := range []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'user', is_enabled INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE notification_channels (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1)`,
		`CREATE TABLE notification_deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, event_type TEXT NOT NULL, level TEXT NOT NULL DEFAULT 'info', title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, error TEXT DEFAULT '', created_at TEXT NOT NULL, is_test INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE notification_daily (user_id INTEGER PRIMARY KEY, config TEXT NOT NULL DEFAULT '', updated_at TEXT)`,
	} {
		if _, err := wrapper.Exec(ddl); err != nil {
			t.Fatalf("建表失败: %v", err)
		}
	}
	// 对照（健康枚举，回归形状）：全部可投递用户各收一份日报，零中断留痕。
	for _, uid := range []int64{7, 8, 21, 22} {
		seedDailyDeliverableUser(t, wrapper, uid)
	}
	logBuf := captureNotifyLog(t)
	n, err := DeliverDailyForAll(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("健康枚举不应报错: %v", err)
	}
	if n != 4 {
		t.Fatalf("健康枚举 rendered=%d, want 4（harness 有效性：4 用户全部可投递）", n)
	}
	for _, uid := range []int64{7, 8, 21, 22} {
		var c int
		if err := wrapper.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=? AND event_type=?`, uid, EvtDailyReport).Scan(&c); err != nil {
			t.Fatal(err)
		}
		if c != 1 {
			t.Fatalf("user %d 健康轮日报数=%d, want 1", uid, c)
		}
	}
	if strings.Contains(logBuf.String(), "枚举读取中断") {
		t.Fatalf("健康枚举不得留痕中断: %s", logBuf.String())
	}

	// 目标形状（真实失败机制）：武装断连——枚举第二步真实关闭底层连接，迭代
	// 中止，截断名单必须留痕（修复前：静默吞，无任何 WARN）。
	connector.arm.Store(true)
	logBuf.Reset()
	n, err = DeliverDailyForAll(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("枚举中断不得改变返回形态（截断名单继续消费）: %v", err)
	}
	if n != 1 {
		t.Fatalf("中断后 rendered=%d, want 1（只有首行 user 7 被真实读出）", n)
	}
	if !strings.Contains(logBuf.String(), "枚举读取中断") {
		t.Fatalf("枚举中断必须留痕 WARN（与「各节点统计读取中断」同口径），实际日志:\n%s", logBuf.String())
	}
	var c7, c8 int
	if err := wrapper.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=7 AND event_type=?`, EvtDailyReport).Scan(&c7); err != nil {
		t.Fatal(err)
	}
	if err := wrapper.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=8 AND event_type=?`, EvtDailyReport).Scan(&c8); err != nil {
		t.Fatal(err)
	}
	if c7 != 2 || c8 != 1 {
		t.Fatalf("中断截断形状: user7=%d user8=%d, want 2/1（user 7 当轮补投、user 8 不再收）", c7, c8)
	}
}
