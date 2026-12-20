package services

// 人机事件批量喂入钉：IPC 提交点按批喂入挑战证据——配置每批只读一次
//（逐事件 SELECT 是热路径 O(事件) 库查询）；计数语义与单事件口径一致
//（发放/失败按维度成员资格计，通过永不计）；主节点/启用门整批生效。

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// autobanConfigReadProbe 计数「global_config 单行配置读」的查询探针：
// 真实驱动包装同一 sqlite 文件（与 autobanEnabledFailConnector 同模式），
// 经 db.DB 全局替换注入——GetAutobanConfig 直读 db.DB，无函数缝。
// reads=全部单行读（含启用位单列读）；fullReads=完整十列配置读
// （GetAutobanConfig / ReadAutobanConfigFrom 形态）。
type autobanConfigReadProbe struct {
	reads     atomic.Int64
	fullReads atomic.Int64
}

type autobanConfigProbeConnector struct {
	probe *autobanConfigReadProbe
	drv   driver.Driver
	dsn   string
}

func (c autobanConfigProbeConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &autobanConfigProbeConn{Conn: conn, probe: c.probe}, nil
}

func (c autobanConfigProbeConnector) Driver() driver.Driver { return c.drv }

type autobanConfigProbeConn struct {
	driver.Conn
	probe *autobanConfigReadProbe
}

func (c *autobanConfigProbeConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if strings.Contains(query, "FROM global_config WHERE id=1") {
		c.probe.reads.Add(1)
		if strings.Contains(query, "COALESCE(autoban_threshold") {
			c.probe.fullReads.Add(1)
		}
	}
	if qc, ok := c.Conn.(driver.QueryerContext); ok {
		return qc.QueryContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

func (c *autobanConfigProbeConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, query, args)
	}
	return nil, driver.ErrSkip
}

// installAutobanConfigProbe 把 db.DB 换成计数包装（同库文件）；LIFO 清理
// 顺序保证包装句柄先于 installAutobanFixture 的库句柄还原/关闭。
func installAutobanConfigProbe(t *testing.T) *autobanConfigReadProbe {
	t.Helper()
	var path string
	if err := db.DB.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path); err != nil {
		t.Fatalf("读取主库路径: %v", err)
	}
	probe := &autobanConfigReadProbe{}
	wrapped := sql.OpenDB(autobanConfigProbeConnector{
		probe: probe,
		drv:   db.DB.Driver(),
		dsn:   path + "?_txlock=immediate&_pragma=busy_timeout(30000)",
	})
	t.Cleanup(func() { _ = wrapped.Close() })
	// 生产读路径走 db.GetDB() 快照：探针必须同时登记到 SetDB，否则计数恒 0
	// （db.DB 保留赋值，兼容仍直接读 db.DB 的夹具与辅助函数）。
	old := db.GetDB()
	db.DB = wrapped
	db.SetDB(wrapped)
	t.Cleanup(func() {
		db.DB = old
		db.SetDB(old)
	})
	return probe
}

func TestObserveHumanEvents_readsConfigOncePerBatch(t *testing.T) {
	installAutobanFixture(t, "2026-11-13 10:00:00")
	setAutobanConfigRaw(t, true, 100, 5, "1h", "challenge_issued,challenge_failed", false)
	probe := installAutobanConfigProbe(t)

	items := make([]HumanObserveItem, 0, 24)
	for range 8 {
		at := autobanNow()
		items = append(items,
			HumanObserveItem{IP: "45.33.32.80", Kind: "challenge", At: at},
			HumanObserveItem{IP: "45.33.32.80", Kind: "fail", At: at},
			HumanObserveItem{IP: "45.33.32.80", Kind: "pass", At: at},
		)
	}
	ObserveHumanEvents(items)

	if got := probe.reads.Load(); got != 1 {
		t.Fatalf("24 条事件一批喂入必须只读一次配置，实际读取 %d 次", got)
	}
	autobanMu.Lock()
	w := autobanWindows["45.33.32.80"]
	autobanMu.Unlock()
	if w == nil || w.Count != 16 {
		t.Fatalf("发放+失败应计 16（通过不计），实际=%+v", w)
	}

	// 第二批再读一次（每批一次，不是进程一次）。
	ObserveHumanEvents(items[:3])
	if got := probe.reads.Load(); got != 2 {
		t.Fatalf("第二批应再读一次配置，累计=%d", got)
	}
}

// 门语义整批生效：非主节点/空批不读配置也不计数；未启用整批跳过；
// 过期事件不计（积压回放口径与单事件一致）。
func TestObserveHumanEvents_batchGates(t *testing.T) {
	installAutobanFixture(t, "2026-11-13 10:00:00")
	setAutobanConfigRaw(t, true, 100, 5, "1h", "challenge_issued,challenge_failed", false)
	probe := installAutobanConfigProbe(t)

	items := []HumanObserveItem{
		{IP: "45.33.32.81", Kind: "challenge", At: autobanNow()},
		{IP: "45.33.32.81", Kind: "fail", At: autobanNow()},
	}

	// 从节点（2026-12-20 用户裁定：从节点是主节点的镜像，不判定，但把本地事件
	// 作为证据累积、随节点上报上送，由主节点合并判定）：累积需要同一份口径
	// 配置来判定「什么算证据」，所以**每批恰好读一次**配置（批级一次，不是逐
	// 事件——性能守卫的要点）；但绝不写主节点的计数桶。
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	ObserveHumanEvents(items)
	autobanIsMaster = oldMaster
	if got := probe.reads.Load(); got != 1 {
		t.Fatalf("从节点一批事件应恰好读一次配置（批级），实际 %d 次", got)
	}
	autobanMu.Lock()
	n := len(autobanWindows)
	autobanMu.Unlock()
	if n != 0 {
		t.Fatalf("从节点不得写入主节点计数桶，得到 %d 键", n)
	}
	// 证据进了从节点的缓冲（challenge + fail 各一条，同一身份归并）。
	if snap := autobanSlaveEvidenceSnapshotForTest(); snap["45.33.32.81"] == nil {
		t.Fatalf("从节点应把同一身份的人机事件累积进证据缓冲, got %+v", snap)
	}
	// 清掉本段缓冲，避免影响后面主节点段的断言。
	resetAutobanStateForTest()

	before := probe.reads.Load()
	ObserveHumanEvents(nil)
	if got := probe.reads.Load(); got != before {
		t.Fatalf("空批不得读配置（读数应不变 %d），实际 %d 次", before, got)
	}

	setAutobanConfigRaw(t, false, 100, 5, "1h", "challenge_issued,challenge_failed", false)
	ObserveHumanEvents(items)
	autobanMu.Lock()
	n = len(autobanWindows)
	autobanMu.Unlock()
	if n != 0 {
		t.Fatalf("未启用不得计数，得到 %d 键", n)
	}

	setAutobanConfigRaw(t, true, 100, 5, "1h", "challenge_issued,challenge_failed", false)
	// 积压回放：早于当前窗口的事件不计（与单事件口径一致）。
	stale := []HumanObserveItem{{IP: "45.33.32.82", Kind: "fail", At: autobanNow().Add(-2 * time.Hour)}}
	ObserveHumanEvents(stale)
	autobanMu.Lock()
	_, staleCounted := autobanWindows["45.33.32.82"]
	autobanMu.Unlock()
	if staleCounted {
		t.Fatal("窗口外积压事件不得计数")
	}

	// 启用态正常批：计数恢复（门解除后同批语义不变）。
	ObserveHumanEvents(items)
	autobanMu.Lock()
	w := autobanWindows["45.33.32.81"]
	autobanMu.Unlock()
	if w == nil || w.Count != 2 {
		t.Fatalf("启用态批喂入应计 2，实际=%+v", w)
	}
}

// Given CC 触发放行事件携带 reason=session_anomaly（IPC 贯通形态）。
// When ObserveHumanEvents 批喂入（challenge_issued 口径）。
// Then 计入发放维度且候选主原因=多 UA（条目备注归因数据源）；
// 无 reason 的普通发放仍归人机验证挑战（不污染）。
func TestObserveHumanEvents_ccReasonFlowsToCandidate(t *testing.T) {
	installAutobanFixture(t, "2026-11-15 10:00:00")
	setAutobanConfigRaw(t, true, 3, 5, "1h", "challenge_issued", false)
	at := autobanNow()
	ObserveHumanEvents([]HumanObserveItem{
		{IP: "45.33.32.85", Kind: "challenge", Reason: "session_anomaly", At: at},
		{IP: "45.33.32.85", Kind: "challenge", Reason: "session_anomaly", At: at},
		{IP: "45.33.32.85", Kind: "challenge", At: at},
	})
	candidates := autobanCandidates(AutobanConfig{Threshold: 3}, 5*time.Minute)
	if len(candidates) != 1 || candidates[0].Reason != "多 UA" {
		t.Fatalf("候选=%+v, want 主原因=多 UA（2/3 多数）", candidates)
	}
}
