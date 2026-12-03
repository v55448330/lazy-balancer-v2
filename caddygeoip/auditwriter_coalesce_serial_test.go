package caddygeoip

import (
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// 冲刷合并窗口串行失效回归（镜像 L4 TestFlushL4Pipeline_serialCleanupCoalesced，
// caddyl4sec/shipper_flush_test.go）：一次 Caddy reload/优雅停机会让**每个规则**
// 的 SecurityBlockedCounter 串行各调一次 Cleanup（实例数 = 规则数）。持续审计
// 流量下 pending 很难为 0：窗口 = auditShutdownDrainWait（旧值）时，首个
// Cleanup 等满 drainWait 返回恰好落在窗口边界（n-last ≥ 窗口），后续实例重新
// 领取资格再等满——收尾成本 = 规则数 × 3s，合并失效。放宽到 2×drainWait 后
// 首个等满返回仍落在窗口内，后续实例走小额有界排空快进，总墙钟 ≈ 单窗口。
func TestFlushAuditPipelines_serialCleanupCoalesced(t *testing.T) {
	useTestAuditPipeline(t)
	target := filepath.Join(t.TempDir(), "audit.log")
	w := &lbAuditWriter{}
	if err := w.Init(plugintypesConfigFor(t, target)); err != nil {
		t.Fatalf("init: %v", err)
	}
	fmtr := &gatedFormatter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		body:    []byte(`{"serial-coalesce":"YES"}`),
	}
	// 收尾必须放行 drain（否则 t.Cleanup 关管线时会等一个永不返回的在途
	// 处理，拖垮同包其它用例）。
	var releaseOnce sync.Once
	releaseGate := func() { releaseOnce.Do(func() { close(fmtr.release) }) }
	t.Cleanup(releaseGate)
	t.Cleanup(func() { auditLastFlushNano.Store(0) })
	w.pipeline.enqueue(lbAuditItem{snap: &auditSnapshot{}, formatter: fmtr})
	select {
	case <-fmtr.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("drain 未进入在途处理")
	}
	// Given 持续流量形态：gatedFormatter 一直卡在 Format（pending 恒 >0），
	// 冲刷资格从未领取（首个 Cleanup 必须走完整排空等待路径）。
	auditLastFlushNano.Store(0)

	// When 一次 reload 的 3 个规则实例串行 Cleanup。
	const instances = 3
	start := time.Now()
	for range instances {
		if err := (&SecurityBlockedCounter{}).Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
	}
	elapsed := time.Since(start)

	// Then 总墙钟 ≈ 单窗口（首个付 drainWait，其余各付小额有界排空），远
	// 小于 N×满窗叠加（合并失效时 ≈ 9s）。
	budget := auditShutdownDrainWait + time.Duration(instances)*auditFlushCoalescedDrainWait + 400*time.Millisecond
	if elapsed > budget {
		t.Fatalf("%d 实例串行 Cleanup 总墙钟 %v > %v——合并窗口失效，各等满 %v 叠加", instances, elapsed, budget, auditShutdownDrainWait)
	}
}

// 窗口内提前返回形态（E1 #3 口径）：首个 Cleanup 的排空等待因 pending 归零
// 在窗口内提前结束（<drainWait），n-last 远小于窗口——后续实例必须快进。
// 该形态在旧窗口值（=drainWait）下同样成立，作为回归形状钉测：修复不得
// 改坏「窗口内返回 → 后续快进」的行为。
func TestFlushAuditPipelines_serialCleanupInWindowReturnFastForward(t *testing.T) {
	useTestAuditPipeline(t)
	target := filepath.Join(t.TempDir(), "audit.log")
	w := &lbAuditWriter{}
	if err := w.Init(plugintypesConfigFor(t, target)); err != nil {
		t.Fatalf("init: %v", err)
	}
	fmtr := &gatedFormatter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		body:    []byte(`{"serial-inwindow":"YES"}`),
	}
	var releaseOnce sync.Once
	releaseGate := func() { releaseOnce.Do(func() { close(fmtr.release) }) }
	t.Cleanup(releaseGate)
	t.Cleanup(func() { auditLastFlushNano.Store(0) })
	w.pipeline.enqueue(lbAuditItem{snap: &auditSnapshot{}, formatter: fmtr})
	select {
	case <-fmtr.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("drain 未进入在途处理")
	}
	auditLastFlushNano.Store(0)

	// Given 首个 Cleanup 的排空等待在 1s 后（窗口内）因 pending 归零提前结束。
	time.AfterFunc(1*time.Second, releaseGate)
	start := time.Now()
	if err := (&SecurityBlockedCounter{}).Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	first := time.Since(start)
	if first >= auditShutdownDrainWait {
		t.Fatalf("首个 Cleanup 等满 %v；窗口内排空必须提前返回", first)
	}

	// When/Then 后续两个实例落在窗口内，快进返回（不得重新领取再等满）。
	start = time.Now()
	for range 2 {
		if err := (&SecurityBlockedCounter{}).Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
	}
	if rest := time.Since(start); rest > auditFlushCoalescedDrainWait+200*time.Millisecond {
		t.Fatalf("窗口内后续 Cleanup 等待 %v；必须快进（≤小额有界排空）", rest)
	}
}
