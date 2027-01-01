package notify

import (
	"fmt"
	"io"
	"log"
	"testing"
	"time"
)

// 正常对照：CC 按原始 IP 去抖、独立 IP 互不吞并、自动封禁武装窗抑制 CC 的语义保持正确。
func TestP3w3_08SuppressionCCDebounceControl(t *testing.T) {
	resetSuppressionStateForTest(t)
	resetBlockedStateForTest(t)
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	PublishCCTriggered("203.0.113.10", "cc")
	suppressMu.Lock()
	firstAt, ok := ccLastPublished["203.0.113.10"]
	suppressMu.Unlock()
	if !ok {
		t.Fatal("首次 CC 触发应记录去抖时间")
	}
	time.Sleep(2 * time.Millisecond)
	PublishCCTriggered("203.0.113.10", "cc")
	suppressMu.Lock()
	secondAt := ccLastPublished["203.0.113.10"]
	suppressMu.Unlock()
	if !secondAt.Equal(firstAt) {
		t.Fatal("同 IP 去抖窗内重复 CC 不应刷新上次发出时刻")
	}

	PublishAutobanTriggered("198.51.100.7", "test")
	PublishCCTriggered("198.51.100.7", "cc")
	suppressMu.Lock()
	_, ccPublishedWhileArmed := ccLastPublished["198.51.100.7"]
	suppressMu.Unlock()
	if ccPublishedWhileArmed {
		t.Fatal("自动封禁武装窗内同 IP 的 CC 通知应被级联抑制")
	}
}

// 目标：CC 新源 IP 写入不得每次都在 suppressMu 内全扫 autobanArmed 与 ccLastPublished 两张表。
func TestP3w3_08CCInsertDoesNotFullScanLargeSuppressionMaps(t *testing.T) {
	resetSuppressionStateForTest(t)
	resetBlockedStateForTest(t)
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	now := time.Now()
	suppressMu.Lock()
	for i := range 100000 {
		autobanArmed[fmt.Sprintf("seed-arm-%d", i)] = now
	}
	for i := range 50000 {
		ccLastPublished[fmt.Sprintf("seed-cc-%d", i)] = now
	}
	suppressMu.Unlock()

	start := time.Now()
	const freshIPs = 1000
	for i := range freshIPs {
		PublishCCTriggered(fmt.Sprintf("198.18.%d.%d", i/256, i%256), "cc")
	}
	elapsed := time.Since(start)
	t.Logf("%d fresh CC IPs over 150000 unexpired suppression entries took %v", freshIPs, elapsed)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("%d 个新源 IP 写入耗时 %v（>300ms），存在每次写入锁内全扫两张表的 O(n²) 开销", freshIPs, elapsed)
	}
}

// 目标：CC 去抖表应有容量上界保护，洪峰海量源 IP 不能在 10 分钟窗口内无限膨胀。
func TestP3w3_08SuppressionCCMapCapacityBounded(t *testing.T) {
	resetSuppressionStateForTest(t)
	resetBlockedStateForTest(t)
	prevLog := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(prevLog) })

	const distinctIPs = 20000
	for i := range distinctIPs {
		PublishCCTriggered(fmt.Sprintf("flood-src-%d", i), "cc")
	}
	suppressMu.Lock()
	size := len(ccLastPublished)
	suppressMu.Unlock()
	if size >= distinctIPs {
		t.Fatalf("写入 %d 个窗口内新源 IP 后 ccLastPublished 长度=%d，缺少容量上界兜底", distinctIPs, size)
	}
}
