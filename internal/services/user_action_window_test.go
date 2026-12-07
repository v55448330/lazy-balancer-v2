package services

import (
	"testing"
	"time"
)

// 按用户的滑动窗限流（通知测试 / 重发的速率收敛）：action × 用户各自计数，
// 窗口滑过后恢复；条目有界（全表清扫回收过期用户）。

func TestUserActionWindow_slidingLimitPerUserAndAction(t *testing.T) {
	w := NewUserActionWindow()
	now := time.Unix(1_700_000_000, 0)

	// Given 10 次 / 分钟的窗口内已用满
	for i := range 10 {
		if !w.Allow("notify.test", 7, 10, time.Minute, now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("窗口内第 %d 次不应被限流", i+1)
		}
	}

	// Then 第 11 次被限流
	if w.Allow("notify.test", 7, 10, time.Minute, now.Add(10*time.Second)) {
		t.Fatal("窗口内第 11 次应被限流")
	}
	// 另一用户、另一动作互不影响
	if !w.Allow("notify.test", 8, 10, time.Minute, now.Add(10*time.Second)) {
		t.Fatal("另一用户不应受影响")
	}
	if !w.Allow("notify.resend", 7, 20, time.Minute, now.Add(10*time.Second)) {
		t.Fatal("另一动作不应受影响")
	}
	// 窗口滑过后恢复
	if !w.Allow("notify.test", 7, 10, time.Minute, now.Add(61*time.Second)) {
		t.Fatal("窗口滑过后应恢复")
	}

	// Reset 清空（测试隔离）
	w.Reset()
	for range 10 {
		if !w.Allow("notify.test", 7, 10, time.Minute, now.Add(62*time.Second)) {
			t.Fatal("Reset 后窗口内不应被限流")
		}
	}
}

func TestUserActionWindow_sweepsStaleEntries(t *testing.T) {
	w := NewUserActionWindow()
	now := time.Unix(1_700_000_000, 0)
	// Given 大量用户各留一条窗口内记录
	for u := int64(1); u <= userActionWindowSweepThreshold+10; u++ {
		w.Allow("notify.test", u, 10, time.Minute, now)
	}
	if got := w.len(); got < userActionWindowSweepThreshold {
		t.Fatalf("前置：条目应不少于清扫阈值, got %d", got)
	}
	// When 清扫间隔已过，再来一笔
	w.Allow("notify.test", 999, 10, time.Minute, now.Add(userActionWindowSweepInterval+time.Second))
	// Then 过期条目被回收，只剩新的一笔
	if got := w.len(); got != 1 {
		t.Fatalf("清扫后条目=%d, want 1", got)
	}
}
