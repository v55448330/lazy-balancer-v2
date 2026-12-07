package services

import (
	"strconv"
	"sync"
	"time"
)

// UserActionWindow 按用户的滑动窗限流：action × 用户 → 窗口内的时间戳。用于通知
// 测试与重发的速率收敛——通道对非管理员放开后，任何登录用户都能触发外发。进程级
// 内存态：只在主节点生效，不跨节点、不落库。
type UserActionWindow struct {
	mu        sync.Mutex
	events    map[string][]time.Time
	lastSweep time.Time
	// maxWindow 见过的最长窗口：全表清扫按它裁剪，短窗口的动作不会被别人的长窗口
	// 误伤，长窗口的动作也不会被短窗口的清扫提前放行。
	maxWindow time.Duration
}

// userActionWindowSweepInterval 节制全表清扫频率；窗口内只裁剪当前 key，
// 避免大量活跃用户让每一笔都持锁遍历全表。
const userActionWindowSweepInterval = time.Minute

// userActionWindowSweepThreshold 触发全表清扫的 key 数阈值。条目有界于
// 「窗口内操作过的 action × 用户数」，过期用户由清扫回收。
const userActionWindowSweepThreshold = 256

// NewUserActionWindow 建一个空的限流窗口。
func NewUserActionWindow() *UserActionWindow {
	return &UserActionWindow{events: map[string][]time.Time{}}
}

// Allow 记一笔并报告该用户在该动作的窗口内是否仍低于 limit。超限的这一次不记
// （持续超限不延长限流）。
func (w *UserActionWindow) Allow(action string, userID int64, limit int, window time.Duration, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if window > w.maxWindow {
		w.maxWindow = window
	}
	key := action + "\x00" + strconv.FormatInt(userID, 10)
	kept := pruneUserActionEvents(w.events[key], now.Add(-window))
	if len(kept) >= limit {
		return false
	}
	w.events[key] = append(kept, now)
	if len(w.events) > userActionWindowSweepThreshold &&
		(w.lastSweep.IsZero() || now.Sub(w.lastSweep) >= userActionWindowSweepInterval) {
		w.sweepLocked(now.Add(-w.maxWindow))
		w.lastSweep = now
	}
	return true
}

// Reset 清空（测试隔离）。
func (w *UserActionWindow) Reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = map[string][]time.Time{}
	w.lastSweep = time.Time{}
}

func (w *UserActionWindow) len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.events)
}

// pruneUserActionEvents 保留 cutoff 之后的事件（已按时间升序追加，切片即裁剪）。
func pruneUserActionEvents(events []time.Time, cutoff time.Time) []time.Time {
	i := 0
	for i < len(events) && !events[i].After(cutoff) {
		i++
	}
	if i == 0 {
		return events
	}
	return append(events[:0], events[i:]...)
}

// sweepLocked 整表裁剪窗口外条目并回收空 key（调用方须持锁）。
func (w *UserActionWindow) sweepLocked(cutoff time.Time) {
	for key, events := range w.events {
		kept := pruneUserActionEvents(events, cutoff)
		if len(kept) == 0 {
			delete(w.events, key)
			continue
		}
		w.events[key] = kept
	}
}

// notifyActionWindow 通知中心外发类动作的限流窗口（进程级单例）。
var notifyActionWindow = NewUserActionWindow()

// NotifyActionAllowed 通知中心外发类动作（测试发送 / 重发）的按用户限流入口。
func NotifyActionAllowed(action string, userID int64, limit int, window time.Duration) bool {
	return notifyActionWindow.Allow(action, userID, limit, window, time.Now())
}

// ResetNotifyActionWindowForTest 清空通知动作的限流窗口（测试缝，生产不调用）：
// 限流是进程级状态，不清会让同包用例之间产生顺序依赖。与 ResetRuntimeAdminTLSForTest
// 同族。
// testseam: 入口被 handlers 测试跨包消费、窗口是进程级状态——宿主不可能在 *_test.go。
func ResetNotifyActionWindowForTest() { notifyActionWindow.Reset() }
