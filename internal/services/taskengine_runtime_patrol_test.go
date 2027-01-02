package services

// 运行态巡检（2026-12-24 约定任务聚合，代码级合并）：配置漂移看门狗（原 Periodic 60s）、
// 运行参数热刷新（原 Daemon 30s）、Caddy 重启自愈监听（原 Daemon 2s）、请求面轻量清扫
// （原 Daemon 60s：限流桶清扫 + API Key 使用时间落库）合并为一个常驻任务。节拍取最快子步骤
// （2s 探测 Caddy 重启触发文件），其余子步骤按墙钟各自保持原节奏（30s / 60s / 60s，
// 附表清理 1h）。每个子步骤带独立超时或单飞——卡住的看门狗不得饿死重启自愈与参数刷新；
// 在途的重启处理不得与下一拍叠加（同一触发事件会被重放）。

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// fakePatrolClock 巡检子步骤的虚拟墙钟（测试缝：冻结 + 推进）。
type fakePatrolClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakePatrolClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakePatrolClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// freezeRuntimePatrolClock 冻结巡检墙钟并复位子步骤的在途标记。
func freezeRuntimePatrolClock(t *testing.T) *fakePatrolClock {
	t.Helper()
	c := &fakePatrolClock{now: time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)}
	old := runtimePatrolClock
	runtimePatrolClock = c.Now
	t.Cleanup(func() {
		runtimePatrolClock = old
		runtimePatrolCaddyRestartRunning.Store(false)
	})
	return c
}

// stubRuntimePatrolSteps 把四个子步骤的工作体换成计数桩（漂移检查与重启处理立即返回）。
type patrolCounts struct {
	caddy, refresh, watch, sweep, flush atomic.Int32
}

func stubRuntimePatrolSteps(t *testing.T) *patrolCounts {
	t.Helper()
	c := &patrolCounts{}
	SetCaddyRestartWatcherRound(func() { c.caddy.Add(1) })
	SetRateLimitBucketSweep(func() int { c.sweep.Add(1); return 0 })
	oldFlush, oldRefresh, oldWatch := runtimePatrolSweepFlush, runtimePatrolRefresh, runtimePatrolWatchdog
	runtimePatrolSweepFlush = func(context.Context) { c.flush.Add(1) }
	runtimePatrolRefresh = func() { c.refresh.Add(1) }
	runtimePatrolWatchdog = func(context.Context) error { c.watch.Add(1); return nil }
	t.Cleanup(func() {
		SetCaddyRestartWatcherRound(nil)
		SetRateLimitBucketSweep(nil)
		runtimePatrolSweepFlush, runtimePatrolRefresh, runtimePatrolWatchdog = oldFlush, oldRefresh, oldWatch
	})
	return c
}

func (c *patrolCounts) snapshot() [5]int32 {
	return [5]int32{c.caddy.Load(), c.refresh.Load(), c.watch.Load(), c.sweep.Load(), c.flush.Load()}
}

func TestRuntimePatrol_mergedTaskRegisteredAndOldTasksGone(t *testing.T) {
	te := newWireTestEngine(t)
	got := map[string]taskengine.TaskMeta{}
	for _, m := range te.DescribeAll() {
		got[m.ID] = m
	}
	m, ok := got[RuntimeConfigRefreshTaskID]
	if !ok {
		t.Fatalf("%s 未注册", RuntimeConfigRefreshTaskID)
	}
	if m.Kind != taskengine.KindDaemon {
		t.Fatalf("Kind=%s, want Daemon", m.Kind)
	}
	if m.Cancelable {
		t.Fatal("纯巡检/清扫不可取消（与并入的四个旧任务一致）")
	}
	for _, old := range []string{"config-watchdog", "caddy-restart-watcher", "surface-sweep", "ratelimit-bucket-sweep", "apikey-usage-flusher"} {
		if _, exists := got[old]; exists {
			t.Errorf("已并入运行态巡检的旧任务 %s 仍在注册表里", old)
		}
	}
}

// Given 节拍取最快子步骤（2s）。When 墙钟推进。Then 重启探测逐拍执行；参数刷新保持 30s、
// 漂移检查保持 60s（首个整 60s 才做，与原「第二个 30s 拍」同口径）、请求面清扫保持 60s；
// 清扫节拍里限流桶清扫与落库各执行一次。
func TestRuntimePatrol_stepsKeepOwnCadence(t *testing.T) {
	clock := freezeRuntimePatrolClock(t)
	counts := stubRuntimePatrolSteps(t)
	ctx := context.Background()
	runtimePatrolRearm() // Run 启动：按本轮起点对齐各子步骤的首次到期
	tick := func(advance time.Duration) {
		// 上一拍的重启处理已收尾（虚拟时钟不流逝，真实节拍间隔 2s 足够单轮空探测结束）。
		waitForCond(t, time.Second, func() bool { return !runtimePatrolCaddyRestartRunning.Load() })
		clock.Advance(advance)
		_ = runtimePatrolTick(ctx)
	}
	want := func(step string, want [5]int32) {
		t.Helper()
		// 重启处理异步收尾：在途标记落下之后计数才是本拍的终值。
		waitForCond(t, time.Second, func() bool { return !runtimePatrolCaddyRestartRunning.Load() })
		if got := counts.snapshot(); got != want {
			t.Fatalf("%s 后 [重启探测 参数刷新 漂移检查 限流桶清扫 落库]=%v, want %v", step, got, want)
		}
	}

	tick(0) // bootstrap：启动即探测、即刷新、即清扫；漂移检查未满 60s
	want("bootstrap", [5]int32{1, 1, 0, 1, 1})
	tick(2 * time.Second) // 只有最快子步骤
	want("+2s", [5]int32{2, 1, 0, 1, 1})
	tick(28 * time.Second) // +30s：参数刷新
	want("+30s", [5]int32{3, 2, 0, 1, 1})
	tick(30 * time.Second) // +60s：漂移检查 + 清扫 + 参数刷新
	want("+60s", [5]int32{4, 3, 1, 2, 2})
	tick(30 * time.Second) // +90s：只有参数刷新
	want("+90s", [5]int32{5, 4, 1, 2, 2})
	tick(2 * time.Second) // +92s：节拍漂移不改变子步骤节奏（墙钟门控，不数拍）
	want("+92s", [5]int32{6, 4, 1, 2, 2})
}

// 每个子步骤带独立超时：漂移检查卡住（Caddy 不可达）时，参数刷新仍按节奏执行。
func TestRuntimePatrol_tickRunsBothStepsWithIndependentTimeouts(t *testing.T) {
	clock := freezeRuntimePatrolClock(t)
	var refreshed atomic.Int32
	done := make(chan struct{}, 1)
	oldRefresh := runtimePatrolRefresh
	runtimePatrolRefresh = func() {
		refreshed.Add(1)
		select {
		case done <- struct{}{}:
		default:
		}
	}
	t.Cleanup(func() { runtimePatrolRefresh = oldRefresh })

	// 漂移检查：卡住直到用例结束（模拟 Caddy 不可达）；超时必须放行它。
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	oldWatch := runtimePatrolWatchdog
	var watchEntered atomic.Int32
	runtimePatrolWatchdog = func(context.Context) error { watchEntered.Add(1); <-release; return nil }
	t.Cleanup(func() { runtimePatrolWatchdog = oldWatch })

	// 把子步骤的超时压短，用例才能在合理时间内跑完。
	t.Cleanup(SetRuntimePatrolTimeoutForTest(20 * time.Millisecond))

	// 连续三个到期节拍：每一次都必须完成参数刷新（不被卡住的漂移检查饿死）。
	runtimePatrolRearm()
	for i := 1; i <= 3; i++ {
		if i > 1 {
			clock.Advance(runtimePatrolRefreshInterval)
		}
		_ = runtimePatrolTick(context.Background())
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("第 %d 个节拍：漂移检查卡住时参数刷新未执行（子步骤没有独立超时）", i)
		}
	}
	if got := refreshed.Load(); got != 3 {
		t.Fatalf("参数刷新执行 %d 次, want 3", got)
	}
	if watchEntered.Load() == 0 {
		t.Fatal("漂移检查从未执行（合并后丢了看门狗）")
	}
}

// Given 一轮 Caddy 重启处理在途（配置重应用可能很慢）。When 后续节拍到达、看门狗同时卡住。
// Then ①在途轮不叠加（同一触发事件只处理一次）；②重启探测不被卡住的看门狗饿死，上一轮结束后
// 下一拍即开新轮；③超过独立超时留一行说明；④daemon 停止（ctx 取消）后不再开新轮。
func TestRuntimePatrol_caddyRestartStepSingleFlightAndNotStarved(t *testing.T) {
	newTaskLogDir(t)
	clock := freezeRuntimePatrolClock(t)
	t.Cleanup(SetRuntimePatrolTimeoutForTest(20 * time.Millisecond))

	var rounds atomic.Int32
	block := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(block) }) }
	t.Cleanup(release)
	SetCaddyRestartWatcherRound(func() { rounds.Add(1); <-block })
	t.Cleanup(func() { SetCaddyRestartWatcherRound(nil) })

	// 看门狗卡住（Caddy 不可达形态）直到用例结束。
	watchBlock := make(chan struct{})
	t.Cleanup(func() { close(watchBlock) })
	oldWatch := runtimePatrolWatchdog
	runtimePatrolWatchdog = func(context.Context) error { <-watchBlock; return nil }
	t.Cleanup(func() { runtimePatrolWatchdog = oldWatch })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtimePatrolRearm()
	_ = runtimePatrolTick(ctx) // bootstrap：重启处理第 1 轮（挂住）
	waitForCond(t, time.Second, func() bool { return rounds.Load() == 1 })
	clock.Advance(time.Minute)
	_ = runtimePatrolTick(ctx) // 看门狗到期且卡住 → 超时放行；重启处理在途 → 不叠加
	clock.Advance(2 * time.Second)
	_ = runtimePatrolTick(ctx)
	if got := rounds.Load(); got != 1 {
		t.Fatalf("在途的重启处理叠加到了 %d 轮, want 1（单飞）", got)
	}
	waitForCond(t, 2*time.Second, func() bool {
		return strings.Contains(readTaskLogIfPresent(t, RuntimeConfigRefreshTaskID), "未结束")
	})

	release()
	waitForCond(t, time.Second, func() bool { return !runtimePatrolCaddyRestartRunning.Load() })
	clock.Advance(2 * time.Second)
	_ = runtimePatrolTick(ctx) // 上一轮已结束：下一拍开新轮（看门狗仍卡着也不受影响）
	waitForCond(t, time.Second, func() bool { return rounds.Load() == 2 })

	cancel()
	clock.Advance(2 * time.Second)
	_ = runtimePatrolTick(ctx)
	time.Sleep(30 * time.Millisecond)
	if got := rounds.Load(); got != 2 {
		t.Fatalf("巡检 daemon 停止后仍开重启处理轮：%d 轮", got)
	}
}

// 钩子未接线（测试 / 极早窗口）时重启探测与限流桶清扫静默跳过，不阻塞同一节拍里的其余子步骤。
func TestRuntimePatrol_unwiredHooksDoNotBlockOtherSteps(t *testing.T) {
	freezeRuntimePatrolClock(t)
	SetCaddyRestartWatcherRound(nil)
	SetRateLimitBucketSweep(nil)
	var refreshed int
	oldRefresh := runtimePatrolRefresh
	runtimePatrolRefresh = func() { refreshed++ }
	t.Cleanup(func() { runtimePatrolRefresh = oldRefresh })
	oldFlush := runtimePatrolSweepFlush
	runtimePatrolSweepFlush = func(context.Context) {}
	t.Cleanup(func() { runtimePatrolSweepFlush = oldFlush })

	runtimePatrolRearm()
	done := make(chan struct{})
	go func() { defer close(done); _ = runtimePatrolTick(context.Background()) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("钩子未接线时节拍被阻塞（合并任务不能因一个子步骤未接线就整体不动）")
	}
	if refreshed != 1 {
		t.Fatalf("钩子未接线时参数刷新执行 %d 次, want 1", refreshed)
	}
	if runtimePatrolCaddyRestartRunning.Load() {
		t.Fatal("钩子未接线却进入了在途态")
	}
}

// 调度偏好迁移：显式停止过任一被并入任务（以「Caddy 重启自愈监听」为例）的节点，合并后
// 整个巡检保持停止——被并入的任务不会违背用户意愿重新开启；其余子步骤随合并任务停止，
// 可在任务页重新开启。
func TestRuntimePatrol_stoppedCaddyWatcherPreferenceMigrates(t *testing.T) {
	prefs := map[string]bool{"caddy-restart-watcher": false}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled, found := prefs[RuntimeConfigRefreshTaskID]; !found || enabled {
		t.Fatalf("重启自愈监听被显式停止时合并任务应视为停止: prefs=%v", prefs)
	}
	// 合并任务自己已有偏好行时以它为准（用户升级后做过显式选择）。
	prefs = map[string]bool{"caddy-restart-watcher": false, RuntimeConfigRefreshTaskID: true}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled := prefs[RuntimeConfigRefreshTaskID]; !enabled {
		t.Fatalf("合并任务自己的偏好行优先: prefs=%v", prefs)
	}
}

// 清扫类旧任务（请求面轻量清扫及其前身）的停止偏好同样迁移到合并任务：任务改名 / 合并必须
// 带偏好迁移，否则用户显式停止的调度设置会丢（任一停止即停止，与既有折算口径一致）。
func TestRuntimePatrol_stoppedSweepPreferenceMigrates(t *testing.T) {
	prefs := map[string]bool{"surface-sweep": false, "apikey-usage-flusher": false, "ratelimit-bucket-sweep": false}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled, found := prefs[RuntimeConfigRefreshTaskID]; !found || enabled {
		t.Fatalf("清扫类旧任务被显式停止时合并任务应视为停止: prefs=%v", prefs)
	}
	// 只停止过其中一个前身：同样折算为合并任务停止。
	prefs = map[string]bool{"ratelimit-bucket-sweep": false, "apikey-usage-flusher": true}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled := prefs[RuntimeConfigRefreshTaskID]; enabled {
		t.Fatalf("任一前身被显式停止，合并任务应视为停止: prefs=%v", prefs)
	}
}
