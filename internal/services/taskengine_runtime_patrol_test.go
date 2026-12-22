package services

// 运行态巡检（2026-12-22 用户裁定「任务聚合」有条件可选项 D）：配置漂移看门狗（原 Periodic 60s）
// 并入运行参数热刷新（原 Daemon 30s），合并为一个 30s 常驻任务。每个节拍：先刷新运行参数，
// 再做漂移检查（每两个节拍一次 = 原 60s 节奏）。裁定附加约束：两个子步骤各自带独立超时——
// 一次 Caddy 不可达不得饿死同节拍 / 后续节拍里的参数刷新。

import (
	"context"
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

func TestRuntimePatrol_mergedTaskRegisteredAndOldWatchdogGone(t *testing.T) {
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
	if _, exists := got["config-watchdog"]; exists {
		t.Error("旧任务 config-watchdog 仍在注册表里")
	}
}

// 每个子步骤带独立超时：漂移检查卡住（Caddy 不可达）时，参数刷新仍按节拍照常执行。
func TestRuntimePatrol_tickRunsBothStepsWithIndependentTimeouts(t *testing.T) {
	var refreshed int
	done := make(chan struct{}, 1)
	oldRefresh := runtimePatrolRefresh
	runtimePatrolRefresh = func() {
		refreshed++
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
	var watchEntered int
	runtimePatrolWatchdog = func(context.Context) error { watchEntered++; <-release; return nil }
	t.Cleanup(func() { runtimePatrolWatchdog = oldWatch })

	// 把子步骤的超时压短，用例才能在合理时间内跑完。
	t.Cleanup(SetRuntimePatrolTimeoutForTest(20 * time.Millisecond))

	// 连续跑三个节拍：每一次都必须先完成参数刷新（不被卡住的漂移检查饿死）。
	for i := 1; i <= 3; i++ {
		_ = runtimePatrolTick(context.Background(), i)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("第 %d 个节拍：漂移检查卡住时参数刷新未执行（子步骤没有独立超时）", i)
		}
	}
	if refreshed != 3 {
		t.Fatalf("参数刷新执行 %d 次, want 3", refreshed)
	}
	if watchEntered == 0 {
		t.Fatal("漂移检查从未执行（合并后丢了看门狗）")
	}
}

// 漂移检查保持原来的 60s 节奏：30s 节拍下每两个节拍做一次。
func TestRuntimePatrol_watchdogRunsEveryOtherTick(t *testing.T) {
	var watchTicks int
	oldWatch := runtimePatrolWatchdog
	runtimePatrolWatchdog = func(context.Context) error { watchTicks++; return nil }
	t.Cleanup(func() { runtimePatrolWatchdog = oldWatch })
	oldRefresh := runtimePatrolRefresh
	runtimePatrolRefresh = func() {}
	t.Cleanup(func() { runtimePatrolRefresh = oldRefresh })
	for i := 1; i <= 6; i++ {
		_ = runtimePatrolTick(context.Background(), i)
	}
	if watchTicks != 3 {
		t.Fatalf("6 个 30s 节拍里漂移检查执行 %d 次, want 3（保持原 60s 节奏）", watchTicks)
	}
}

// 旧看门狗上被显式停止的偏好迁移到合并任务（任一旧任务停止 → 合并任务视为停止）。
func TestRuntimePatrol_migratesStoppedWatchdogPreference(t *testing.T) {
	// 看门狗被显式停止、合并任务还没有自己的偏好行 → 合并任务视为停止。
	prefs := map[string]bool{"config-watchdog": false}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled, found := prefs[RuntimeConfigRefreshTaskID]; !found || enabled {
		t.Fatalf("看门狗被显式停止时合并任务应视为停止: prefs=%v", prefs)
	}
	// 合并任务自己已有偏好行时以它为准（用户升级后做过显式选择）。
	prefs = map[string]bool{"config-watchdog": false, RuntimeConfigRefreshTaskID: true}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled := prefs[RuntimeConfigRefreshTaskID]; !enabled {
		t.Fatalf("合并任务自己的偏好行优先: prefs=%v", prefs)
	}
}
