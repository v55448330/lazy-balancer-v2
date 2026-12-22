package services

// 运行态巡检：配置漂移看门狗并入运行参数热刷新（2026-12-22 用户裁定「任务聚合」有条件
// 可选项 D）。合并前是两个任务——看门狗 Periodic 60s、热刷新 Daemon 30s；合并后是一个
// 30s 常驻任务，每个节拍先刷新运行参数，每两个节拍做一次漂移检查（保持原 60s 节奏）。
//
// 裁定附加约束：两个子步骤各自带独立超时。漂移检查要请求 Caddy 管理接口，Caddy 不可达
// 时它会卡到自己的 http 超时；没有独立超时的话，RunTicker 的 fn 是同步执行的，卡住的
// 看门狗会饿死同节拍与后续节拍里的参数刷新（面板时区 / 日志滚动阈值 / IP 地理库形态都
// 停止对账）。

import (
	"context"
	"time"
)

// RuntimeConfigRefreshTaskID 运行态巡检任务（原「运行参数热刷新」，并入配置漂移看门狗）。
const RuntimeConfigRefreshTaskID = "runtime-config-refresh"

// runtimePatrolStepTimeout 单个子步骤的时间上限：超过即放行（子步骤内部的 http 调用自有
// 更短的超时，这里是兜底——不让任何一个子步骤把整个节拍拖死）。
const runtimePatrolStepTimeout = 10 * time.Second

// runtimePatrolRefresh / runtimePatrolWatchdog 两个子步骤的工作体（包级函数变量，便于替换）。
var (
	runtimePatrolRefresh = func() {
		RefreshRuntimeLogSizeOnce()
		RefreshTimezoneOnce()
		RefreshIP2RegionOnce()
	}
	runtimePatrolWatchdog = func(ctx context.Context) error { return WatchdogCheckOnce(ctx) }
	runtimePatrolTimeout  = runtimePatrolStepTimeout
)

// runtimePatrolTick 一个节拍：先刷新运行参数；tick 为偶数时再做漂移检查。两个子步骤各自
// 带独立超时。返回漂移检查的错误（仅用于日志——常驻任务的 fn 不落运行行，看门狗自己的
// 结论行写在 tasks/config-watchdog.log）。
func runtimePatrolTick(ctx context.Context, tick int) error {
	runWithStepTimeout(ctx, "refresh", func() { runtimePatrolRefresh() })
	if tick%2 != 0 {
		return nil
	}
	var watchErr error
	runWithStepTimeout(ctx, "watchdog", func() { watchErr = runtimePatrolWatchdog(ctx) })
	return watchErr
}

// runWithStepTimeout 在独立的时间上限内跑一个子步骤：到点放行，并留一行说明（子步骤本身
// 仍会继续跑完自己内部的超时，只是不再阻塞节拍）。
func runWithStepTimeout(ctx context.Context, step string, fn func()) {
	done := make(chan struct{})
	go func() {
		defer func() {
			// 子步骤 panic 不得拖垮整个常驻任务（看门狗自己已拦，这里是兜底）。
			_ = recover()
			close(done)
		}()
		fn()
	}()
	select {
	case <-done:
	case <-time.After(runtimePatrolTimeout):
		TaskLogfWarn(RuntimeConfigRefreshTaskID, step, "子步骤超过 %s 未结束，本节拍放行（不阻塞其余子步骤）", runtimePatrolTimeout)
	case <-ctx.Done():
	}
}

// runtimePatrolRefreshStep 只跑「参数刷新」这一个子步骤（带独立超时）——合并任务的 Run 体
// 在装配期同步首跑时调用；节拍内的两个子步骤见 runtimePatrolTick。
func runtimePatrolRefreshStep(ctx context.Context) {
	runWithStepTimeout(ctx, "refresh", func() { runtimePatrolRefresh() })
}

// SetRuntimePatrolTimeoutForTest 替换子步骤的时间上限（仅测试用）。
// testseam: runtimePatrolStepTimeout
func SetRuntimePatrolTimeoutForTest(d time.Duration) func() {
	previous := runtimePatrolTimeout
	runtimePatrolTimeout = d
	return func() { runtimePatrolTimeout = previous }
}
