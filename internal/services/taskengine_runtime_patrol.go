package services

// 运行态巡检：四个运行期任务合并为一个常驻任务（2026-12-24 约定任务聚合，代码级
// 合并）——配置漂移看门狗（原 Periodic 60s）、运行参数热刷新（原 Daemon 30s）、Caddy
// 重启自愈监听（原 Daemon 2s）、请求面轻量清扫（原 Daemon 60s：限流桶清扫 + API Key 使用
// 时间落库 + 附表清理 1h）。节拍取最快子步骤（2s）；其余子步骤按墙钟各自保持原节奏
//（30s / 60s），到期判定在节拍体内做业务闸门——节拍仍由宿主 daemon 的 RunTicker 唯一
// 驱动，无第二个调度源。
//
// 阻塞隔离（约定「两个子步骤各自带独立超时」的延伸——合并后四个子步骤互不饿死）：
//   - 参数刷新 / 漂移检查 / 请求面清扫：各自带独立时间上限，到点放行并留一行说明。
//     漂移检查要请求 Caddy 管理接口，Caddy 不可达时它会卡到自己的 http 超时；没有独立
//     超时的话，RunTicker 的 fn 是同步执行的，卡住的看门狗会饿死同节拍与后续节拍里的
//     其余子步骤（面板时区 / 日志滚动阈值 / IP 地理库形态停止对账，重启自愈停摆）。
//   - Caddy 重启处理：单飞 + 异步收尾——配置重应用是全量渲染 + /load，可能很慢；同步
//     跑会让它卡住整个节拍。在途轮未结束时下一拍不叠加（同一触发事件会被重放成重复
//     /load）；巡检 daemon 停止（ctx 取消）后不再开新轮，在途轮随自身 http 超时收尾。

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// RuntimeConfigRefreshTaskID 运行态巡检任务（运行参数热刷新、配置漂移看门狗、Caddy 重启
// 自愈监听、请求面轻量清扫四合一）。
const RuntimeConfigRefreshTaskID = "runtime-config-refresh"

// runtimePatrolTickInterval 巡检节拍 = 最快子步骤（Caddy 重启触发文件探测，原 2s）。
const runtimePatrolTickInterval = 2 * time.Second

// runtimePatrolStepTimeout 单个子步骤的时间上限：超过即放行（子步骤内部的 http 调用自有
// 更短的超时，这里是兜底——不让任何一个子步骤把整个节拍拖死）。
const runtimePatrolStepTimeout = 10 * time.Second

var (
	// 三个慢子步骤各自的墙钟节奏（原任务的节拍，合并后不变）。var 仅为同包测试可压缩。
	runtimePatrolRefreshInterval  = 30 * time.Second
	runtimePatrolWatchdogInterval = time.Minute
	runtimePatrolSweepInterval    = time.Minute
	// runtimePatrolHeartbeatInterval 心跳间隔：参数刷新与请求面清扫只在状态变化时
	// 留痕，健康节点上宿主日志只剩启停行；无事件时每小时一条心跳行给出这两个
	// 子步骤的执行次数（口径同配置漂移检查、集群同步的小时级心跳）。
	runtimePatrolHeartbeatInterval = time.Hour
	// runtimePatrolClock 子步骤共用的墙钟（测试缝：冻结 / 推进虚拟时钟；生产=time.Now）。
	runtimePatrolClock = time.Now

	// 子步骤工作体（包级函数变量，便于替换）。
	runtimePatrolRefresh = func() {
		RefreshRuntimeLogSizeOnce()
		RefreshTimezoneOnce()
		RefreshIP2RegionOnce()
	}
	runtimePatrolWatchdog   = func(ctx context.Context) error { return WatchdogCheckOnce(ctx) }
	runtimePatrolSweepFlush = surfaceSweepTick
	runtimePatrolTimeout    = runtimePatrolStepTimeout

	// 各子步骤下次到期的 UnixNano（0=尚未对齐，首个节拍即到期并自此对齐）。
	// runtimePatrolRearm 在每轮 Run 启动时按当前墙钟写入。
	runtimePatrolRefreshNextDue  atomic.Int64
	runtimePatrolWatchdogNextDue atomic.Int64
	runtimePatrolSweepNextDue    atomic.Int64
	// 两个小时级到期子步骤（原到期检查任务的后两步，约定任务列表不出现该
	// 任务）：授权到期检查（任意角色）与 API 密钥临期预警（仅主节点，步内有
	// 每日一次门）。同一到期时刻，共用一个 nextDue。
	runtimePatrolExpiryStepsInterval = time.Hour
	runtimePatrolExpiryStepsNextDue  atomic.Int64
	// 子步骤工作体（包级函数变量，便于替换）。
	runtimePatrolLicenseStep = func(ctx context.Context) {
		if err := runLicenseExpiryCheckTask(ctx); err != nil && !errors.Is(err, taskengine.ErrTaskSkipped) {
			TaskLogfWarn(RuntimeConfigRefreshTaskID, "license", "授权到期检查未完成: %v", err)
		}
	}
	runtimePatrolAPIKeyStep = func(ctx context.Context) {
		if err := runAPIKeyExpiryWarnStep(ctx); err != nil && !errors.Is(err, taskengine.ErrTaskSkipped) {
			TaskLogfWarn(RuntimeConfigRefreshTaskID, "apikey-expiry", "API 密钥临期预警未完成: %v", err)
		}
	}
	// 智能流量预估子步骤：5 分钟墙钟到期执行，仅主节点写配置；auto 模式切档写业务事件行。
	runtimePatrolAutotuneNextDue atomic.Int64
	runtimePatrolAutotuneStep    = func(ctx context.Context) {
		if db.DB == nil || ctx.Err() != nil {
			return
		}
		isMaster, roleErr := db.IsMasterNode(ctx, db.DB)
		if roleErr != nil || !isMaster {
			return
		}
		n, err := evaluateTrafficAutotunePatrol(runtimePatrolClock())
		if err != nil {
			TaskLogfWarn(RuntimeConfigRefreshTaskID, "traffic-autotune", "流量预估与档位评估未完成: %v", err)
			return
		}
		if n > 0 {
			TaskLogf(RuntimeConfigRefreshTaskID, "traffic-autotune", "流量预估自动调整：按近 7 天净业务流量切换 %d 个站点的规模档", n)
		}
	}

	// runtimePatrolCaddyRestartRunning Caddy 重启处理在途单飞标记。
	runtimePatrolCaddyRestartRunning atomic.Bool

	// 心跳窗口计数（自上一条心跳以来；写出后归零）与下一条心跳到期 UnixNano
	// （0=未对齐：runtimePatrolRearm 启动时对齐）。
	runtimePatrolRefreshRuns      atomic.Int64
	runtimePatrolSweepRuns        atomic.Int64
	runtimePatrolSweptBuckets     atomic.Int64
	runtimePatrolHeartbeatNextDue atomic.Int64
)

// runtimePatrolRearm 每轮 Run 启动时按当前墙钟对齐各子步骤的首次到期：重启探测、参数
// 刷新、请求面清扫启动即首轮（原 daemon 的 bootstrap 口径；落库在脏标记为空时零写），
// 漂移检查满 60s 才做（原「第二个 30s 拍」口径，不与启动期的配置载入抢 Caddy）。
func runtimePatrolRearm() {
	now := runtimePatrolClock()
	runtimePatrolRefreshNextDue.Store(now.UnixNano())
	runtimePatrolWatchdogNextDue.Store(now.Add(runtimePatrolWatchdogInterval).UnixNano())
	runtimePatrolSweepNextDue.Store(now.UnixNano())
	// 两个到期子步骤启动后满一小时才首轮（原周期任务的口径；授权状态在启动期
	// 已由授权对账收敛，这里不抢启动期的资源）。
	runtimePatrolExpiryStepsNextDue.Store(now.Add(runtimePatrolExpiryStepsInterval).UnixNano())
	runtimePatrolAutotuneNextDue.Store(now.Add(scenarioScaleEstimateInterval).UnixNano())
	// 心跳自本轮启动起满一个间隔才写第一条；窗口计数从零开始。
	runtimePatrolHeartbeatNextDue.Store(now.Add(runtimePatrolHeartbeatInterval).UnixNano())
	runtimePatrolRefreshRuns.Store(0)
	runtimePatrolSweepRuns.Store(0)
	runtimePatrolSweptBuckets.Store(0)
}

// runtimePatrolDue 墙钟闸门：未到期返回 false；到期则把下次到期推到 now+interval 并返回
// true（先推再执行——执行耗时不再累加到节奏上，慢轮不会把后续节奏整体后移）。
func runtimePatrolDue(nextDue *atomic.Int64, now time.Time, interval time.Duration) bool {
	if now.UnixNano() < nextDue.Load() {
		return false
	}
	nextDue.Store(now.Add(interval).UnixNano())
	return true
}

// runtimePatrolTick 一个节拍：Caddy 重启触发文件探测逐拍执行；参数刷新（30s）、漂移检查
// （60s）、请求面清扫（60s）按墙钟到期执行，各自带独立超时，同拍到期的子步骤互不省略。
// 返回漂移检查的错误（仅用于日志——常驻任务的 fn 不落运行行，看门狗自己的结论行
// 写在本任务日志；被超时放行的轮按未完成上报）。满一个心跳间隔时写一条心跳行。
func runtimePatrolTick(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now := runtimePatrolClock()
	runtimePatrolCaddyRestartStep(ctx)
	if runtimePatrolDue(&runtimePatrolRefreshNextDue, now, runtimePatrolRefreshInterval) {
		runWithStepTimeout(ctx, "refresh", func(context.Context) { runtimePatrolRefresh() })
		runtimePatrolRefreshRuns.Add(1)
	}
	var watchErr, watchResult error
	if runtimePatrolDue(&runtimePatrolWatchdogNextDue, now, runtimePatrolWatchdogInterval) {
		// 看门狗可能被超时放行后仍在收尾：结果经互斥量交接，放行后的读取不与它并发。
		var watchMu sync.Mutex
		runWithStepTimeout(ctx, "watchdog", func(stepCtx context.Context) {
			err := runtimePatrolWatchdog(stepCtx)
			watchMu.Lock()
			watchErr = err
			watchMu.Unlock()
		})
		watchMu.Lock()
		watchResult = watchErr
		watchMu.Unlock()
	}
	if runtimePatrolDue(&runtimePatrolSweepNextDue, now, runtimePatrolSweepInterval) {
		runtimePatrolSweepStep(ctx)
		runtimePatrolSweepRuns.Add(1)
	}
	if runtimePatrolDue(&runtimePatrolExpiryStepsNextDue, now, runtimePatrolExpiryStepsInterval) {
		// 授权到期检查先于密钥预警：失权收敛要先落定，预警再按当前授权态发出。
		runWithStepTimeout(ctx, "license", func(stepCtx context.Context) { runtimePatrolLicenseStep(stepCtx) })
		runWithStepTimeout(ctx, "apikey-expiry", func(stepCtx context.Context) { runtimePatrolAPIKeyStep(stepCtx) })
	}
	if runtimePatrolDue(&runtimePatrolAutotuneNextDue, now, scenarioScaleEstimateInterval) {
		runWithStepTimeout(ctx, "traffic-autotune", func(stepCtx context.Context) { runtimePatrolAutotuneStep(stepCtx) })
	}
	runtimePatrolHeartbeat(now)
	return watchResult
}

// logRuntimePatrolStarted 启动行：Run 启动时写一行节奏说明（同集群同步的启动行），
// 让日志在首条心跳（一小时后）之前就有业务内容。
func logRuntimePatrolStarted() {
	secs := func(d time.Duration) int64 { return int64(d / time.Second) }
	TaskLogf(RuntimeConfigRefreshTaskID, "startup", "巡检启动：每 %d 秒探测 Caddy 重启；参数刷新 %d 秒、配置漂移检查 %d 秒、请求面清扫 %d 秒；授权到期检查与 API 密钥临期预警每 %s一轮；流量预估与档位评估每 %s一轮；无事件时每 %s一条心跳",
		secs(runtimePatrolTickInterval), secs(runtimePatrolRefreshInterval), secs(runtimePatrolWatchdogInterval),
		secs(runtimePatrolSweepInterval), heartbeatWindowText(runtimePatrolExpiryStepsInterval), heartbeatWindowText(scenarioScaleEstimateInterval), heartbeatWindowText(runtimePatrolHeartbeatInterval))
}

// runtimePatrolHeartbeat 无事件时每小时一条心跳行：给出参数刷新与请求面清扫在窗口内
// 的执行次数、清扫掉的过期登录限流桶个数（漂移检查与 Caddy 重启处理有自己的心跳 /
// 事件行）。未经 runtimePatrolRearm 对齐时只对齐不写。
func runtimePatrolHeartbeat(now time.Time) {
	if runtimePatrolHeartbeatNextDue.Load() == 0 {
		runtimePatrolHeartbeatNextDue.Store(now.Add(runtimePatrolHeartbeatInterval).UnixNano())
		return
	}
	if !runtimePatrolDue(&runtimePatrolHeartbeatNextDue, now, runtimePatrolHeartbeatInterval) {
		return
	}
	TaskLogf(RuntimeConfigRefreshTaskID, "heartbeat", "巡检心跳（近 %s）：参数刷新 %d 次、请求面清扫 %d 次（清理过期登录限流桶 %d 个）",
		heartbeatWindowText(runtimePatrolHeartbeatInterval),
		runtimePatrolRefreshRuns.Swap(0), runtimePatrolSweepRuns.Swap(0), runtimePatrolSweptBuckets.Swap(0))
}

// runtimePatrolCaddyRestartStep Caddy 重启触发文件探测（逐拍）。未接线（测试 / 极早窗口）
// 时静默跳过，不阻塞同节拍的其余子步骤。单飞 + 异步收尾：在途轮未结束时下一拍不叠加
// （文件头「阻塞隔离」）。
func runtimePatrolCaddyRestartStep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	round := currentCaddyRestartWatcherRound()
	if round == nil {
		return
	}
	if !runtimePatrolCaddyRestartRunning.CompareAndSwap(false, true) {
		return
	}
	warned := &atomic.Bool{}
	watchdog := time.AfterFunc(runtimePatrolTimeout, func() { runtimePatrolCaddyRestartStuck(warned) }) //scope-exempt: one-shot-deadline-callback —— 重启处理 watchdog 单次延迟留痕（Stop 收口，不跨调用自续）
	go func() {
		defer func() {
			watchdog.Stop()
			// 重启处理 panic 必须留痕后隔离：静默吞掉会让崩溃自愈停摆无信号。
			if r := recover(); r != nil {
				TaskLogfWarn(RuntimeConfigRefreshTaskID, "caddy-restart", "Caddy 重启触发处理 panic（已隔离，巡检节拍继续）: %v", r)
			}
			runtimePatrolCaddyRestartRunning.Store(false)
		}()
		round()
	}()
}

// runtimePatrolCaddyRestartStuck 在途重启处理超过独立时间上限时的留痕（同一轮只留一行）。
func runtimePatrolCaddyRestartStuck(warned *atomic.Bool) {
	if runtimePatrolCaddyRestartRunning.Load() && warned.CompareAndSwap(false, true) {
		TaskLogfWarn(RuntimeConfigRefreshTaskID, "caddy-restart", "Caddy 重启触发处理超过 %s 未结束（在途自行收尾，结束前不开新轮）", runtimePatrolTimeout)
	}
}

// runtimePatrolSweepStep 请求面轻量清扫子步骤（60s）：一个节拍里先清扫已过窗的登录限流
// 内存桶，再把 API Key 最近使用时间批量落库（落库内部每小时顺带清理附表）。限流桶清扫
// 未接线（测试 / 极早窗口）时只跳过它，不阻塞同一节拍里的落库。
func runtimePatrolSweepStep(ctx context.Context) {
	sweep := currentRateLimitBucketSweep()
	runWithStepTimeout(ctx, "surface-sweep", func(stepCtx context.Context) {
		if sweep != nil {
			runtimePatrolSweptBuckets.Add(int64(sweep()))
		}
		runtimePatrolSweepFlush(stepCtx)
	})
}

// runtimePatrolStepRunning 按子步骤名持有在途单飞标记：超时放行后标记保留到子 goroutine
// 真正退出才清零（与 Caddy 重启探测 runCertIssuanceRescanAsync 同口径），防止慢轮叠加新执行。
var runtimePatrolStepRunning sync.Map // map[string]*atomic.Bool

// runWithStepTimeout 在独立的时间上限内跑一个子步骤：把工作体执行放在派生 stepCtx 下（超时或宿主
// 取消都会关闭 stepCtx 供内部 DB/HTTP I/O 中止）；到点放行不阻塞节拍，但单飞标记保留到工作体
// 真实退出；上一轮仍在途时后续到期拍直接跳过不叠加。
func runWithStepTimeout(ctx context.Context, step string, fn func(context.Context)) {
	if ctx.Err() != nil {
		return
	}
	actual, _ := runtimePatrolStepRunning.LoadOrStore(step, &atomic.Bool{})
	running := actual.(*atomic.Bool)
	if !running.CompareAndSwap(false, true) {
		return
	}
	stepCtx, cancel := context.WithTimeout(ctx, runtimePatrolTimeout)
	done := make(chan struct{})
	go func() {
		defer func() {
			cancel()
			// 子步骤 panic 不得拖垮整个常驻任务（看门狗自己已拦，这里是兜底）。
			_ = recover()
			running.Store(false)
			close(done)
		}()
		if stepCtx.Err() != nil {
			return
		}
		fn(stepCtx)
	}()
	select {
	case <-done:
	case <-stepCtx.Done():
		if ctx.Err() == nil {
			TaskLogfWarn(RuntimeConfigRefreshTaskID, step, "子步骤超过 %s 未结束，本节拍放行（已取消子步骤上下文，在途轮收尾完成前不叠加新轮）", runtimePatrolTimeout)
		}
	}
}

// SetRuntimePatrolTimeoutForTest 替换子步骤的时间上限（仅测试用）。
// testseam: runtimePatrolStepTimeout
func SetRuntimePatrolTimeoutForTest(d time.Duration) func() {
	previous := runtimePatrolTimeout
	runtimePatrolTimeout = d
	return func() { runtimePatrolTimeout = previous }
}

// ---- 请求面轻量清扫：API Key 落库子步骤 ----

// apiKeyAuxCleanupInterval 附表清理节拍（原 db 包 1h cleanupTicker 口径）。
const apiKeyAuxCleanupInterval = time.Hour

// apiKeyAuxCleanupNextDue 附表清理下次到期 Unix 秒（0=未安排）。首个清扫节拍对齐旧
// 「1h 后首轮」节拍；失败同样顺延（不 hot-loop）。到期判定在巡检节拍内做业务闸门——
// 节拍仍由宿主 daemon 唯一驱动，无第二个调度源。
var apiKeyAuxCleanupNextDue atomic.Int64

// surfaceSweepTick 清扫节拍的落库部分：API Key 最近使用时间批量落库，并按小时顺带清理
// 过期吊销 JWT 与过期集群注册密钥（附表清理自巡检启动 1h 后开始；落库则由巡检 bootstrap
// 立即执行一次——脏表为空时零写）。业务行按子步骤写（flush / aux-cleanup）。
func surfaceSweepTick(ctx context.Context) {
	// 首轮对齐旧节拍：附表清理自 1h 后开始（CAS，只在首次到达时武装）。
	apiKeyAuxCleanupNextDue.CompareAndSwap(0, time.Now().Add(apiKeyAuxCleanupInterval).Unix())
	if err := db.FlushAPIKeyLastUsed(); err != nil {
		if lvl := logStateTransition("apikey-usage-flush", true); lvl != "" {
			TaskLogfState(RuntimeConfigRefreshTaskID, "flush", lvl, "flush API key usage: %v", err)
		}
	} else if lvl := logStateTransition("apikey-usage-flush", false); lvl != "" {
		TaskLogfState(RuntimeConfigRefreshTaskID, "flush", lvl, "flush API key usage recovered")
	}
	if now := time.Now(); now.Unix() >= apiKeyAuxCleanupNextDue.Load() {
		apiKeyAuxCleanupNextDue.Store(now.Add(apiKeyAuxCleanupInterval).Unix())
		if err := db.CleanupAPIKeyAuxTables(ctx); err != nil {
			if lvl := logStateTransition("apikey-aux-cleanup", true); lvl != "" {
				TaskLogfState(RuntimeConfigRefreshTaskID, "aux-cleanup", lvl, "%v", err)
			}
		} else if lvl := logStateTransition("apikey-aux-cleanup", false); lvl != "" {
			TaskLogfState(RuntimeConfigRefreshTaskID, "aux-cleanup", lvl, "cleanup revoked JWT IDs / cluster registration secrets recovered")
		}
	}
}
