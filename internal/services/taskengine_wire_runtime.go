package services

// taskengine_wire_runtime.go —— 运行期生命周期任务（runtime lifecycle daemons）
// 的注册与装配：把曾游离在引擎外的自建循环（metrics 采集/rollup warmer/
// caddy-restart 监听/限流桶清扫/apikey usage flusher/运行日志阈值 + 时区刷新）
// 按 task-engine 标准 v2.2 归口为注册任务。唯一许可的执行形态=Daemon +
// taskengine.RunTicker（或 Periodic）。rollup warmer 的 60s 节拍 2026-12-23 并入
// security-events-ingestion 的自管理循环（threatRollupWarmerStep 子步骤，本文件
// 保留钩子与子步骤实现）。Caddy 重启自愈监听（原 2s）与请求面轻量清扫（原 60s）
// 2026-12-24 并入运行态巡检的 2s 节拍（墙钟门控子步骤，任务体在
// taskengine_runtime_patrol.go）；本族现余两个注册任务：metrics-collector 与
// runtime-config-refresh。
//
// 【由 InitTaskEngine 调用】registerRuntimeLifecycleTasks(te, taskLoopPrefs)。
// 插入点：默认启动清单 StartLoop 之后、applyTaskLoopPrefs 之前——消费调用方
// 在装配起点读取的同一份偏好快照（函数内不二次查表，两段装配共用单一读取）。
// 显式停止的 daemon 注册即保持停止（跳过 StartLoop，无偏好行=默认启动清单
// 照常）；注册先于偏好套用，偏好行此时已归属注册表内任务，不会被套用阶段的
// 注册表外残行清理误删。
//
// 装配期同步首跑：runtime-log-threshold 与 runtime-tz-refresh 的阈值/时区
// 读取在注册时同步执行一次（同一 Once 函数），避免 daemon 异步首跑前面板
// 出现兜底阈值/占位时区空窗。
//
// 钩子注入（跨包工作体，main 在 InitTaskEngine 前装配，与既有 Set* 钩子同型）：
//   - SetMetricsCollector           *MetricsService（采集/清理工作体）
//   - SetThreatRollupWarmerRound    handlers.RunThreatRollupWarmerRound
//   - SetCaddyRestartWatcherRound   handlers.CaddyRestartWatcherOnce 闭包
//   - SetRateLimitBucketSweep       middleware.SweepRateLimitBuckets 闭包
//
// 钩子未接线（测试/极早窗口）时：metrics-collector 的 Run 以空载体阻塞至
// ctx.Done——零 task_runs 噪音，也不得以「立即净返回」制造 premature-exit 异常
// 信号（烧自愈预算→停调）；运行态巡检里依赖钩子的两个子步骤（Caddy 重启探测、
// 限流桶清扫）静默跳过，同节拍的 db 直连工作体（时区/日志阈值/API Key 落库）
// 照常执行。生产 main 在 InitTaskEngine 之前完成全部注入，空载体仅在测试
// /极早窗口出现。

import (
	"context"
	"runtime/debug"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// ---- 跨包工作体钩子（main 装配；测试经同名注入缝 + Cleanup 复位）----

var (
	metricsCollectorPtr        atomic.Pointer[MetricsService]
	threatRollupWarmerRoundFn  atomic.Pointer[func() error]
	caddyRestartWatcherRoundFn atomic.Pointer[func()]
	rateLimitBucketSweepFn     atomic.Pointer[func() int]
)

// SetMetricsCollector 注入指标采集/清理工作体（main 在 InitTaskEngine 前）。
func SetMetricsCollector(m *MetricsService) { metricsCollectorPtr.Store(m) }

func currentMetricsCollector() *MetricsService { return metricsCollectorPtr.Load() }

// SetThreatRollupWarmerRound 注入威胁大屏 rollup 单轮预热工作体。
func SetThreatRollupWarmerRound(fn func() error) {
	if fn == nil {
		threatRollupWarmerRoundFn.Store(nil)
		return
	}
	threatRollupWarmerRoundFn.Store(&fn)
}

func currentThreatRollupWarmerRound() func() error {
	if fn := threatRollupWarmerRoundFn.Load(); fn != nil {
		return *fn
	}
	return nil
}

// SetCaddyRestartWatcherRound 注入 Caddy 重启触发文件单轮探测工作体。
func SetCaddyRestartWatcherRound(fn func()) {
	if fn == nil {
		caddyRestartWatcherRoundFn.Store(nil)
		return
	}
	caddyRestartWatcherRoundFn.Store(&fn)
}

func currentCaddyRestartWatcherRound() func() {
	if fn := caddyRestartWatcherRoundFn.Load(); fn != nil {
		return *fn
	}
	return nil
}

// SetRateLimitBucketSweep 注入限流桶清扫工作体（middleware.SweepRateLimitBuckets）。
func SetRateLimitBucketSweep(fn func() int) {
	if fn == nil {
		rateLimitBucketSweepFn.Store(nil)
		return
	}
	rateLimitBucketSweepFn.Store(&fn)
}

func currentRateLimitBucketSweep() func() int {
	if fn := rateLimitBucketSweepFn.Load(); fn != nil {
		return *fn
	}
	return nil
}

// ---- 装配 ----

// registerRuntimeLifecycleTasks 注册运行期生命周期任务族并按默认启动清单拉起
// （用户显式停止的 daemon 经偏好门跳过——见文件头「由 InitTaskEngine 调用」）。
// taskLoopPrefs 为调用方在装配起点读取的偏好快照，是本函数启动决策的唯一
// 事实源（函数内不二次查表）。
func registerRuntimeLifecycleTasks(te *taskengine.Engine, taskLoopPrefs map[string]bool) {
	// 装配期同步首跑（避免阈值/时区空窗——与 daemon 节拍共用同一 Once 函数）。
	RefreshRuntimeLogSizeOnce()
	RefreshTimezoneOnce()

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          "metrics-collector",
		Family:      "system",
		Name:        "指标采集",
		Description: "按配置间隔从 Caddy admin /metrics 抓取并聚合仪表盘指标（启动立即采集一轮）；从 Caddy 崩溃到恢复期间只丢样本不中断",
		Category:    "系统",
		Kind:        taskengine.KindDaemon,
		Run: func(rc taskengine.RunContext) error {
			m := currentMetricsCollector()
			if m == nil {
				// 未接线（测试/极早窗口）：空载体阻塞至停止（零噪音、不触发自愈重拉）。
				<-rc.Ctx.Done()
				return nil
			}
			taskengine.RunTicker(rc.Ctx, m.tickerInterval(), nil, func(context.Context) { m.collect() })
			return nil
		},
	})

	// 运行态巡检（2026-12-24 约定任务聚合，代码级合并）：配置漂移看门狗（原 Periodic
	// 60s）、运行参数热刷新（原 Daemon 30s）、Caddy 重启自愈监听（原 Daemon 2s）、请求面
	// 轻量清扫（限流桶清扫 + API Key 使用时间落库，原 Daemon 60s）四合一。节拍取最快子步骤
	//（2s），其余按墙钟各保持原节奏并带独立超时/单飞——互不饿死。任务体见
	// taskengine_runtime_patrol.go。
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          "runtime-config-refresh",
		Family:      "system",
		Name:        "运行态巡检",
		Description: "每 2s 探测 Caddy 重启触发文件，命中后经任务引擎重新载入配置（失败指数退避 2s→30s）；每 30s 读取配置并应用到进程（运行日志滚动阈值、面板时区、IP 地理库来源形态）；每 60s 比对运行中 Caddy 配置与数据库期望配置（漂移时面板横幅告警），并清理已过窗的登录限流内存桶、落库 API Key 最近使用时间；每小时清理过期吊销的 JWT 与过期的集群注册密钥，并检查授权到期（提醒续期、到期后回到社区版）与 API 密钥临期（每日至多提醒一次）；每 5 分钟评估智能流量预估与规模档位（仅主节点写，本地授权位门控，支持离线授权）。调度不可关闭",
		Category:    "系统",
		Kind:        taskengine.KindDaemon,
		Run: func(rc taskengine.RunContext) error {
			// 首拍（RunTicker 的 bootstrap，Run 内同步执行）即参数刷新、重启探测与清扫一轮
			//——保持原「装配期同步首跑」口径；漂移检查满 60s 才做。
			runtimePatrolRearm()
			logRuntimePatrolStarted()
			taskengine.RunTicker(rc.Ctx, runtimePatrolTickInterval, nil, func(ctx context.Context) {
				// 升级结果对账（逐拍；空闲=一个 current 小文件读取）：升级成功后
				// 旧进程已被替换，成功通知由新进程的 bootstrap 首拍补发。
				reconcileAppUpgradeOutcomeStep()
				if err := runtimePatrolTick(ctx); err != nil {
					TaskLogfWarn(RuntimeConfigRefreshTaskID, "watchdog", "漂移检查未完成: %v", err)
				}
			})
			return nil
		},
	})

	// 默认启动清单（常驻/循环族默认运行；用户显式停止的按偏好保持停止，
	// 语义与 InitTaskEngine 内置默认清单一致——先查偏好再 StartLoop，
	// 不留假启动记录；偏好来自调用方传入的快照，函数内不二次查表）。
	// threat-rollup-warmer 已并入 security-events-ingestion 子步骤（2026-12-23
	// 约定任务聚合），随该注册表一并退役。
	// 运行态巡检是强制安全任务（授权到期检查与失权收敛是它的小时级子步骤）：
	// 不吃偏好停止态——与 InitTaskEngine 内置清单同一道门。
	for _, id := range []string{
		"metrics-collector",
		"runtime-config-refresh",
	} {
		if !IsMandatorySafetyTask(id) {
			if enabled, found := taskLoopPrefs[id]; found && !enabled {
				continue
			}
		}
		te.StartLoop(id)
	}
}

// ---- 威胁大屏 rollup 预热子步骤（原 threat-rollup-warmer daemon，2026-12-23
// 约定任务聚合）——挂 security-events-ingestion 的自管理 2s 循环
//（runIngestionLoop 的节拍体内调用）：墙钟 60s 门控（启动即首轮）+ 异步收尾 +
// 独立超时留痕。慢轮/卡轮不得饿死事件摄取（循环节拍不等子步骤）；采集 daemon
// 停止即不再开新轮；工作体仍是 handlers.RunThreatRollupWarmerRound（main 经
// SetThreatRollupWarmerRound 注入——钩子与注入路径不变）。

var (
	// threatRollupWarmerRoundInterval 预热节奏（原独立 daemon 的 RunTicker 60s）。
	// var 仅为同包测试可压缩；生产恒 60s。
	threatRollupWarmerRoundInterval = time.Minute
	// threatRollupWarmerRoundTimeout 在途轮的 watchdog 留痕阈值：超过即向采集任务
	// 日志留一行说明（轮停摆可见）；单飞标记不强制清除（清除会让卡住的轮与下一拍
	// 叠加并发写 rollup 表）。
	threatRollupWarmerRoundTimeout = time.Minute
	// threatRollupWarmerRoundLastTick 上次预热节拍（unix nano；0=采集循环启动后
	// 尚未对齐——首拍立即预热一轮，与原 daemon「启动即首轮」同口径）。
	threatRollupWarmerRoundLastTick atomic.Int64
	// threatRollupWarmerRoundRunning 在途轮单飞标记：60s 轮慢于 2s 节拍时，
	// 后续节拍不得叠加并发轮。
	threatRollupWarmerRoundRunning atomic.Bool
)

// ---- 安全事件采集的心跳 ----

var (
	// ingestionHeartbeatInterval 采集任务的心跳间隔：健康且无流量的节点上，摄取与
	// 威胁大屏预热都只在有事时留痕，宿主日志只剩启停行；无事件时每小时一条心跳行
	// 给出窗口内的摄取总数与预热轮数。var 仅为同包测试可压缩。
	ingestionHeartbeatInterval = time.Hour
	// ingestionHeartbeatNextDue 下一条心跳到期 UnixNano（0=未对齐：首个采集节拍对齐）。
	ingestionHeartbeatNextDue atomic.Int64
	// ingestionHeartbeatIngested / ingestionHeartbeatRollupRounds 心跳窗口计数（写出后归零）。
	ingestionHeartbeatIngested     atomic.Int64
	ingestionHeartbeatRollupRounds atomic.Int64
)

// ingestionHeartbeat 采集循环每个节拍调用：累计本摄入库条数，未到期立即返回；到期写
// 一条心跳行（预热轮数由 threatRollupWarmerStep 计入）。
func ingestionHeartbeat(ingested int, now time.Time) {
	if ingested > 0 {
		ingestionHeartbeatIngested.Add(int64(ingested))
	}
	if ingestionHeartbeatNextDue.Load() == 0 {
		ingestionHeartbeatNextDue.Store(now.Add(ingestionHeartbeatInterval).UnixNano())
		return
	}
	if now.UnixNano() < ingestionHeartbeatNextDue.Load() {
		return
	}
	ingestionHeartbeatNextDue.Store(now.Add(ingestionHeartbeatInterval).UnixNano())
	TaskLogf(securityEventsIngestionTaskID, "heartbeat", "采集心跳（近 %s）：摄取 %d 条安全事件、威胁大屏预热 %d 轮",
		heartbeatWindowText(ingestionHeartbeatInterval), ingestionHeartbeatIngested.Swap(0), ingestionHeartbeatRollupRounds.Swap(0))
}

// threatRollupWarmerStep 采集循环节拍的预热子步骤（墙钟 60s 门控）。异步收尾——
// 卡住的轮（rollup 大事务）不得阻塞 2s 摄取节拍；ctx 取消（采集 daemon 停止）
// 后不再开新轮，在途轮自然收尾（原 RunTicker 同步契约的等价形态：轮内不自续）。
// 失败仅向 tasks/security-events-ingestion.log 留 WARN（rollup 幂等，下一轮自愈）。
func threatRollupWarmerStep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	round := currentThreatRollupWarmerRound()
	if round == nil {
		// 未接线（测试/极早窗口）：零动作（不推进节拍指针——接线后仍是「启动即首轮」）。
		return
	}
	last := threatRollupWarmerRoundLastTick.Load()
	if last != 0 && time.Since(time.Unix(0, last)) < threatRollupWarmerRoundInterval {
		return
	}
	if !threatRollupWarmerRoundRunning.CompareAndSwap(false, true) {
		return // 上一轮预热仍在途（异步收尾中）——不叠加并发轮
	}
	threatRollupWarmerRoundLastTick.Store(time.Now().UnixNano())
	ingestionHeartbeatRollupRounds.Add(1)
	warned := &atomic.Bool{}
	//scope-exempt: one-shot-deadline-callback —— 预热轮 watchdog 单次延迟留痕（Stop 收口，不跨调用自续）
	watchdog := time.AfterFunc(threatRollupWarmerRoundTimeout, func() {
		if threatRollupWarmerRoundRunning.Load() && warned.CompareAndSwap(false, true) {
			TaskLogfWarn(securityEventsIngestionTaskID, "rollup", "威胁大屏 rollup 预热轮超过 %s 未结束（在途自行收尾；单飞标记保持——清除会让卡住的轮与下一拍叠加）", threatRollupWarmerRoundTimeout)
		}
	})
	go func() {
		defer func() {
			watchdog.Stop()
			// 预热子步骤 panic 必须留痕后隔离：静默吞掉会让大屏预热停摆无信号；
			// 采集循环不倒（证书泵子步骤同款兜底）。
			if r := recover(); r != nil {
				TaskLogfWarn(securityEventsIngestionTaskID, "rollup", "威胁大屏 rollup 预热轮 panic（已隔离，事件摄取继续）: %v\n%s", r, debug.Stack())
			}
			threatRollupWarmerRoundRunning.Store(false)
		}()
		if err := round(); err != nil {
			TaskLogfWarn(securityEventsIngestionTaskID, "rollup", "威胁大屏 rollup 预热轮失败: %v", err)
		}
	}()
}
