package services

// 证书签发泵补扫子步骤：CA 等待补扫（原 cert-waiting-ca，Periodic 30s）并入
// cert-issuance 派发泵（Daemon，RunTicker 100ms）——2026-12-22 约定任务聚合。
// 泵每个节拍先派发（DispatchOnce），随后按原 30s 间隔执行一次补扫（墙钟计时，
// 不随派发唤醒节拍加速）；入队/失败写窗/续期扫描的唤醒把补扫标记为待执行，
// 泵下一拍（≤100ms）即补扫。无活跃证书任务时零扫描零动作（certJobsActive 门
// 保留；原任务的「全部终态自停」随独立任务退役——泵常驻，门控即空闲）。
//
// 约定附加约束：一次卡住的补扫（DB 长忙/服务门卡死）不得饿死同节拍/后续节拍
// 的派发工作——RunTicker 单线程，节拍不等补扫（子步骤异步收尾），单飞标记保证
// 不叠加并发补扫（与原任务的单飞语义同口径）；certIssuanceRescanTimeout 是
// watchdog 留痕阈值（补扫停摆可见，不强制清标记）。配置导入屏障持有期间补扫
// 不启动，导入 begin 先建立屏障再有界等待在途补扫落定（WaitCertIssuanceRescanIdle）——其
// 写点不得落在导入事务之后。补扫的业务结论行写进宿主任务日志 tasks/cert-issuance.log
//（并入的子步骤不得再写已退役任务的日志——任务监控只读各注册任务自己的文件）。

import (
	"context"
	"errors"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

var (
	// certIssuanceRescanInterval 补扫节奏（原 cert-waiting-ca 的 Periodic 间隔）。
	// var 形态仅为同包测试可压缩节拍；生产恒 30s。
	certIssuanceRescanInterval = 30 * time.Second
	// certIssuanceRescanTimeout 在途补扫的 watchdog 留痕阈值：超过即留一行说明
	//（补扫停摆可见），节拍早已返回、不被拖死；单飞标记不清除（补扫体内的
	// DB/HTTP 调用各自有更短超时，这里是兜底可观测性）。
	certIssuanceRescanTimeout = 30 * time.Second
	// certIssuanceRescan 补扫工作体（包级函数变量，便于替换；生产=CertWaitingCATickOnce）。
	certIssuanceRescan = func(ctx context.Context) error { return CertWaitingCATickOnce(ctx) }
	// certIssuanceRescanRequested 唤醒侧置位的「补扫待执行」标记：下一拍立即补扫
	//（原 RearmLoop(hasWork=true) 的「立即补跑」语义）。泵被用户显式停止时标记
	// 留待泵下次启动消费——业务事件不得复活用户停止的调度。
	certIssuanceRescanRequested atomic.Bool
	// certIssuanceRescanLastTick 上次补扫节拍（unix nano；含门控跳过轮——原任务
	// 每 30s 一拍的节奏按墙钟保持）。0=泵启动后尚未对齐，首拍即补扫一次。
	certIssuanceRescanLastTick atomic.Int64
	// certIssuanceRescanRunning 在途补扫单飞标记：超时放行后补扫仍在跑时，
	// 后续节拍不叠加新的补扫（原任务的单飞 CAS 语义）。
	certIssuanceRescanRunning atomic.Bool
	// certIssuanceRescanCancelMu / certIssuanceRescanCancel 保护当前在途补扫的
	// 取消句柄（每轮派生可取消子 ctx）：导入排空超时据此取消旧轮写循环。
	certIssuanceRescanCancelMu sync.Mutex
	certIssuanceRescanCancel   context.CancelFunc

	// certIssuanceHeartbeatInterval 签发泵的心跳间隔：泵 100ms 一拍，健康节点上派发
	// 与 CA 补扫都只在有事时留痕，宿主日志只剩启停行；无事件时每小时一条心跳行
	// 给出补扫轮数与队列快照。var 仅为同包测试可压缩。
	certIssuanceHeartbeatInterval = time.Hour
	// certIssuanceHeartbeatNextDue 下一条心跳到期 UnixNano（0=未对齐：首个节拍对齐）。
	certIssuanceHeartbeatNextDue atomic.Int64
	// certIssuanceRescanRounds 心跳窗口内真实执行的补扫轮数（写出后归零）。
	certIssuanceRescanRounds atomic.Int64
)

// markCertWaitingCARescanRequested 入队/失败写窗/续期扫描唤醒：把补扫标记为
// 待执行。不改写调度态——补扫并入泵后没有独立调度可开停。
func markCertWaitingCARescanRequested() {
	certIssuanceRescanRequested.Store(true)
}

// CertWaitingCARescanRequestedForTest 读取「补扫待执行」标记（handlers 测试跨包
// 消费：入队成功路径断言——补扫并入泵后没有独立任务的 IsRunning 可断言）。
// testseam: certIssuanceRescanRequested
func CertWaitingCARescanRequestedForTest() bool {
	return certIssuanceRescanRequested.Load()
}

// ResetCertIssuanceRescanStateForTest 复位补扫子步骤状态（标记/节拍/单飞），
// 供跨包测试隔离（进程级标记不复位会串用例）。
// testseam: certIssuanceRescanRequested
func ResetCertIssuanceRescanStateForTest() {
	certIssuanceRescanCancelMu.Lock()
	certIssuanceRescanCancel = nil
	certIssuanceRescanCancelMu.Unlock()
	certIssuanceRescanRequested.Store(false)
	certIssuanceRescanLastTick.Store(0)
	certIssuanceRescanRunning.Store(false)
}

// WaitCertIssuanceRescanIdle 有界等待在途补扫落定（导入排空用：补扫不是引擎
// 在途 Run，WaitInFlightRuns 覆盖不到；其写点若落在导入事务之后=last-writer-wins
// ——导入重插 cert_jobs 保留原 id 时可把导入后已绑定规则的同行误置 disabled）。
// 超时先取消在途补扫派生 ctx 再留痕返回 false：调用方须按排空未完成中止导入
// （或确保持有屏障期间在途补扫写点零生效），不得无保护放行进入导入事务。
func WaitCertIssuanceRescanIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for certIssuanceRescanRunning.Load() {
		if time.Now().After(deadline) {
			cancelInFlightCertIssuanceRescan()
			Logf("warn", "导入排空：在途 CA 补扫未在 %s 内落定（已请求取消在途补扫）", timeout)
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
	return true
}

// cancelInFlightCertIssuanceRescan 取消当前在途补扫的派生 ctx（未在途时 no-op）。
func cancelInFlightCertIssuanceRescan() {
	certIssuanceRescanCancelMu.Lock()
	cancel := certIssuanceRescanCancel
	certIssuanceRescanCancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// certIssuanceRescanStep 泵节拍的补扫子步骤：调用方先派发（DispatchOnce）再调
// 本函数。「补扫不得饿死派发」由本函数立即返回承担——RunTicker 单线程，同步
// 等待会让卡住的补扫阻塞后续节拍的 DispatchOnce 最长一个超时窗；补扫在自有
// goroutine 收尾并留痕，下一拍发现单飞标记即跳过。
func certIssuanceRescanStep(ctx context.Context) {
	if certIssuanceRescanRunning.Load() {
		return // 上一轮补扫仍在途（异步收尾中）——不叠加并发补扫
	}
	if configImportHoldActive() {
		// 配置导入屏障持有：补扫不启动（导入事务期间零写入，与其它写门同口径
		// ——requeueWaitingCAJobs 的孤儿 disabled 分支等写点不得落在导入事务之后；
		// 排空窗口的在途补扫由导入 begin 的 WaitCertIssuanceRescanIdle 覆盖）。
		return
	}
	if !certIssuanceRescanDue() {
		return
	}
	certIssuanceRescanLastTick.Store(time.Now().UnixNano())
	certIssuanceRescanRequested.Store(false)
	if !certJobsActiveFn() {
		// 原 cert-waiting-ca 的零扫描门控保留：无非终态证书任务零动作；
		// 不再自停——泵常驻，门控即空闲。
		return
	}
	runCertIssuanceRescanAsync(ctx)
}

// certIssuanceRescanDue 到点判定：被唤醒 → 立即；否则距上次补扫节拍 ≥ 原间隔
// （墙钟计时，派发唤醒节拍不影响节奏）。
func certIssuanceRescanDue() bool {
	if certIssuanceRescanRequested.Load() {
		return true
	}
	last := certIssuanceRescanLastTick.Load()
	if last == 0 {
		return true
	}
	return time.Since(time.Unix(0, last)) >= certIssuanceRescanInterval
}

// runCertIssuanceRescanAsync 启动在途补扫（异步收尾——节拍立即返回）：单飞标记
// 同步置位（调用方返回后即可观测在途，导入排空经 WaitCertIssuanceRescanIdle
// 等它落定）；补扫工作体消费派生的可取消子 ctx（排空超时或本轮收尾即取消）；
// certIssuanceRescanTimeout 降级为 watchdog 留痕阈值：超过即留一行说明（补扫停摆
// 可见），但不清单飞标记——清除会让卡住的补扫与下一拍叠加并发写 cert_jobs。
func runCertIssuanceRescanAsync(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	certIssuanceRescanCancelMu.Lock()
	certIssuanceRescanCancel = cancel
	certIssuanceRescanCancelMu.Unlock()
	certIssuanceRescanRunning.Store(true)
	certIssuanceRescanRounds.Add(1)
	warned := &atomic.Bool{}
	//scope-exempt: one-shot-deadline-callback —— 补扫 watchdog 单次延迟留痕（Stop 收口，不跨调用自续）
	watchdog := time.AfterFunc(certIssuanceRescanTimeout, func() {
		if certIssuanceRescanRunning.Load() && warned.CompareAndSwap(false, true) {
			TaskLogfWarn("cert-issuance", "rescan", "CA 补扫子步骤超过 %s 未结束（在途自行收尾；单飞标记保持——清除会让卡住的补扫与下一拍叠加）", certIssuanceRescanTimeout)
		}
	})
	go func() {
		defer func() {
			watchdog.Stop()
			// 补扫子步骤 panic 必须留痕后隔离（与超时留痕同口径）：静默吞掉会让
			// 证书补扫停摆无信号；泵不倒（节拍照常派发），随后清单飞标记恢复
			// 后续补扫资格（引擎调度层拦 Run 体 panic 之外，这里是子步骤兜底）。
			if r := recover(); r != nil {
				TaskLogfWarn("cert-issuance", "rescan", "CA 补扫子步骤 panic（已隔离，泵节拍继续）: %v\n%s", r, debug.Stack())
			}
			certIssuanceRescanCancelMu.Lock()
			certIssuanceRescanCancel = nil
			certIssuanceRescanCancelMu.Unlock()
			cancel()
			certIssuanceRescanRunning.Store(false)
		}()
		rescanErr := certIssuanceRescan(runCtx)
		if rescanErr != nil && !errors.Is(rescanErr, taskengine.ErrTaskSkipped) {
			// 原独立任务的 task_runs 失败行随合并退役（约定接受）；失败可见性
			// 由两层留痕承担：工作体的失败摘要行（同一任务日志的补扫行）+ 泵日志
			// 本行——证书恢复停摆不得无信号。主动跳过（导入屏障拦截/角色切换）
			// 工作体已写「补扫中止」结论行，不重复报 WARN。
			TaskLogfWarn("cert-issuance", "rescan", "CA 补扫未完成（分项摘要见上方补扫行）: %v", rescanErr)
		}
	}()
}

// certIssuanceHeartbeat 签发泵的心跳：泵每个节拍调用，未到期立即返回；到期写一行
// ——补扫轮数取窗口计数，队列快照取当前待派发 / 执行中数量（snapshot 为 nil 时按 0）。
func certIssuanceHeartbeat(now time.Time, snapshot func() CAQueueStatusSnapshot) {
	if certIssuanceHeartbeatNextDue.Load() == 0 {
		certIssuanceHeartbeatNextDue.Store(now.Add(certIssuanceHeartbeatInterval).UnixNano())
		return
	}
	if now.UnixNano() < certIssuanceHeartbeatNextDue.Load() {
		return
	}
	certIssuanceHeartbeatNextDue.Store(now.Add(certIssuanceHeartbeatInterval).UnixNano())
	var snap CAQueueStatusSnapshot
	if snapshot != nil {
		snap = snapshot()
	}
	TaskLogf("cert-issuance", "heartbeat", "签发心跳（近 %s）：CA 补扫 %d 轮；当前待派发 %d、执行中 %d",
		heartbeatWindowText(certIssuanceHeartbeatInterval), certIssuanceRescanRounds.Swap(0), snap.Pending, snap.Running)
}
