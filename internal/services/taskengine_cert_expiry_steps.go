package services

// 证书到期类子步骤：证书续期扫描与对账、手动证书到期巡检（原独立任务 expiry-check
// 的前两步）并入证书签发派发泵——用户裁定任务列表不再出现「到期检查」任务。
//
// 与 CA 等待补扫（taskengine_cert_pump.go）同一形态：
//   - 泵每个节拍调用 certExpiryStepsTick，按墙钟每小时到期一次（沿用原任务的节奏），
//     派发唤醒节拍不加速它；手动唤醒（WakeExpiryCheck，证书上传 / TLS 上传 / 规则保存 /
//     配置还原后）把下次到期拉到当前，下一拍即执行，新证书不必等到整点。
//   - 与 CA 补扫共用同一把单飞标记（certIssuanceRescanRunning）：两者都会写
//     cert_jobs，同一时刻只允许一个在途——不叠加并发写；配置导入排空
//     （WaitCertIssuanceRescanIdle）等的就是这把标记，新子步骤因此自动纳入同一道
//     导入屏障，不引入第二套排空逻辑。
//   - 配置导入屏障持有期间不启动（导入事务期间零写入）。
//   - 异步收尾 + watchdog 留痕 + panic 隔离：慢扫描不得饿死泵节拍里的派发。
//
// 结论行仍写证书域日志（expiryCheckTaskID = tasks/expiry-check.log）：证书步骤的
// 日志文件就是证书更新的留痕，几十处既有断言与「按库读日志」的口径不变。

import (
	"context"
	"errors"
	"runtime/debug"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// expiryCheckTaskID 证书到期类步骤的日志归属（tasks/expiry-check.log）。它不再是
// 任务 ID——到期检查已不作为独立任务注册，这个常量只作日志文件名。
const expiryCheckTaskID = "expiry-check"

var (
	// certExpiryStepsInterval 证书到期类步骤的节奏（原到期检查任务的周期）。
	// var 仅为同包测试可压缩；生产恒 1h。
	certExpiryStepsInterval = time.Hour
	// certExpiryStepsNextDue 下次到期 UnixNano（0=未对齐：首个节拍对齐并执行一次）。
	certExpiryStepsNextDue atomic.Int64
	// 子步骤工作体（包级函数变量，便于替换）。
	certExpiryScanStep   = runCertScanRound
	certExpiryManualStep = CertManualCheckOnce
	// certExpiryStepsClock 证书步骤的墙钟（测试缝）。
	certExpiryStepsClock = time.Now
)

// certExpiryStepsRearm 泵每轮 Run 启动时按当前墙钟对齐首次到期：启动即首轮
// （原周期任务「启动后不久跑一次」的口径——重启后不必等到下一个整点）。
func certExpiryStepsRearm(now time.Time) {
	certExpiryStepsNextDue.Store(now.UnixNano())
}

// WakeExpiryCheck 手动证书上传 / TLS 上传 / 配置还原 / 规则保存后的到期检查唤醒：
// 把证书步骤的下次到期拉到当前，泵下一拍即执行。不改写调度态——证书步骤并入泵后
// 没有独立调度可开停；泵被用户显式停止时标记留待泵下次启动消费。
func WakeExpiryCheck() {
	certExpiryStepsNextDue.Store(certExpiryStepsClock().UnixNano())
}

// CertExpiryStepsNextDueForTest 读取证书到期类步骤的「下次到期」UnixNano（跨包测试
// 探针：handlers 用它证明证书上传 / 导入 / 规则保存后的唤醒真的发生——唤醒会把
// 下次到期拉到当前，而 1h 节奏下无唤醒时该值恒不变）。
// testseam: certExpiryStepsNextDue
func CertExpiryStepsNextDueForTest() int64 { return certExpiryStepsNextDue.Load() }

// certExpiryStepsTick 泵节拍的证书到期类子步骤：未到期、导入屏障持有、或已有慢写
// 子步骤在途时立即返回；到期则启动一轮异步收尾（续期扫描与对账 → 手动巡检）。
func certExpiryStepsTick(ctx context.Context, now time.Time) {
	if now.UnixNano() < certExpiryStepsNextDue.Load() {
		return
	}
	if certIssuanceRescanRunning.Load() {
		// 上一轮慢写子步骤仍在途（异步收尾中）——不叠加并发写 cert_jobs。
		// 不推进下次到期：本轮到期留在原处，门放行后的下一拍重试。
		return
	}
	if configImportHoldActive() {
		// 配置导入屏障持有：续期扫描会写 cert_jobs，导入事务期间零写入。
		// 不推进下次到期——否则启动期（装配持有屏障）与导入窗口内到期的那一轮
		// 会被白白吞掉，下一次检查要再等一小时。
		return
	}
	// 真正启动才推进节奏（先推再执行：执行耗时不累加到节奏上）。
	certExpiryStepsNextDue.Store(now.Add(certExpiryStepsInterval).UnixNano())
	runCertExpiryStepsAsync(ctx)
}

// runCertExpiryStepsAsync 启动在途的证书到期类步骤（异步收尾——节拍立即返回）：
// 单飞标记同步置位（导入排空经 WaitCertIssuanceRescanIdle 等它落定）。
func runCertExpiryStepsAsync(ctx context.Context) {
	certIssuanceRescanRunning.Store(true)
	warned := &atomic.Bool{}
	//scope-exempt: one-shot-deadline-callback —— 证书步骤 watchdog 单次延迟留痕（Stop 收口，不跨调用自续）
	watchdog := time.AfterFunc(certIssuanceRescanTimeout, func() {
		if certIssuanceRescanRunning.Load() && warned.CompareAndSwap(false, true) {
			TaskLogfWarn("cert-issuance", "expiry", "证书到期检查子步骤超过 %s 未结束（在途自行收尾；单飞标记保持——清除会让卡住的步骤与下一拍叠加）", certIssuanceRescanTimeout)
		}
	})
	go func() {
		defer func() {
			watchdog.Stop()
			// 子步骤 panic 留痕后隔离：静默吞掉会让证书续签停摆无信号；泵不倒。
			if r := recover(); r != nil {
				TaskLogfWarn("cert-issuance", "expiry", "证书到期检查子步骤 panic（已隔离，泵节拍继续）: %v\n%s", r, debug.Stack())
			}
			certIssuanceRescanRunning.Store(false)
		}()
		// 跳过（从节点角色门 / 证书服务未运行 / 库未就绪）是正常稳态——工作体已各写
		// 结论行，这里不再留痕；真失败才写 WARN（证书续签停摆不得无信号）。
		if err := certExpiryScanStep(ctx); err != nil && !errors.Is(err, taskengine.ErrTaskSkipped) {
			TaskLogfWarn("cert-issuance", "expiry", "证书续期扫描未完成（分项摘要见证书日志）: %v", err)
		}
		if err := certExpiryManualStep(ctx); err != nil && !errors.Is(err, taskengine.ErrTaskSkipped) {
			TaskLogfWarn("cert-issuance", "expiry", "手动证书到期巡检未完成: %v", err)
		}
	}()
}
