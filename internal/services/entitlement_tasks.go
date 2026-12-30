package services

import (
	"errors"
	"slices"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// entitlementTaskDriver 只描述「授权即调度」的 Pro 周期任务。业务驱动的
// 云备份与众包仍在 businessTaskDrivers，不会因这里获权而隐式开启。
type entitlementTaskDriver struct {
	id       string
	features []string // 空=有效 Pro；多项=任一能力即可准入
	auto     bool     // 是否允许授权对账自动开启；false 只开放手动准入与失权收敛
}

// expiry-check（原 license-expiry-check 的授权子步骤）刻意不在此列：它是免费的
// 失权清理/提醒 housekeeping，必须在 active→inactive 之后仍越过执行准入完成
// Caddy 与商业名单收敛——合并任务整体不进授权驱动与云依赖清单（社区节点照常
// 跑证书与 API 密钥子步骤）。
// rule-stats-report 已并入 cloud-agent 子步骤（2026-12-23 约定任务聚合）：
// 其授权门（commercial_waf）由子步骤自身承担，不再有独立的授权驱动调度面。
var entitlementTaskDrivers = []entitlementTaskDriver{
	{id: RulePackUpdateTaskID, features: []string{entitlement.FeatureCommercialWAF, entitlement.FeatureCommercialIP}},
}

// IsMandatorySafetyTask 报告任务是否承担不可由用户停用的安全收敛。
// 引擎正常 Stop/Shutdown 不受影响；该谓词只用于用户偏好与通用调度写入口。
// 授权到期检查归位为运行态巡检的小时级子步骤后，宿主任务继承强制安全属性
// （失权收敛不可由用户停用；巡检本身关掉还会停掉 Caddy 重启自愈与配置漂移检查）。
// 界面不新增状态词：调度列渲染禁用的开关，不出现「必须运行」之类标签。
func IsMandatorySafetyTask(id string) bool { return id == RuntimeConfigRefreshTaskID }

// ErrTaskNotEntitled 是授权驱动任务的稳定手动准入错误。HTTP 层据 errors.Is
// 映射稳定消息键，不能依赖任务体各自返回的云端/本地错误文本。
var ErrTaskNotEntitled = errors.New("当前授权不包含该任务所需能力")

// cloudDependentTaskIDs 依赖本节点云服务的任务。云服务是它们共同的前置条件：关闭后
// 一律不得执行、不得手动拉起，调度由对账收起（不写用户偏好）。
var cloudDependentTaskIDs = []string{
	CloudAgentTaskID, RulePackUpdateTaskID, CloudBackupTaskID,
}

func cloudDependentTask(id string) bool { return slices.Contains(cloudDependentTaskIDs, id) }

// cloudTasksScheduleOn 此刻调度开着的云任务：关闭云服务时只有它们需要在任务日志里留痕。
func cloudTasksScheduleOn() []string {
	te := TaskEngine()
	if te == nil {
		return nil
	}
	var ids []string
	for _, id := range cloudDependentTaskIDs {
		if meta, ok := te.Lookup(id); ok && meta.LoopOn {
			ids = append(ids, id)
		}
	}
	return ids
}

// licenseCoversDriver 授权本身是否覆盖该驱动任务（不看云服务开关）：准入错误的原因
// 要分清「授权不含该能力」与「云服务已关闭」。
func licenseCoversDriver(provider entitlement.Provider, driver entitlementTaskDriver) bool {
	if !provider.Status().Active {
		return false
	}
	if len(driver.features) == 0 {
		return true
	}
	for _, feature := range driver.features {
		if provider.FeatureEnabled(feature) {
			return true
		}
	}
	return false
}

// entitlementTaskDriverEnabled 驱动任务可调度的条件：授权覆盖，且云服务没有被开关关住。
// 调度资格只由授权表达——能不能真的连上云端是执行面的事（CheckTaskEntitlement 与任务体
// 的出站门），不在这里改写调度态：否则离线授权节点上这些任务是「关着的」，联网或复权后
// 无法按用户偏好恢复。离线授权节点没有云服务开关，这里恒为「未被关住」。
func entitlementTaskDriverEnabled(provider entitlement.Provider, driver entitlementTaskDriver) bool {
	if driver.id == RulePackUpdateTaskID {
		// 专业版内容更新调度只由授权表达，不受云服务开关与连接性影响（2026-12-31 裁定）；
		// 离线无凭据节点由执行面准入拒绝出站。
		return licenseCoversDriver(provider, driver)
	}
	return cloudServicesUsable() && licenseCoversDriver(provider, driver)
}

// CheckTaskAdmissionForScheduleToggle 用户显式开启调度时的准入：云代理是例外——它的
// 调度开关就是「连云端」这件事本身，用完整准入（授权 + 凭据 + 云服务开关），用户在并发
// 窗口里关闭云服务时不得把它重新拉起。其余任务走 CheckTaskScheduleEntitlement。
func CheckTaskAdmissionForScheduleToggle(id string) error {
	if id == CloudAgentTaskID {
		return CheckTaskEntitlement(id)
	}
	return CheckTaskScheduleEntitlement(id)
}

// CheckTaskScheduleEntitlement 调度能否开启：只看授权（与内容冻结），不看本节点此刻
// 能否连上云端。调度态由授权表达——离线授权节点或未开云服务的在线节点，用户仍可把
// 调度打开；任务真的不与云端通信，是执行面的出站门在拦。否则联网、复权或开启云服务
// 之后，调度无法按用户偏好恢复。
func CheckTaskScheduleEntitlement(id string) error {
	if id == RulePackUpdateTaskID && lazySoftContentFrozen() {
		return ErrLazySoftContentFrozen
	}
	// 授权到期后云服务任务的调度不得开启：调度态由授权表达，到期的授权没有可恢复的
	// 专业版状态（与上面「离线/未连接仍可开调度」不冲突——那是连接性，这是授权本身）。
	// 只看 Status().Active，不依赖特性开关是否已收敛。
	if cloudDependentTask(id) && !entitlement.Current().Status().Active {
		return ErrTaskNotEntitled
	}
	for _, driver := range entitlementTaskDrivers {
		if driver.id == id && !licenseCoversDriver(entitlement.Current(), driver) {
			return ErrTaskNotEntitled
		}
	}
	return nil
}

// CheckTaskEntitlement 手动触发与执行前的准入：授权判据之上，依赖云服务的任务还要求
// 本节点此刻可以向云端出站；非授权驱动任务不受此门影响。
func CheckTaskEntitlement(id string) error {
	if err := CheckTaskScheduleEntitlement(id); err != nil {
		return err
	}
	// 授权到期压倒一切：专业版授权（不论更新服务是否到期）到期后，云服务等专业版
	// 服务一律不可用。这道门只看 Status().Active，不依赖特性开关是否已经收敛——
	// 到期检查任务 24 小时一轮，收敛窗口里 FeatureEnabled 可能仍回答 true。
	// 云服务任务全部是专业版能力，没有「到期仍可用」的例外。
	if cloudDependentTask(id) && !entitlement.Current().Status().Active {
		return ErrTaskNotEntitled
	}
	// 未获授权的原因优先（社区版节点说「授权不含该能力」比「云服务已关闭」准确）。
	if id == CloudAgentTaskID && !cloudAgentCredentialsReady() {
		return ErrTaskNotEntitled
	}
	// 有授权但本节点没有可用的云端通道时（在线节点未开云服务，或离线授权节点），
	// 统一以稳定错误说明原因。离线授权节点没有云端凭据，同样不得出站。
	if id == RulePackUpdateTaskID {
		// 专业版规则库/地址库更新只要求持有云端凭据（在线专业版节点即使关闭云服务开关也可拉取）；
		// 离线授权无凭据节点仍零出站拒绝。
		if !cloudCredentialsPresent() {
			return ErrCloudServicesDisabled
		}
	} else if cloudDependentTask(id) && !cloudOutboundAllowed() {
		return ErrCloudServicesDisabled
	}
	return nil
}

// withEntitlementTaskAdmission 是执行面纵深门：手动 admission 后失权、其他
// 代码入口直跑或自动对账尚未收敛时，仍不得触达云端；引擎会落真实 skipped 行。
func withEntitlementTaskAdmission(id string, run func(taskengine.RunContext) error) func(taskengine.RunContext) error {
	return func(rc taskengine.RunContext) error {
		err := CheckTaskEntitlement(id)
		if err != nil {
			switch {
			case errors.Is(err, ErrCloudServicesDisabled) && !cloudCredentialsPresent():
				// 离线授权节点没有云服务开关：如实说明是「没有云端通道」，不说「已关闭」。
				TaskLogfContext(rc.Ctx, id, "admission", "离线授权节点不与云端通信，本轮跳过")
			case errors.Is(err, ErrCloudServicesDisabled):
				TaskLogfContext(rc.Ctx, id, "admission", "云服务已关闭，任务已停止")
			case errors.Is(err, ErrLazySoftContentFrozen):
				// 内容冻结（永久授权的更新服务已到期）不是「能力未获授权」：与
				// 手动触发/toggle 的 license.contentUpdateExpired 同一事实口径，
				// 跳过原因必须指向更新服务期而非授权能力。
				TaskLogfContext(rc.Ctx, id, "admission", "内容更新服务已到期，本轮跳过")
			default:
				TaskLogfContext(rc.Ctx, id, "admission", "当前授权不包含该任务所需能力，本轮跳过")
			}
			return taskengine.ErrTaskSkipped
		}
		return run(rc)
	}
}

// SyncCloudAgentTaskDriver 把「有效授权 + 本节点选择 + 可用凭据 + 已装配 agent」
// 映射到常驻任务的可见调度态。显式停止优先；自动对账不写用户偏好。
func SyncCloudAgentTaskDriver() {
	te := TaskEngine()
	if te == nil {
		return
	}
	meta, ok := te.Lookup(CloudAgentTaskID)
	if !ok || meta.Kind != taskengine.KindDaemon {
		return
	}
	// 异常重拉预算用尽必须等用户显式重启，自动对账不得清除终态或开启新预算。
	if meta.RestartExhausted {
		return
	}
	enabled := cloudAgentEligible()
	prefs := loadTaskLoopPrefs()
	if explicitlyStopped, found := prefs[CloudAgentTaskID]; found && !explicitlyStopped {
		enabled = false
	}
	if meta.LoopOn == enabled {
		return
	}
	if !enabled {
		if meta.LoopOn {
			// 停止必须留下原因：只有一对 [start]/[done] 启停行，用户看不出是未授权、
			// 未开启云服务还是缺凭据。
			TaskLogf(CloudAgentTaskID, "eligibility", "不满足连接条件，调度已停止：%s", cloudAgentIneligibleReason())
		}
		te.StopLoop(CloudAgentTaskID)
		return
	}
	te.StartLoopIf(CloudAgentTaskID, func() bool {
		currentPrefs := loadTaskLoopPrefs()
		if explicitlyStopped, found := currentPrefs[CloudAgentTaskID]; found && !explicitlyStopped {
			return false
		}
		return cloudAgentEligible()
	})
}

// SyncEntitlementTaskDrivers 把授权态映射到可见的 loop_on。自动 StopLoop/StartLoop
// 不写 task_loop_prefs；显式 enabled=0 在失权、复权、重启中始终优先。
func SyncEntitlementTaskDrivers() {
	te := TaskEngine()
	if te == nil {
		return
	}
	prefs := loadTaskLoopPrefs()
	provider := entitlement.Current()
	active := provider.Status().Active
	for _, driver := range entitlementTaskDrivers {
		meta, ok := te.Lookup(driver.id)
		// 资格由可见调度态表达的任务形态有两种：循环（Periodic）与定时
		// （Scheduled，星期 + 时间排程）。托管防护更新是定时任务——失权必须
		// 同样停掉它，否则授权失效后仍按排程继续更新受保护内容。
		if !ok || (meta.Kind != taskengine.KindPeriodic && meta.Kind != taskengine.KindScheduled) {
			continue
		}
		enabled := active && entitlementTaskDriverEnabled(provider, driver)
		if explicitlyStopped, found := prefs[driver.id]; found && !explicitlyStopped {
			enabled = false
		}
		if meta.LoopOn == enabled {
			continue
		}
		if !enabled {
			te.StopLoop(driver.id)
			continue
		}
		if !driver.auto {
			// 托管防护更新只开放手动准入；已安装/已激活本身不开启调度，
			// 但用户曾经显式 enabled=1 时，失权后的复权必须恢复该选择。
			if explicitlyEnabled, found := prefs[driver.id]; !found || !explicitlyEnabled {
				continue
			}
		}
		// StartLoopIf 与 StopLoop 共用任务锁；回调必须读取当前偏好与授权，
		// 不能复用函数开头的快照，否则快照后的用户停止会被本轮对账复活。
		te.StartLoopIf(driver.id, func() bool {
			currentPrefs := loadTaskLoopPrefs()
			if explicitlyStopped, found := currentPrefs[driver.id]; found && !explicitlyStopped {
				return false
			}
			return entitlementTaskDriverEnabled(entitlement.Current(), driver)
		})
	}
	SyncCloudAgentTaskDriver()
}

// EntitlementChanged 是授权激活、刷新、清除与集群授权应用的统一后处理：
// 让已有引擎立即收敛，并使包含签名授权的新快照绕过旧缓存。不开新调度器。
func EntitlementChanged() {
	// 被动失权（从节点同步空授权、云端吊销收回）与面板主动清除授权同口径：
	// 回到社区版时级联关闭本机云服务开关、云备份与自动更新依赖并停云任务。
	if !entitlement.Current().Status().Active {
		requestUnlicensedCloudCascade()
	}
	if database := db.GetDB(); database != nil {
		clusterSnapshotCaches.Delete(database)
	}
	// 云服务开关改变了受保护内容的渲染面而重下发未成功时，同样借这次对齐补发。
	reloadRequired := observeLicenseRuntimeTransition() || takeCloudRenderReloadPending()
	commercialIP := entitlement.FeatureEnabled(entitlement.FeatureCommercialIP)
	SyncEntitlementTaskDrivers()
	SyncBusinessTaskDrivers()
	if !commercialIP {
		if err := purgeCommercialIPFeed(); err != nil {
			// 渲染侧授权门仍保证引用按空集处理；错误显性留痕，不把清理失败吞掉。
			Logf("error", "失权后清除商业 IP 情报库失败（引用已按空集收敛）: %v", err)
		}
	}
	if reloadRequired {
		if reload := currentLazySoftReloader(); reload != nil {
			err := reload()
			if err == nil {
				markLicenseRuntimeConvergenceSucceeded()
			}
		}
	}
	WakeCloudAgent()
}
