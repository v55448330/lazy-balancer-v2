package services

import (
	"errors"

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

// license-expiry-check 刻意不在此列：它是免费的失权清理/提醒 housekeeping，
// 必须在 active→inactive 之后仍越过执行准入完成 Caddy 与商业名单收敛。
var entitlementTaskDrivers = []entitlementTaskDriver{
	{id: RulePackUpdateTaskID, features: []string{entitlement.FeatureCommercialWAF, entitlement.FeatureCommercialIP}},
	{id: RuleStatsReportTaskID, features: []string{entitlement.FeatureCommercialWAF}, auto: true},
	{id: ReleaseCheckTaskID, features: []string{entitlement.FeatureAutoUpdate}, auto: true},
}

// IsMandatorySafetyTask 报告任务是否承担不可由用户停用的安全收敛。
// 引擎正常 Stop/Shutdown 不受影响；该谓词只用于用户偏好与通用调度写入口。
func IsMandatorySafetyTask(id string) bool { return id == LicenseExpiryCheckTaskID }

// ErrTaskNotEntitled 是授权驱动任务的稳定手动准入错误。HTTP 层据 errors.Is
// 映射稳定消息键，不能依赖任务体各自返回的云端/本地错误文本。
var ErrTaskNotEntitled = errors.New("当前授权不包含该任务所需能力")

func entitlementTaskDriverEnabled(provider entitlement.Provider, driver entitlementTaskDriver) bool {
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

// CheckTaskEntitlement 对手动 Trigger/Start 与自动对账使用同一授权判据；
// 非授权驱动任务不受此门影响。
func CheckTaskEntitlement(id string) error {
	if id == RulePackUpdateTaskID && lazySoftContentFrozen() {
		return ErrLazySoftContentFrozen
	}
	if id == CloudAgentTaskID && !cloudAgentEligible() {
		return ErrTaskNotEntitled
	}
	for _, driver := range entitlementTaskDrivers {
		if driver.id == id && !entitlementTaskDriverEnabled(entitlement.Current(), driver) {
			return ErrTaskNotEntitled
		}
	}
	return nil
}

// withEntitlementTaskAdmission 是执行面纵深门：手动 admission 后失权、其他
// 代码入口直跑或自动对账尚未收敛时，仍不得触达云端；引擎会落真实 skipped 行。
func withEntitlementTaskAdmission(id string, run func(taskengine.RunContext) error) func(taskengine.RunContext) error {
	return func(rc taskengine.RunContext) error {
		if CheckTaskEntitlement(id) != nil {
			TaskLogfContext(rc.Ctx, id, "admission", "当前授权不包含该任务所需能力，本轮跳过")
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
		if !ok || meta.Kind != taskengine.KindPeriodic {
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
	if database := db.GetDB(); database != nil {
		clusterSnapshotCaches.Delete(database)
	}
	reloadRequired := observeLicenseRuntimeTransition()
	commercialIP := entitlement.FeatureEnabled(entitlement.FeatureCommercialIP)
	SyncEntitlementTaskDrivers()
	SyncBusinessTaskDrivers()
	if commercialIP {
		if err := retryLazyIPFeedResetIfPending(); err != nil {
			Logf("error", "复权前完成商业 IP 情报失权重置失败: %v", err)
		} else if err := completeLazyIPFeedEnableMigration(); err != nil {
			Logf("error", "激活后完成商业 IP 情报启用迁移标记失败: %v", err)
		}
	}
	resetSucceeded := true
	if !commercialIP {
		if err := resetLazyIPFeedAfterEntitlementLoss(); err != nil {
			resetSucceeded = false
			Logf("error", "失权后重置商业 IP 情报启用状态失败: %v", err)
		}
		if err := purgeCommercialIPFeed(); err != nil {
			// 渲染侧授权门仍保证引用按空集处理；错误显性留痕，不把清理失败吞掉。
			Logf("error", "失权后清除商业 IP 情报库失败（引用已按空集收敛）: %v", err)
		}
	}
	if reloadRequired {
		if reload := currentLazySoftReloader(); reload != nil {
			err := reload()
			recordSystemReloadAudit("license_entitlement", err)
			if err == nil && resetSucceeded {
				markLicenseRuntimeConvergenceSucceeded()
			}
		}
	}
	WakeCloudAgent()
}
