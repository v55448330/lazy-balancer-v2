package handlers

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/testsupport"
)

// 包级全局态泄漏守卫：suite 结束后，下列已登记 seam/采样缓存若未回到
// suite 入口快照，就说明某用例的写侧缺少清理（t.Cleanup 已全部执行）。
// 这不再只覆盖导入窗口，也覆盖系统指标与面板抓取的跨用例污染源。
//
// **本守卫的能力边界（必须知道）**：它只比较 suite **终态**。「某用例泄漏 →
// 后续用例顺手把它改回快照值」在固定声明序下判绿（实测：泄漏用例 + 修复用例在默认顺序下 EXIT=0，`-shuffle=2` 才红）。补偿
// 手段两层：
//  1. 写侧隔离：修改已登记 seam 的用例必须调用 withIsolatedGlobal(t)——它在
//     **本用例** cleanup 里立即断言，泄漏当场归因，不依赖后续用例是否修回；
//     「测试函数赋值已登记 seam 却不调用」由 TestHandlerGlobalSeamWritersUse-
//     IsolatedGlobal 静态门拦下（结构性，不靠记忆）。
//  2. 排列面：随机 seed 轮（scripts/test-shuffle.sh，FULL=1 / SHUFFLE_GATE_SEEDS）
//     能暴露该组合；固定 seed 下声明序任意但恒定，「泄漏→修复」永不暴露。
//     默认门禁暂不加随机轮——实测该包存在与本守卫无关的顺序依赖用例，需先单独
//     收敛（见 test-all.sh 同名注释），故当前唯一常开补偿是 1)。
func TestMain(m *testing.M) {
	// 环境护栏：TMPDIR 被沙箱回收时 t.TempDir() 会级联假红（见
	// internal/testsupport.EnsureUsableTempDir 的说明），先收敛成一条显式失败。
	if err := testsupport.EnsureUsableTempDir(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// 处理器包测试默认在专业版权限下运行（说明见 entitledEntitlementForTests）；
	// 门控用例经 useCommunityEntitlement 显式切回社区版。
	entitlement.SetProvider(entitledEntitlementForTests{})
	baseline := captureHandlerGlobalState()
	code := m.Run()

	if code == 0 {
		leaks := handlerSuiteGlobalLeaks(baseline)
		if len(leaks) > 0 {
			fmt.Fprintln(os.Stderr, "全局态泄漏（用例写侧缺少清理）:")
			for _, leak := range leaks {
				fmt.Fprintln(os.Stderr, "  -", leak)
			}
			code = 1
		}
	}

	os.Exit(code)
}

// handlerSuiteGlobalLeaks 汇总「suite 终态 vs 入口快照」的全部泄漏面：
// 导入窗口计数、测试缝钩子与已登记全局态的差异。withIsolatedGlobal 复用同一
// 实现，保证单用例断言与 suite 断言口径一致（两套判据必然漂移）。
func handlerSuiteGlobalLeaks(baseline map[string]any) []string {
	leaks := make([]string, 0, 16)
	if v := importWindowActive.Load(); v != 0 {
		leaks = append(leaks, fmt.Sprintf("importWindowActive=%d（导入窗口未关闭）", v))
	}
	if configImportBeginAttemptHook != nil {
		leaks = append(leaks, "configImportBeginAttemptHook 未复位")
	}
	if configImportBeforePrelockHook != nil {
		leaks = append(leaks, "configImportBeforePrelockHook 未复位")
	}
	if importPostCommitCleanupHook != nil {
		leaks = append(leaks, "importPostCommitCleanupHook 未复位")
	}
	if txCommitForTest != nil {
		leaks = append(leaks, "txCommitForTest 未复位")
	}
	if txRollbackForTest != nil {
		leaks = append(leaks, "txRollbackForTest 未复位")
	}
	return append(leaks, handlerGlobalStateLeaks(baseline)...)
}

// withIsolatedGlobal 把全局态泄漏的判定边界从 suite 末尾收窄到**本用例**：
// 入口 seam 快照 → 用例体（含其自身的 t.Cleanup 复位）→ 本用例 cleanup 断言。
//
// 为什么必须在用例入口调用：cleanup 按注册逆序执行，先注册的断言后跑——因此
// 用例后续注册的复位钩子先于本断言执行，断言看到的是「复位之后」的状态。
//
// 为什么只比 seam：TTL 采样缓存在用例结束时仍热是合法形态（带窗口自愈，终态
// 一致性由 suite 级全量快照负责）；seam 未复位则必然是写侧漏了清理。
//
// 必须与 suite 终态守卫分开的理由：终态比较会被「后续用例把值改回快照」掩盖
// （声明序「泄漏→修复」判绿），而这里泄漏当场归因到真正写它的用例。
func withIsolatedGlobal(t *testing.T) {
	t.Helper()
	baseline := captureHandlerGlobalSeams()
	t.Cleanup(func() {
		if leaks := handlerSuiteGlobalLeaks(baseline); len(leaks) > 0 {
			t.Errorf("全局态泄漏（本用例写侧缺少清理）: %v", leaks)
		}
	})
}

func handlerGlobalPointer(value any) uintptr {
	if value == nil {
		return 0
	}
	reflected := reflect.ValueOf(value)
	if (reflected.Kind() == reflect.Func || reflected.Kind() == reflect.Pointer) && reflected.IsNil() {
		return 0
	}
	return reflected.Pointer()
}

// captureHandlerGlobalState 只保存可比较的快照值，不持有锁或可变 map 别名。
// 函数 seam 以代码指针对账；生产默认函数与测试替身的函数体不同，替换后
// 未恢复会确定性命中。
func captureHandlerGlobalState() map[string]any {
	state := captureHandlerGlobalSeams()

	diskUsageCache.Lock()
	state["diskUsageCache"] = []any{diskUsageCache.total, diskUsageCache.used, diskUsageCache.expiresAt, diskUsageCache.negativeUntil, diskUsageCache.negativeErr}
	diskUsageCache.Unlock()
	connectionStatsCache.Lock()
	state["connectionStatsCache"] = []any{connectionStatsCache.stats, connectionStatsCache.expiresAt, connectionStatsCache.negativeUntil, connectionStatsCache.negativeErr}
	connectionStatsCache.Unlock()
	lastCPUStats.mu.Lock()
	state["lastCPUStats"] = []any{lastCPUStats.snapshot, lastCPUStats.percent, lastCPUStats.sampledAt, lastCPUStats.hasValue}
	lastCPUStats.mu.Unlock()
	// lastNetStats 是带 1s 采样窗口的运行时缓存（非测试缝）：任何调用
	// getRealtimeTraffic 的用例都会留下基线，且下一次调用按窗口自愈。
	// 它不构成跨用例语义污染（与 diskUsageCache 同类缓存，后者由专门
	// reset helper 在断言速率的用例内复位），故不纳入泄漏断言。
	metricsDashboardState.Lock()
	state["metricsDashboardState"] = []any{metricsDashboardState.url, metricsDashboardState.outcome, metricsDashboardState.expiresAt, metricsDashboardState.valid}
	metricsDashboardState.Unlock()
	caddyMetricsSnapshots.Lock()
	entries := make(map[string]caddyMetricsSnapshot, len(caddyMetricsSnapshots.entries))
	for key, entry := range caddyMetricsSnapshots.entries {
		entries[key] = entry
	}
	state["caddyMetricsSnapshots"] = entries
	caddyMetricsSnapshots.Unlock()
	return state
}

// captureHandlerGlobalSeams 只取「测试可直接赋值」的 seam（函数指针 + 数值
// 旋钮），不含 TTL 采样缓存。用例级隔离（withIsolatedGlobal）用它作基线：
// 缓存的「用例结束时仍热」是合法形态（带窗口自愈，suite 级全量快照负责终态
// 一致性），而 seam 未复位必然是写侧漏了清理。
func captureHandlerGlobalSeams() map[string]any {
	return map[string]any{
		"cloudBackupLastResetKey":         cloudBackupLastResetKey,
		"cloudBackupLastResetPub":         cloudBackupLastResetPub,
		"systemMetricsReadFile":           handlerGlobalPointer(systemMetricsReadFile),
		"systemMetricsDFCommand":          handlerGlobalPointer(systemMetricsDFCommand),
		"netstatCommand":                  handlerGlobalPointer(netstatCommand),
		"metricsDashboardFetch":           handlerGlobalPointer(metricsDashboardFetch),
		"caddyMetricsHTTPClient":          handlerGlobalPointer(caddyMetricsHTTPClient),
		"systemMetricsCommandTimeout":     systemMetricsCommandTimeout,
		"systemSampleNegativeTTL":         systemSampleNegativeTTL,
		"cpuSampleWindow":                 cpuSampleWindow,
		"netSampleWindow":                 netSampleWindow,
		"metricsDashboardTTL":             metricsDashboardTTL,
		"metricsDashboardNegativeTTL":     metricsDashboardNegativeTTL,
		"caddyMetricsSnapshotTTL":         caddyMetricsSnapshotTTL,
		"caddyMetricsSnapshotNegativeTTL": caddyMetricsSnapshotNegativeTTL,
		"caddyMetricsFetchTimeout":        caddyMetricsFetchTimeout,
		// 提交后清理的预算检查缝：漏复位会让后续用例的产物清理在循环前即
		// 被当作「预算耗尽」跳过（文件/指标留残），故按 seam 指针判定泄漏。
		// 集群事件上报的入总线缝：用例替换后漏复位会让后续事件断言静默失效。
		"clusterEventPublish":               handlerGlobalPointer(clusterEventPublish),
		"importCleanupShouldStop":           handlerGlobalPointer(importCleanupShouldStop),
		"importIP2RegionStale":              handlerGlobalPointer(importIP2RegionStale),
		"importIP2RegionV6Enabled":          handlerGlobalPointer(importIP2RegionV6Enabled),
		"importIP2RegionConverge":           handlerGlobalPointer(importIP2RegionConverge),
		"configImportBeforeLock":            handlerGlobalPointer(configImportBeforeLock),
		"configBackupExportAfterDBSnapshot": handlerGlobalPointer(configBackupExportAfterDBSnapshot),
		"maxLbbakTotalBytes":                maxLbbakTotalBytes,
		"newLbbakWafFileSnapshotDir":        handlerGlobalPointer(newLbbakWafFileSnapshotDir),
		// 大屏流量缓存的 TTL 旋钮：漏复位后后续用例按 50ms 过期跑（缓存命中
		// 断言随机失效），失败用例看起来与被测逻辑无关。
		"threatTrafficCacheTTL": threatTrafficCacheTTL,
		// 可赋值 seam 完备登记（同族收敛）：凡测试可直接赋值的函数缝/客户端
		// 缝均入册，漏登一个即对写侧隔离静态门不可见。按域分组。
		// 连接明细上游解析缝。
		"upstreamResolveLookup": handlerGlobalPointer(upstreamResolveLookup),
		// Caddy 进程/监督器控制缝。
		"caddyRunCommand":      handlerGlobalPointer(caddyRunCommand),
		"caddyStopCommand":     handlerGlobalPointer(caddyStopCommand),
		"caddyAdminHTTPClient": handlerGlobalPointer(caddyAdminHTTPClient),
		// 集群服务控制缝。
		"clusterServiceExit":                 handlerGlobalPointer(clusterServiceExit),
		"clusterServiceControlClientFactory": handlerGlobalPointer(clusterServiceControlClientFactory),
		// 证书任务缝。
		"cancelCertJob":              handlerGlobalPointer(cancelCertJob),
		"deleteCertJobPreLockHook":   handlerGlobalPointer(deleteCertJobPreLockHook),
		"certJobLogPathForRule":      handlerGlobalPointer(certJobLogPathForRule),
		"createOrRequeueCertJob":     handlerGlobalPointer(createOrRequeueCertJob),
		"requeueNonTerminalCertJobs": handlerGlobalPointer(requeueNonTerminalCertJobs),
		// 安全事件 IPC 拦截聚合记录缝。
		"ipcRecordBlockedEvent": handlerGlobalPointer(ipcRecordBlockedEvent),
		// 威胁大屏时钟/查询缝。
		"threatScreenNow":          handlerGlobalPointer(threatScreenNow),
		"queryThreatRecentBlocked": handlerGlobalPointer(queryThreatRecentBlocked),
		// 安全总览改判重建并发窗口注入缝。
		"securityOverviewMutatedRebuildHookForTest": handlerGlobalPointer(securityOverviewMutatedRebuildHookForTest),
		// 安全总览全量重建的读快照缝（水位元数据读取之后、聚合之前注入）。
		"securityOverviewSnapshotSeamForTest": handlerGlobalPointer(securityOverviewSnapshotSeamForTest),
		// 事务补发缝。
		"rollbackLeakedTx": handlerGlobalPointer(rollbackLeakedTx),
		// 安全写收尾事件发布缝（热路径/默认策略批量 apply 的事件发布入口）。
		"notifyPublish": handlerGlobalPointer(notifyPublish),
		// 自动封禁「安全库就绪」探测缝（ban_effective 与渲染面同源；缺库=不生效）。
		"autobanSecurityLibsReady": handlerGlobalPointer(autobanSecurityLibsReady),
		// 归属地富化查询缝。
		"enrichIPLocationLookup": handlerGlobalPointer(enrichIPLocationLookup),
		// 认证缝。
		"loginDummyCompare": handlerGlobalPointer(loginDummyCompare),
		"jwtJTIReader":      handlerGlobalPointer(jwtJTIReader),
		// 审计下拉聚合缝。
		"auditOptionsFetch": handlerGlobalPointer(auditOptionsFetch),
		// 自助改密乐观守卫竞态注入缝。
		"updateUserPasswordRaceHook": handlerGlobalPointer(updateUserPasswordRaceHook),
		// OIDC JIT 开户唯一冲突重试注入缝。
		"oidcJITInsertAttemptHook": handlerGlobalPointer(oidcJITInsertAttemptHook),
		// 自动备份「读取备份范围」窗口取消注入缝。
		"autoBackupBeforeSectionsReadHook": handlerGlobalPointer(autoBackupBeforeSectionsReadHook),
		// 自动备份「目录创建」窗口取消注入缝。
		"autoBackupBeforeDirCreateHook": handlerGlobalPointer(autoBackupBeforeDirCreateHook),
		// 品牌热重载留痕锁序观测缝。
		"brandingReloadAuditHook": handlerGlobalPointer(brandingReloadAuditHook),
		// 尾窗尺寸快照/Read 增长窗口观测缝（单源 readLogTailWindow 共用）。
		"logTailWindowStatHook": handlerGlobalPointer(logTailWindowStatHook),
		// AST 派生完备门（TestHandlerGlobalSeamRegistryCoversAllAssignableVars）
		// 捕获的漏登 seam 批量补全——写侧隔离静态门此前对其全盲。
		"apiKeyWhitelistCachePurge":                 handlerGlobalPointer(apiKeyWhitelistCachePurge),
		"apiKeyWhitelistCachePurgeAll":              handlerGlobalPointer(apiKeyWhitelistCachePurgeAll),
		"deleteCertificateConfigPreDeleteHook":      handlerGlobalPointer(deleteCertificateConfigPreDeleteHook),
		"issueCertificateBatchSnapshotHook":         handlerGlobalPointer(issueCertificateBatchSnapshotHook),
		"deleteCertJobPreDisableHook":               handlerGlobalPointer(deleteCertJobPreDisableHook),
		"deleteCertJobPreRestoreHook":               handlerGlobalPointer(deleteCertJobPreRestoreHook),
		"retryCertJobPreEnqueueHook":                handlerGlobalPointer(retryCertJobPreEnqueueHook),
		"registrationStatusRejectionRecorder":       handlerGlobalPointer(registrationStatusRejectionRecorder),
		"configImportAfterSessionHook":              handlerGlobalPointer(configImportAfterSessionHook),
		"cancelImportInFlightRuns":                  handlerGlobalPointer(cancelImportInFlightRuns),
		"configImportBeforePrelockHook":             handlerGlobalPointer(configImportBeforePrelockHook),
		"configImportBeginAttemptHook":              handlerGlobalPointer(configImportBeginAttemptHook),
		"importBeginTx":                             handlerGlobalPointer(importBeginTx),
		"importPostCommitCleanupHook":               handlerGlobalPointer(importPostCommitCleanupHook),
		"txCommitForTest":                           handlerGlobalPointer(txCommitForTest),
		"txRollbackForTest":                         handlerGlobalPointer(txRollbackForTest),
		"caddyMetricsSnapshotDoBeforeForTest":       handlerGlobalPointer(caddyMetricsSnapshotDoBeforeForTest),
		"mfaGenerateSecretForTest":                  handlerGlobalPointer(mfaGenerateSecretForTest),
		"cancelRuleJobs":                            handlerGlobalPointer(cancelRuleJobs),
		"disableRuleLockWindowHook":                 handlerGlobalPointer(disableRuleLockWindowHook),
		"enableCertJobResumePreUpdateHook":          handlerGlobalPointer(enableCertJobResumePreUpdateHook),
		"pinLastGoodForTest":                        handlerGlobalPointer(pinLastGoodForTest),
		"updateRuleLockWindowHook":                  handlerGlobalPointer(updateRuleLockWindowHook),
		"createSecurityCustomRulePreLockHook":       handlerGlobalPointer(createSecurityCustomRulePreLockHook),
		"querySecurityPolicy24hCounts":              handlerGlobalPointer(querySecurityPolicy24hCounts),
		"toastSummaryBetweenMaxAndAggregateForTest": handlerGlobalPointer(toastSummaryBetweenMaxAndAggregateForTest),
		"securityTestPolicyGapForTest":              handlerGlobalPointer(securityTestPolicyGapForTest),
		"ipListCommitTxForTest":                     handlerGlobalPointer(ipListCommitTxForTest),
		"beforeSystemTaskLogDBQuery":                handlerGlobalPointer(beforeSystemTaskLogDBQuery),
		"beforeSystemTaskStart":                     handlerGlobalPointer(beforeSystemTaskStart),
		"exitProcess":                               handlerGlobalPointer(exitProcess),
		// 类型派生完备门捕获的函数引用初始化缝（var x = pkg.Func /
		// var x = localFunc）与可替换客户端缝——AST 形态判据曾整体漏检。
		"openAPIYAMLOnce":                 handlerGlobalPointer(openAPIYAMLOnce),
		"oidcProbeClient":                 handlerGlobalPointer(oidcProbeClient),
		"oidcOutboundClient":              handlerGlobalPointer(oidcOutboundClient),
		"autoBackupWriteFile":             handlerGlobalPointer(autoBackupWriteFile),
		"caddyAdminTransport":             handlerGlobalPointer(caddyAdminTransport),
		"certJobDeploymentRetryRegistrar": handlerGlobalPointer(certJobDeploymentRetryRegistrar),
		"invalidateImportTaskLogCache":    handlerGlobalPointer(invalidateImportTaskLogCache),
		"removeImportRuleLogFiles":        handlerGlobalPointer(removeImportRuleLogFiles),
		"removeImportCertJobLogFiles":     handlerGlobalPointer(removeImportCertJobLogFiles),
		"importRuleIDsForBegin":           handlerGlobalPointer(importRuleIDsForBegin),
		"reqMonClient":                    handlerGlobalPointer(reqMonClient),
		"caddyRestartStat":                handlerGlobalPointer(caddyRestartStat),
		"tlsCertSystemRoots":              handlerGlobalPointer(tlsCertSystemRoots),
		"dialOutboundIPFn":                handlerGlobalPointer(dialOutboundIPFn),
		"humanAdminClient":                handlerGlobalPointer(humanAdminClient),
		"logStatsReadDir":                 handlerGlobalPointer(logStatsReadDir),
		"createOrRequeueCertJobVerified":  handlerGlobalPointer(createOrRequeueCertJobVerified),
		"threatAdminClient":               handlerGlobalPointer(threatAdminClient),
		"threatRollupRewindApplyInLock":   handlerGlobalPointer(threatRollupRewindApplyInLock),
		"deltaUint64":                     handlerGlobalPointer(deltaUint64),
		"importCleanupBudget":             importCleanupBudget,
		// 标量旋钮缝（类型派生完备门扩 string/bool/数值后捕获的漏登旋钮，
		// 判据=有测试写点；漏复位会让后续用例按注入值跑——路径/超时/ TTL
		// 漂移，失败用例看起来与被测逻辑无关）。按域分组。
		// 审计/日志路径与 TTL 旋钮。
		"auditLogCountCacheTTL": auditLogCountCacheTTL,
		"defaultRuntimeLogPath": defaultRuntimeLogPath,
		"wafAuditLogFile":       wafAuditLogFile,
		// OIDC 会话/状态旋钮。
		"oidcStateBindingEnabled": oidcStateBindingEnabled,
		"oidcStateMaxEntries":     oidcStateMaxEntries,
		// 品牌镜像同步观测旋钮。
		"brandingSyncDataDir":     brandingSyncDataDir,
		"brandingSyncFingerprint": brandingSyncFingerprint,
		// Caddy 进程/监督器路径与超时旋钮。
		"caddyPauseFile":               caddyPauseFile,
		"caddyProcRoot":                caddyProcRoot,
		"caddyStartupReplayMarkerFile": caddyStartupReplayMarkerFile,
		"caddySupervisorPidFile":       caddySupervisorPidFile,
		"caddySupervisorWaitTimeout":   caddySupervisorWaitTimeout,
		"startupReplayWaitTimeout":     startupReplayWaitTimeout,
		// 集群/导入/规则窗口旋钮。
		"clusterServiceExitDelay":    clusterServiceExitDelay,
		"importInFlightDrainTimeout": importInFlightDrainTimeout,
		"maxConfigImportBytes":       maxConfigImportBytes,
		"cancelRuleJobsTimeout":      cancelRuleJobsTimeout,
		// CRS 路径旋钮。
		"crsRulesDir":  crsRulesDir,
		"crsSetupConf": crsSetupConf,
		// 安全缓存/回退重试旋钮。
		"securityPolicy24hCountsCacheTTL": securityPolicy24hCountsCacheTTL,
		"threatRollupRewindApplyAttempts": threatRollupRewindApplyAttempts,
		"threatRollupRewindApplyBackoff":  threatRollupRewindApplyBackoff,
		"threatActiveSourcesCacheTTL":     threatActiveSourcesCacheTTL,
	}
}

func handlerGlobalStateLeaks(baseline map[string]any) []string {
	current := captureHandlerGlobalState()
	leaks := make([]string, 0)
	for name, before := range baseline {
		if !reflect.DeepEqual(before, current[name]) {
			leaks = append(leaks, name+" 未复位")
		}
	}
	sort.Strings(leaks)
	return leaks
}

func assertHandlerGlobalStateLeak(t *testing.T, name string, mutate func()) {
	t.Helper()
	baseline := captureHandlerGlobalState()
	mutate()
	leaks := handlerGlobalStateLeaks(baseline)
	if !sort.StringsAreSorted(leaks) {
		t.Fatalf("leak names are not deterministic: %v", leaks)
	}
	for _, leak := range leaks {
		if leak == name+" 未复位" {
			return
		}
	}
	t.Fatalf("%s mutation not detected; leaks=%v", name, leaks)
}

func TestGlobalStateGuard_detectsMetricsSeamLeaks(t *testing.T) {
	t.Run("systemMetricsReadFile", func(t *testing.T) {
		old := systemMetricsReadFile
		t.Cleanup(func() { systemMetricsReadFile = old })
		assertHandlerGlobalStateLeak(t, "systemMetricsReadFile", func() {
			systemMetricsReadFile = func(string) ([]byte, error) { return nil, nil }
		})
	})
	t.Run("systemMetricsDFCommand", func(t *testing.T) {
		old := systemMetricsDFCommand
		t.Cleanup(func() { systemMetricsDFCommand = old })
		assertHandlerGlobalStateLeak(t, "systemMetricsDFCommand", func() { systemMetricsDFCommand = nil })
	})
	t.Run("netstatCommand", func(t *testing.T) {
		old := netstatCommand
		t.Cleanup(func() { netstatCommand = old })
		assertHandlerGlobalStateLeak(t, "netstatCommand", func() { netstatCommand = nil })
	})
	t.Run("metricsDashboardFetch", func(t *testing.T) {
		old := metricsDashboardFetch
		t.Cleanup(func() { metricsDashboardFetch = old })
		assertHandlerGlobalStateLeak(t, "metricsDashboardFetch", func() { metricsDashboardFetch = nil })
	})
	t.Run("systemMetricsCommandTimeout", func(t *testing.T) {
		old := systemMetricsCommandTimeout
		t.Cleanup(func() { systemMetricsCommandTimeout = old })
		assertHandlerGlobalStateLeak(t, "systemMetricsCommandTimeout", func() { systemMetricsCommandTimeout++ })
	})
	t.Run("lastCPUStats", func(t *testing.T) {
		resetCPUSampleStateForTest(t)
		assertHandlerGlobalStateLeak(t, "lastCPUStats", func() {
			lastCPUStats.mu.Lock()
			lastCPUStats.hasValue = true
			lastCPUStats.mu.Unlock()
		})
	})
	t.Run("diskUsageCache", func(t *testing.T) {
		resetDiskUsageCacheForTest(t)
		assertHandlerGlobalStateLeak(t, "diskUsageCache", func() {
			diskUsageCache.Lock()
			diskUsageCache.total++
			diskUsageCache.Unlock()
		})
	})
	t.Run("metricsDashboardState", func(t *testing.T) {
		resetMetricsDashboardCacheForTest()
		t.Cleanup(resetMetricsDashboardCacheForTest)
		assertHandlerGlobalStateLeak(t, "metricsDashboardState", func() {
			metricsDashboardState.Lock()
			metricsDashboardState.valid = true
			metricsDashboardState.Unlock()
		})
	})
}

func TestGlobalStateGuard_detectsImportSeamLeaks(t *testing.T) {
	t.Run("configImportBeforeLock", func(t *testing.T) {
		old := configImportBeforeLock
		t.Cleanup(func() { configImportBeforeLock = old })
		assertHandlerGlobalStateLeak(t, "configImportBeforeLock", func() { configImportBeforeLock = func() {} })
	})
	t.Run("configBackupExportAfterDBSnapshot", func(t *testing.T) {
		old := configBackupExportAfterDBSnapshot
		t.Cleanup(func() { configBackupExportAfterDBSnapshot = old })
		assertHandlerGlobalStateLeak(t, "configBackupExportAfterDBSnapshot", func() { configBackupExportAfterDBSnapshot = func() {} })
	})
	t.Run("maxLbbakTotalBytes", func(t *testing.T) {
		old := maxLbbakTotalBytes
		t.Cleanup(func() { maxLbbakTotalBytes = old })
		assertHandlerGlobalStateLeak(t, "maxLbbakTotalBytes", func() { maxLbbakTotalBytes++ })
	})
	t.Run("newLbbakWafFileSnapshotDir", func(t *testing.T) {
		old := newLbbakWafFileSnapshotDir
		t.Cleanup(func() { newLbbakWafFileSnapshotDir = old })
		assertHandlerGlobalStateLeak(t, "newLbbakWafFileSnapshotDir", func() { newLbbakWafFileSnapshotDir = nil })
	})
}

// 函数引用初始化缝（var x = pkg.Func）与可替换客户端缝的泄漏可见性自证：
// 这批缝曾因 AST 形态判据漏登而对守卫全盲——补登后故意泄漏必须当场命中。
func TestGlobalStateGuard_detectsFuncRefSeamLeaks(t *testing.T) {
	t.Run("autoBackupWriteFile", func(t *testing.T) {
		old := autoBackupWriteFile
		t.Cleanup(func() { autoBackupWriteFile = old })
		assertHandlerGlobalStateLeak(t, "autoBackupWriteFile", func() {
			autoBackupWriteFile = func(string, []byte) error { return nil }
		})
	})
	t.Run("caddyRestartStat", func(t *testing.T) {
		old := caddyRestartStat
		t.Cleanup(func() { caddyRestartStat = old })
		assertHandlerGlobalStateLeak(t, "caddyRestartStat", func() { caddyRestartStat = nil })
	})
	t.Run("logStatsReadDir", func(t *testing.T) {
		old := logStatsReadDir
		t.Cleanup(func() { logStatsReadDir = old })
		assertHandlerGlobalStateLeak(t, "logStatsReadDir", func() { logStatsReadDir = nil })
	})
	t.Run("tlsCertSystemRoots", func(t *testing.T) {
		old := tlsCertSystemRoots
		t.Cleanup(func() { tlsCertSystemRoots = old })
		assertHandlerGlobalStateLeak(t, "tlsCertSystemRoots", func() { tlsCertSystemRoots = nil })
	})
	t.Run("certJobDeploymentRetryRegistrar", func(t *testing.T) {
		old := certJobDeploymentRetryRegistrar
		t.Cleanup(func() { certJobDeploymentRetryRegistrar = old })
		assertHandlerGlobalStateLeak(t, "certJobDeploymentRetryRegistrar", func() {
			certJobDeploymentRetryRegistrar = nil
		})
	})
	t.Run("invalidateImportTaskLogCache", func(t *testing.T) {
		old := invalidateImportTaskLogCache
		t.Cleanup(func() { invalidateImportTaskLogCache = old })
		assertHandlerGlobalStateLeak(t, "invalidateImportTaskLogCache", func() { invalidateImportTaskLogCache = func() {} })
	})
	t.Run("createOrRequeueCertJobVerified", func(t *testing.T) {
		old := createOrRequeueCertJobVerified
		t.Cleanup(func() { createOrRequeueCertJobVerified = old })
		assertHandlerGlobalStateLeak(t, "createOrRequeueCertJobVerified", func() { createOrRequeueCertJobVerified = nil })
	})
	t.Run("removeImportRuleLogFiles", func(t *testing.T) {
		old := removeImportRuleLogFiles
		t.Cleanup(func() { removeImportRuleLogFiles = old })
		assertHandlerGlobalStateLeak(t, "removeImportRuleLogFiles", func() { removeImportRuleLogFiles = nil })
	})
	t.Run("removeImportCertJobLogFiles", func(t *testing.T) {
		old := removeImportCertJobLogFiles
		t.Cleanup(func() { removeImportCertJobLogFiles = old })
		assertHandlerGlobalStateLeak(t, "removeImportCertJobLogFiles", func() { removeImportCertJobLogFiles = nil })
	})
	t.Run("importRuleIDsForBegin", func(t *testing.T) {
		old := importRuleIDsForBegin
		t.Cleanup(func() { importRuleIDsForBegin = old })
		assertHandlerGlobalStateLeak(t, "importRuleIDsForBegin", func() { importRuleIDsForBegin = nil })
	})
	t.Run("dialOutboundIPFn", func(t *testing.T) {
		old := dialOutboundIPFn
		t.Cleanup(func() { dialOutboundIPFn = old })
		assertHandlerGlobalStateLeak(t, "dialOutboundIPFn", func() {
			dialOutboundIPFn = func() (string, bool) { return "", false }
		})
	})
	t.Run("threatRollupRewindApplyInLock", func(t *testing.T) {
		old := threatRollupRewindApplyInLock
		t.Cleanup(func() { threatRollupRewindApplyInLock = old })
		assertHandlerGlobalStateLeak(t, "threatRollupRewindApplyInLock", func() { threatRollupRewindApplyInLock = nil })
	})
	t.Run("deltaUint64", func(t *testing.T) {
		old := deltaUint64
		t.Cleanup(func() { deltaUint64 = old })
		assertHandlerGlobalStateLeak(t, "deltaUint64", func() {
			deltaUint64 = func(cur, prev uint64) uint64 { return 0 }
		})
	})
	t.Run("openAPIYAMLOnce", func(t *testing.T) {
		old := openAPIYAMLOnce
		t.Cleanup(func() { openAPIYAMLOnce = old })
		assertHandlerGlobalStateLeak(t, "openAPIYAMLOnce", func() {
			openAPIYAMLOnce = func() string { return "" }
		})
	})
	t.Run("caddyAdminTransport", func(t *testing.T) {
		old := caddyAdminTransport
		t.Cleanup(func() { caddyAdminTransport = old })
		assertHandlerGlobalStateLeak(t, "caddyAdminTransport", func() { caddyAdminTransport = nil })
	})
	t.Run("reqMonClient", func(t *testing.T) {
		old := reqMonClient
		t.Cleanup(func() { reqMonClient = old })
		assertHandlerGlobalStateLeak(t, "reqMonClient", func() { reqMonClient = nil })
	})
	t.Run("humanAdminClient", func(t *testing.T) {
		old := humanAdminClient
		t.Cleanup(func() { humanAdminClient = old })
		assertHandlerGlobalStateLeak(t, "humanAdminClient", func() { humanAdminClient = nil })
	})
	t.Run("threatAdminClient", func(t *testing.T) {
		old := threatAdminClient
		t.Cleanup(func() { threatAdminClient = old })
		assertHandlerGlobalStateLeak(t, "threatAdminClient", func() { threatAdminClient = nil })
	})
	t.Run("oidcProbeClient", func(t *testing.T) {
		old := oidcProbeClient
		t.Cleanup(func() { oidcProbeClient = old })
		assertHandlerGlobalStateLeak(t, "oidcProbeClient", func() { oidcProbeClient = nil })
	})
	t.Run("oidcOutboundClient", func(t *testing.T) {
		old := oidcOutboundClient
		t.Cleanup(func() { oidcOutboundClient = old })
		assertHandlerGlobalStateLeak(t, "oidcOutboundClient", func() { oidcOutboundClient = nil })
	})
}

// 标量旋钮缝（string/bool/数值）的泄漏可见性自证：类型门扩标量后补登的
// 旋钮，故意泄漏必须当场命中（与函数/客户端缝自证同形）。
func TestGlobalStateGuard_detectsScalarKnobLeaks(t *testing.T) {
	t.Run("caddyPauseFile", func(t *testing.T) {
		old := caddyPauseFile
		t.Cleanup(func() { caddyPauseFile = old })
		assertHandlerGlobalStateLeak(t, "caddyPauseFile", func() { caddyPauseFile = old + ".leak" })
	})
	t.Run("oidcStateMaxEntries", func(t *testing.T) {
		old := oidcStateMaxEntries
		t.Cleanup(func() { oidcStateMaxEntries = old })
		assertHandlerGlobalStateLeak(t, "oidcStateMaxEntries", func() { oidcStateMaxEntries++ })
	})
	t.Run("oidcStateBindingEnabled", func(t *testing.T) {
		old := oidcStateBindingEnabled
		t.Cleanup(func() { oidcStateBindingEnabled = old })
		assertHandlerGlobalStateLeak(t, "oidcStateBindingEnabled", func() { oidcStateBindingEnabled = !old })
	})
	t.Run("threatRollupRewindApplyBackoff", func(t *testing.T) {
		old := threatRollupRewindApplyBackoff
		t.Cleanup(func() { threatRollupRewindApplyBackoff = old })
		assertHandlerGlobalStateLeak(t, "threatRollupRewindApplyBackoff", func() { threatRollupRewindApplyBackoff += time.Millisecond })
	})
}

// 静态门的 seam 名单必须覆盖生产源码里的全部「可赋值 seam」：只拿名单与
// captureHandlerGlobalSeams（名单的派生源）互相比对是自比较——两侧永远同键集，
// 名单漏登仍恒绿。此处对账的独立来源是生产源码的类型派生集合
// （productionAssignableSeams，见 global_state_seam_coverage_test.go）。
func TestHandlerRegisteredSeamNames_matchSnapshotKeys(t *testing.T) {
	if len(handlerRegisteredSeamNames) == 0 {
		t.Fatal("静态门名单为空——写侧隔离门对所有 seam 失明")
	}
	registered := make(map[string]bool, len(handlerRegisteredSeamNames))
	for _, name := range handlerRegisteredSeamNames {
		if registered[name] {
			t.Errorf("静态门名单含重复条目 %q", name)
		}
		registered[name] = true
	}
	for name, pos := range productionAssignableSeams(t) {
		if !registered[name] {
			t.Errorf("生产 seam %s 不在静态门名单中（写侧隔离门对它不可见）", pos)
		}
	}
	if !sort.StringsAreSorted(handlerRegisteredSeamNames) {
		t.Error("名单必须排序（派生确定性与报错可读性）")
	}
}

// handlerRegisteredSeamNames 是 captureHandlerGlobalState 登记的**可直接赋值**
// 的 seam（函数与数值旋钮）。缓存结构体经锁写、由各自的 reset helper 复位，
// 不在此列（它们的泄漏同样由快照比较覆盖）。
//
// 名单由 captureHandlerGlobalSeams 的键集**派生**（单源），不得手抄：手工维护
// 的第二份名单曾漏登 importCleanupShouldStop，静态门因此对该 seam 的写入完全
// 不可见（现存用例直接赋值 + t.Cleanup 复位，未经 withIsolatedGlobal 也判绿）。
var handlerRegisteredSeamNames = func() []string {
	seams := captureHandlerGlobalSeams()
	names := make([]string, 0, len(seams))
	for name := range seams {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}()

// globalStateGuardSelfTestFile 是守卫自身的自测文件：「故意泄漏 → 立即断言 →
// 同一闭包内复位」是本文件的被测形态，不能反过来要求它使用写侧隔离 helper。
const globalStateGuardSelfTestFile = "global_state_guard_test.go"

// TestHandlerGlobalSeamWritersUseIsolatedGlobal 是「写侧隔离」的静态门：
// 任何**接收 *testing.T 的函数体**给已登记 seam 赋值，就必须调用
// withIsolatedGlobal(t)。扫描面含测试 helper（夹具/nil-替换封装），不只是
// Test* 函数——seam 写入常常经 helper 转手（如 overrideDashboardFetch），
// 只扫 Test* 会让这类写入落在门外：调用方忘了隔离，门禁仍绿。
//
// 为什么需要机器门：suite 终态守卫会被「后续用例把值改回」掩盖（声明序
// 「泄漏→修复」判绿，见 TestMain 的边界说明）。纪律写在注释里靠记忆，写在这里
// 靠编译后的测试失败——新增用例忘记隔离时这门立即红。
// takesTestingT 报告函数签名是否接收 *testing.T：只有这类函数能调用
// withIsolatedGlobal(t)，所以它们是「写侧隔离门」的扫描面（含 helper）。
func takesTestingT(fnType *ast.FuncType) bool {
	if fnType.Params == nil {
		return false
	}
	for _, field := range fnType.Params.List {
		star, ok := field.Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		if selector, ok := star.X.(*ast.SelectorExpr); ok && selector.Sel.Name == "T" {
			return true
		}
	}
	return false
}

func TestHandlerGlobalSeamWritersUseIsolatedGlobal(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	seams := make(map[string]struct{}, len(handlerRegisteredSeamNames))
	for _, name := range handlerRegisteredSeamNames {
		seams[name] = struct{}{}
	}
	fset := token.NewFileSet()
	offenders := make([]string, 0)
	scanned := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") || name == globalStateGuardSelfTestFile {
			continue
		}
		file, parseErr := parser.ParseFile(fset, name, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !takesTestingT(fn.Type) {
				continue
			}
			scanned++
			// 只看本函数体内的赋值（含闭包）：子测试/夹具闭包同样算写侧。
			assignsSeam := false
			hasIsolation := false
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				switch typed := node.(type) {
				case *ast.AssignStmt:
					for _, lhs := range typed.Lhs {
						if ident, ok := lhs.(*ast.Ident); ok {
							if _, registered := seams[ident.Name]; registered {
								assignsSeam = true
							}
						}
					}
				case *ast.CallExpr:
					switch fun := typed.Fun.(type) {
					case *ast.Ident:
						if fun.Name == "withIsolatedGlobal" {
							hasIsolation = true
						}
					case *ast.SelectorExpr:
						_ = fun
					}
				}
				return true
			})
			if assignsSeam && !hasIsolation {
				offenders = append(offenders, fmt.Sprintf("%s: %s", name, fn.Name.Name))
			}
		}
	}
	// 扫描面退化保护：解析不到任何测试函数时本门会静默通过。
	if scanned == 0 {
		t.Fatal("未扫描到任何测试函数——门禁扫描面为空（目录/后缀解析漂移）")
	}
	sort.Strings(offenders)
	if len(offenders) > 0 {
		t.Fatalf("以下函数改写已登记全局 seam 但未调用 withIsolatedGlobal(t)（泄漏无法归因到本用例）:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}
