package services

// 任务引擎接线（v2.0 四类型标准）：Kind 决定调度/记录/日志——零 flag。
// 注册全集 22：定时(5)/常驻(11)/循环(4)/触发(2)——含 taskengine_wire_runtime.go
// 的运行期常驻族与 registerNotificationTasks 的通知族；以 DescribeAll 输出为准。
// 触发(2)：仅手动/代码触发。
// 2026-12-23 任务聚合：规则命中统计并入 cloud-agent 子步骤、rollup 预热并入
// security-events-ingestion 子步骤、节点统计上报并入 cluster-sync 从节点循环。
// 2026-12-24 任务聚合：cert-scan/cert-manual-poll/notification-apikey-expiry/
// license-expiry-check 四个到期检查合并为 expiry-check（1h/RoleAny/强制安全）。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/taskengine"
)

// taskEnginePtr 全局引擎代际。启动/关停与后台 goroutine（角色对账、集群
// 翻转、证书唤醒、autoban 等）并发访问——裸指针在 StopTaskEngine 置 nil
// 与读者之间构成数据竞争，改用原子指针（读者要么拿到旧代，要么拿到 nil）。
var taskEnginePtr atomic.Pointer[taskengine.Engine]

// 任务合并后的稳定 ID（任务体、任务日志、唤醒与测试的唯一来源）。旧 ID 不留
// 兼容别名：旧调度偏好行由 applyTaskLoopPrefs 按「注册表外残行」在启动期清理。
const (
	// maintenanceRetentionTaskID 保留期清理五合一：日志轮转、审计与任务历史
	// 保留、安全事件保留、指标历史、孤儿规则指标。
	maintenanceRetentionTaskID = "maintenance-retention"
	// expiryCheckTaskID 到期检查四合一：证书续期扫描与对账、手动证书到期巡检、
	// API 密钥临期预警、授权到期检查（原 cert-scan/cert-manual-poll/
	// notification-apikey-expiry/license-expiry-check，2026-12-24 用户裁定）。
	expiryCheckTaskID = "expiry-check"
)

// configLoadRerun 系统配置载入手动重载钩子（main 注入：DB 渲染→强制应用）。
// operator 透传：手动重载归因操作者，启动 BootSync 传空。
var configLoadRerun func(operator string) error

// SetConfigLoadRerun 注入手动重载实现。
func SetConfigLoadRerun(fn func(operator string) error) { configLoadRerun = fn }

// B（后裁定·完全标准化）：常驻服务真实生命周期挂钩——daemon Run
// start→阻塞→deferred stop，调度开关/角色翻转即真实启停服务。
var (
	syncLifecycleStart, syncLifecycleStop                 func()
	syncLifecycleHalted                                   func() bool
	syncLifecycleResume                                   func()
	certIssuanceLifecycleStart, certIssuanceLifecycleStop func()
)

// SetSyncLifecycleHooks 注入集群同步真实启停（main: syncService.Start/Stop）。
func SetSyncLifecycleHooks(start, stop func()) { syncLifecycleStart, syncLifecycleStop = start, stop }

// SetSyncLifecycleHaltedProbe 注入同步子状态只读探针；nil 表示无状态镜像。
func SetSyncLifecycleHaltedProbe(probe func() bool) { syncLifecycleHalted = probe }

// SetSyncLifecycleResumeHook 注入同步服务复活入口（main: syncService.Resume）。
// 「Halted 的同步服务必须能被自愈链重新拉起」——Start 对 Halted 是 no-op，
// 只有 Resume 会重建循环；两条入口必须成对注入（halting probe 判据 + resume 动作）。
func SetSyncLifecycleResumeHook(resume func()) { syncLifecycleResume = resume }

// resumeHaltedSyncLifecycle 在降级收尾复活 Halted 的同步服务：只有探针明确
// 报告 Halted 才调用（Resume 对健康态是 no-op，但避免无谓抖动）。探针/入口
// 任一未注入即跳过（测试/未装配形态）。
func resumeHaltedSyncLifecycle() {
	if syncLifecycleHalted == nil || syncLifecycleResume == nil || !syncLifecycleHalted() {
		return
	}
	syncLifecycleResume()
}

// SetCertIssuanceLifecycleHooks 注入证书签发真实启停（main: lifecycle.StartACME/StopACME）。
func SetCertIssuanceLifecycleHooks(start, stop func()) {
	certIssuanceLifecycleStart, certIssuanceLifecycleStop = start, stop
}

// certIssuanceStartDeferred 导入窗口内被延迟的证书生命周期启动意图：常驻
// cert-issuance 的 Run 体（异常退出有界重拉/角色对账 SetRole(true)）在导入
// 期间启动会把已排空的 CA 队列重新打开（StartACME→queue.Start→恢复部署
// 重试）并与导入事务并发写库。屏障期只记意图，导入结束补启动；若该代 Run
// 已退出，stop 包装清除意图（不得为无主 Run 拉起服务）。
var certIssuanceStartDeferred atomic.Bool

// startCertIssuanceLifecycle 证书签发常驻 Run 的生命周期启动（导入屏障门）。
// 屏障活跃时只登记意图（导入结束由 EndConfigImportHold 兑现）；「判定活跃 →
// 登记意图」之间的屏障退出由 takeDeferredCertIssuanceStartIfReleased 兜底：
// 若 EndConfigImportHold 已在这两步之间读完意图并退出，本代立即取走意图自行
// 启动——否则意图永不兑现，CA 队列/部署重试/签发 worker 整代不启动。
func startCertIssuanceLifecycle() {
	if !configImportHoldActive() {
		startCertIssuanceLifecycleIgnoringHold()
		return
	}
	if configImportHoldDeferHook != nil {
		configImportHoldDeferHook()
	}
	certIssuanceStartDeferred.Store(true)
	// 屏障可能在本次判定与登记之间退出（EndConfigImportHold 已读完意图并
	// 退出）：取走意图并自启动，否则该意图永无人兑现。
	if takeDeferredCertIssuanceStartIfReleased() {
		startCertIssuanceLifecycleIgnoringHold()
	}
}

// startCertIssuanceLifecycleIgnoringHold 直接启动（跳过屏障判定）：屏障不在场
// 的正常路径与 EndConfigImportHold 兑现延迟意图共用。
func startCertIssuanceLifecycleIgnoringHold() {
	if certIssuanceLifecycleStart != nil {
		certIssuanceLifecycleStart()
	}
}

// stopCertIssuanceLifecycle 生命周期停止：同时作废延迟启动意图（该代 Run
// 已退出，兑现一个已无主的启动会让 ACME 队列留在无人停止的运行态）。
func stopCertIssuanceLifecycle() {
	certIssuanceStartDeferred.Store(false)
	if certIssuanceLifecycleStop != nil {
		certIssuanceLifecycleStop()
	}
}

// daemonLifecycleRun 常驻生命周期包装：start→阻塞 ctx→stop（nil 挂钩=测试
// 环境空载体回退）。stop 恒执行（deferred）：不仅正常停止/角色翻转，start
// 半启动后 panic 也必须清理（runGuarded 会判定 daemon 已死——已启动的 ACME
// 队列/同步循环不得残留运行，否则翻转后仍写库/签发）。

func daemonLifecycleRun(rc taskengine.RunContext, start, stop func()) error {
	if stop != nil {
		defer stop()
	}
	if start != nil {
		start()
	}
	<-rc.Ctx.Done()
	return nil
}

// certJobsActiveFn 测试缝；生产=certJobsActive。
var certJobsActiveFn = certJobsActive

// rearmCertWaitingCAAfterFailure 失败写窗后提示补扫的入口（测试缝；生产=把
// 补扫标记为待执行——补扫已并入 cert-issuance 泵节拍，确有窗口待消费时下一拍
// 即补扫；hasWork=false 零动作，不隐式改变调度态）。
var rearmCertWaitingCAAfterFailure = func(hasWork bool) {
	if hasWork {
		markCertWaitingCARescanRequested()
	}
}

// TaskEngine 返回全局引擎实例（未初始化返回 nil——测试环境）。
func TaskEngine() *taskengine.Engine { return taskEnginePtr.Load() }

// testseam: 全局引擎替换缝（handlers/cmd 测试跨包消费，宿主留驻产品文件）。
// SetTaskEngineForTest 测试替换全局引擎；生产装配只能走 InitTaskEngine。
// 用于需要独立描述符集合的 API 行为测试，禁止用于绕过 Register 校验。
func SetTaskEngineForTest(te *taskengine.Engine) { taskEnginePtr.Store(te) }

// reconcileTaskEngineRole 把引擎角色对齐到 DB 单源角色。
//
// 引擎角色此前只在 InitTaskEngine 播种一次：播种连续失败即 SetRole(false)，
// 若 DB 实为主节点则形成「DB=主/引擎=从」的进程内半主半从——master-only
// 任务全部静默停摆，且再次 Promote 返回 ErrAlreadyMaster 无法自愈。本函数
// 由独立 startRoleReconciler 每 60s 调用（不是 config-watchdog
// 任务体），使角色成为可收敛的 DB 投影，且不受用户停止看门狗影响。
//
// 并发安全：与 ClusterService.Promote/BecomeSlave 的 roleMu 串行——两处
// 翻转都在持 roleMu 时完成「DB 更新 + SetRole」。不串行则对账可能读到翻转
// 前的旧角色，并在降级落定后把引擎重新升主（从节点启动 master-only daemon
// 写库）。锁序 roleMu → 引擎内部锁，与翻转路径同序，无反向获取。
func reconcileTaskEngineRole() {
	reconcileTaskEngineRoleFor(TaskEngine())
}

// reconcileTaskEngineRoleFor 限定到调用方持有的引擎代际，防止旧 reconciler
// 在快速重建后误操作新一代实例。
func reconcileTaskEngineRoleFor(te *taskengine.Engine) {
	database := db.DB
	if database == nil || te == nil {
		return
	}
	instances := clusterServicesFor(database)
	for _, instance := range instances {
		instance.roleMu.Lock()
	}
	defer func() {
		for index := len(instances) - 1; index >= 0; index-- {
			instances[index].roleMu.Unlock()
		}
	}()
	roleMaster, err := RoleOf(context.Background(), database)
	if err != nil {
		Logf("warn", "任务引擎角色对账读取失败（下一轮看门狗重试）: %v", err)
		return
	}
	// 授权有效期会随时间自然翻转，不需要新调度器：复用现有引擎对账循环，
	// 把 Pro 周期任务收敛到真实启停态，同时保持显式用户停止偏好。
	SyncEntitlementTaskDrivers()
	if roleMaster == te.IsMaster() {
		return
	}
	Logf("warn", "任务引擎角色与数据库不一致（数据库主节点=%v，引擎主节点=%v），按数据库修正",
		roleMaster, te.IsMaster())
	// 只翻引擎半边（旧实现仅 SetRole）会把旧角色时代的快照缓存/分区上报/
	// 看门狗漂移态带入新角色：DB=从/引擎=主 修正后不清缓存，后续再升主会
	// 沿用降级期缓存（Promote 注释登记过同一风险）；漂移态不复位则新角色的
	// 首轮看门狗按旧基线误报。数据/状态半边与 Promote/BecomeSlave 共用单源
	// （applyRoleSideEffects + clearAppliedTopologyState）。
	for _, instance := range instances {
		instance.applyRoleSideEffects()
	}
	// 角色对账修正也是一次真实翻转（DB 为权威；典型成因=导入替换了
	// global_config.is_master 或原翻转路径 SetRole 未生效），发翻转通知。
	roleLabel := "从节点"
	if roleMaster {
		roleLabel = "主节点"
	}
	notify.Publish(notify.Event{Type: notify.EvtClusterRoleChanged,
		Fields: map[string]string{"1": notify.LocalNodeName(), "2": roleLabel}})
	if len(instances) == 0 {
		// 未登记 ClusterService（测试/嵌入形态）：快照缓存以库句柄为键直接
		// 失效；分区上报缓存无实例可清（该形态不存在上报面），漂移态仍须
		// 同源复位。autoban 计数器是包级内存态（不依赖实例），必须与实例
		// 分支 applyRoleSideEffects 同口径清空——否则旧角色时代陈旧计数
		// 按新口径执法（升主往返残留 reached 桶 merge 全部封禁）。
		clusterSnapshotCaches.Delete(database)
		ResetConfigDrift()
		ResetAutobanCounters()
	}
	// 旧拓扑的节记账/WAF 文件态复位：翻转路径在事务内完成，对账路径库角色
	// 已是目标值，此处幂等补做（失败留痕；下一次升主/切从会重做同一清理）。
	if err := clearAppliedTopologyState(context.Background(), database); err != nil {
		Logf("warn", "任务引擎角色对账：旧拓扑记账清理失败（下一次角色翻转会重做）: %v", err)
	}
	te.SetRole(roleMaster)
	// 方向性收尾与翻转路径同源：升主重建爬虫快照 + 任务面收尾（业务驱动
	// 任务对齐 + 规则库首槽重装）；切从恢复拉取调度。
	if roleMaster {
		rebuildCrawlerSnapshotAfterPromote()
		// 升主清理从节点遗留的转发 spool（与 Promote 同口径：旧主节点收件面失效）。
		notify.DiscardClusterForwardSpool("角色对账升主")
		applyPromoteTaskSideEffects()
		return
	}
	restoreClusterSyncSchedulingAfterDemote()
}

// mustRegisterTask 装配期统一注册入口：描述符非法属于静态装配错误，
// 必须启动即响亮失败，不得静默少一个任务。
func mustRegisterTask(te *taskengine.Engine, d taskengine.Descriptor) {
	// 业务驱动任务的调度开关在任务页只读（唯一事实源是业务表）：引擎停调日志
	// 的恢复入口提示按 businessTaskDrivers 唯一清单注入，引擎层因此不必依赖
	// 业务清单，也不会在调度层出现第二份「业务驱动」ID 表。
	if d.LoopRecoveryHint == "" && IsBusinessDrivenTask(d.ID) {
		d.LoopRecoveryHint = "对应业务页保存一次自动更新/备份设置（任务页调度开关对该任务只读），或重启进程"
	}
	if err := te.Register(d); err != nil {
		panic(fmt.Sprintf("taskengine: %s 注册失败: %v", d.ID, err))
	}
}

// （coveredSlotStepPast/slotCoveredByRun/crsNextSlotAware/ip2regionNextSlotAware 已退役——
// 排程槽生命周期 2026-10-11：失败落定落库推进，NextSlotFn 纯读库。）

// interruptedUpdateStatusFamilies 持久化「更新中」活动态的四族。表名只接受
// 包内常量；taskID 必须是**注册任务 ID**（告警经 TaskLogfWarn 写入该任务的
// 任务日志，未注册 ID 会产生无人查看的游离日志文件）。
//   - 版本表族（id=1 单行）：活动态词表由 active 给出；
//   - 源表族（多行，状态列逐行）perSourceRow=true：活动态恒为包级常量
//     sourceUpdateStatusRunning（谓词单源，族表不另发词表，active 留 nil）。
//
// 源表此前完全无启动归一：主节点靠「槽未推进→首个 tick 重跑覆盖」自愈，但
// 同一残留落到从节点时该任务不运行（RunsOn=RoleMasterOnly），行会永久滞留
// 「更新中」（与任务视图自相矛盾）。主节点侧归一仍幂等（重跑轮会覆盖 failed）。
var interruptedUpdateStatusFamilies = []struct {
	table  string
	taskID string
	// active 版本表族的活动态词表；perSourceRow=true 时忽略（见上）。
	active func(string) bool
	// perSourceRow=true 表示状态列分散在多行源表（无 id=1 单行约定），
	// 归一按行集执行；否则按版本表单行 id=1 归一。
	perSourceRow bool
}{
	{table: "security_crs_version", taskID: "crs", active: IsActiveCRSStatus},
	{table: "security_ip2region_version", taskID: "ip2region", active: IsActiveIP2RegionStatus},
	{table: "security_threat_sources", taskID: "threat", perSourceRow: true},
	{table: "security_crawler_sources", taskID: "crawlerbot-update", perSourceRow: true},
}

// sourceUpdateStatusRunning 源表族唯一活动态（v2.3.x 写侧只写 running）：
// 状态词表与归一的 WHERE 谓词共用，禁止两处各写字面量。
const sourceUpdateStatusRunning = "running"

// normalizeInterruptedUpdateStatuses 把上次进程退出时残留的活动态归一为
// failed：活动态只在本进程更新运行期间成立，进程重建后它既无真实执行也无
// 终态——不归一则规则库页与任务视图恒显「更新中」（运行/取消按钮失效），
// 直到下一个排程槽才自愈。UPDATE 带旧值条件，避免与并发终态写相互覆盖。
func normalizeInterruptedUpdateStatuses() {
	// 关停窗口内 db.DB 可能被置 nil：单次快照后全流程使用局部句柄，
	// 判空与解引用之间不得再读包级变量。
	database := db.DB
	if database == nil {
		return
	}
	for _, family := range interruptedUpdateStatusFamilies {
		if family.perSourceRow {
			normalizeInterruptedSourceStatusRows(database, family.table, family.taskID)
			continue
		}
		row, ok, err := versionTableStatusRowOf(family.table)
		if err != nil {
			// 读失败不得静默跳过：版本表不可读时残留活动态无人归一，
			// 规则库页/任务视图恒显「更新中」且排障零信号（与下方写失败同形）。
			Logf("warn", "任务状态归一：%s 版本表读取失败（本轮跳过归一）: %v", family.taskID, err)
			continue
		}
		if !ok || !family.active(row.status) {
			continue
		}
		res, err := database.Exec(`UPDATE `+family.table+
			` SET update_status='failed', message='（进程重启回收）', finished_at=datetime('now') WHERE id=1 AND update_status=?`,
			row.status)
		if err != nil {
			Logf("warn", "任务状态归一失败（%s 残留活动态 %s）: %v", family.taskID, row.status, err)
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		TaskLogfWarn(family.taskID, "failed", "上次更新在进程退出时中断（残留状态 %s），已归一为 failed", row.status)
		Logf("warn", "任务状态归一: %s 残留活动态 %s 已归一为 failed（进程重启回收）", family.taskID, row.status)
	}
}

// normalizeInterruptedSourceStatusRows 按行集归一源表族的活动态（源表无 id=1
// 单行约定，状态列逐行写）。幂等：WHERE 只命中活动行，无命中即静默。
func normalizeInterruptedSourceStatusRows(database *sql.DB, table, taskID string) {
	res, err := database.Exec(`UPDATE `+table+
		` SET update_status='failed', message='（进程重启回收）', finished_at=datetime('now') WHERE update_status=?`,
		sourceUpdateStatusRunning)
	if err != nil {
		Logf("warn", "任务状态归一失败（%s 残留活动行）: %v", taskID, err)
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return
	}
	TaskLogfWarn(taskID, "failed", "上次更新在进程退出时中断，%d 个源的残留“更新中”状态已归一为 failed", n)
	Logf("warn", "任务状态归一: %s %d 个源残留活动态已归一为 failed（进程重启回收）", taskID, n)
}

// normalizeUnregisteredThreatSourceSlots 清空威胁源表里「注册表外」启用行的
// 排程槽（幂等、最小破坏：只清 next_update，不改 update_enabled/url/内容）。
// 注册表外的行不会被 threatDueSources 处理，其槽没有任何推进写点；一旦过期，
// 「启用源最早槽」就恒钉在该值上，威胁库自动更新静默停摆（槽域 ⊋ 运行域）。
// 读侧与写侧（首槽武装、时区重排）都已按注册表名收窄，本函数让数据面同步
// 收敛且不再被同一次装配的武装反向补回；未来若该名重新进入注册表，行以
// 「空槽=到期」语义自然恢复运行。
func normalizeUnregisteredThreatSourceSlots() {
	names := threatSourceRegistryNames()
	if len(names) == 0 {
		return
	}
	database := db.DB
	if database == nil {
		return
	}
	clause, args := sourceNameSetClause("name", names, true)
	res, err := database.Exec(`UPDATE security_threat_sources SET next_update=NULL
		WHERE update_enabled=1 AND NULLIF(next_update,'') IS NOT NULL`+clause, args...)
	if err != nil {
		Logf("warn", "威胁源表注册表外启用行槽清理失败（不影响调度读侧收窄）: %v", err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		Logf("warn", "威胁源表: %d 个注册表外的启用行排程槽已清空（这些行不会被更新任务处理，保留槽会让自动更新停摆）", n)
	}
}

// runMaintenanceRetentionRound 保留期清理五步合一的单轮执行体。
//
// 每步独立失败留痕后继续：五族保留期互不依赖，单步故障（审计库锁冲突、
// 指标表损坏等）不得让同轮其余清理静默跳过。轮末把失败步骤汇总为一条
// error——task_runs 落 failed 且 message 点名失败步骤，失败轮不得记成功。
// ctx 已取消时不再启动后续步骤（清理是尽力而为，关停预算内不再拉起新的
// 大批量删除）；各步内部的批间取消仍由步内消费 ctx 收口。
func runMaintenanceRetentionRound(ctx context.Context, runtimeLogFile string) error {
	steps := []struct {
		name string
		run  func() error
	}{
		{"日志清理", func() error {
			res, line := logCleanupRound(ctx, runtimeLogFile)
			if err := res.Err(); err != nil {
				TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "logs", "%s", line)
				return err
			}
			TaskLogfContext(ctx, maintenanceRetentionTaskID, "logs", "%s", line)
			return nil
		}},
		{"审计/任务历史保留", func() error {
			auditDeleted, runsDeleted, err := auditRetentionRound(ctx)
			// 失败轮摘要不得称「清理完成」（失败轮谎报完成会把排障方向带偏）。
			if err != nil {
				TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "audit-history", "清理未完成：审计日志已删除 %d 条、任务运行历史已删除 %d 行后中止，错误：%v", auditDeleted, runsDeleted, err)
				return err
			}
			TaskLogfContext(ctx, maintenanceRetentionTaskID, "audit-history", "清理完成：审计日志 %d 条、任务运行历史 %d 行（无过期数据时为 0）", auditDeleted, runsDeleted)
			return nil
		}},
		{"安全事件保留", func() error {
			retention, err := SecurityEventsRetentionCleanupDetail(ctx)
			if err != nil {
				TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "security-events", "安全事件保留清理失败：本轮已删除事件 %d 条 · 聚合/高水位 %d 行后中止（保留期与条数上限），错误：%v", retention.Events, retention.Aggregates(), err)
				return err
			}
			// 按构成披露：聚合/高水位删除不计入事件数时，仅报「删除 N 条事件」
			// 会让停摆后首次清理显示 0（运维误判保留策略未生效）。
			TaskLogfContext(ctx, maintenanceRetentionTaskID, "security-events", "安全事件保留清理完成：删除事件 %d 条 · 聚合 %d 行 · 被攻击目标聚合 %d 行 · 总览聚合 %d 行 · 分钟状态键 %d 个（保留期与条数上限，无过期为 0）", retention.Events, retention.Rollup, retention.TargetRollup, retention.OverviewRollup, retention.Highwater)
			if retention.AgeDeferred {
				TaskLogfContext(ctx, maintenanceRetentionTaskID, "security-events", "年龄裁剪本轮跳过：等待预聚合（大屏窗口）回填完成后执行，过期原始事件暂不删除")
			}
			// 行帽延后必须可见：否则运维会把「行数未收敛」当成清理失效。
			if retention.RowCapDeferred {
				TaskLogfContext(ctx, maintenanceRetentionTaskID, "security-events", "行帽裁剪本轮跳过：等待预聚合（大屏窗口）回填完成后执行，原始事件暂不按行数上限裁剪")
			}
			return nil
		}},
		{"指标历史", func() error {
			m := currentMetricsCollector()
			if m == nil {
				// 未接线（测试/启动极早窗口）：不是失败轮，但保留一行说明。
				TaskLogfContext(ctx, maintenanceRetentionTaskID, "metrics-history", "指标历史清理跳过：指标采集未接线（测试或启动极早窗口）")
				return nil
			}
			if err := m.cleanupHistory(); err != nil {
				TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "metrics-history", "指标历史清理未完成：%v", err)
				return err
			}
			TaskLogfContext(ctx, maintenanceRetentionTaskID, "metrics-history", "指标历史清理完成：7 天前指标历史与 L4 连接历史、90 天前日聚合（无过期数据时为 0）")
			return nil
		}},
		{"孤儿规则指标", func() error {
			// 有界：单轮最多清理 metricsOrphanPurgeRulesPerRun 个规则，余量下轮收敛。
			deletedRules, err := PurgeOrphanMetricsHistory(ctx)
			if err != nil {
				TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "metrics-orphan", "孤儿规则指标清理失败：本轮已清理 %d 个规则后中止，错误：%v", deletedRules, err)
				return err
			}
			TaskLogfContext(ctx, maintenanceRetentionTaskID, "metrics-orphan", "孤儿规则指标清理完成：删除 %d 个规则的历史指标（无残留为 0）", deletedRules)
			return nil
		}},
		{"投递记录保留", func() error {
			// 投递数据单点在主节点，清理面只在主节点（与同族日报一致）；从节点跳过并留痕。
			if te := TaskEngine(); te == nil || !te.IsMaster() {
				TaskLogfContext(ctx, maintenanceRetentionTaskID, "delivery-retention", "投递记录保留清理跳过：仅主节点执行")
				return nil
			}
			result, err := NotificationDeliveryRetentionCleanup(ctx)
			if err != nil {
				TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "delivery-retention", "投递记录保留清理失败：本轮已删投递 %d 条 · 通道结果 %d 行 · 绑定会话 %d 个：%v",
					result.Deliveries, result.Channels, result.BindSessions, err)
				return err
			}
			TaskLogfContext(ctx, maintenanceRetentionTaskID, "delivery-retention", "投递记录保留清理完成：删除投递 %d 条 · 通道结果 %d 行 · 绑定会话 %d 个（无过期数据为 0）",
				result.Deliveries, result.Channels, result.BindSessions)
			return nil
		}},
	}
	var failed []string
	for _, st := range steps {
		if err := ctx.Err(); err != nil {
			TaskLogfWarnContext(ctx, maintenanceRetentionTaskID, "cancelled", "本轮在“%s”前因取消中止（该步及后续未执行）：%v", st.name, err)
			failed = append(failed, st.name+": 本轮取消")
			continue
		}
		if err := st.run(); err != nil {
			failed = append(failed, st.name+": "+err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("保留期清理部分失败（%d/%d 步）：%s", len(failed), len(steps), strings.Join(failed, "；"))
	}
	return nil
}

// runCertScanRound 证书扫描与对账两步合一的单轮执行体。
//
// 续期扫描在前（临期入队），随后把 CA 等待补扫标记为待执行（补扫已并入
// cert-issuance 泵节拍——仅在确有在途任务时标记，泵下一拍即补扫）。
// 两步各自失败留痕（各 Once 内部写摘要行），轮末汇总：真失败优先落 failed；
// 仅跳过（角色降级/服务未运行/库未就绪）时保留跳过哨兵，整轮不得记 success。
func runCertScanRound(ctx context.Context) error {
	scanErr := CertRenewalScanOnce(ctx)
	if certJobsActiveFn() {
		markCertWaitingCARescanRequested()
	}
	reconcileErr := CertReconcileOnce(ctx)

	var failed []string
	var skipped []string
	steps := []struct {
		name string
		err  error
	}{
		{"续期扫描", scanErr},
		{"状态对账", reconcileErr},
	}
	for _, st := range steps {
		switch {
		case st.err == nil:
		case errors.Is(st.err, taskengine.ErrTaskSkipped):
			skipped = append(skipped, st.name)
		default:
			failed = append(failed, st.name+": "+st.err.Error())
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("证书扫描任务部分失败（%d/%d 步）：%s", len(failed), len(steps), strings.Join(failed, "；"))
	}
	if len(skipped) > 0 {
		return fmt.Errorf("%s本轮跳过: %w", strings.Join(skipped, "、"), taskengine.ErrTaskSkipped)
	}
	return nil
}

// expiryCheckSubStepNames 合并轮的四个子步骤名（单源：轮末失败汇总按名点名）。
var expiryCheckSubStepNames = []string{
	"证书续期扫描与对账", "手动证书到期巡检", "API 密钥临期预警", "授权到期检查",
}

// runExpiryCheckRound 到期检查四合一的单轮执行体（引擎 Periodic 1h，RoleAny）。
//
// 四个子步骤彼此独立、按序各跑各的（引擎轮次 goroutine 内串行，无引擎外
// 节拍）：单步失败留痕后继续，轮末汇总失败步骤——真失败优先落 failed；
// 四步全部跳过（从节点的角色门/未装钥匙的服务缺失/无授权）时保留跳过哨兵
// （整轮未做任何事，不得记 success）；部分子步骤跳过属正常稳态（从节点角色门、
// API 密钥日门、社区版无授权），有任一子步骤真实执行即整轮成功——1h 节拍下
// 日门压住与社区版授权跳过是常态，逐轮 skipped 行只会制造假警报。
//
// 角色分工：①②③ 仅主节点（①在体内、②入口内嵌角色门、③子步骤门），
// ④ 任意角色（失权收敛在从节点同样要跑）。手动触发只越过 ③ 的每日一次门，
// 其余子步骤语义不变。
func runExpiryCheckRound(rc taskengine.RunContext) error {
	ran, skipped, failed := 0, []string{}, []string{}
	record := func(name string, executed bool, err error) {
		switch {
		case err == nil:
			if executed {
				ran++
			}
		case errors.Is(err, taskengine.ErrTaskSkipped):
			skipped = append(skipped, name)
		default:
			failed = append(failed, name+": "+err.Error())
		}
	}

	// ① 证书续期扫描与对账（体内自带角色门与写前门）。
	err := runCertScanRound(rc.Ctx)
	record(expiryCheckSubStepNames[0], true, err)

	// ② 手动证书到期巡检（入口内嵌角色门；逐证书按日去重告警在巡检体内）。
	record(expiryCheckSubStepNames[1], true, CertManualCheckOnce(rc.Ctx))

	// ③ API 密钥临期预警（仅主节点；每日至多一次，手动触发越过日门）。
	ranAPIKey, apiKeyErr := runAPIKeyExpiryWarnStep(rc)
	record(expiryCheckSubStepNames[2], ranAPIKey, apiKeyErr)

	// ④ 授权到期检查（任意角色；提醒去重在发布侧 24h 窗）。
	record(expiryCheckSubStepNames[3], true, runLicenseExpiryCheckTask(rc))

	if len(failed) > 0 {
		return fmt.Errorf("到期检查部分失败（%d/%d 步）：%s", len(failed), len(expiryCheckSubStepNames), strings.Join(failed, "；"))
	}
	if ran == 0 && len(skipped) == len(expiryCheckSubStepNames) {
		return fmt.Errorf("%s本轮跳过: %w", strings.Join(skipped, "、"), taskengine.ErrTaskSkipped)
	}
	return nil
}

// runAPIKeyExpiryWarnStep API 密钥临期预警子步骤：仅主节点；发布侧无自去重
// （原 24h 周期承担去重），合并为 1h 节拍后由内存日门补上「每配置时区日历日
// 至多一次」。发布成功才记日——发布失败下一小时重试，不丢整日预警；重启丢门
// （当日可再提醒一次）与授权提醒的内存 24h 窗同一边界，用户裁定接受。手动
// 触发越过日门真实扫描（运维显式点「运行」就要最新结论），扫描成功同样记日，
// 否则其后每个整点自动轮会重复发布。
func runAPIKeyExpiryWarnStep(rc taskengine.RunContext) (ran bool, err error) {
	isMaster, roleErr := RoleOf(rc.Ctx, db.DB)
	if roleErr != nil {
		return false, fmt.Errorf("读取节点角色: %w", roleErr)
	}
	if !isMaster {
		return false, taskengine.ErrTaskSkipped
	}
	now := time.Now()
	loc := CurrentLocation()
	if rc.Trigger != "manual" && !apiKeyExpiryWarnGate.due(now, loc) {
		// 今日已预警：无事可做（执行步，非跳过——每小时轮的常态）。
		return true, nil
	}
	if err := notify.CheckAPIKeyExpiry(); err != nil {
		return true, err
	}
	apiKeyExpiryWarnGate.mark(now, loc)
	return true, nil
}

// calendarDayGate 按配置时区日历日「至多一次」的内存门（到期检查域共用形态）。
type calendarDayGate struct {
	mu  sync.Mutex
	day string
}

func (g *calendarDayGate) due(now time.Time, loc *time.Location) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.day != now.In(loc).Format("2006-01-02")
}

func (g *calendarDayGate) mark(now time.Time, loc *time.Location) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.day = now.In(loc).Format("2006-01-02")
}

// reset 清空门状态（测试夹具用；生产路径门随进程生命周期）。
func (g *calendarDayGate) reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.day = ""
}

// apiKeyExpiryWarnGate API 密钥临期预警的每日一次门（进程内存态）。
var apiKeyExpiryWarnGate = &calendarDayGate{}

// WakeExpiryCheck 手动证书上传/导入后的到期检查唤醒：复位节拍，下一 tick
// 立即跑一轮，新证书不必等到整点。无参 RearmLoop——用户显式停止的调度不
// 复活（标准 §0.3 唤醒协议：复位节拍，不改写偏好、不越过停止态）。
func WakeExpiryCheck() {
	if te := TaskEngine(); te != nil {
		te.RearmLoop(expiryCheckTaskID)
	}
}

// InitTaskEngine 建引擎、恢复孤儿运行、注册全部 22 任务（本文件 +
// taskengine_wire_runtime.go 运行期族 4 + 通知装配 4 + 云端任务族）并启动默认循环；实时全集以 DescribeAll 为准。
// 非幂等——调用方保证单次装配；重复调用前须先
// StopTaskEngine（否则旧 scheduleLoop goroutine 泄漏、双引擎双写 task_runs）。
// 测试环境须先 db.Initialize。
func InitTaskEngine(watchdogAdminURL, runtimeLogFile string) *taskengine.Engine {
	taskengine.SetLocation(CurrentLocation())
	logsDir := "/app/logs"
	if runtimeLogFile != "" {
		logsDir = filepath.Dir(runtimeLogFile)
	}
	tasksLogDir := filepath.Join(logsDir, "tasks")
	if err := os.MkdirAll(tasksLogDir, 0755); err != nil {
		Logf("error", "任务日志目录创建失败（%s）: %v", tasksLogDir, err)
	}
	taskengine.SetLogDir(tasksLogDir)
	taskengine.SetTaskLogSizeBytesFn(getTaskLogSizeBytes)
	// 以暂停 tick 形态建引擎——BootSync（startup:config-load）
	// 完成前面板装配期的周期/定时任务不得抢跑（配置未加载即执行首轮）；下方
	// RunBootSyncTasks 之后 ResumeScheduling 恢复调度。
	te := taskengine.NewEngine(taskengine.Options{StartPaused: true})
	taskEnginePtr.Store(te)
	// 角色种子（v2.0 角色门前置）：按 DB 角色初始化——从节点不瞬启
	// master-only daemon（否则 boot 行噪音：启动→SetRole 停止）。
	// 修复：曾在此前多建一个引擎（种子落在被弃实例上失效+泄漏）。
	// 读失败 warn+重试一次；仍失败按 fail-closed 从节点启动——
	// 不得因读错误保持 NewEngine 默认主节点（会拉起 master-only daemon 并
	// 放开写面）。并发角色翻转由后续 SetRole 正常收敛。
	var roleMaster bool
	roleErr := errors.New("数据库未初始化")
	if database := db.DB; database != nil {
		for range 2 {
			if roleMaster, roleErr = RoleOf(context.Background(), database); roleErr == nil {
				break
			}
		}
	}
	if roleErr != nil {
		Logf("warn", "任务引擎角色种子读取失败（已重试一次），按从节点启动（fail-closed）: %v", roleErr)
		te.SetRole(false)
	} else {
		te.SetRole(roleMaster)
	}
	_ = te.RecoverOrphans()
	// 持久化「更新中」态同样属于上次进程的生命周期——启动期归一为 failed，
	// 否则规则库页与任务视图恒显更新中（运行/取消按钮失效）。
	// 仅主节点：本函数语义是「上次**本进程**执行被中断」，从节点从不运行这些
	// 任务（RunsOn=RoleMasterOnly），其版本行是主端镜像——本地改写会把主端
	// 仍在进行中的状态伪造成「失败（进程重启回收）」，且版本行不进节哈希，
	// 假 failed 会保持到下一次真实快照应用才被纠正。角色读失败(roleMaster=
	// false)同样跳过，与 fail-closed 从节点种子一致。
	if roleMaster {
		normalizeInterruptedUpdateStatuses()
		// 槽域与运行域收敛（数据面）：注册表外启用行的槽没有任何推进写点，
		// 保留会在过期后让「最早槽」恒钉过去。读侧已收窄，这里让库值同步。
		normalizeUnregisteredThreatSourceSlots()
	}

	// ============ 循环（2）============
	// 节标题=节内注册实数（四节同一惯例）；Kind 族口径按类型而非分节：
	// 全局循环（Periodic）族 4=本节 Periodic 2+定时节的 autoban 1+云端节 1
	//（众包上报——规则命中统计已并入 cloud-agent 子步骤、四个到期检查已合并为
	// expiry-check，2026-12-23/24 用户裁定任务聚合）。

	// 配置漂移看门狗已并入运行态巡检 runtime-config-refresh（2026-12-22 用户裁定任务聚合）：
	// 每 60s 的漂移检查由它的 30s 节拍每两拍执行一次，子步骤带独立超时。
	// watchdogAdminURLValue 仍由巡检的漂移检查子步骤读取。
	watchdogAdminURLValue = watchdogAdminURL

	// 保留期清理与日志轮转：每日（2026-11-22 五合一：原五个日清理任务同为
	// 24h/RoleAny，拆成五条只放大任务页噪音）。五步各自失败留痕后继续，
	// 轮末汇总失败步骤（见 runMaintenanceRetentionRound）。
	logFile := runtimeLogFile
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          maintenanceRetentionTaskID,
		Family:      "system",
		Name:        "保留期清理与日志轮转",
		Description: "每日一轮依次执行：运行日志/任务日志/已删除规则访问日志清理；审计日志与 90 天前任务运行历史清理；安全事件保留清理；指标历史（含 L4 连接与日聚合）清理；孤儿规则指标清理；通知投递记录与每通道结果按保留期清理（仅主节点）。单步失败留痕后继续其余步骤，最终汇总失败步骤",
		Category:    "系统",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleAny,
		IntervalFn:  func() time.Duration { return 24 * time.Hour },
		Run: func(rc taskengine.RunContext) error {
			return runMaintenanceRetentionRound(rc.Ctx, logFile)
		},
	})

	// 到期检查四合一（2026-12-24 用户裁定：统一频率、合并全部到期检查）——
	// 原 cert-scan（6h）/cert-manual-poll（10min）/notification-apikey-expiry
	//（24h）/license-expiry-check（24h，强制安全）合并为每小时一轮：四个子
	// 步骤按序各跑各的，单步失败留痕后继续（见 runExpiryCheckRound）。
	// RunsOn=RoleAny：授权到期检查（失权收敛）在从节点同样要跑；仅主节点的
	// 三个子步骤由体内/入口角色门跳过。强制安全任务（IsMandatorySafetyTask
	// 唯一 true）：用户停止 409、启动与偏好套用忽略停止态；证书与 API 密钥
	// 子步骤不依赖授权（社区节点照常），授权子步骤自行按授权态跳过。
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          expiryCheckTaskID,
		Family:      "certificates",
		Name:        "到期检查",
		Description: "每小时依次执行四项到期检查（仅主节点的三项在从节点自动跳过）：证书续期扫描与对账（临期自动入队续签）；手动证书到期巡检（过期/临期按日去重告警）；API 密钥临期预警（每日至多一次扫描 7 天内到期的启用密钥，手动触发不受限）；授权到期检查（提醒续期并执行失权收敛，不可停止的强制安全任务）。单步失败留痕后继续，轮末汇总；上传/导入证书后即时唤醒",
		Category:    "证书", Kind: taskengine.KindPeriodic, RunsOn: taskengine.RoleAny,
		IntervalFn: func() time.Duration { return time.Hour },
		Run:        runExpiryCheckRound,
	})

	// CA 等待补扫已并入证书签发泵 cert-issuance（2026-12-22 用户裁定任务聚合）：
	// 每 30s 的补扫由泵节拍按墙钟间隔执行为子步骤（带独立超时，一次卡住的补扫
	// 不得饿死派发），唤醒改经 markCertWaitingCARescanRequested 把补扫标记为待
	// 执行（泵下一拍即补扫）。工作体 CertWaitingCATickOnce 不变，补扫结论行改写进
	// 宿主任务日志；用户裁定已接受失去该任务的独立启停
	// 开关与逐轮运行历史。见 taskengine_cert_pump.go。

	// ============ 常驻（3）============

	// 安全事件摄取：IPC 主路径（Caddy 写侧经 Unix socket 直接投递）+ 旧
	// audit.log 存量跟随 + fallback spool 补采，自管理 2s 循环（引擎仅管生命周期）。
	// 节拍体顺带驱动威胁大屏 rollup 预热子步骤（原 threat-rollup-warmer daemon，
	// 2026-12-23 并入；墙钟 60s 门控、异步收尾，慢轮不饿死摄取）。
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          securityEventsIngestionTaskID,
		Family:      "system",
		Name:        "安全事件采集",
		Description: "摄取安全事件为安全日志（安全总览/事件页的数据源）：IPC 主路径入库，另跟随旧审计日志存量与 fallback spool 待补采文件；每 60s 顺带预固化威胁大屏分钟级聚合",
		Category:    "系统",
		Kind:        taskengine.KindDaemon,
		Run:         func(rc taskengine.RunContext) error { return runIngestionLoop(rc.Ctx) },
	})

	// 证书签发：真实生命周期挂钩（StartACME/StopACME——队列+证书 worker+
	// active 指针随调度开关/角色启停；幂等守卫吸收角色链双调用）+ 引擎承载
	// 的派发泵（task-engine 标准 v2.2 违规项 #1 修复）：RunTicker 以 100ms
	// 节拍/唤醒遍历全部 provider 队列派发（DispatchOnce），入队经
	// CAQueueManager.Wake() 提示。停下时按 stopCertIssuanceLifecycle 既有
	// 语义收尾（StopACME→queue.Stop→PauseAndDrain 有界等待在途执行退出）。
	// RunsOn=MasterOnly：从节点禁签发——daemon 不在从节点启动（promote 经
	// SetRole 自动拉起），状态显示实态（从节点=空闲）。2026-12-22 并入原
	// cert-waiting-ca（CA 等待补扫）：补扫作为泵节拍体内的子步骤按原 30s 间隔
	// 执行（墙钟计时），带独立超时；入队/失败写窗的唤醒把补扫标记为待执行。
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          "cert-issuance",
		Family:      "certificates",
		Name:        "证书签发",
		Description: "ACME 证书签发队列——含新签发与续签（由证书任务队列调度，活跃任务显示为动态行；仅主节点运行，从节点只读镜像）。并入原「CA 等待补扫」：每 30s 对 CA 冷却到期/滞留/断链部署的证书任务做一次兜底补扫，入队即提示，无活跃任务时零扫描",
		Category:    "证书",
		Kind:        taskengine.KindDaemon,
		RunsOn:      taskengine.RoleMasterOnly,
		Run: func(rc taskengine.RunContext) error {
			// 启动经导入屏障门（导入期间延迟，结束后补启动）；stop 恒执行
			//（deferred）：start 半启动后 panic 也必须清理——已启动的 ACME
			// 队列不得残留运行。
			defer stopCertIssuanceLifecycle()
			startCertIssuanceLifecycle()
			// 派发泵归口引擎节拍：唤醒通道由队列管理器单源提供；管理器未装配
			//（nil）时 WakeCh/DispatchOnce 均安全退化为纯节拍空转。每个节拍先
			// 派发再补扫（certIssuanceRescanStep）——补扫卡住时由其独立超时放行，
			// 不饿死同节拍/后续节拍的派发（裁定附加约束）。
			qm := GetCAQueueManager()
			taskengine.RunTicker(rc.Ctx, 100*time.Millisecond, qm.WakeCh(), func(ctx context.Context) {
				qm.DispatchOnce(ctx)
				certIssuanceRescanStep(ctx)
				certIssuanceHeartbeat(time.Now(), qm.StatusSnapshot)
			})
			return nil
		},
		// 只读投影（CAQueueStatusSnapshot）：有在途执行或待派发任务时镜像
		// running，任务监控把签发队列活动呈现为「运行中」；空闲返回空串回落
		// 引擎执行实态（词表归一见 taskmonitor：非 idle/running/failed 值不得
		// 直通状态列，故计数细节不入镜像词）。
		StatusFn: func() string {
			if snap := GetCAQueueManager().StatusSnapshot(); snap.Running > 0 || snap.Pending > 0 {
				return "running"
			}
			return ""
		},
	})

	// 集群同步：真实生命周期常驻（2026-10-03 裁定：主从两角色纳入引擎统一
	// 生命周期，状态镜像废除）。Run 体按角色分流：
	// · 从节点=同步轮询（原样——daemonLifecycleRun 挂 SyncService 起停，
	//   内部 Halted/Resume 状态机全保留，幂等守卫吸收 lifecycle 直调与
	//   daemon 挂钩的双调用）；
	// · 主节点=服务面巡检（真实工作体——节点在线/版本滞后巡检，日志零
	//   噪音口径见 cluster_masterserving.go）。
	// RunsOn=RoleAny + RestartOnRoleFlip：两角色同启停语义（调度开关/引擎
	// 生命周期一致）；角色翻转换代重启使 Run 分支与角色同步切换；boot/
	// 停止/成功/失败行与 tasks/cluster-sync.log 两角色共写（各节点本地文件）。
	mustRegisterTask(te, taskengine.Descriptor{
		ID:                "cluster-sync",
		Family:            "cluster",
		Name:              "集群同步",
		Description:       "集群同步服务：从节点按配置间隔轮询主节点快照并增量回放；主节点巡检集群服务面（节点在线/版本滞后）。启停真实生效",
		Category:          "集群",
		Kind:              taskengine.KindDaemon,
		RunsOn:            taskengine.RoleAny,
		RestartOnRoleFlip: true,
		Run:               clusterSyncDaemonRun,
		StatusFn:          clusterSyncStatusMirror,
	})

	// ============ 定时（3）============

	// 规则与情报库更新：CRS / IP2Region / 威胁情报 / 爬虫地址四个库的自动更新合并为一个
	// 排程任务（2026-12-22 用户裁定「任务聚合全部采纳」）。每个库的自动更新开关、状态、
	// 版本、手动更新与日志都还在规则集页面；这里只合并引擎层的排程行。合并任务的排程槽 =
	// 开启中的库里最早的下一个槽，一轮只执行开启且到期的库（见 taskengine_library_update.go）。
	wireSecurityLibraryFamilies()
	mustRegisterTask(te, taskengine.Descriptor{
		ID: SecurityLibraryUpdateTaskID, Family: "security", Name: "规则与情报库更新",
		Description: "按各库自己的排程更新 CRS 规则库、IP2Region 地理库、威胁情报库与爬虫地址库（每个库的开关、排程与更新日志在规则集页面各自管理）",
		Category:    "安全防护", Kind: taskengine.KindScheduled, RunsOn: taskengine.RoleMasterOnly, Cancelable: true,
		NextSlotFn: securityLibraryNextSlot,
		EnabledFn:  securityLibraryAnyEnabled,
		StatusFn: func() string {
			if securityLibraryAnyRunning() {
				return "running"
			}
			return ""
		},
		CancelHook: securityLibraryCancelAll,
		Run:        runSecurityLibraryUpdateTask,
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID: "autoban", Family: "security", Name: "自动封禁",
		Description: "按固定窗口统计 WAF 安全事件（口径可配：拦截/检测/全部），同一 IP 计数达阈值即写入“自动封禁名单”并在到期后自动解封；默认观察模式仅记录建议不封禁。计数数据源=安全事件采集提交点（仅主节点）",
		Category:    "安全防护", Kind: taskengine.KindPeriodic, RunsOn: taskengine.RoleMasterOnly,
		IntervalFn: func() time.Duration { return time.Minute },
		// 无 EnabledFn（2026-10-14 用户裁定）：调度唯一前提=业务启用（PUT
		// 保存联动启停+启动按库实态对齐）；挂 EnabledFn 会让域 E 调度门在
		// 调度面静默拦截，到不了 Run 体业务门（未启用空转无落痕）。启停语义
		// 全在调度开关+事件页业务开关。
		Run: func(rc taskengine.RunContext) error {
			return RunAutobanCycle(rc)
		},
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID: "auto-backup", Family: "backup", Name: "自动备份",
		Description: "按排程把全量配置打包为 lbbak 落盘 backup 目录（含 CRS/IP2Region/威胁库数据文件），保留份数自动清理",
		Category:    "备份", Kind: taskengine.KindScheduled, RunsOn: taskengine.RoleMasterOnly,
		NextSlotFn: func() time.Time {
			if t, ok := nextAutoBackupSlot(time.Now()); ok {
				return t
			}
			return time.Time{}
		},
		EnabledFn: func() bool { // 业务开关门（备份未启用=已停止——展示+调度面跳过）
			// 消费带留痕的开关单源（读失败首报 warn + 恢复 info）：引擎先求值
			// EnabledFn 再求值 NextSlotFn，读错即短路——裸 loadAutoBackupSettings
			// 会让库故障窗口静默停摆（零执行/零失败行/零日志，与用户关闭同形）。
			// known=false（不可判定）fail-closed 为关，下一 tick 重新求值。
			enabled, known := AutoBackupEnabledState()
			return known && enabled
		},
		Run: func(rc taskengine.RunContext) error {
			if rc.Trigger == "manual" {
				exec := currentAutoBackupExecutor()
				if exec == nil {
					return errors.New("备份执行器未就绪")
				}
				return exec(rc.Ctx, "manual", rc.Operator, rc.RunID)
			}
			return runAutoBackupScheduled(rc.Ctx, rc.RunID)
		},
	})

	// ============ 触发（1）============

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          "startup:config-load",
		Family:      "startup",
		Name:        "系统配置载入",
		Description: "启动时从数据库装载运行态：规则库（CRS 种子/对账）→ 证书文件物化 → Caddy 配置渲染与应用（失败回退最后已知正确配置）。完成前面板不监听",
		Category:    "系统",
		Kind:        taskengine.KindOneshot,
		RunsOn:      taskengine.RoleAny, // R3：BootSync 仅 RoleAny（注册期强制；启动执行面无角色语义）
		BootSync:    true,               // B1（后裁定）：启动执行=引擎同步触发（面板监听前完成）
		Run: func(rc taskengine.RunContext) error {
			// caddy-restart=Caddy 崩溃自愈 watcher 经引擎调度
			// （曾 watcher 直调执行体绕过引擎——task_runs/单飞/日志双行）。
			if rc.Trigger != "manual" && rc.Trigger != "startup" && rc.Trigger != "caddy-restart" {
				// 未知触发来源必须响亮失败：静默 return nil 会落一条 success
				// 行却零动作（silent success），与装配缺陷可观测口径相反。
				return fmt.Errorf("未知触发来源 %q", rc.Trigger)
			}
			if configLoadRerun == nil {
				return errors.New("配置重载未接线")
			}
			return configLoadRerun(rc.Operator) // 启动与手动同体（2026-09-29 裁定）；operator 归因
		},
	})

	// ============ 手动触发语义 + 默认调度启动 ============

	// 手动触发=类型派生（2026-10-11 用户裁定，取代 SetManualRun 白名单——
	// config-watchdog 曾被白名单遗漏致循环任务无「运行」操作）：
	// 定时/循环/触发均可手动调度；常驻族恒不可（启停即可，启停由调度开关+重启承担）。

	// 默认调度启动（本文件内置清单；运行期族 4 个的默认启动在
	// registerRuntimeLifecycleTasks 内同口径执行）：
	// - 循环共 4 个：本清单 StartLoop 2 个（maintenance-retention/expiry-check
	//   ——后者是强制安全任务，偏好停止态不拦截）；autoban 由业务开关对齐
	//   启停；crowd-telemetry-report 由业务驱动对齐拉起，不在本清单（规则命中
	//   统计已并入 cloud-agent 子步骤，无独立调度面）
	// - 常驻共 11 个，本清单启动 6 个（系统启动即运行；关闭调度=启动也不运行；
	//   其余 4 个运行期常驻在 registerRuntimeLifecycleTasks 启动——rollup 预热
	//   已并入本清单 security-events-ingestion 的循环）
	// - 定时共 5 个，本清单启动 3 个（security-library-update/auto-backup——
	//   EnabledFn/NextSlotFn 内含开关判断；notification-daily-report；
	//   rule-pack-update/cloud-backup 不在本清单——前者由授权∩逐源自动更新
	//   开关对齐，后者由业务开关对齐；节点统计上报已并入 cluster-sync 从节点
	//   循环，2026-12-23 用户裁定任务聚合）
	// 默认启动前先读偏好——显式停止的 daemon 必须在任何
	// StartLoop 副作用（启动记录/首轮执行）之前跳过；否则先启动再 StopLoop
	// 会留下假启动记录并可能实际跑一轮。
	registerNotificationTasks(te)
	// 任务即服务：通知出站发送闸门注入调度器真实运行态（engine.IsRunning），
	// 停止连接任务=发送直接失败；notify 不反向依赖 services，经探针倒置。
	notify.SetTaskRunningProbe(te.IsRunning)
	// 迁移失败的旧 ID 交给 applyTaskLoopPrefs：残留清理跳过（旧行保留到下次
	// 装配重试迁移——迁移写失败+旧行被删=用户显式选择永久丢失）。
	taskLoopPrefs, prefMigrationFailedOld := loadTaskLoopPrefsWithMigrationFailures()
	// 装配期服务屏障：部署面常驻任务（cert-issuance）的 Run 体起步即真实接管
	// 服务（cert-issuance → StartACME → CA 队列/证书部署重试 → Caddy /load），
	// 而本循环先于 startup:config-load（规则库载入 → 证书物化 → Caddy
	// 渲染/应用）执行。schedPaused 只覆盖 tick 与执行登记（启动执行面唯一豁免
	// 是 BootSync），常驻族启停由 loopEnabled 与角色门管理，故须单独用同一道
	// 配置屏障（configImportHoldActive 单源门）挡住部署面：屏障期内只登记启动
	// 意图，BootSync 完成后 EndConfigImportHold 兑现。不扩大 schedPaused 作用域
	// ——混入装配暂停会让两种语义纠缠并影响 pendingRestart 通道。
	// 屏障实际只拦部署面（startCertIssuanceLifecycle 与 caqueue 的
	// configImportHoldActive 门）：security-events-ingestion（只读尾读）与
	// cluster-sync 照常先启动（行为与引入屏障前一致；从节点快照应用由快照
	// 应用自身收敛），不得据此宣称「全部常驻族被挡在配置载入之后」。
	BeginConfigImportHold()
	for _, id := range []string{
		maintenanceRetentionTaskID,
		expiryCheckTaskID,
		"security-events-ingestion", "cert-issuance", "cluster-sync",
		SecurityLibraryUpdateTaskID, "auto-backup",
		// 通知中心（2026-11-18）：投递常驻/日报定时/QQ+飞书长连出站
		"notification-delivery", "notification-daily-report",
		"qq-bot-connection", "feishu-bot-connection",
	} {
		// 强制安全任务不吃偏好停止态（API Key 临期预警并入后 expiry-check 是
		// 唯一一个；套用阶段同门再保底一次）。
		if !IsMandatorySafetyTask(id) {
			if enabled, found := taskLoopPrefs[id]; found && !enabled {
				continue
			}
		}
		te.StartLoop(id)
	}
	// 导入哨兵行崩溃窗口自愈必须先于首槽武装：导入事务提交后、提交后 CAS
	// 清理前进程被 SIGKILL/OOM/驱逐时，哨兵行（version=哨兵串、auto_update=0）
	// 会永久残留——版本页显示哨兵串，且 INSERT OR IGNORE 挡住补种、auto_update=0
	// 挡住武装，该库自动更新永久停摆。启动是崩溃后唯一的恢复入口（进程已死），
	// 故只在启动路径修复，不影响导入成功路径的「rearm 后 CAS 删除」顺序
	//（那一步依赖哨兵形态未被改写）。
	//
	// 两项都是主节点写面：从端版本行是主端镜像，本地改写会被快照覆盖或制造
	// 假状态（与 normalizeInterruptedUpdateStatuses 同口径）。角色读失败按
	// 从节点跳过（fail-closed，与上方角色种子一致）——主节点自身的启动路径
	// 会完成同一修复/武装。
	if roleMaster {
		healSecurityVersionImportSentinels()
		// 首槽武装先落默认源/版本行，随后的业务开关同步才能读到全新库的
		// 默认启用态（否则 ErrNoRows 被 fail-closed 误译为关闭并 StopLoop）。
		armSecurityLibraryFirstSlots()
	}
	// 套用用户显式启停偏好——覆盖默认启动清单（停止态不复活；
	// 用户主动开启的默认关闭任务恢复调度）；业务驱动任务跳过。
	// 复用上方已读取的偏好快照，不再二次查表。
	// 运行期常驻族（metrics 采集/清理、caddy-restart 监听、限流桶清扫、
	// API-Key 用量落盘、日志阈值、时区刷新）——标准 v2.2 §6.5 归口项；
	// rollup 预热已并入 security-events-ingestion 的循环子步骤（2026-12-23 用户
	// 裁定任务聚合）。描述符与工作体在同包 taskengine_wire_runtime.go。注册必须先于
	// 偏好套用并消费同一份偏好快照：显式停止的 daemon 注册即保持停止；偏好行
	// 也因此已归属注册表内任务，不会被套用阶段当注册表外残行清理。
	registerRuntimeLifecycleTasks(te, taskLoopPrefs)
	// 云端任务族（专业版：纳管代理/商业情报库/规则包/众包上报/版本检查）——
	// 同样先于偏好套用注册并消费同一份偏好快照。
	registerAppUpgradeTask(te)
	registerLazySoftTasks(te, taskLoopPrefs)
	applyTaskLoopPrefs(te, taskLoopPrefs, prefMigrationFailedOld)
	// 授权任务先按有效特性对齐；业务驱动任务随后按自己的开关对齐，
	// 因此云备份/众包不会因 Pro 激活被隐式开启。
	SyncEntitlementTaskDrivers()
	// 业务驱动任务启动均按业务实态对齐（唯一清单见 businessTaskDrivers）。
	SyncBusinessTaskDrivers()
	// BootSync 任务同步执行（startup:config-load——面板监听前完成，
	// 替代 main.go 直调+legacy startupPhase 记录旁路）
	te.RunBootSyncTasks()
	// 配置载入完成：解除装配期服务屏障，兑现常驻族被延迟的服务启动
	// （CA 队列/证书部署重试），此后常驻族才真正接管部署面。
	EndConfigImportHold()
	// BootSync 完成后解除 tick 暂停——此前 ticker 在
	// NewEngine 即起跑，周期/定时任务可在配置载入前执行首轮。
	te.ResumeScheduling()
	startRoleReconciler(te)
	return te
}

// startRoleReconciler 把引擎角色对账从用户可停止的 config-watchdog 中解耦
// 看门狗被停后，播种失败/角色漂移仍能每 60s 自愈。
// 每次 InitTaskEngine 启动一个并绑定该代引擎；全局换代或本代停止后退出。
var roleReconcilerInterval = 60 * time.Second

// roleReconcilerState 当前代对账 goroutine 的退出信号（StopTaskEngine 关停
// 等待用；引擎代际绑定，快速重建时只登记最新一代）。
var roleReconcilerState struct {
	sync.Mutex
	engine *taskengine.Engine
	done   chan struct{}
}

func startRoleReconciler(te *taskengine.Engine) <-chan struct{} {
	done := make(chan struct{})
	roleReconcilerState.Lock()
	roleReconcilerState.engine = te
	roleReconcilerState.done = done
	roleReconcilerState.Unlock()
	go func() {
		defer close(done)
		//scope-exempt: engine-reconciler —— §6.4 引擎附属对账循环（代际停机：te.Done()/IsStopped 即退；关停经 roleReconcilerState 有界排空）
		ticker := time.NewTicker(roleReconcilerInterval)
		defer ticker.Stop()
		for {
			select {
			case <-te.Done():
				// 本代引擎停止完成：立即退出（不再等下一个对账周期）。
				return
			case <-ticker.C:
				// 不能每 tick 重读全局后继续运行——StopTaskEngine
				// 置 nil 后快速 Init 会让旧 goroutine 误认新引擎而永久泄漏。
				if TaskEngine() != te || te.IsStopped() {
					return
				}
				reconcileTaskEngineRoleFor(te)
				// 业务驱动调度对齐的读失败重试：复用 60s 对账周期，
				// 读恢复即把上一次保持的调度态收敛到业务实态。
				retryPendingBusinessTaskDrivers()
			}
		}
	}()
	return done
}

// roleReconcilerDoneFor 返回绑定到指定引擎代际的对账退出信号（无则 nil）。
func roleReconcilerDoneFor(te *taskengine.Engine) <-chan struct{} {
	roleReconcilerState.Lock()
	defer roleReconcilerState.Unlock()
	if roleReconcilerState.engine != te {
		return nil
	}
	return roleReconcilerState.done
}

// businessTaskDriver 业务开关与引擎调度同步的唯一任务清单条目。
// 启动装配与任务监控只读门共用，禁止在 handler 另维护第二份 ID 列表。
// stateFn 返回 (enabled, known)：known=false=启用状态不可判定（读库失败）——
// 对齐必须保持上一次生效的调度态，不得把一次读失败固化为调度关闭。
// globalAutoUpdatePrefix 是走 globalTaskAutoUpdateState 的任务登记的
// global_config 列前缀（setGlobalTaskAutoUpdate 写侧按此前缀反查任务 ID，
// 单源查表；版本表族走 versionTableAutoUpdateState，留空）。
type businessTaskDriver struct {
	id                     string
	globalAutoUpdatePrefix string
	stateFn                func() (enabled, known bool)
}

var businessTaskDrivers = []businessTaskDriver{
	// 四个规则 / 情报库合并为一个排程任务后，每个库的开关仍各自登记（setter 按
	// global_config 列前缀反查到这里），但它们驱动的是同一个合并任务，调度态取
	// 「四个库里有没有开启的」——关掉一个库不影响其余库的调度，全部关闭才停。
	{id: SecurityLibraryUpdateTaskID, globalAutoUpdatePrefix: "threat", stateFn: securityLibraryAnyEnabledState},
	{id: SecurityLibraryUpdateTaskID, stateFn: securityLibraryAnyEnabledState},
	{id: SecurityLibraryUpdateTaskID, stateFn: securityLibraryAnyEnabledState},
	{id: SecurityLibraryUpdateTaskID, globalAutoUpdatePrefix: "crawler", stateFn: securityLibraryAnyEnabledState},
	{id: "auto-backup", stateFn: AutoBackupEnabledState},
	{id: AutobanTaskID, stateFn: autobanEnabledState},
	// 众包情报上报已并入 cloud-agent 子步骤（2026-12-24 用户裁定任务聚合）：资格门在
	// 子步骤内按节拍判定（crowdTelemetryAdmitted），不再是独立的业务驱动任务。
	// 云备份：调度唯一前提=设置开启且授权含云端能力并有节点凭据。
	{id: CloudBackupTaskID, stateFn: CloudBackupEnabledState},
}

// businessTaskIDForAutoUpdatePrefix global_config 自动更新列前缀 → 业务驱动
// 任务 ID，唯一映射在 businessTaskDrivers（globalAutoUpdatePrefix 列）。
func businessTaskIDForAutoUpdatePrefix(prefix string) (string, bool) {
	for _, driver := range businessTaskDrivers {
		if driver.globalAutoUpdatePrefix == prefix {
			return driver.id, true
		}
	}
	return "", false
}

// businessDriverSyncPending 上一次对齐存在不可判定的读取（未落任何调度
// 动作）——由 60s 角色对账周期重试，读恢复即收敛到业务实态。无待重试时
// 周期对账不重复对齐（避免每 60s 无意义地重写调度开关）。
var businessDriverSyncPending atomic.Bool

// businessDriverSyncMu 串行化整次对齐：pending 是「本次全量遍历的结论」，
// 并发调用方（配置导入提交 / 60s 对账重试）交错时后写的 Store 会覆盖前者——
// 一次全部读成功的对齐可以把另一方「某驱动读失败」置位的重试标记清除，该
// 驱动的调度态从此停在旧值直到下次角色翻转/导入/重启。串行化后最后完成的一
// 次遍历必然是完整的，其结论对整个驱动集成立。
var businessDriverSyncMu sync.Mutex

// SyncBusinessTaskDrivers 按当前 DB 实态统一对齐业务驱动任务调度
// （businessTaskDrivers 清单 8 行：四个规则/情报库各一行折算到同一合并任务 +
// auto-backup/autoban/crowd-telemetry-report/cloud-backup——去重后五个任务）。
// 启动装配、配置导入、无待重试时的周期对账与 Promote 共用，避免只恢复其中
// 一族。读失败（known=false）的任务保持现有调度态并登记重试：tick 侧
// EnabledFn 本身 fail-closed（本轮不跑、下轮重新求值），无需在对齐层
// 再写一个持续到重启的关闭态。
func SyncBusinessTaskDrivers() {
	businessDriverSyncMu.Lock()
	defer businessDriverSyncMu.Unlock()
	pending := false
	for _, driver := range businessTaskDrivers {
		enabled, known := driver.stateFn()
		if !known {
			pending = true
			continue
		}
		syncTaskLoop(driver.id, enabled)
	}
	businessDriverSyncPending.Store(pending)
}

// retryPendingBusinessTaskDrivers 周期对账入口：仅在上一次对齐有读失败时
// 重新对齐（读恢复即把调度态收敛到业务实态）。
func retryPendingBusinessTaskDrivers() {
	if businessDriverSyncPending.Load() {
		SyncBusinessTaskDrivers()
	}
}

// businessTaskDriverOf 按 ID 取业务驱动清单条目（唯一清单见
// businessTaskDrivers）。
func businessTaskDriverOf(id string) (businessTaskDriver, bool) {
	for _, driver := range businessTaskDrivers {
		if driver.id == id {
			return driver, true
		}
	}
	return businessTaskDriver{}, false
}

// IsBusinessDrivenTask 返回任务是否只能由对应业务页开关驱动调度。
func IsBusinessDrivenTask(id string) bool {
	_, ok := businessTaskDriverOf(id)
	return ok
}

// applyBusinessTaskLoop 业务开关 setter 的调度应用入口：与
// SyncBusinessTaskDrivers 共用 businessDriverSyncMu，串行化「单点应用」与
// 「整轮对齐」。fallbackEnabled 只是读库失败时的回退值（调用方刚提交的值）。
//
// setter 提交 DB 后直接调 syncTaskLoop 会与整轮对齐交错：对齐先读旧态 →
// setter 提交并应用新态 → 对齐再应用旧态，最终「库已新、loop 仍旧」且
// businessDriverSyncPending=false（对齐全部读数成功），60s 对账不会纠正。
// DB 写入保持在锁外（锁只保护「读实态并应用」这一段）。
//
// 应用值同样必须来自锁内读库，而不是调用方参数：两个方向相反的开关请求
// 并发时提交顺序与应用顺序无关（OFF 先提交、ON 后提交，但 OFF 的应用段可能
// 后进锁）——按调用方参数应用会让最后一次应用落在过期意图上，留下「库=开 /
// loop=关」的持久错态（四族 Scheduled 零投递，且两端读数成功、无重试纠正）。
// 锁内读库后，最后一次应用恒等于应用时刻的库值，交错只产生与库一致的终态。
func applyBusinessTaskLoop(id string, fallbackEnabled bool) {
	businessDriverSyncMu.Lock()
	defer businessDriverSyncMu.Unlock()
	// 四个规则 / 情报库合并为一个排程任务：库的 setter 仍按库名（threat / crs /
	// ip2region / crawlerbot-update）报上来，这里统一折算到合并任务——否则会去启停
	// 一个已不存在的任务 id（空操作），表现为「开关写进了库、调度没动」。
	if merged, ok := securityLibraryTaskForLibrary(id); ok {
		id = merged
	}
	enabled := fallbackEnabled
	if driver, ok := businessTaskDriverOf(id); ok {
		if state, known := driver.stateFn(); known {
			enabled = state
		} else {
			businessDriverSyncPending.Store(true)
		}
	}
	syncTaskLoop(id, enabled)
}

// syncTaskLoop 将业务开关直接映射为引擎调度开关：开启自动更新=StartLoop，
// 关闭=StopLoop。所有规则库 setter 与任务监控 toggle 共用此单一动作。
func syncTaskLoop(id string, enabled bool) {
	te := TaskEngine()
	if te == nil {
		return
	}
	if enabled {
		te.StartLoop(id)
	} else {
		te.StopLoop(id)
	}
}

// applyPromoteTaskSideEffects 升主后的任务面收尾单源（集群 Promote 与角色
// 对账的升主分支共用）：
//   - 按库实态统一对齐业务驱动任务的调度（开启启用、关闭停止；清单 8 行
//     去重后五个任务，见 SyncBusinessTaskDrivers 注释）；
//   - 补重装四个规则库首槽：从节点期间规则库更新任务由角色门停跑，版本行
//     可能残留「auto_update 开、next_update 空」形态——不重装则 NextSlotFn
//     永不到期，升主节点静默停更，只能靠重启恢复。
//
// 只在这一处增删收尾步骤：两条升主路径分头维护会漏项（对账升主曾漏掉两项）。
func applyPromoteTaskSideEffects() {
	SyncBusinessTaskDrivers()
	RearmSecurityLibrarySlots()
}

// WakeCertWaitingCAForEnqueuedJob 已知任务入队成功时的唤醒（补扫已并入
// cert-issuance 泵节拍——这里把补扫标记为待执行，泵下一拍即补扫）。
// 不重查 certJobsActive：队列可能在本调用前已快速失败并把状态置 failed，
// 但「入队成功」本身即真实工作——重查会把刚入队的工作误判为无活而漏唤醒。
func WakeCertWaitingCAForEnqueuedJob() {
	markCertWaitingCARescanRequested()
}

// CertJobsActive 是 certJobsActive 的导出入口（导入恢复链唤醒判据消费）：
// failed+冷却窗口行属在途信号，导入 finish 归一/重排后按有活唤醒补扫。
func CertJobsActive() bool { return certJobsActive() }

// ResumeSyncIfUserEnabled 是 handler 侧同步复活的唯一门控入口：用户停止态
// （loop_on=false）不得复活 Halted 同步循环（task-engine 标准 §5——服务层
// restoreClusterSyncSchedulingAfterDemote 同口径；此前 handler 裸 Resume
// 把服务层守门结果推翻，同步在无调度状态运行且与「切从后不会同步」审计矛盾）。
// 开启态委托 SyncService.Resume（Halted 拉起/非 Halted 唤醒幂等）。
func ResumeSyncIfUserEnabled(resume func()) {
	te := TaskEngine()
	if te != nil {
		if meta, ok := te.Lookup("cluster-sync"); ok && !meta.LoopOn {
			return
		}
	}
	resume()
}

func clusterSyncStatusMirror() string {
	te := TaskEngine()
	if te == nil || te.IsMaster() || syncLifecycleHalted == nil || !syncLifecycleHalted() {
		return ""
	}
	return string(TaskStatusFailed)
}

// clusterSyncDaemonRun 集群同步 daemon 的 Run 体（从 InitTaskEngine 的描述符
// 闭包抽出，便于对「引擎句柄固定」契约直接钉测）。
// 先固定引擎句柄再读角色——StopTaskEngine 在
// engine.Stop() 的 drain 超时后置全局 taskEngine=nil，daemon goroutine 若在
// 超时后首次进入 Run，裸读全局会 nil 解引用 panic（同族 expiry-check /
// cert-issuance 泵工作体已按 固定句柄）。句柄为空=引擎已停机/换代
// 直接退出，不得把「无引擎」误判成从节点去拉起同步生命周期。
func clusterSyncDaemonRun(rc taskengine.RunContext) error {
	te := TaskEngine()
	if te == nil {
		return nil
	}
	if te.IsMaster() {
		return masterSyncServingLifecycleRun(rc)
	}
	return daemonLifecycleRun(rc, syncLifecycleStart, syncLifecycleStop)
}

// StopTaskEngine 进程退出收尾：先原子摘除全局代际（后台读取方立即看到
// nil，不再触达正在 drain 的实例），再停引擎并等待角色对账 goroutine 退出
// （绑定本代的 done 信号；超时仅告警——关停等待不得被后台 DB 读无限拖住）。
func StopTaskEngine() {
	te := taskEnginePtr.Swap(nil)
	if te == nil {
		return
	}
	te.Stop()
	if done := roleReconcilerDoneFor(te); done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			log.Printf("WARNING: services: 任务引擎角色对账未在关停等待期内退出（后台 goroutine 随进程回收）")
		}
	}
}

// RearmSecurityLibrarySlots 幂等重装四个规则库首槽。
// 配置导入/还原提交后调用（引擎装配期已过）：导入包可能携带「auto_update
// 开启但 next_update 为空」的行——不重装则 NextSlotFn 永不到期，只能靠重启
// 恢复。已有槽的行、开关关闭的行一律不动；不重启引擎、不动运行中 Run。
func RearmSecurityLibrarySlots() {
	armSecurityLibraryFirstSlots()
	// 业务侧重排槽后清空引擎槽消费水位（显式复位入口）：导入包可能重写
	// next_update，旧 schedDoneSlot/失败退避会继续压住新预约。
	if te := TaskEngine(); te != nil {
		// 四个库合并为一个排程任务后只需复位这一个任务的槽消费水位。
		te.ResetScheduleProgress(SecurityLibraryUpdateTaskID)
	}
}

// SecurityVersionImportSentinel 标记配置导入为「未导入版本表且导入前无行」
// 临时插入的占位版本串。写侧在 handlers（导入事务插入 + 提交后 CAS 删除），
// 读侧自愈在 armSecurityLibraryFirstSlots——单源常量，两侧不得各写一份字面量。
const SecurityVersionImportSentinel = "__lazy_balancer_import_seed__"

// healSecurityVersionImportSentinels 启动期修复导入哨兵行崩溃残留：把
// version=SecurityVersionImportSentinel 的行改写为内置种子版本并重新打开
// auto_update（与「未导入=零行，由 rearm 补真实种子」的终态一致）。幂等：
// 非哨兵行零改动；读/写失败仅告警（下次启动重试，不阻断启动）。
func healSecurityVersionImportSentinels() {
	database := db.DB
	if database == nil {
		return
	}
	for _, tc := range []struct{ table, seedVersion string }{
		{"security_crs_version", CRSBundledVersion},
		{"security_ip2region_version", "unknown"},
	} {
		if _, err := database.Exec(`UPDATE `+tc.table+` SET version=?, auto_update=TRUE WHERE id=1 AND version=?`, tc.seedVersion, SecurityVersionImportSentinel); err != nil {
			Logf("warn", "启动自愈：%s 导入哨兵行改写失败: %v", tc.table, err)
		}
	}
}

// armSecurityLibraryFirstSlots 四个规则库首槽武装
// auto_update 开且 next_update 空的行写入下一排程槽（versionTableNextSlot/
// threatNextSlot 与既有排程写侧同函数同口径）。已有槽的行、开关关闭的行
// 一律不动；武装失败仅告警不阻断启动（下一排程保存路径会自愈）。
func armSecurityLibraryFirstSlots() {
	database := db.DB
	if database == nil {
		return
	}
	now := time.Now().UTC()
	// 版本表两族（CRS/IP2Region）：单行表——行可能尚未由管理器种子
	//（ensureCRSVersionRow 在管理器初始化时执行，时序晚于本函数），先补行再补槽。
	for _, tc := range []struct{ table, seedVersion string }{
		{"security_crs_version", CRSBundledVersion},
		{"security_ip2region_version", "unknown"},
	} {
		if _, err := database.Exec(`INSERT OR IGNORE INTO `+tc.table+` (id, version, auto_update) VALUES (1, ?, TRUE)`, tc.seedVersion); err != nil {
			Logf("warn", "首槽武装：%s 种子行写入失败: %v", tc.table, err)
			continue
		}
		var autoUpdate int
		var nextUpdate string
		if err := database.QueryRow(`SELECT COALESCE(auto_update,1), COALESCE(next_update,'') FROM `+tc.table+` WHERE id=1`).Scan(&autoUpdate, &nextUpdate); err != nil {
			// 读失败与同函数写失败同口径留痕：静默 continue 会让启动武装
			// 跳过无排障信号（自动更新停摆无从定位）。
			Logf("warn", "首槽武装：%s 版本行读取失败（本轮跳过武装）: %v", tc.table, err)
			continue
		}
		if autoUpdate != 1 || nextUpdate != "" {
			continue
		}
		if _, err := database.Exec(`UPDATE `+tc.table+` SET next_update=? WHERE id=1`, versionTableNextSlot(tc.table, now)); err != nil {
			Logf("warn", "首槽武装：%s 写入 next_update 失败: %v", tc.table, err)
		}
	}
	// 威胁源族：三行源表，仅武装启用更新的源
	ArmThreatFirstSlots()
	armCrawlerFirstSlots()
}

// ArmThreatFirstSlots 威胁源首槽武装：开启业务或逐源启用时，空 next_update
// 的启用源写入威胁排程槽，避免 NextSlotFn 永不到期。
// 只武装注册表内的源（与读侧槽域同源）：注册表外启用行的槽没有任何推进
// 写点，武装它会让读侧「最早槽」被排除后仍留下无意义的惰性槽，并与启动期
// 清理互相抵消（清空→武装补回→下次启动再清空）。
func ArmThreatFirstSlots() {
	database := db.DB
	if database == nil {
		// 同族 DB 入口的 nil 守卫：装配缺失时静默返回（无调度可武装），
		// 不得 panic 到调用方（handlers/security_threat、services/threatupdate）。
		return
	}
	if !ThreatAutoUpdateEnabled() {
		return
	}
	nameClause, args := sourceNameSetClause("name", threatSourceRegistryNames(), false)
	args = append([]any{threatNextSlot(time.Now().UTC())}, args...)
	if _, err := database.Exec(`UPDATE security_threat_sources SET next_update=? WHERE update_enabled=1 AND COALESCE(next_update,'')=''`+nameClause, args...); err != nil {
		Logf("warn", "首槽武装：security_threat_sources 写入 next_update 失败: %v", err)
	}
}
