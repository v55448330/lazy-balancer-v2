package services

// 四个规则 / 情报库在合并任务里的登记：每个库的开关、排程槽、取消、在途状态与执行体
// 都是从原先各自的独立任务原样搬过来的闭包——合并只改排程行数，不改任何一个库的行为。
// 各库的日志仍写各自的 tasks/<库>.log（规则集页的「更新日志」读的就是这些文件）。

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// wireSecurityLibraryFamilies 登记四个库。在引擎装配前调用；幂等（重复调用结果一致）。
// 不依赖「别处已经调用过」：所有读登记表的入口都经 ensureSecurityLibraryFamilies，
// 在任何装配路径（含只建引擎、不经 InitTaskEngine 的嵌入 / 测试）下登记表都可用。
var securityLibraryFamiliesOnce sync.Once

func ensureSecurityLibraryFamilies() {
	securityLibraryFamiliesOnce.Do(wireSecurityLibraryFamilies)
}

func wireSecurityLibraryFamilies() {
	registerSecurityLibraryFamilies([]securityLibraryFamily{
		{
			id:           "threat",
			enabled:      ThreatAutoUpdateEnabled,
			enabledState: func() (bool, bool) { return globalTaskAutoUpdateState("threat") },
			nextSlot:     func() time.Time { return parseUTCSlot(earliestThreatNextUpdate()) },
			cancel: func() bool {
				return GetThreatUpdateManager() != nil && GetThreatUpdateManager().CancelRunning()
			},
			status: func() string {
				if m := GetThreatUpdateManager(); m != nil && m.StatusSnapshot().Running {
					return "running"
				}
				return ""
			},
			run: func(rc taskengine.RunContext) error {
				m := GetThreatUpdateManager()
				if m == nil {
					// manager 初始化必须前置于 InitTaskEngine——曾 return nil
					// 使 due 槽落 success（装配顺序缺陷被静默吞掉，威胁库永不更新）。
					return errors.New("威胁库管理器未初始化（InitThreatUpdateManager 必须先于 InitTaskEngine）")
				}
				// 直接执行（manager 内部自带总闸/单飞/到期源筛选）；demote/中止
				// 语义不再失真为 success——映射引擎 skipped 终态。
				if err := m.RunUpdate(rc.Trigger, &rc); err != nil {
					return err
				}
				if m.StatusSnapshot().Outcome == "skipped" {
					return taskengine.ErrTaskSkipped
				}
				if m.StatusSnapshot().Outcome == "cancelled" {
					// 用户取消确定性映射 cancelled 终态——manager 取消先于引擎
					// ctx 取消落定，仅靠 ctx.Err() 判定存在竞态窗（误记 success）。
					return taskengine.ErrRunCancelled
				}
				return nil
			},
		},
		{
			id:           "crs",
			enabled:      func() bool { return versionTableAutoUpdateEnabled("security_crs_version") },
			enabledState: func() (bool, bool) { return versionTableAutoUpdateState("security_crs_version") },
			nextSlot:     func() time.Time { return parseUTCSlot(versionTableNextUpdate("security_crs_version")) },
			cancel:       func() bool { m := GetCRSUpdateManager(); return m != nil && m.CancelRunning() },
			status:       crsUpdateRunningStatus,
			run:          runCRSUpdateFamily,
		},
		{
			id:           "ip2region",
			enabled:      func() bool { return versionTableAutoUpdateEnabled("security_ip2region_version") },
			enabledState: func() (bool, bool) { return versionTableAutoUpdateState("security_ip2region_version") },
			nextSlot:     func() time.Time { return parseUTCSlot(versionTableNextUpdate("security_ip2region_version")) },
			cancel:       func() bool { m := GetIP2RegionUpdateManager(); return m != nil && m.CancelRunning() },
			status:       ip2RegionUpdateRunningStatus,
			run:          runIP2RegionUpdateFamily,
		},
		{
			id:           "crawlerbot-update",
			enabled:      CrawlerAutoUpdateEnabled,
			enabledState: func() (bool, bool) { return globalTaskAutoUpdateState("crawler") },
			nextSlot:     func() time.Time { return parseUTCSlot(earliestCrawlerNextUpdate()) },
			// 爬虫族原先就没有取消钩子与在途状态（见原独立任务）：保持一致，不新增能力。
			run: func(rc taskengine.RunContext) error {
				return GetCrawlerUpdateManager().RunUpdate(rc.Ctx, rc)
			},
		},
	})
}

// crsUpdateRunningStatus 只采纳本进程真实在途状态：持久化活动态（进程崩溃残留/
// 集群快照回放）不属于本进程的运行，采纳即伪造「运行中」死态。
func crsUpdateRunningStatus() string {
	m := GetCRSUpdateManager()
	if m == nil || !m.IsRunning() {
		return ""
	}
	// 仅在途阶段映射 running——failed/skipped 持久终态曾落入 running，
	// 任务监控恒显「运行中」。
	if IsActiveCRSStatus(m.StatusSnapshot().Status) {
		return "running"
	}
	return ""
}

// ip2RegionUpdateRunningStatus 与 CRS 同口径，状态读库（nil 库守卫 + 读失败留痕）。
func ip2RegionUpdateRunningStatus() string {
	m := GetIP2RegionUpdateManager()
	if m == nil || !m.IsRunning() {
		return ""
	}
	// nil 库守卫——空状态 fail-closed。单次句柄快照避免判空后关停窗口再读 db.DB。
	database := db.DB
	if database == nil {
		return ""
	}
	var status string
	if err := database.QueryRow("SELECT COALESCE(update_status,'') FROM security_ip2region_version WHERE id=1").Scan(&status); err != nil {
		// 读失败不得静默：状态列会回落「执行实态」，与「确实空闲」不可区分，
		// 且排障无信号。按失败态转换留痕。
		if lvl := logStateTransition(taskIP2RegionStatusLogKey, true); lvl != "" {
			Logf(lvl, "IP2Region 更新状态读取失败（状态列按执行实态回落）: %v", err)
		}
		return ""
	}
	if lvl := logStateTransition(taskIP2RegionStatusLogKey, false); lvl != "" {
		Logf(lvl, "IP2Region 更新状态读取恢复")
	}
	if IsActiveIP2RegionStatus(status) {
		return "running"
	}
	return ""
}

// runCRSUpdateFamily CRS 族执行体（原独立任务的 Run 原样搬入）。
func runCRSUpdateFamily(rc taskengine.RunContext) error {
	if rc.Ctx != nil && rc.Ctx.Err() != nil {
		return rc.Ctx.Err()
	}
	m := GetCRSUpdateManager()
	if m == nil {
		// 响亮失败（与 threat 族同构）：return nil 会让 due 槽落 success
		// （装配顺序缺陷被静默吞掉，CRS 永不更新）且不推进排程槽——过期槽每 tick
		// 重投。失败落定+任务日志行+auto 推进槽（与 m.advanceSlotIfAuto 同口径）。
		TaskLogfWarnContext(rc.Ctx, "crs", "failed", "CRS 更新管理器未初始化（InitCRSUpdateManager 必须先于 InitTaskEngine）")
		if rc.Trigger == "auto" {
			advanceVersionSlotIfDue("security_crs_version")
		}
		return errors.New("CRS 更新管理器未初始化（InitCRSUpdateManager 必须先于 InitTaskEngine）")
	}
	done, err := m.StartUpdate(rc.Trigger, &rc)
	if err != nil {
		return err
	}
	<-done
	if snap := m.StatusSnapshot(); snap.Status == string(CRSStatusSkipped) {
		// demote 中止落 skipped 终态而非 success
		return taskengine.ErrTaskSkipped
	}
	// 排程槽未推进（写路径严格读排程失败/状态行写入失败/取消推进失败）：
	// 不得以 success 收尾——引擎会把本槽记入消费水位，该族自动更新静默停摆。
	// 按失败返回走退避重投。
	if serr := m.ScheduleSlotError(); serr != nil {
		return serr
	}
	if snap := m.StatusSnapshot(); snap.Status == string(CRSStatusCancelled) {
		// 用户取消确定性落 cancelled（引擎 ctx 取消生效前的竞态窗不再误记 success）。
		return taskengine.ErrRunCancelled
	}
	if snap := m.StatusSnapshot(); snap.Status == string(CRSStatusFailed) {
		return fmt.Errorf("CRS 更新失败: %s", snap.Message)
	}
	return nil
}

// runIP2RegionUpdateFamily IP2Region 族执行体（原独立任务的 Run 原样搬入）。
func runIP2RegionUpdateFamily(rc taskengine.RunContext) error {
	if rc.Ctx != nil && rc.Ctx.Err() != nil {
		return rc.Ctx.Err()
	}
	m := GetIP2RegionUpdateManager()
	if m == nil {
		TaskLogfWarnContext(rc.Ctx, "ip2region", "failed", "IP2Region 更新管理器未初始化（InitIP2RegionUpdateManager 必须先于 InitTaskEngine）")
		if rc.Trigger == "auto" {
			advanceVersionSlotIfDue("security_ip2region_version")
		}
		return errors.New("IP2Region 更新管理器未初始化（InitIP2RegionUpdateManager 必须先于 InitTaskEngine）")
	}
	done, err := m.StartUpdate(rc.Trigger, &rc)
	if err != nil {
		return err
	}
	<-done
	if snap := m.StatusSnapshot(); snap.Status == string(IP2RegionStatusSkipped) {
		return taskengine.ErrTaskSkipped
	}
	if serr := m.ScheduleSlotError(); serr != nil {
		return serr
	}
	if snap := m.StatusSnapshot(); snap.Status == string(IP2RegionStatusCancelled) {
		return taskengine.ErrRunCancelled
	}
	if snap := m.StatusSnapshot(); snap.Status == string(IP2RegionStatusFailed) {
		return fmt.Errorf("IP2Region 更新失败: %s", snap.Message)
	}
	return nil
}
