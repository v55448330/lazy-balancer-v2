package services

// 规则与情报库更新：四个库（CRS、IP2Region、威胁情报、爬虫地址）的自动更新合并为
// 一个排程任务（2026-12-22 约定「任务聚合全部采纳」）。合并只减少引擎层的排程行数，
// 不改变任何一个库的行为：
//
//   - 每个库的自动更新开关仍是独立的业务开关，关掉一个库不影响其余库的调度；
//   - 合并任务的排程槽 = 开启中的库里最早的下一个槽，全部关闭 = 无槽；
//   - 一轮只执行「开启且到期」的库，各库的执行体、日志文件与槽推进都沿用各自既有实现；
//   - 到期库执行后槽没有推进时本轮不得以 success 收尾——引擎会把本槽记入消费水位，
//     那个库的自动更新会静默停摆（见 securityLibraryRoundConverged）。

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// SecurityLibraryUpdateTaskID 规则与情报库更新任务。
const SecurityLibraryUpdateTaskID = "security-library-update"

// securityLibraryFamily 一个库在合并任务里的登记：开关、槽与执行体都从这里读取。
type securityLibraryFamily struct {
	// id 是库的稳定标识（threat / crs / ip2region / crawlerbot-update）；展示名归前端词条，
	// 后端不保存中文显示名（任务失败原因里用 id 指称）。
	id      string
	enabled func() bool
	// enabledState 三态读取该库的自动更新开关（读不到 → known=false）；调度对齐用。
	enabledState func() (enabled, known bool)
	nextSlot     func() time.Time
	// cancel 取消该库在途的更新；nil = 该库不可单独取消（爬虫族原先就没有取消钩子）。
	cancel func() bool
	// status 该库此刻的在途状态（"running" 或空）；nil = 该库不报告在途状态。
	status func() string
	// run 执行一次该库的更新；返回 error 表示失败或未推进，调用方原样上抛。
	run func(rc taskengine.RunContext) error
}

// securityLibraryAnyEnabled 任一库开启自动更新，合并任务就参与调度（各库开关互相独立）。
func securityLibraryAnyEnabled() bool {
	ensureSecurityLibraryFamilies()
	for _, f := range securityLibraryFamilies {
		if f.enabled() {
			return true
		}
	}
	return false
}

// securityLibraryTaskForLibrary 把库名折算到合并任务的 id（threat / crs / ip2region /
// crawlerbot-update → security-library-update）；非库族返回 false。
func securityLibraryTaskForLibrary(libraryID string) (string, bool) {
	ensureSecurityLibraryFamilies()
	if _, ok := securityLibraryFamilyByID[libraryID]; ok {
		return SecurityLibraryUpdateTaskID, true
	}
	return "", false
}

// securityLibraryAnyEnabledState 合并任务的调度态，三态口径与各库原先的 stateFn 一致：
//   - 任一库读到「开启」→ 开启且可判定（开启是决定性的，不受其余库读失败影响）；
//   - 全部库都读到「关闭」→ 关闭且可判定；
//   - 没有库开启、且有库读不到 → 不可判定（known=false）：调度对齐必须保持上一次生效态，
//     不得把一次读失败固化成「四个库全关」的调度关闭态。
func securityLibraryAnyEnabledState() (enabled, known bool) {
	ensureSecurityLibraryFamilies()
	anyKnown := true
	for _, f := range securityLibraryFamilies {
		state, ok := f.enabledState()
		if ok && state {
			return true, true
		}
		if !ok {
			anyKnown = false
		}
	}
	return false, anyKnown
}

// securityLibraryAnyRunning 任一库在途即视为合并任务在途。
func securityLibraryAnyRunning() bool {
	ensureSecurityLibraryFamilies()
	for _, f := range securityLibraryFamilies {
		if f.status != nil && f.status() == "running" {
			return true
		}
	}
	return false
}

// securityLibraryCancelAll 取消所有可取消的在途库；任一取消成功即返回 true。
func securityLibraryCancelAll() bool {
	ensureSecurityLibraryFamilies()
	cancelled := false
	for _, f := range securityLibraryFamilies {
		if f.cancel != nil && f.cancel() {
			cancelled = true
		}
	}
	return cancelled
}

// manualLibraryTarget 规则集页面「立即更新 <某库>」登记的目标库：四个库合并为一个排程任务后，
// 这个入口仍必须只更新那一个库。任务体是单飞的（同一时刻最多一个在途的手动触发），所以
// 一个只被下一次手动轮消费的登记就够；不能塞进 rc.Trigger——各库管理器按 trigger=="manual"
// 精确判定「手动 = 不看到期、全量更新」，换成别的触发词会让手动更新退化成只跑到期源。
var manualLibraryTarget struct {
	sync.Mutex
	id string
}

// RequestManualLibraryUpdate 登记下一次手动触发只更新这一个库。
func RequestManualLibraryUpdate(libraryID string) error {
	ensureSecurityLibraryFamilies()
	if _, ok := securityLibraryFamilyByID[libraryID]; !ok {
		return fmt.Errorf("未登记的库: %s", libraryID)
	}
	manualLibraryTarget.Lock()
	manualLibraryTarget.id = libraryID
	manualLibraryTarget.Unlock()
	return nil
}

// takeManualLibraryTarget 取出并清空登记的单库目标（空串 = 未登记）。
func takeManualLibraryTarget() string {
	manualLibraryTarget.Lock()
	defer manualLibraryTarget.Unlock()
	id := manualLibraryTarget.id
	manualLibraryTarget.id = ""
	return id
}

// libraryAuditFamilyToID 库更新触发审计上下文 Family 与库 ID 的对应（与 handlers 四个
// 「立即更新」端点传入的 family 逐字一致）。通用任务监控「运行」的 Family 是「任务监控」，
// 不在表内，表示更新全部开启库。
var libraryAuditFamilyToID = map[string]string{
	"CRS规则库": "crs",
	"威胁情报库":  "threat",
	"IP数据库":  "ip2region",
	"爬虫地址库":  "crawlerbot-update",
}

// libraryRunParamForTrigger 解析合并任务一次手动触发要透传到 RunContext.Param 的目标库
// （空串 = 全部开启库），并清掉兼容登记槽——引擎运行只消费本次 admission 绑定的 Param，
// 被拒受理不会留下影响后续通用运行的目标残留。
func libraryRunParamForTrigger(actx TriggerAuditContext) string {
	manualLibraryTarget.Lock()
	manualLibraryTarget.id = ""
	manualLibraryTarget.Unlock()
	return libraryAuditFamilyToID[actx.Family]
}

// securityLibraryManualTargets 手动触发的执行集：登记了单库就只跑它，否则跑全部开启的库。
// 读取即消费登记（只对这一次手动触发生效）。
func securityLibraryManualTargets() []securityLibraryFamily {
	if id := takeManualLibraryTarget(); id != "" {
		return []securityLibraryFamily{securityLibraryFamilyByID[id]}
	}
	var all []securityLibraryFamily
	for _, f := range securityLibraryFamilies {
		if f.enabled() {
			all = append(all, f)
		}
	}
	return all
}

// runSecurityLibraryUpdateTask 合并任务的 Run：只执行「开启且到期」的库，逐库执行、
// 记住第一个失败；全部成功后再过收敛门——仍有到期库的槽没推进就按失败返回，
// 不让引擎把本槽记入消费水位（否则那个库的自动更新静默停摆）。
func runSecurityLibraryUpdateTask(rc taskengine.RunContext) error {
	if rc.Ctx != nil {
		if err := rc.Ctx.Err(); err != nil {
			return err
		}
	}
	now := time.Now()
	due := securityLibraryDueFamilies(now)
	if rc.Trigger == "manual" {
		// 手动触发：本次 admission 绑定的 Param 是库 ID 时只跑那一个库；任务页的「运行」（Param 空）跑全部开启的库。
		if rc.Param != "" {
			ensureSecurityLibraryFamilies()
			if f, ok := securityLibraryFamilyByID[rc.Param]; ok {
				due = []securityLibraryFamily{f}
			} else {
				due = nil
			}
		} else {
			ensureSecurityLibraryFamilies()
			due = due[:0]
			for _, f := range securityLibraryFamilies {
				if f.enabled() {
					due = append(due, f)
				}
			}
		}
	}
	if len(due) == 0 {
		if rc.Trigger == "manual" {
			RecordAuditLog(rc.Operator, "更新", "规则与情报库更新", libUpdateNothingDueDetail(rc.Trigger), "")
		}
		TaskLogfContext(rc.Ctx, SecurityLibraryUpdateTaskID, "library", "没有开启或到期的库，本轮无更新")
		return nil
	}
	var firstErr error
	for _, f := range due {
		// 取消 / 导入排空 / 停机一旦取消本轮 ctx，立即停止派发尚未开跑的库：
		// 从未启动的库不得写 cancelled 状态或取消审计。
		if rc.Ctx != nil {
			if ctxErr := rc.Ctx.Err(); ctxErr != nil {
				if firstErr != nil {
					return errors.Join(firstErr, ctxErr)
				}
				return ctxErr
			}
		}
		if err := f.run(rc); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// 其余到期库照常执行（ctx 未取消的普通单库失败不拖累其它库本轮的更新）。
		}
	}
	if firstErr != nil {
		return firstErr
	}
	// 收敛门只管自动（排程）轮：引擎在 success 时把本轮的槽记入消费水位，所以某库执行了却
	// 没推进槽就不能以 success 收尾。手动轮（任务页「运行」、规则集页「立即更新 <某库>」）
	// 不消费槽——各库管理器也只在 auto 轮推进槽（advanceSlotIfAuto），手动更新成功与否
	// 只看执行体自己的返回，不看槽。
	if rc.Trigger == "auto" {
		if converged, pending := securityLibraryRoundConverged(due, now); !converged {
			return fmt.Errorf("库 %s 的排程槽没有推进，本轮按失败重投", pending)
		}
	}
	return nil
}

var securityLibraryFamilies []securityLibraryFamily
var securityLibraryFamilyByID = map[string]securityLibraryFamily{}

// registerSecurityLibraryFamilies 登记四个库：开关与槽读各自既有单源 helper，
// 执行体沿用各自既有的 Run 逻辑（见 wireSecurityLibraryFamilies）。
func registerSecurityLibraryFamilies(families []securityLibraryFamily) {
	securityLibraryFamilies = families
	securityLibraryFamilyByID = make(map[string]securityLibraryFamily, len(families))
	for _, f := range families {
		securityLibraryFamilyByID[f.id] = f
	}
}

// securityLibraryNextSlot 合并任务的排程槽：开启中的库里最早的下一个槽；全部关闭 = 零值。
// 槽为空的开启库不参与（它由首次武装 / 导入重排补槽，不靠排程器空转）。
func securityLibraryNextSlot() time.Time {
	ensureSecurityLibraryFamilies()
	var earliest time.Time
	for _, f := range securityLibraryFamilies {
		if !f.enabled() {
			continue
		}
		slot := f.nextSlot()
		if slot.IsZero() {
			continue
		}
		if earliest.IsZero() || slot.Before(earliest) {
			earliest = slot
		}
	}
	return earliest
}

// securityLibraryDueFamilies 本轮要执行的库：开启且槽已到期（含槽为空 = 视为到期，
// 与 threat 族既有口径一致：从未排程的开启库不得因槽空而永不更新）。
func securityLibraryDueFamilies(now time.Time) []securityLibraryFamily {
	ensureSecurityLibraryFamilies()
	var due []securityLibraryFamily
	for _, f := range securityLibraryFamilies {
		if !f.enabled() {
			continue
		}
		slot := f.nextSlot()
		if !slot.IsZero() && now.Before(slot) {
			continue
		}
		due = append(due, f)
	}
	return due
}

// securityLibraryRoundConverged 本轮结束时是否所有「开启且本轮到期」的库都已推进排程槽：
// 仍有这样的库槽停在 past（或为空），说明它这一轮执行了却没有推进（写槽失败 / 被取消 /
// 中止），此时不得以 success 收尾。返回未推进的库 ID（空 = 全部收敛）。
// 本轮开始前就未到期的库不参与判定。
func securityLibraryRoundConverged(due []securityLibraryFamily, now time.Time) (converged bool, pending string) {
	for _, f := range due {
		if !f.enabled() {
			continue
		}
		slot := f.nextSlot()
		if slot.IsZero() || !now.Before(slot) {
			return false, f.id
		}
	}
	return true, ""
}
