package services

// 应用升级结果观察：主程序在既有常驻巡检节拍（runtime-config-refresh 的
// RunTicker，主从同跑）对账 <DataDir>/app-upgrades 的升级终态并补发通知。
// cmd/updater 守护进程不连库、不走通知总线，升级成功时主容器被替换——成功
// 通知由新进程启动后的首轮节拍补发；失败/回滚由仍在运行的进程在下一拍发出。
//
// 空闲成本：每拍只读一个很小的文件（<root>/current）。job id 与「已通知」
// 标记相同时不读 status.json；终态只发一次（标记 outcome-notified.json 原子
// 写，损坏按未通知处理）。本文件不自带循环，唯一调用点在
// taskengine_wire_runtime.go 的巡检 Run 闭包（任务引擎标准：无引擎外调度）。

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// outcomeNotifiedFile 「已通知」标记文件（升级根目录内）。
const outcomeNotifiedFile = "outcome-notified.json"

// appUpgradeOutcomeFreshWindow 终态距现在多久之内才算「刚发生」、值得通知。升级到
// 带结果观察的版本时，库里往往已有一条很久以前完成的升级：它不是新闻，只补标记不发。
// 带观察器的那次升级本身（容器被替换后新进程启动）终态距现在只有几秒，照常发。
const appUpgradeOutcomeFreshWindow = time.Hour

// appUpgradeOutcomeFreshSkew 容忍的节点间时钟偏差（终态时间略在未来也算新鲜）。
const appUpgradeOutcomeFreshSkew = 5 * time.Minute

// appUpgradeOutcomeNow 时钟缝（测试钉新鲜度窗口）。
var appUpgradeOutcomeNow = time.Now

// appUpgradeOutcomeMarker 标记内容：job id + 终态。
type appUpgradeOutcomeMarker struct {
	JobID string `json:"job_id"`
	State string `json:"state"`
}

// appUpgradeReadCurrentStatus 状态读取缝（测试断言空闲路径零读取）。
var appUpgradeReadCurrentStatus = appupgrade.ReadCurrentStatus

// appUpgradeOutcomeSeen 进程内「已通知」缓存：标记文件只在工作集变化时读一次，
// 空闲节拍只剩一次 <root>/current 小文件读取。
var appUpgradeOutcomeSeen struct {
	mu    sync.Mutex
	root  string
	jobID string
}

// reasonVersionStillBelowTarget completed 但运行版本仍低于目标的固定原因
// （通知正文模板参数，属通知内容层）。
const reasonVersionStillBelowTarget = "升级后运行版本仍低于目标版本"

// appUpgradeOutcomeDecision 终态 → 通知结论（纯函数）：
//   - completed 且运行版本不低于目标 → 成功；
//   - completed 但运行版本仍低于目标 → 失败（原因：升级后运行版本仍低于目标版本）；
//   - failed / rolled_back → 失败，原因取 error_key 中文母本并写明后果。
//
// 非终态返回 ok=false（不发、不写标记）。
func appUpgradeOutcomeDecision(status appupgrade.Status, currentVersion string) (appUpgradeOutcome, bool) {
	switch status.State {
	case appupgrade.StateCompleted:
		// IsNewerVersion(current, candidate)=candidate 比 current 新：目标比运行
		// 版本新 ⇔ 升级完成后运行版本仍低于目标。
		if appupgrade.IsNewerVersion(currentVersion, status.TargetVersion) {
			return appUpgradeOutcome{
				targetVersion: status.TargetVersion,
				reason:        appUpgradeFailureReason(reasonVersionStillBelowTarget, status),
			}, true
		}
		from := status.CurrentVersion
		if strings.TrimSpace(from) == "" {
			from = currentVersion
		}
		return appUpgradeOutcome{succeeded: true, fromVersion: from, targetVersion: status.TargetVersion}, true
	case appupgrade.StateFailed, appupgrade.StateRolledBack:
		return appUpgradeOutcome{
			targetVersion: status.TargetVersion,
			reason:        appUpgradeFailureReason(i18n.T(strings.TrimSpace(status.ErrorKey)), status),
		}, true
	}
	return appUpgradeOutcome{}, false
}

// appUpgradeOutcome 一次终态对账的结论（appUpgradeOutcomeDecision 的返回形状）。
type appUpgradeOutcome struct {
	succeeded     bool
	fromVersion   string
	targetVersion string
	// reason 失败时的「原因；后果」（succeeded=true 时不使用）。
	reason string
}

// appUpgradeFailureReason 组合「原因；后果」：后果按 Stage 与 ErrorKey 判断，
// 判断不出写「详见升级状态」；原因缺失时只写后果。
func appUpgradeFailureReason(cause string, status appupgrade.Status) string {
	cause = strings.TrimSpace(cause)
	consequence := appUpgradeFailureConsequence(status)
	if cause == "" {
		return consequence
	}
	return cause + "；" + consequence
}

// appUpgradeFailureConsequence 终态后果：回滚键最先判（rollbackFailed 的
// State=failed，必须先于「未影响运行」）；rolled_back=已回滚到原版本；
// failed=未影响运行；其余（含 completed 但版本不符的异常形态）判断不出。
func appUpgradeFailureConsequence(status appupgrade.Status) string {
	if status.ErrorKey == appupgrade.ErrorRollback {
		return "回滚失败需人工处理"
	}
	switch status.State {
	case appupgrade.StateRolledBack:
		return "已回滚到原版本"
	case appupgrade.StateFailed:
		return "未影响运行"
	default:
		return "详见升级状态"
	}
}

// appUpgradeErrorReasonText 稳定键 → 中文母本（与生产同一取文案函数）。
func appUpgradeErrorReasonText(key string) string { return i18n.T(key) }

// appUpgradeOutcomeFresh 终态时间是否在新鲜度窗口内；无法解析、超过窗口或远在
// 未来一律按历史处理（宁可漏一条旧闻，不凭空造一条新闻）。
func appUpgradeOutcomeFresh(updatedAt string) bool {
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(updatedAt))
	if err != nil {
		return false
	}
	now := appUpgradeOutcomeNow()
	return at.After(now.Add(-appUpgradeOutcomeFreshWindow)) && !at.After(now.Add(appUpgradeOutcomeFreshSkew))
}

// appUpgradeOutcomeRoot 升级根目录（与 appupgrade.Service 同源：DataDir/app-upgrades；
// 从节点升级服务可能未初始化，观察只读文件、不依赖实例）。
func appUpgradeOutcomeRoot() string {
	if dataDir := db.DataDir(); dataDir != "" {
		return filepath.Join(dataDir, "app-upgrades")
	}
	return ""
}

// reconcileAppUpgradeOutcomeStep 巡检节拍的观察调用（每拍一次，无自建循环）。
func reconcileAppUpgradeOutcomeStep() {
	if root := appUpgradeOutcomeRoot(); root != "" {
		ReconcileAppUpgradeOutcome(root, notify.AppVersion)
	}
}

// ReconcileAppUpgradeOutcome 对账一次升级终态：终态且与已通知标记不同才发事件，
// 发后写标记。空闲（job id 与标记相同）只读一个 <root>/current 小文件。
func ReconcileAppUpgradeOutcome(root, currentVersion string) {
	id := readAppUpgradeCurrentID(root)
	if id == "" {
		appUpgradeOutcomeSeen.mu.Lock()
		if appUpgradeOutcomeSeen.root == root {
			appUpgradeOutcomeSeen.jobID = ""
		}
		appUpgradeOutcomeSeen.mu.Unlock()
		return
	}
	appUpgradeOutcomeSeen.mu.Lock()
	idle := appUpgradeOutcomeSeen.root == root && appUpgradeOutcomeSeen.jobID == id
	appUpgradeOutcomeSeen.mu.Unlock()
	if idle {
		return
	}
	// 冷缓存：先看标记文件（跨进程的「已通知」）。job id 命中即视为已通知
	// ——终态不可逆，不需要再读 status.json。
	if marker := readAppUpgradeOutcomeMarker(root); marker.JobID == id {
		appUpgradeRememberOutcome(root, marker)
		return
	}
	status, err := appUpgradeReadCurrentStatus(root)
	if err != nil || status.ID == "" || status.ID != id {
		return
	}
	outcome, ok := appUpgradeOutcomeDecision(status, currentVersion)
	if !ok {
		return
	}
	marker := appUpgradeOutcomeMarker{JobID: id, State: status.State}
	if !appUpgradeOutcomeFresh(status.UpdatedAt) {
		// 历史终态：只补「已通知」标记，不发。
		writeAppUpgradeOutcomeMarker(root, marker)
		appUpgradeRememberOutcome(root, marker)
		return
	}
	node := notify.LocalNodeName()
	if outcome.succeeded {
		notify.PublishAppUpgradeSucceeded(node, outcome.fromVersion, outcome.targetVersion)
	} else {
		notify.PublishAppUpgradeFailed(node, outcome.targetVersion, outcome.reason)
	}
	writeAppUpgradeOutcomeMarker(root, marker)
	appUpgradeRememberOutcome(root, marker)
}

// readAppUpgradeCurrentID 读当前升级的 job id（只读一个很小的文件；无记录/读
// 失败返回空串，由状态读取路径再报错）。
func readAppUpgradeCurrentID(root string) string {
	raw, err := os.ReadFile(filepath.Join(root, "current"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func readAppUpgradeOutcomeMarker(root string) appUpgradeOutcomeMarker {
	var marker appUpgradeOutcomeMarker
	raw, err := os.ReadFile(filepath.Join(root, outcomeNotifiedFile))
	if err != nil {
		return marker
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		// 标记损坏按未通知处理（会重发一次；下次成功后覆写修复）。
		log.Printf("WARN: 应用升级已通知标记损坏，按未通知处理: %v", err)
	}
	return marker
}

// writeAppUpgradeOutcomeMarker 原子写标记；失败留 WARN（内存缓存仍会记住，
// 不至于逐拍重发；重启后可能补发一次）。
func writeAppUpgradeOutcomeMarker(root string, marker appUpgradeOutcomeMarker) {
	raw, err := json.Marshal(marker)
	if err != nil {
		return
	}
	tmp := filepath.Join(root, "."+outcomeNotifiedFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("WARN: 写应用升级已通知标记失败: %v", err)
		return
	}
	if err := os.Rename(tmp, filepath.Join(root, outcomeNotifiedFile)); err != nil {
		_ = os.Remove(tmp)
		log.Printf("WARN: 应用升级已通知标记落盘失败: %v", err)
	}
}

func appUpgradeRememberOutcome(root string, marker appUpgradeOutcomeMarker) {
	appUpgradeOutcomeSeen.mu.Lock()
	defer appUpgradeOutcomeSeen.mu.Unlock()
	appUpgradeOutcomeSeen.root = root
	appUpgradeOutcomeSeen.jobID = marker.JobID
}

// appUpgradeHandoffFailed 升级任务交接失败：发 upgrade.failed（原因=稳定键
// 中文母本，前缀「升级计划未能交给更新器」）后原样返回错误，供引擎记录失败。
func appUpgradeHandoffFailed(targetVersion string, err error) error {
	reason := "升级计划未能交给更新器：" + appUpgradeErrorReasonText(AppUpgradeErrorKey(err))
	notify.PublishAppUpgradeFailed(notify.LocalNodeName(), targetVersion, reason)
	return err
}
