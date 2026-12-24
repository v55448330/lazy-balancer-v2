package services

// 逐任务调度开关持久化（节点本地）。
//
// 背景：任务引擎的 loopEnabled 纯内存；若只靠「启动时无条件 StartLoop 默认
// 清单」，用户显式停止的任务会在进程重启/角色翻转后复活并跑首轮，违背
// 「用户明确停止不得被启动复活」的引擎标准。
//
// 事实源边界：
//   - 业务驱动任务（threat/crs/ip2region/crawlerbot-update/auto-backup/
//     autoban）：业务开关即调度开关，唯一事实源是业务表字段；本表不写、
//     套用时跳过（防第二事实源）。
//   - 非业务驱动且非 Oneshot 的循环/常驻/定时任务：用户经任务监控
//     Toggle/Control 显式改变调度后写本表；内部自动唤醒（证书入队等）只
//     影响运行态，不得改写偏好。
//   - 无记录：保持 InitTaskEngine 的默认启动清单（现行默认）。
//
// 节点本地：本表不进集群快照也不进配置备份/导入（备份表清单显式枚举）。

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// RecordTaskLoopPref 记录用户显式启停偏好（幂等 upsert）。
// 业务驱动任务拒绝写入——业务字段是唯一事实源。
// 句柄单次快照到底：判空与解引用之间不得再读包级 db.DB——关停窗口
// （SetDB(nil)+DB=nil）会把两次读取撕开，第二次命中 nil 即对 nil *sql.DB
// 解引用 panic。快照之后句柄被关闭由驱动层返回错误（fail-closed），不再 panic。
func RecordTaskLoopPref(taskID string, enabled bool) error {
	database := db.GetDB()
	if database == nil {
		return fmt.Errorf("任务调度偏好：数据库未初始化")
	}
	if IsBusinessDrivenTask(taskID) {
		return fmt.Errorf("任务调度偏好：%s 为业务驱动任务，调度由业务开关决定", taskID)
	}
	return upsertTaskLoopPref(database, taskID, enabled)
}

// taskLoopPrefExecutor 让偏好写入既能单点落库，也能并入调用方的事务。
type taskLoopPrefExecutor interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// upsertTaskLoopPref 偏好 upsert 的唯一实现。
// updated_at 与任务域其余时间列同源（配置时区墙钟，见 taskengine 的
// engineNowStr 口径）；此前用 SQLite `datetime('now')`（UTC），跨表对账/
// 导出时与同域时间列偏差一个时区。
func upsertTaskLoopPref(exec taskLoopPrefExecutor, taskID string, enabled bool) error {
	updatedAt := time.Now().In(CurrentLocation()).Format("2006-01-02 15:04:05")
	_, err := exec.Exec(`INSERT INTO task_loop_prefs (task_id, enabled, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(task_id) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at`,
		taskID, boolToInt(enabled), updatedAt)
	return err
}

// TaskLoopPreference 读取单任务偏好，供启动失败时恢复原状。
// 句柄单次快照到底（判空与解引用之间不得二次读包级句柄，见 RecordTaskLoopPref）。
func TaskLoopPreference(taskID string) (enabled, found bool, err error) {
	database := db.GetDB()
	if database == nil {
		return false, false, fmt.Errorf("任务调度偏好：数据库未初始化")
	}
	var raw int
	err = database.QueryRow(`SELECT enabled FROM task_loop_prefs WHERE task_id=?`, taskID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return raw != 0, true, nil
}

// RestoreTaskLoopPref 在启动被拒绝或引擎停止时恢复原偏好；found=false 删除本次写入。
// 句柄单次快照到底（判空与解引用之间不得二次读包级句柄，见 RecordTaskLoopPref）。
func RestoreTaskLoopPref(taskID string, enabled, found bool) error {
	if !found {
		database := db.GetDB()
		if database == nil {
			return fmt.Errorf("任务调度偏好：数据库未初始化")
		}
		_, err := database.Exec(`DELETE FROM task_loop_prefs WHERE task_id=?`, taskID)
		return err
	}
	return RecordTaskLoopPref(taskID, enabled)
}

// loadTaskLoopPrefs 读取全部偏好为映射（task_id -> enabled）。读取失败返回空
// 映射（按默认启动清单运行）；调用方不得把它当作「全部关闭」。
// 单任务生产读取/回滚使用 TaskLoopPreference / RestoreTaskLoopPref；测试取多键仍经本函数。
func loadTaskLoopPrefs() map[string]bool {
	prefs, _ := loadTaskLoopPrefsWithMigrationFailures()
	return prefs
}

// loadTaskLoopPrefsWithMigrationFailures 同 loadTaskLoopPrefs，另返回「折算结果
// 未能落盘」的旧任务 ID 清单：这些旧行仍是该选择的唯一持久化载体，调用方的
// 残留清理必须跳过它们（否则迁移写失败+旧行被删=用户选择永久丢失，见
// applyTaskLoopPrefs）。
func loadTaskLoopPrefsWithMigrationFailures() (map[string]bool, []string) {
	prefs := map[string]bool{}
	if db.DB == nil {
		return prefs, nil
	}
	rows, err := db.DB.Query(`SELECT task_id, enabled FROM task_loop_prefs`)
	if err != nil {
		Logf("warn", "任务调度偏好读取失败，按默认启动清单运行: %v", err)
		return prefs, nil
	}
	defer rows.Close()
	for rows.Next() {
		var taskID string
		var enabled int
		if err := rows.Scan(&taskID, &enabled); err != nil {
			Logf("warn", "任务调度偏好行解析失败，已跳过: %v", err)
			continue
		}
		prefs[taskID] = enabled != 0
	}
	if err := rows.Err(); err != nil {
		Logf("warn", "任务调度偏好遍历失败: %v", err)
	}
	failed := normalizeMergedTaskLoopPrefs(prefs)
	return prefs, failed
}

// normalizeMergedTaskLoopPrefs 把「被并入其他任务的旧 ID」上的用户选择折算到合并任务：
// 任一旧任务被显式停止，合并任务即视为被显式停止（宁可少刷新，不可把用户停掉的东西
// 复活）；合并任务自己已有偏好行时以它为准（用户升级后做过显式选择）。「默认关闭」
// 旧任务（见 mergedTaskStartOnlyTargets）只传播显式开启。装配期所有消费方
// （默认启动清单、偏好套用）读的都是这份归一后的快照，口径单源。
// 返回「折算结果未能落盘」的旧任务 ID 清单：调用方（残留清理）必须跳过这些旧行——
// 它们仍是该选择的唯一持久化载体，删掉=下次启动迁移永久丢失（本轮内存态已按
// 折算值尊重用户选择，下一次装配会重试迁移）。
func normalizeMergedTaskLoopPrefs(prefs map[string]bool) []string {
	// 同一合并任务的多个旧 ID 里只要有一个被显式停止，就以停止为准。
	type migrationPlan struct {
		enabled bool
		oldIDs  []string
	}
	planned := map[string]*migrationPlan{}
	for oldID, merged := range mergedTaskTargets {
		enabled, found := prefs[oldID]
		if !found {
			continue
		}
		if _, own := prefs[merged]; own {
			continue
		}
		// 旧任务为「默认关闭」形态（见 mergedTaskStartOnlyTargets）时，enabled=0
		// 行是自停回写的默认态而非用户显式停止——不折算（否则会把默认开启的
		// 合并任务整体停掉）；enabled=1 照常折算。
		if !enabled && mergedTaskStartOnlyTargets[oldID] {
			continue
		}
		plan := planned[merged]
		if plan == nil {
			plan = &migrationPlan{enabled: enabled}
			planned[merged] = plan
		} else if plan.enabled && !enabled {
			plan.enabled = false // 任一旧任务被显式停止，合并任务即视为被显式停止
		}
		plan.oldIDs = append(plan.oldIDs, oldID)
	}
	var failedOldIDs []string
	for merged, plan := range planned {
		prefs[merged] = plan.enabled
		// 旧行随后会按注册表外残留被清理，折算结果必须落到合并任务自己的偏好行上，
		// 否则下次启动这次迁移就丢了；落盘失败时旧行保留（返回清单交给清理层）。
		if err := RecordTaskLoopPref(merged, plan.enabled); err != nil {
			Logf("warn", "调度偏好迁移到合并任务失败（%s）: %v", merged, err)
			failedOldIDs = append(failedOldIDs, plan.oldIDs...)
			continue
		}
		Logf("info", "调度偏好已由旧任务迁移到合并任务：%s（enabled=%v）", merged, plan.enabled)
	}
	return failedOldIDs
}

// mergedTaskTargets 被并入其他任务的旧任务 ID → 合并后的任务 ID。调度偏好套用时据此
// 把旧 ID 上的用户选择迁移到合并任务（见 applyTaskLoopPrefs）；只登记「任务被并入」这一
// 种关系，任务改名不在其列。
var mergedTaskTargets = map[string]string{
	"runtime-log-threshold": "runtime-config-refresh",
	"runtime-tz-refresh":    "runtime-config-refresh",
	// 运行态巡检（2026-12-22 / 2026-12-24）：配置漂移看门狗、Caddy 重启自愈监听、请求面
	// 轻量清扫先后并入运行参数热刷新。被并入任务的显式停止由合并任务继承（任一停止即
	// 停止，与既有折算口径一致——任务改名/合并必须带偏好迁移，否则用户显式停止的调度
	// 设置会丢；合并任务可在任务页重新开启）。
	"config-watchdog":       "runtime-config-refresh",
	"caddy-restart-watcher": "runtime-config-refresh",
	"surface-sweep":         "runtime-config-refresh",
	// 请求面轻量清扫（2026-12-22 由两个 60s 清扫任务合并，2026-12-24 并入运行态巡检）。
	"ratelimit-bucket-sweep": "runtime-config-refresh",
	"apikey-usage-flusher":   "runtime-config-refresh",
	// 通知投递保留清理并入保留期清理（五合一轮的第 6 步）：显式停止「保留历史
	// 投递记录」的选择由整个保留期清理任务继承（默认开启任务，停止是真实
	// 用户意愿，按「任一停止即停止」折算）。
	"notification-delivery-retention": maintenanceRetentionTaskID,
	// CA 等待补扫并入证书签发泵（2026-12-22）：该旧任务默认调度关闭——旧行多为
	// 自停回写产物而非用户显式停止，折算只传播「显式开启」（见
	// mergedTaskStartOnlyTargets），enabled=0 行按残留清理、不停签发泵。
	"cert-waiting-ca": "cert-issuance",
}

// mergedTaskStartOnlyTargets 旧任务为「默认关闭」形态的迁移登记：enabled=0 行
// 是自停回写的默认态而非用户显式停止——不把「停止」折算到合并任务；enabled=1
// 照常折算（合并任务自己已有偏好行时仍以其为准）。
var mergedTaskStartOnlyTargets = map[string]bool{
	"cert-waiting-ca": true,
}

func mergedTaskTarget(oldID string) (string, bool) {
	target, ok := mergedTaskTargets[oldID]
	return target, ok
}

// applyTaskLoopPrefs 把已读取的持久化偏好套用到刚从默认清单启动的引擎：
//   - enabled=0 → StopLoop（覆盖默认启动）
//   - enabled=1 → StartLoop（恢复默认关闭的任务，如 rule-pack-update 的手动准入）
//
// prefs 由调用方经 loadTaskLoopPrefs 一次性读取传入——
// 此前函数内部二次查询同一表（装配期两份读取可能看到不同快照，且重复 I/O）。
// 业务驱动任务与 Oneshot 任务跳过；未注册任务（版本差异残留行）跳过。
// migrationFailedOldIDs=折算未能落盘的旧任务 ID：残留清理跳过它们（旧行保留
// 到下次装配重试迁移；删掉=用户显式选择永久丢失）。
// 幂等：重复调用结果一致。
func applyTaskLoopPrefs(te *taskengine.Engine, prefs map[string]bool, migrationFailedOldIDs []string) {
	if te == nil {
		return
	}
	stale := make([]string, 0, len(prefs))
	for taskID, enabled := range prefs {
		if IsBusinessDrivenTask(taskID) {
			continue // 业务字段唯一事实源
		}
		meta, ok := te.Lookup(taskID)
		if !ok {
			// 被并入其他任务的旧 ID：其偏好已在读取后由 normalizeMergedTaskLoopPrefs
			// 折算到合并任务（见 loadTaskLoopPrefs），这里只按残留行清理。
			// 注册表外的残留行（升级删任务/改名后的历史行）：此前静默跳过却
			// 每次启动加载，属域外状态——启动期清理（失败只 warn，偏好表非
			// 关键路径）。
			stale = append(stale, taskID)
			continue
		}
		if meta.Kind == taskengine.KindOneshot {
			continue
		}
		if IsMandatorySafetyTask(taskID) {
			// 旧版本/带外写入的 enabled=0 不得让失权收敛在重启后停摆。
			te.StartLoop(taskID)
			continue
		}
		if enabled {
			te.StartLoop(taskID)
		} else {
			te.StopLoop(taskID)
		}
	}
	if len(migrationFailedOldIDs) > 0 {
		keep := make(map[string]bool, len(migrationFailedOldIDs))
		for _, id := range migrationFailedOldIDs {
			keep[id] = true
		}
		filtered := make([]string, 0, len(stale))
		for _, id := range stale {
			if !keep[id] {
				filtered = append(filtered, id)
			}
		}
		stale = filtered
	}
	purgeStaleTaskLoopPrefs(stale)
}

// purgeStaleTaskLoopPrefs 删除注册表外任务的调度偏好残行（启动期一次性）。
func purgeStaleTaskLoopPrefs(taskIDs []string) {
	if len(taskIDs) == 0 || db.DB == nil {
		return
	}
	for _, taskID := range taskIDs {
		if _, err := db.DB.Exec(`DELETE FROM task_loop_prefs WHERE task_id=?`, taskID); err != nil {
			Logf("warn", "清理未注册任务的调度偏好失败（%s）: %v", taskID, err)
			continue
		}
		Logf("info", "已清理未注册任务的调度偏好残留（%s）", taskID)
	}
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
