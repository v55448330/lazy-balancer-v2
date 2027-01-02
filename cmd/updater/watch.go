package main

// 守护循环（2026-12-20 约定）：compose 形态下由一个只跑 cmd/updater 的守护
// 容器接手升级。循环每轮：写心跳 → 看有没有等更新器的 job → 有就执行一次 apply
// → 睡一轮。心跳是主节点判定「守护容器在」（即 compose 形态）的唯一信号。

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"lazy-balancer-v2/internal/atomicfile"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// watchDeps 是守护循环对外的全部依赖（生产接 apply / 心跳 / 时间，测试打桩）。
type watchDeps struct {
	// claimable 报告升级服务根目录里是否有等更新器的 job，返回其 job 目录。
	claimable func(upgradeRoot string) (jobDir string, ok bool)
	// apply 执行一个 job（生产=execute(ctx, requestPath, …)）。
	apply func(ctx context.Context, jobDir string) error
	// writeHeartbeat 写心跳（生产=os.WriteFile 到 GuardianHeartbeatPath）。
	writeHeartbeat func(upgradeRoot string, at time.Time) error
	// after 睡眠（生产=time.After；测试里即时触发或取消）。
	after func(ctx context.Context) bool // 返回 false 表示 ctx 已取消
	// persistAbandonedFailure 在 apply 出错后把「仍停在等更新器」的 job 落为 failed
	//（apply 自己已写终态的 job 不动）。没有它，一个不可读的请求会让守护容器
	// 每 10 秒静默重试同一个坏 job，用户看到的是永远不动的进度条。
	persistAbandonedFailure func(jobDir string, applyErr error)
	// reconcileStale 每轮在领取新 job 前对账无执行者持有的滞留状态（生产=持宿主锁核验后落 failed）。
	reconcileStale func(upgradeRoot string)
}

// reconcileStaleRunning 对账 current 指向的滞留 running（或超时滞留 queued）job：
// 只有非阻塞拿到宿主锁才说明没有任何 execute 在跑（execute 全程持锁，进程死亡内核释放锁），
// 持锁期间复读状态确认仍非终态后才落 failed——绝不误杀仍在执行的健康升级。
func reconcileStaleRunning(upgradeRoot, lockPath string) error {
	id, ok := claimableJobID(upgradeRoot)
	if !ok {
		return nil
	}
	jobDir := filepath.Join(upgradeRoot, "jobs", id)
	status, err := appupgrade.ReadStatus(jobDir)
	if err != nil || status.ID != id || !staleReconcilableState(status, time.Now()) {
		return nil
	}
	unlock, lockErr := acquireHostLock(lockPath)
	if lockErr != nil {
		// 锁被在途 execute 持有（errUpdaterActive）或锁文件不可用：保守不动状态。
		return nil
	}
	defer unlock()
	status, err = appupgrade.ReadStatus(jobDir)
	if err != nil || status.ID != id || !staleReconcilableState(status, time.Now()) {
		return nil
	}
	status.State, status.Stage, status.ErrorKey, status.HelperRequired = appupgrade.StateFailed, appupgrade.StageFailed, appupgrade.ErrorUpdaterUnavailable, false
	return appupgrade.WriteStatus(jobDir, status)
}

func staleReconcilableState(status appupgrade.Status, now time.Time) bool {
	if status.State == appupgrade.StateRunning {
		return true
	}
	if status.State == appupgrade.StateQueued {
		at, err := time.Parse(time.RFC3339, strings.TrimSpace(status.UpdatedAt))
		return err != nil || now.Sub(at) > 15*time.Minute
	}
	return false
}

// persistAbandonedFailure 在 apply 返回错误后收敛磁盘上仍非终态的 job（含卡在 running
// 但终态写盘失败的 job）；apply 已写终态（completed/rolled_back/failed）的不改写。
func persistAbandonedFailure(jobDir string, applyErr error) {
	status, err := appupgrade.ReadStatus(jobDir)
	if err != nil {
		return
	}
	switch status.State {
	case appupgrade.StateCompleted, appupgrade.StateFailed, appupgrade.StateRolledBack, appupgrade.StateCanceled:
		return
	}
	key := appupgrade.ErrorUpdaterUnavailable
	var uerr *appupgrade.Error
	if errors.As(applyErr, &uerr) && uerr.Key != "" {
		key = uerr.Key
	}
	status.Stage, status.State, status.ErrorKey, status.HelperRequired = appupgrade.StageFailed, appupgrade.StateFailed, key, false
	_ = appupgrade.WriteStatus(jobDir, status)
}

// watchInterval 守护循环的轮询周期。心跳新鲜度阈值（appupgrade.guardianHeartbeatStaleAfter
// =90s）是它的若干倍：偶发一次慢轮询不会让主节点误判成 non-compose。
const watchInterval = 10 * time.Second

// watchLoop 是守护容器的主循环：每轮写心跳 → 接一个等更新器的 job → 有就执行
// 一次 apply → 睡一轮。apply 的错误不中断循环（job 的失败状态由 execute 写回，
// 守护容器不能因为一个 job 失败就死掉）。ctx 取消时退出。
func watchLoop(ctx context.Context, upgradeRoot string, deps watchDeps) {
	// apply 同步执行且可能超过心跳过期阈值（90s）：独立节拍器在 apply 阻塞期间
	// 照常续写心跳，避免主节点把进行中的升级误判成守护已停的 non-compose。
	stopBeat := make(chan struct{})
	defer close(stopBeat)
	go func() {
		ticker := time.NewTicker(watchInterval / 2)
		defer ticker.Stop()
		for {
			select {
			case <-stopBeat:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = deps.writeHeartbeat(upgradeRoot, time.Now())
			}
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		// 心跳每轮都写、先于一切：它是主节点判定「守护容器在」的唯一信号，
		// 哪怕这一轮的 apply 要跑几分钟，循环开头的那次心跳已经落盘。
		_ = deps.writeHeartbeat(upgradeRoot, time.Now())
		if deps.reconcileStale != nil {
			deps.reconcileStale(upgradeRoot)
			if ctx.Err() != nil {
				return
			}
		}
		if jobDir, ok := deps.claimable(upgradeRoot); ok && jobDir != "" {
			if err := deps.apply(ctx, jobDir); err != nil {
				deps.persistAbandonedFailure(jobDir, err)
			}
		}
		if !deps.after(ctx) {
			return
		}
	}
}

// claimableJobID 读 current 里的 job id。current 由主容器在 CreatePlan 时写入，
// 内容是一个 id + 换行。id 形状经 appupgrade.ValidPlanID（与写入/读取同源）——
// 这条形状门同时挡住路径穿越与空白内容。
func claimableJobID(upgradeRoot string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(upgradeRoot, "current"))
	if err != nil {
		return "", false
	}
	id := strings.TrimSpace(string(raw))
	if !appupgrade.ValidPlanID(id) {
		return "", false
	}
	return id, true
}

// claimableUpgrade 报告升级服务根目录里是否有等更新器的 job：current 指向的
// job 处于 StageAwaitingUpdater + StateQueued。终态（completed/failed/rolled_back）
// 与在途（running）的 job 一律不接——绝不重跑。
func claimableUpgrade(upgradeRoot string) (string, bool) {
	id, ok := claimableJobID(upgradeRoot)
	if !ok {
		return "", false
	}
	jobDir := filepath.Join(upgradeRoot, "jobs", id)
	status, err := appupgrade.ReadStatus(jobDir)
	if err != nil {
		return "", false
	}
	if status.ID != id || status.Stage != appupgrade.StageAwaitingUpdater || status.State != appupgrade.StateQueued {
		return "", false
	}
	return jobDir, true
}

// watchUsage 是 watch 子命令的用法行。
const watchUsage = "usage: lazy-balancer-updater watch --root /path/to/app-upgrades"

// runWatchArgs 是 watch 子命令的入口：校验信任根与参数后进入守护循环。
// 守护容器没有信任根就不能接手任何 job——与 apply 同一底线。
func runWatchArgs(args []string, publicKey string, cfg updaterConfig, ctx context.Context, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "upgrade service root (DataDir/app-upgrades), shared with the app container")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		fmt.Fprintln(stderr, watchUsage)
		return 2
	}
	// 信任根先于一切参数：没有信任根的守护容器不能接手任何 job——与 apply 同一
	// 底线、同一检查顺序。
	if strings.TrimSpace(publicKey) == "" {
		fmt.Fprintln(stderr, appupgrade.ErrorManifestSignature)
		return 1
	}
	if strings.TrimSpace(*root) == "" {
		fmt.Fprintln(stderr, watchUsage)
		return 2
	}
	deps := watchDeps{
		claimable: claimableUpgrade,
		apply: func(ctx context.Context, jobDir string) error {
			return execute(ctx, filepath.Join(jobDir, "request.json"), publicKey, productionDependencies(cfg))
		},
		writeHeartbeat:          writeGuardianHeartbeat,
		persistAbandonedFailure: persistAbandonedFailure,
		reconcileStale:          func(root string) { _ = reconcileStaleRunning(root, hostLockPath) },
		after: func(ctx context.Context) bool {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(watchInterval):
				return true
			}
		},
	}
	watchLoop(ctx, *root, deps)
	fmt.Fprintln(stdout, "stopped")
	return 0
}

// productionDependencies 是 apply 在守护容器里使用的生产依赖（与一次性
// apply 子命令完全同形：Docker API、健康门、维护页、宿主锁）。
func productionDependencies(cfg updaterConfig) dependencies {
	return dependencies{
		engine: newDockerAPI(),
		// 维护页与健康探测都落在宿主配置的管理端口上；两者与节点侧的配置同源。
		health:           func(ctx context.Context) bool { return productionHealth(ctx, cfg.port) },
		startMaintenance: func(jobDir string) (maintenanceServer, error) { return startMaintenance(jobDir, cfg.port) },
		hostLock:         func() (func(), error) { return acquireHostLock(hostLockPath) },
		healthInterval:   2 * time.Second, healthTimeout: 90 * time.Second,
		containerName: cfg.containerName, port: cfg.port,
	}
}

// writeGuardianHeartbeat 把当前时间写到升级服务根目录的心跳文件（原子写）。
// 写失败不重试：下一轮（watchInterval 后）会再写；主节点按新鲜度判定，一次失败
// 不会让它误判。
func writeGuardianHeartbeat(upgradeRoot string, at time.Time) error {
	path := appupgrade.GuardianHeartbeatPath(upgradeRoot)
	if err := os.MkdirAll(upgradeRoot, 0o700); err != nil {
		return err
	}
	return atomicfile.WriteAtomic(path, []byte(at.UTC().Format(time.RFC3339Nano)+"\n"), 0o600)
}
