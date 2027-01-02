package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

const (
	maxUpgradeRequestAge    = 15 * time.Minute
	maxUpgradeRequestFuture = 5 * time.Minute
)

type maintenanceServer interface {
	Close() error
}

type dependencies struct {
	engine           dockerEngine
	health           func(context.Context) bool
	startMaintenance func(jobDir string) (maintenanceServer, error)
	hostLock         func() (func(), error)
	writeStatus      func(jobDir string, status appupgrade.Status) error
	now              func() time.Time
	healthInterval   time.Duration
	healthTimeout    time.Duration
	// containerName 更新器只重建这个名字的容器（宿主配置）；请求里写的名字必须与它相同。
	containerName string
	// port 容器替换期间维护页的监听端口，也是健康探测的目标端口（宿主侧管理端口）。
	port int
}

// expectedContainerName 宿主配置指名的容器；未配置时是主节点缺省名。
func (deps dependencies) expectedContainerName() string {
	if deps.containerName == "" {
		return appupgrade.DefaultContainerName
	}
	return deps.containerName
}

func execute(ctx context.Context, requestPath, publicKeyB64 string, deps dependencies) error {
	// The host lock is acquired before request/status reads and retained through
	// every reconciliation branch. A watcher/manual loser has no side effects.
	if deps.hostLock == nil {
		return upgradeFailure(appupgrade.ErrorUpdaterUnavailable)
	}
	unlock, err := deps.hostLock()
	if err != nil {
		return err
	}
	defer unlock()
	if deps.engine == nil || deps.health == nil || deps.startMaintenance == nil {
		return upgradeFailure(appupgrade.ErrorUpdaterUnavailable)
	}
	if deps.writeStatus == nil {
		deps.writeStatus = appupgrade.WriteStatus
	}
	if deps.now == nil {
		deps.now = time.Now
	}

	// 启动前显式探测交接目录可入性：调用方以最小能力集运行时——受限服务账号，
	// 或清空能力集（无 DAC_OVERRIDE）的容器——数据目录链是 0700 且属主各异的
	// 目录链时连 root 也进不去（compose 守护容器特意保留该能力，探测恒通过、
	// 行为不变）。在这里给可操作的原因键，而不是等读请求失败误报 requestInvalid、
	// 或写状态半路失败。
	if err := probeHandoffWritable(filepath.Dir(requestPath)); err != nil {
		return failureWithCause(appupgrade.ErrorStorage, err)
	}

	request, err := readUpgradeRequest(requestPath, deps.expectedContainerName())
	if err != nil {
		return err
	}
	jobDir := filepath.Dir(requestPath)
	status, statusErr := appupgrade.ReadStatus(jobDir)
	if statusErr != nil && !errors.Is(statusErr, os.ErrNotExist) {
		return statusErr
	}
	if statusErr != nil {
		status = appupgrade.Status{ID: request.ID, CurrentVersion: request.CurrentVersion, TargetVersion: request.Manifest.Version}
	}
	if status.ID != request.ID || status.State == appupgrade.StateCompleted || status.State == appupgrade.StateRolledBack {
		return upgradeFailure(appupgrade.ErrorRequestInvalid)
	}
	transition := func(stage, state, errorKey string) error {
		status.Stage, status.State, status.ErrorKey, status.HelperRequired = stage, state, errorKey, false
		status.CurrentVersion, status.TargetVersion = request.CurrentVersion, request.Manifest.Version
		var writeErr error
		for range 3 {
			if writeErr = deps.writeStatus(jobDir, status); writeErr == nil {
				return nil
			}
			time.Sleep(15 * time.Millisecond)
		}
		return writeErr
	}
	if err := transition(appupgrade.StageVerifying, appupgrade.StateRunning, ""); err != nil {
		return err
	}

	// Inspect is read-only and supplies the trusted current version/channel. No
	// pull, stop, create, or other mutation happens before replay/downgrade gates.
	spec, err := deps.engine.InspectContainer(ctx, request.ContainerName)
	if err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorDockerUnavailable)
		return failureWithCause(appupgrade.ErrorDockerUnavailable, err)
	}
	actualVersion, err := inspectedAppVersion(spec)
	if err != nil || request.CurrentVersion != actualVersion || !freshUpgradeRequest(request.CreatedAt, deps.now()) {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorRequestInvalid)
		return upgradeFailure(appupgrade.ErrorRequestInvalid)
	}
	// 通道在签名范围内：验签即可，不要求等于运行版本的通道（跨通道升级是用户选择）。
	if err := appupgrade.VerifyManifest(request.Manifest, publicKeyB64); err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorManifestSignature)
		return err
	}
	if !appupgrade.IsNewerVersion(actualVersion, request.Manifest.Version) {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorNoNewerVersion)
		return upgradeFailure(appupgrade.ErrorNoNewerVersion)
	}
	pinned, err := appupgrade.PinnedReference(request.Manifest)
	if err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorManifestInvalid)
		return err
	}
	if err := verifyBackup(jobDir, request); err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorBackupInvalid)
		return err
	}
	if autoRemove, _ := spec.HostConfig["AutoRemove"].(bool); autoRemove {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorRequestInvalid)
		return upgradeFailure(appupgrade.ErrorRequestInvalid)
	}

	if err := transition(appupgrade.StagePulling, appupgrade.StateRunning, ""); err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorStorage)
		return err
	}
	archive := filepath.Join(jobDir, "image.tar")
	archiveInfo, archiveErr := os.Lstat(archive)
	switch {
	case archiveErr == nil && archiveInfo.Mode().IsRegular():
		err = deps.engine.Load(ctx, archive)
	case archiveErr == nil:
		err = upgradeFailure(appupgrade.ErrorRequestInvalid)
	case errors.Is(archiveErr, os.ErrNotExist):
		err = deps.engine.Pull(ctx, pinned)
	default:
		err = archiveErr
	}
	if err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorDockerUnavailable)
		return failureWithCause(appupgrade.ErrorDockerUnavailable, err)
	}
	if err := deps.engine.VerifyImage(ctx, pinned, request.Manifest.ImageDigest); err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorImageDigest)
		return failureWithCause(appupgrade.ErrorImageDigest, err)
	}
	spec.Config["Image"] = pinned
	canonicalizeTargetAppVersion(spec.Config, request.Manifest.Version)
	spec.HostConfig["AutoRemove"] = false

	if err := transition(appupgrade.StageStopping, appupgrade.StateRunning, ""); err != nil {
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorStorage)
		return err
	}
	if err := stopOriginalWithReadback(ctx, deps, request.ContainerName, spec.ID); err != nil {
		// 该路径唯一可能返回其它键的分支是「原容器已恢复但健康门未通过」——
		// 持久化原因键必须如实（排障方向），解析不到类型化键才回落 Docker 不可用。
		_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, stopFailureKey(err))
		return err
	}
	// Once downtime begins, finish the candidate/rollback sequence even if the
	// helper receives SIGTERM; abandoning it here would strand a stopped manager.
	ctx = context.WithoutCancel(ctx)
	oldName := request.ContainerName + "-lb-upgrade-backup-" + request.ID[:12]
	oldRenamed, newCreated := false, false
	var maintenance maintenanceServer

	// reconcileOriginal is the only post-stop error exit. Durable status writes
	// are best-effort inside it and never interrupt container restoration.
	reconcileOriginal := func(causeKey string, priorErrors ...error) error {
		reconciliationErrors := make([]error, 0, len(priorErrors))
		for _, priorErr := range priorErrors {
			if priorErr != nil {
				reconciliationErrors = append(reconciliationErrors, priorErr)
			}
		}
		_ = transition(appupgrade.StageRollingBack, appupgrade.StateRunning, causeKey)
		candidateStopped := !newCreated
		if newCreated {
			if err := deps.engine.StopContainer(ctx, request.ContainerName); err != nil {
				candidate, exists, inspectErr := inspectContainerIfPresent(ctx, deps.engine, request.ContainerName)
				if inspectErr == nil && (!exists || !candidate.State.Running) {
					candidateStopped = true
				} else {
					reconciliationErrors = append(reconciliationErrors, errors.Join(err, inspectErr))
				}
			} else {
				candidateStopped = true
			}
		}
		// Bind the maintenance page only with both managers confirmed stopped.
		// Reuse an already-running page rather than introducing a close/reopen gap.
		if candidateStopped && maintenance == nil {
			page, pageErr := deps.startMaintenance(jobDir)
			maintenance = page
			if pageErr != nil {
				reconciliationErrors = append(reconciliationErrors, pageErr)
			}
		}
		if newCreated && candidateStopped {
			if err := deps.engine.RemoveContainer(ctx, request.ContainerName); err != nil {
				candidate, exists, inspectErr := inspectContainerIfPresent(ctx, deps.engine, request.ContainerName)
				switch {
				case inspectErr == nil && !exists:
					// Remove applied; only its response was lost.
				case inspectErr == nil && exists && candidate.State.Running:
					candidateStopped = false
					reconciliationErrors = append(reconciliationErrors, err)
					if maintenance != nil {
						reconciliationErrors = append(reconciliationErrors, maintenance.Close())
						maintenance = nil
					}
				default:
					reconciliationErrors = append(reconciliationErrors, errors.Join(err, inspectErr))
				}
			}
		}
		originalNameRestored := !oldRenamed
		if oldRenamed {
			if err := deps.engine.RenameContainer(ctx, oldName, request.ContainerName); err != nil {
				actual, exists, inspectErr := inspectContainerIfPresent(ctx, deps.engine, request.ContainerName)
				if inspectErr == nil && exists && actual.ID == spec.ID {
					originalNameRestored = true // Reverse rename applied; only its response was lost.
				} else {
					reconciliationErrors = append(reconciliationErrors, errors.Join(err, inspectErr))
				}
			} else {
				originalNameRestored = true
			}
		}
		// Names and candidate stop state are reconciled before closing the page.
		// The listener must be closed before either manager can start on 8000.
		if maintenance != nil {
			if err := maintenance.Close(); err != nil {
				reconciliationErrors = append(reconciliationErrors, err)
			}
			maintenance = nil
		}
		startName := request.ContainerName
		canStartOriginal := originalNameRestored
		if !canStartOriginal && oldRenamed && candidateStopped {
			// The old container still exists under its backup name. Starting it is
			// preferable to leaving both managers stopped; the failed name/remove
			// operation remains visible as rollback_failed for manual reconciliation.
			startName = oldName
			canStartOriginal = true
		}
		if canStartOriginal {
			actual, inspectErr := deps.engine.InspectContainer(ctx, startName)
			switch {
			case inspectErr != nil || actual.ID != spec.ID:
				reconciliationErrors = append(reconciliationErrors, errors.Join(inspectErr, errors.New("original container identity mismatch")))
			case actual.State.Running:
				if !waitHealthy(ctx, deps.health, deps.healthInterval, deps.healthTimeout) {
					reconciliationErrors = append(reconciliationErrors, upgradeFailure(appupgrade.ErrorHealthGate))
				}
			default:
				if err := deps.engine.StartContainer(ctx, startName); err != nil {
					started, readbackErr := deps.engine.InspectContainer(ctx, startName)
					switch {
					case readbackErr == nil && started.ID == spec.ID && started.State.Running:
						// Start applied; only its response was lost. Health decides the
						// terminal result, just as in the ordinary start path.
						if !waitHealthy(ctx, deps.health, deps.healthInterval, deps.healthTimeout) {
							reconciliationErrors = append(reconciliationErrors, upgradeFailure(appupgrade.ErrorHealthGate))
						}
					default:
						reconciliationErrors = append(reconciliationErrors, errors.Join(err, readbackErr))
					}
				} else if !waitHealthy(ctx, deps.health, deps.healthInterval, deps.healthTimeout) {
					reconciliationErrors = append(reconciliationErrors, upgradeFailure(appupgrade.ErrorHealthGate))
				}
			}
		}
		if len(reconciliationErrors) > 0 {
			_ = transition(appupgrade.StageFailed, appupgrade.StateFailed, appupgrade.ErrorRollback)
			return errors.Join(upgradeFailure(appupgrade.ErrorRollback), errors.Join(reconciliationErrors...))
		}
		statusErr := transition(appupgrade.StageRolledBack, appupgrade.StateRolledBack, causeKey)
		return errors.Join(upgradeFailure(causeKey), statusErr)
	}

	// The management port is free only now. Data-plane ports 80/443 are never bound.
	maintenance, err = deps.startMaintenance(jobDir)
	if err != nil {
		maintenance = nil
		return reconcileOriginal(appupgrade.ErrorUpdaterUnavailable)
	}
	if err := deps.engine.RenameContainer(ctx, request.ContainerName, oldName); err != nil {
		applied, readbackErr := renameReadback(ctx, deps.engine, request.ContainerName, oldName, spec.ID)
		oldRenamed = applied
		return reconcileOriginal(appupgrade.ErrorDockerUnavailable, readbackErr)
	}
	oldRenamed = true
	if err := transition(appupgrade.StageRecreating, appupgrade.StateRunning, ""); err != nil {
		return reconcileOriginal(appupgrade.ErrorStorage)
	}
	createRequest := createContainerRequest{Config: spec.Config, HostConfig: spec.HostConfig, NetworkingConfig: networkingFrom(spec)}
	if err := deps.engine.CreateContainer(ctx, request.ContainerName, createRequest); err != nil {
		created, readbackErr := createReadback(ctx, deps.engine, request.ContainerName, spec.ID)
		newCreated = created
		return reconcileOriginal(appupgrade.ErrorDockerUnavailable, readbackErr)
	}
	newCreated = true
	// Starting the new manager and serving the maintenance page are mutually
	// exclusive on port 8000. This is a brief, intentional status-page gap.
	if err := maintenance.Close(); err != nil {
		return reconcileOriginal(appupgrade.ErrorUpdaterUnavailable)
	}
	maintenance = nil
	if err := deps.engine.StartContainer(ctx, request.ContainerName); err != nil {
		return reconcileOriginal(appupgrade.ErrorDockerUnavailable)
	}
	if err := transition(appupgrade.StageHealthCheck, appupgrade.StateRunning, ""); err != nil {
		return reconcileOriginal(appupgrade.ErrorStorage)
	}
	if !waitHealthy(ctx, deps.health, deps.healthInterval, deps.healthTimeout) {
		return reconcileOriginal(appupgrade.ErrorHealthGate)
	}
	if err := transition(appupgrade.StageCompleted, appupgrade.StateCompleted, ""); err != nil {
		return reconcileOriginal(appupgrade.ErrorStorage)
	}
	return nil
}

func readUpgradeRequest(path, containerName string) (appupgrade.Request, error) {
	var request appupgrade.Request
	file, err := os.Open(path)
	if err != nil {
		return request, failureWithCause(appupgrade.ErrorRequestInvalid, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, failureWithCause(appupgrade.ErrorRequestInvalid, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return request, upgradeFailure(appupgrade.ErrorRequestInvalid)
	}
	_, idErr := hex.DecodeString(request.ID)
	if request.RequestVersion != appupgrade.RequestVersion || len(request.ID) != 32 || idErr != nil || request.ContainerName != containerName || request.BackupFile != "backup.lbbak" {
		return request, upgradeFailure(appupgrade.ErrorRequestInvalid)
	}
	return request, nil
}

// stopFailureKey 从停原容器失败路径的返回错误解析类型化稳定键（与守护循环补写
// failed 的 errors.As 口径同源）；本分支其余返回形态的键都是 Docker 不可用。
func stopFailureKey(err error) string {
	var uerr *appupgrade.Error
	if errors.As(err, &uerr) && uerr.Key != "" {
		return uerr.Key
	}
	return appupgrade.ErrorDockerUnavailable
}

// unixAccessReadWrite 是 access(2) 的 R_OK|W_OK（值为 POSIX 固定值；darwin 的
// syscall 包不带这两个常量）。
const unixAccessReadWrite = 0x4 | 0x2

// probeHandoffWritable 探测升级 job 目录可读写（request/backup/image.tar 读、
// status.json 写都落在这里）。按有效 uid 判定：能力集被清空的进程对 0700 且非
// 本用户属主的目录拿不到 R_OK|W_OK——这正是 deploy/updater/README.md 路径约束
// 说明对应要报给运维的形态。
func probeHandoffWritable(jobDir string) error {
	if err := syscall.Access(jobDir, unixAccessReadWrite); err != nil {
		return fmt.Errorf("交接目录 %s: %w", jobDir, err)
	}
	return nil
}

func stopOriginalWithReadback(ctx context.Context, deps dependencies, name, originalID string) error {
	stopErr := deps.engine.StopContainer(ctx, name)
	if stopErr == nil {
		return nil
	}
	actual, inspectErr := deps.engine.InspectContainer(ctx, name)
	if inspectErr == nil && actual.ID == originalID {
		if !actual.State.Running {
			return nil // Stop applied; only its response was lost.
		}
		return failureWithCause(appupgrade.ErrorDockerUnavailable, stopErr)
	}
	if inspectErr == nil {
		return errors.Join(stopErr, errors.New("original container identity changed during stop"))
	}
	// Inspect is unavailable, so neither proceed nor bind maintenance. Start is
	// idempotent for a running original and restores it if the stop was applied.
	ctx = context.WithoutCancel(ctx)
	if err := deps.engine.StartContainer(ctx, name); err != nil {
		return errors.Join(stopErr, inspectErr, err)
	}
	actual, inspectErr = deps.engine.InspectContainer(ctx, name)
	if inspectErr != nil || actual.ID != originalID {
		return errors.Join(stopErr, inspectErr, errors.New("original container identity mismatch"))
	}
	if !waitHealthy(ctx, deps.health, deps.healthInterval, deps.healthTimeout) {
		return errors.Join(stopErr, upgradeFailure(appupgrade.ErrorHealthGate))
	}
	return failureWithCause(appupgrade.ErrorDockerUnavailable, stopErr)
}

func inspectContainerIfPresent(ctx context.Context, engine dockerEngine, name string) (containerSpec, bool, error) {
	spec, err := engine.InspectContainer(ctx, name)
	if errors.Is(err, errDockerNotFound) {
		return containerSpec{}, false, nil
	}
	return spec, err == nil, err
}

func renameReadback(ctx context.Context, engine dockerEngine, originalName, backupName, originalID string) (bool, error) {
	original, originalExists, originalErr := inspectContainerIfPresent(ctx, engine, originalName)
	backup, backupExists, backupErr := inspectContainerIfPresent(ctx, engine, backupName)
	if originalErr != nil || backupErr != nil {
		return false, errors.Join(originalErr, backupErr)
	}
	if backupExists && backup.ID == originalID {
		return true, nil
	}
	if originalExists && original.ID == originalID {
		return false, nil
	}
	return false, errors.New("rename outcome cannot be reconciled to original identity")
}

func createReadback(ctx context.Context, engine dockerEngine, name, originalID string) (bool, error) {
	candidate, exists, err := inspectContainerIfPresent(ctx, engine, name)
	if err != nil {
		return true, err // Conservatively stop/remove a container whose creation is unknown.
	}
	if !exists {
		return false, nil
	}
	if originalID == "" {
		return false, nil // Legacy in-memory fixture; production container IDs are never empty.
	}
	if candidate.ID != "" && candidate.ID != originalID {
		return true, nil
	}
	return false, errors.New("create outcome returned the original identity after rename")
}

func canonicalizeTargetAppVersion(config map[string]any, target string) {
	entries, _ := config["Env"].([]any) // inspectedAppVersion already validated this shape
	for index, entry := range entries {
		if text, ok := entry.(string); ok && strings.HasPrefix(text, "APP_VERSION=") {
			entries[index] = "APP_VERSION=" + target
		}
	}
}

func inspectedAppVersion(spec containerSpec) (string, error) {
	var version string
	entries, ok := spec.Config["Env"].([]any)
	if !ok {
		return "", upgradeFailure(appupgrade.ErrorRequestInvalid)
	}
	for _, entry := range entries {
		text, ok := entry.(string)
		if !ok || !strings.HasPrefix(text, "APP_VERSION=") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(text, "APP_VERSION="))
		if value == "" || (version != "" && version != value) {
			return "", upgradeFailure(appupgrade.ErrorRequestInvalid)
		}
		version = value
	}
	if version == "" {
		return "", upgradeFailure(appupgrade.ErrorRequestInvalid)
	}
	return version, nil
}

func freshUpgradeRequest(createdAt string, now time.Time) bool {
	created, err := time.Parse(time.RFC3339, createdAt)
	if err != nil {
		return false
	}
	age := now.Sub(created)
	return age >= -maxUpgradeRequestFuture && age <= maxUpgradeRequestAge
}

func verifyBackup(jobDir string, request appupgrade.Request) error {
	file, err := os.Open(filepath.Join(jobDir, request.BackupFile))
	if err != nil {
		return failureWithCause(appupgrade.ErrorBackupInvalid, err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, io.LimitReader(file, (512<<20)+1)); err != nil {
		return failureWithCause(appupgrade.ErrorBackupInvalid, err)
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), request.BackupSHA256) {
		return upgradeFailure(appupgrade.ErrorBackupInvalid)
	}
	return nil
}

func waitHealthy(ctx context.Context, health func(context.Context) bool, interval, timeout time.Duration) bool {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		if health(ctx) {
			return true
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-deadline.C:
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
}
