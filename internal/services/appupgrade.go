package services

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"lazy-balancer-v2/internal/services/appupgrade"
	"lazy-balancer-v2/internal/taskengine"
)

const AppUpgradeTaskID = "app-upgrade"

var (
	currentAppUpgradeService atomic.Pointer[appupgrade.Service]
	appUpgradeConfigureMu    sync.Mutex
)

// SetAppUpgradeService installs the process-wide node-local upgrader. Main
// configures it before InitTaskEngine; tests may replace it with an isolated root.
func SetAppUpgradeService(service *appupgrade.Service) { currentAppUpgradeService.Store(service) }

func CurrentAppUpgradeService() *appupgrade.Service { return currentAppUpgradeService.Load() }

// ConfigureAppUpgrade initializes the node-local service once. Later calls keep
// the original pointer so an in-flight task cannot lose its plan mid-generation.
func ConfigureAppUpgrade(config appupgrade.Config) (*appupgrade.Service, error) {
	appUpgradeConfigureMu.Lock()
	defer appUpgradeConfigureMu.Unlock()
	if service := CurrentAppUpgradeService(); service != nil {
		return service, nil
	}
	service, err := appupgrade.NewService(config)
	if err != nil {
		return nil, err
	}
	SetAppUpgradeService(service)
	return service, nil
}

// FetchAppUpgradeCandidate retrieves and authenticates a fresh signed manifest.
// The host updater repeats verification with its own host-held copy of the key.
func FetchAppUpgradeCandidate(ctx context.Context, currentVersion string) (appupgrade.Manifest, error) {
	var empty appupgrade.Manifest
	channel := ReleaseChannelForVersion(currentVersion)
	settings := lazySoftCloud.Load()
	if settings == nil || settings.URL == "" {
		return empty, ErrLazySoftCloudNotConfigured
	}
	key := lazySoftManifestKey()
	answer, err := NewLazySoftCloudClient(settings.URL, nil).LatestRelease(ctx, channel)
	if err != nil {
		return empty, err
	}
	if err := verifyRelease(answer, channel, key); err != nil {
		return empty, err
	}
	if !IsNewerVersion(currentVersion, answer.Release.Version) {
		return empty, &appupgrade.Error{Key: appupgrade.ErrorNoNewerVersion}
	}
	release := answer.Release
	return appupgrade.Manifest{
		Channel: release.Channel, Version: release.Version, Tag: release.Tag, ImageRef: release.ImageRef,
		ImageDigest: release.ImageDigest, PublishedAt: release.PublishedAt, SignatureB64: release.SignatureB64,
	}, nil
}

// RunAppUpgradeTask performs the engine-owned handoff. The lbbak snapshot and
// signed plan already exist before Trigger is admitted; this run never claims
// that the host container replacement has completed.
func RunAppUpgradeTask(rc taskengine.RunContext) error {
	service := CurrentAppUpgradeService()
	if service == nil {
		return errors.New(appupgrade.ErrorUpdaterUnavailable)
	}
	status, err := service.Status()
	if err != nil {
		return err
	}
	if status.ID == "" {
		return errors.New(appupgrade.ErrorPlanNotFound)
	}
	if err := service.Activate(status.ID); err != nil {
		return err
	}
	TaskLogfContext(rc.Ctx, AppUpgradeTaskID, "handoff", "签名升级计划与一致性备份已由主机一次性更新器接收（计划 %s，目标 %s）", status.ID, status.TargetVersion)
	return nil
}

// Task contract: app-upgrade / system / Oneshot; input is the prepared signed
// plan and consistent lbbak; output is a host handoff plus persistent stage file.
// It is master-only, non-cancelable, has no scheduler loop or cluster propagation;
// the updater, not this task, owns post-stop execution and rollback.
func registerAppUpgradeTask(te *taskengine.Engine) {
	mustRegisterTask(te, taskengine.Descriptor{
		ID: AppUpgradeTaskID, Family: "system", Name: "应用版本升级",
		Description: "生成经签名钉住镜像摘要的升级计划与一致性备份，交由主机一次性更新器拉取镜像、重建容器、执行健康门禁与失败回滚",
		Category:    "系统", Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleMasterOnly,
		Run: RunAppUpgradeTask,
	})
}

// AppUpgradeErrorKey exposes only stable semantic keys to the management API.
func AppUpgradeErrorKey(err error) string {
	var upgradeErr *appupgrade.Error
	if errors.As(err, &upgradeErr) {
		return upgradeErr.Key
	}
	switch {
	case errors.Is(err, ErrLazySoftNoRelease):
		return appupgrade.ErrorNoNewerVersion
	case errors.Is(err, ErrLazySoftReleaseSignatureInvalid), errors.Is(err, ErrLazySoftManifestKeyMissing):
		return appupgrade.ErrorManifestSignature
	case strings.TrimSpace(err.Error()) == appupgrade.ErrorNoNewerVersion:
		return appupgrade.ErrorNoNewerVersion
	default:
		return "upgrade.unavailable"
	}
}

// AppUpgradeRuntimeShape 返回当前节点的运行形态标识（compose / non-compose /
// unknown，见 appupgrade.DetectRuntimeShape）。服务未装配时按 non-compose 处理
// （最保守：不排队）。
func AppUpgradeRuntimeShape() string {
	service := CurrentAppUpgradeService()
	if service == nil {
		return appupgrade.ShapeNonCompose
	}
	return service.RuntimeShape()
}
