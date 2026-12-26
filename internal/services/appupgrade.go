package services

import (
	"errors"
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

// RunAppUpgradeTask performs the engine-owned handoff. The lbbak snapshot and
// signed plan already exist before Trigger is admitted; this run never claims
// that the host container replacement has completed.
func RunAppUpgradeTask(rc taskengine.RunContext) error {
	service := CurrentAppUpgradeService()
	if service == nil {
		return appUpgradeHandoffFailed("", errors.New(appupgrade.ErrorUpdaterUnavailable))
	}
	status, err := service.Status()
	if err != nil {
		// 目标版本读不到时传空（封装按「未知」占位）。
		return appUpgradeHandoffFailed(status.TargetVersion, err)
	}
	if status.ID == "" {
		return appUpgradeHandoffFailed(status.TargetVersion, errors.New(appupgrade.ErrorPlanNotFound))
	}
	if err := service.Activate(status.ID); err != nil {
		// 交接失败的升级域事件在此即发（原因=稳定键中文母本）；终态失败仍由
		// 结果观察按状态文件补发，这里不越权判定终态。
		return appUpgradeHandoffFailed(status.TargetVersion, err)
	}
	// 如实按状态边界记录：本任务只把计划与一致性备份落盘并置于「等待更新器接收」；
	// 守护容器接手（进入 verifying）是下一步，不在这里声称。
	TaskLogfContext(rc.Ctx, AppUpgradeTaskID, "handoff", "签名升级计划与一致性备份已落盘，等待主机更新器接收（计划 %s，目标 %s）", status.ID, status.TargetVersion)
	return nil
}

// Task contract: app-upgrade / system / Oneshot; input is the prepared signed
// plan and consistent lbbak; output is a host handoff plus persistent stage file.
// It runs on any role (a slave starts it from a master-issued upgrade ticket over
// the cluster service-control channel), non-cancelable, has no scheduler loop or
// cluster propagation; the panel's own check/start entry stays master-only at the
// HTTP layer, and the updater, not this task, owns post-stop execution and rollback.
func registerAppUpgradeTask(te *taskengine.Engine) {
	mustRegisterTask(te, taskengine.Descriptor{
		ID: AppUpgradeTaskID, Family: "system", Name: "应用版本升级",
		Description: "生成经签名钉住镜像摘要的升级计划与一致性备份，交由主机一次性更新器拉取镜像、重建容器、执行健康门禁与失败回滚",
		Category:    "系统", Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleAny,
		Run: RunAppUpgradeTask,
	})
}

// AppUpgradeErrorKey exposes only stable semantic keys to the management API.
func AppUpgradeErrorKey(err error) string {
	var upgradeErr *appupgrade.Error
	if errors.As(err, &upgradeErr) {
		return upgradeErr.Key
	}
	return "upgrade.unavailable"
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
