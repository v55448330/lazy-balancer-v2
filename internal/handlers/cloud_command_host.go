package handlers

// cloud_command_host.go —— cloudCommandHost 的扩展云端指令能力实现（services 的可选子接口）。

import (
	"context"
	"errors"
	"strings"
	"time"

	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/appupgrade"
)

var (
	_ services.CloudCaddyController        = cloudCommandHost{}
	_ services.CloudAppUpgradeTrigger      = cloudCommandHost{}
	_ services.CloudSyncSettingsController = cloudCommandHost{}
	_ services.CloudClusterPinsForgetter   = cloudCommandHost{}
)

// CloudControlCaddy 单独启停本机 Caddy：复用 ClusterServiceControl 本机分支的
// executeClusterCaddyAction（同一把 caddyOpMu、启动后重放数据库权威配置）。
func (host cloudCommandHost) CloudControlCaddy(action string) (string, error) {
	if host.h == nil || host.h.cfg == nil || strings.TrimSpace(host.h.cfg.CaddyAdminURL) == "" {
		return "", errors.New("caddy is not configured on this node")
	}
	if configImportBusy() {
		return "", errors.New("config import in progress")
	}
	if _, err := host.h.executeClusterCaddyAction(action); err != nil {
		return "", err
	}
	switch action {
	case models.ClusterServiceActionStartCaddy:
		return "started", nil
	case models.ClusterServiceActionStopCaddy:
		return "stopped", nil
	case models.ClusterServiceActionRestartCaddy:
		return "restarted", nil
	}
	return "", errors.New("unsupported caddy action")
}

// CloudPrepareAppUpgrade 按通道与可选版本从官网签名目录取经内置公钥验签的清单，
// 走与面板「检查升级 → 升级到此版本」同一套预检、一致性备份与计划落盘；
// 真正触发 app-upgrade 任务交给 afterTrigger 在回执送达后执行。
func (host cloudCommandHost) CloudPrepareAppUpgrade(ctx context.Context, channel, version string) (string, func(), error) {
	if host.h == nil || host.h.clusterService == nil {
		return "", nil, errors.New("cluster service is not available")
	}
	isMaster, err := host.h.clusterService.IsMaster(ctx)
	if err != nil {
		return "", nil, err
	}
	if !isMaster {
		return "", nil, errors.New("local app upgrade is only supported on master role")
	}
	service, err := host.h.upgradeService()
	if err != nil {
		return "", nil, err
	}
	if services.TaskEngine() == nil {
		return "", nil, &appupgrade.Error{Key: appupgrade.ErrorUpdaterUnavailable}
	}
	currentVersion := host.h.effectiveVersion()
	manifestVersion := version
	if manifestVersion == "" {
		opts, err := service.OptionsFor(ctx, currentVersion, service.RuntimeShape())
		if err != nil {
			return "", nil, err
		}
		found := false
		for _, opt := range opts.Options {
			if opt.Channel == channel {
				manifestVersion, found = opt.Version, true
				break
			}
		}
		if !found {
			return "", nil, &appupgrade.Error{Key: appupgrade.ErrorNoNewerVersion}
		}
	}
	manifest, err := service.ManifestFor(ctx, currentVersion, channel, manifestVersion)
	if err != nil {
		return "", nil, err
	}
	backup, _, err := host.h.ExportLbbakForCloudBackup(ctx, "")
	if err != nil {
		return "", nil, &appupgrade.Error{Key: appupgrade.ErrorBackupInvalid, Cause: err}
	}
	plan, err := service.CreatePlan(manifest, backup)
	if err != nil {
		return "", nil, err
	}
	planID, targetVersion := plan.ID, manifest.Version
	after := func() {
		actx := services.TriggerAuditContext{
			Operator: "cloud",
			Family:   "system",
			Name:     services.AppUpgradeTaskID,
			Detail:   services.AuditTextDetail("audit.appUpgradeTarget", targetVersion, channel),
		}
		if err := services.TriggerTaskAsync(services.TaskEngine(), services.AppUpgradeTaskID, actx); err != nil {
			_ = service.MarkFailed(planID, appupgrade.ErrorUpdaterUnavailable)
			services.Logf("error", "cloud app_upgrade trigger failed: %v", err)
		}
	}
	return targetVersion, after, nil
}

// CloudApplySyncSettings 修改同步开关（仅主节点）并按本地角色能力执行立即同步。
// 从节点立即同步走 Pull（与面板「立即同步」按钮同一 service 方法）；主节点没有上游可拉，
// 在改开关之前先行拒绝纯 sync_now，避免开关已改却整体报错的半完成状态。
func (host cloudCommandHost) CloudApplySyncSettings(ctx context.Context, syncRules, syncSecurity *bool, syncNow bool) (bool, bool, bool, error) {
	if host.h == nil || host.h.clusterService == nil {
		return false, false, false, errors.New("cluster service is not available")
	}
	isMaster, err := host.h.clusterService.IsMaster(ctx)
	if err != nil {
		return false, false, false, err
	}
	if (syncRules != nil || syncSecurity != nil) && !isMaster {
		return false, false, false, errors.New("sync switches can only be changed by master role")
	}
	if syncNow && isMaster {
		return false, false, false, errors.New("sync_now is not supported on master role without upstream")
	}
	if syncNow && host.h.syncService == nil {
		return false, false, false, errors.New("sync service is not available")
	}
	if syncNow && configImportBusy() {
		return false, false, false, errors.New("config import in progress")
	}
	if syncRules != nil || syncSecurity != nil {
		if err := host.h.clusterService.UpdateSettings(ctx, models.ClusterSettingsRequest{
			SyncRules: syncRules, SyncSecurity: syncSecurity,
		}); err != nil {
			return false, false, false, err
		}
	}
	started := false
	if syncNow {
		if _, err := host.h.syncService.Pull(ctx); err != nil {
			return false, false, false, err
		}
		services.ResumeSyncIfUserEnabled(host.h.syncService.Resume)
		started = true
	}
	status, err := host.h.clusterService.Status(ctx)
	if err != nil {
		return false, false, false, err
	}
	return status.SyncRules, status.SyncSecurity, started, nil
}

// CloudForgetClusterPins 清除 TOFU 证书指纹钉：
// self=从节点清除保存的主节点钉（SyncService.ForgetPins，与 /cluster/forget-pins 一致）；
// all_nodes=主节点按节点列表逐个调用 ClusterService.ForgetNodePin（与单节点 forget-pin 端点一致）。
func (host cloudCommandHost) CloudForgetClusterPins(ctx context.Context, scope string) (int, error) {
	if host.h == nil || host.h.clusterService == nil {
		return 0, errors.New("cluster service is not available")
	}
	isMaster, err := host.h.clusterService.IsMaster(ctx)
	if err != nil {
		return 0, err
	}
	switch scope {
	case "self":
		if isMaster {
			return 0, errors.New("scope self requires slave role")
		}
		if host.h.syncService == nil {
			return 0, errors.New("sync service is not available")
		}
		return host.h.syncService.ForgetPins()
	case "all_nodes":
		if !isMaster {
			return 0, errors.New("scope all_nodes requires master role")
		}
		nodes, err := host.h.clusterService.Nodes(ctx, time.Now())
		if err != nil {
			return 0, err
		}
		cleared := 0
		for _, node := range nodes {
			pinHost, err := host.h.clusterService.ForgetNodePin(ctx, node.ID)
			if err != nil {
				if errors.Is(err, services.ErrNoClusterPin) || errors.Is(err, services.ErrNodeNotFound) {
					continue
				}
				return cleared, err
			}
			if host.h.syncService != nil {
				host.h.syncService.ForgetNodePinCache(pinHost)
			}
			cleared++
		}
		return cleared, nil
	}
	return 0, errors.New("unsupported scope")
}
