package services

import (
	"path/filepath"
	"time"

	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// reportAppUpgradeStatus 上报里恒带的升级状态：运行形态按数据目录里的守护心跳判定（没有
// 守护容器 = 单容器形态，主节点面板据此不给升级按钮）；有升级在途或已有结果时带状态、
// 阶段、目标版本与原因。只读两个小文件，不依赖升级服务实例——升级服务由面板访问升级接口
// 时才初始化，而从节点从不打开自己的升级页，依赖实例会把 compose 从节点误报成单容器。
func reportAppUpgradeStatus(dataDir string, now time.Time) *models.ClusterNodeAppUpgradeStatus {
	root := filepath.Join(dataDir, "app-upgrades")
	status := &models.ClusterNodeAppUpgradeStatus{RuntimeShape: appupgrade.DetectRuntimeShape(root, now)}
	current, err := appupgrade.ReadCurrentStatus(root)
	if err != nil || current.ID == "" {
		return status
	}
	status.State, status.Stage, status.TargetVersion = current.State, current.Stage, current.TargetVersion
	status.UpdatedAt, status.ErrorKey = current.UpdatedAt, current.ErrorKey
	return status
}
