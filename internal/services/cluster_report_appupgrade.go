package services

import (
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// reportAppUpgradeStatus 上报里恒带的升级状态：运行形态取升级服务的判定（服务未装配时按最
// 保守的单容器形态上报——主节点面板据此不给升级按钮）；有升级在途或已有结果时带状态、
// 阶段、目标版本与原因。只读两个小文件，没有升级记录时只有形态一项。
func reportAppUpgradeStatus() *models.ClusterNodeAppUpgradeStatus {
	status := &models.ClusterNodeAppUpgradeStatus{RuntimeShape: appupgrade.ShapeNonCompose}
	service := CurrentAppUpgradeService()
	if service == nil {
		return status
	}
	status.RuntimeShape = service.RuntimeShape()
	current, err := service.Status()
	if err != nil || current.ID == "" {
		return status
	}
	status.State, status.Stage, status.TargetVersion = current.State, current.Stage, current.TargetVersion
	status.UpdatedAt, status.ErrorKey = current.UpdatedAt, current.ErrorKey
	return status
}
