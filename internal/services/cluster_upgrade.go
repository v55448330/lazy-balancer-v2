package services

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"lazy-balancer-v2/internal/models"
)

// ErrNodeVersionUnknown 从节点还没上报过应用版本：主节点不拿自己的版本替它比较。
var ErrNodeVersionUnknown = errors.New("从节点尚未上报应用版本")

// NodeUpgradeFacts 主节点替某个从节点检查/升级应用时需要的两个事实——该节点上报的
// 应用版本与升级状态（含运行形态），都取自上报落库的 health_json。节点不存在返回
// ErrNodeNotFound，版本缺失返回 ErrNodeVersionUnknown；health_json 损坏时同样按版本
// 未知处理（升级入口必须建立在从节点自己上报的事实上）。
func (s *ClusterService) NodeUpgradeFacts(ctx context.Context, nodeID int) (string, *models.ClusterNodeAppUpgradeStatus, error) {
	var healthJSON string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(health_json,'') FROM nodes WHERE id=?`, nodeID).Scan(&healthJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrNodeNotFound
	}
	if err != nil {
		return "", nil, err
	}
	version := ""
	var upgrade *models.ClusterNodeAppUpgradeStatus
	if health, decodeErr := DecodeClusterHealth(healthJSON); decodeErr == nil && health != nil {
		version, upgrade = strings.TrimSpace(health.LBVersion), health.AppUpgrade
	}
	if version == "" {
		return "", nil, ErrNodeVersionUnknown
	}
	return version, upgrade, nil
}
