package services

// 云端心跳资产摘要与规则命中降频：
// - 主机清单与资产摘要经宿主可选接口 CloudOpsHost 采集，兼容未实现该接口的旧宿主；
// - 地址列表摘要只由主节点上报（从节点列表由主从同步管理）；
// - rule_hits 每 5 分钟最多携带一次，其余心跳为 nil（云控按快照幂等覆盖）。

import (
	"context"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
)

const ruleHitsHeartbeatInterval = 5 * time.Minute

type ruleHitsGate struct {
	mu       sync.Mutex
	lastSent time.Time
	interval time.Duration
}

func (g *ruleHitsGate) sample(now time.Time, load func() []CloudRuleHit) []CloudRuleHit {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.lastSent.IsZero() && now.Sub(g.lastSent) < g.interval {
		return nil
	}
	g.lastSent = now
	return load()
}

var cloudRuleHitsGate = ruleHitsGate{interval: ruleHitsHeartbeatInterval}

func ruleHitsForHeartbeat(now time.Time) []CloudRuleHit {
	return cloudRuleHitsGate.sample(now, func() []CloudRuleHit {
		return recentRuleHits(ruleHitRetentionDays)
	})
}

// cloudNodeIsMaster 角色不可判定（无库或读失败）时返回 false（fail-closed 不冒充主节点）。
func cloudNodeIsMaster() bool {
	database := db.GetDB()
	if database == nil {
		return false
	}
	isMaster, err := RoleOf(context.Background(), database)
	return err == nil && isMaster
}

func applyCloudOpsHeartbeatMetrics(metrics *CloudNodeMetrics) {
	ops, ok := currentCloudCommandHost().(CloudOpsHost)
	if !ok || ops == nil {
		return
	}
	inv := ops.CloudHostInventory()
	metrics.MemoryPercent = inv.MemoryPercent
	metrics.Hostname = inv.Hostname
	metrics.OSVersion = inv.OSVersion
	metrics.CaddyVersion = inv.CaddyVersion
	metrics.LocalIPs = inv.LocalIPs
	metrics.Arch = inv.Arch
	metrics.CPUCores = inv.CPUCores
	metrics.ActiveConnections = inv.ActiveConnections
	metrics.RPS = inv.RPS
	metrics.BytesIn = inv.BytesIn
	metrics.BytesOut = inv.BytesOut

	assets := ops.CloudAssetSummary()
	if cloudNodeIsMaster() {
		metrics.IPLists = assets.IPLists
	}
	metrics.Certs = assets.Certs
	metrics.CertSummary = assets.CertSummary
	metrics.ProxyRules = assets.ProxyRules
	metrics.ProxySummary = assets.ProxySummary
}
