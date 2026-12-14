package services

// 版本与容量上限的单一来源。各处判断一律经函数读取，不得散落字面量。

import "lazy-balancer-v2/internal/entitlement"

// Edition 当前版本标识。
const Edition = "community"

// clusterSlaveLimitFromEntitlement 表示上限由授权能力提供方决定（生产路径的恒定取值）。
const clusterSlaveLimitFromEntitlement = -1

// clusterSlaveNodeLimit 测试接缝写入的上限；生产路径恒为 clusterSlaveLimitFromEntitlement。
var clusterSlaveNodeLimit = clusterSlaveLimitFromEntitlement

// ClusterSlaveNodeLimit 当前允许的从节点数量上限（主节点恒为 1，不在此列），0 表示不限。
// 取值来自授权能力：社区版为社区上限（见 entitlement.CommunitySlaveNodeLimit），
// 带「不限节点」特性的有效授权为 0。
func ClusterSlaveNodeLimit() int {
	if clusterSlaveNodeLimit != clusterSlaveLimitFromEntitlement {
		return clusterSlaveNodeLimit
	}
	return entitlement.SlaveNodeLimit()
}

// SetClusterSlaveNodeLimitForTest 测试接缝：固定上限并返回还原函数。多节点流程的
// 既有用例经夹具放开上限；上限本身的用例显式设回目标值；传 clusterSlaveLimitFromEntitlement
// 则改回由授权能力提供方决定。
// testseam: 跨包测试夹具（handlers/services 多节点流程用例放开上限），生产零调用。
func SetClusterSlaveNodeLimitForTest(limit int) (restore func()) {
	old := clusterSlaveNodeLimit
	clusterSlaveNodeLimit = limit
	return func() { clusterSlaveNodeLimit = old }
}
