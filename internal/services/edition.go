package services

// 版本与容量上限的单一来源。以后要放开数量时只改这里的取值，
// 各处判断一律经函数读取，不得散落字面量。

// Edition 当前版本标识。
const Edition = "community"

// communityClusterSlaveNodeLimit 当前版本允许的从节点数（主节点恒为 1，不在此列）。
const communityClusterSlaveNodeLimit = 1

var clusterSlaveNodeLimit = communityClusterSlaveNodeLimit

// ClusterSlaveNodeLimit 当前版本允许的从节点数量上限。
func ClusterSlaveNodeLimit() int {
	return clusterSlaveNodeLimit
}

// testseam: 从节点上限注入缝（services 夹具与 handlers 测试跨包调用）。
// SetClusterSlaveNodeLimitForTest 测试接缝：改写上限并返回还原函数。多节点流程的
// 既有用例经夹具放开上限；上限本身的用例显式设回目标值。
func SetClusterSlaveNodeLimitForTest(limit int) (restore func()) {
	old := clusterSlaveNodeLimit
	clusterSlaveNodeLimit = limit
	return func() { clusterSlaveNodeLimit = old }
}
