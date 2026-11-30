package db

import "testing"

// Given MetricsDB 为 nil（指标库未装配/已关闭，嵌入与测试直调可达）。
// When maintenance-retention 的指标历史步调用 CleanupL4ConnHistory。
// Then 直接早退返回 nil、不 panic——与姊妹 CleanupMetricsHistory 的 nil
// 守卫同口径（PurgeOrphanMetricsHistory/PurgeTaskRuns 同族先例）。
func TestCleanupL4ConnHistory_nilMetricsDBReturnsNil(t *testing.T) {
	old := MetricsDB
	MetricsDB = nil
	t.Cleanup(func() { MetricsDB = old })
	if err := CleanupL4ConnHistory(7); err != nil {
		t.Fatalf("CleanupL4ConnHistory with nil MetricsDB = %v, want nil", err)
	}
}
