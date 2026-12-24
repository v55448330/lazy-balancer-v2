package services

// 请求面轻量清扫（限流桶清扫 ratelimit-bucket-sweep、API Key 使用时间落库 apikey-usage-flusher
// 先于 2026-12-22 合并为 surface-sweep，2026-12-24 用户裁定任务聚合再并入运行态巡检
// runtime-config-refresh 的 2s 节拍，成为按 60s 墙钟门控的子步骤）。合并后：
//   - 清扫节拍里先清扫限流桶、再落库 API Key 使用时间（落库内部仍每小时做一次附表清理）；
//   - 限流桶清扫未接线（测试 / 极早窗口）时只跳过它，不得阻塞同一节拍里的落库；
//   - 三个旧任务都不再注册；停止偏好迁移到合并任务（见 taskengine_runtime_patrol_test.go）。
// 节奏与单飞由 TestRuntimePatrol_stepsKeepOwnCadence 钉住；本文件只钉注册面。

import (
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

// 清扫并入运行态巡检后，三个旧任务都不再注册；巡检是常驻任务。
func TestMergedSweepTask_oldIDsGoneAndPatrolRegistered(t *testing.T) {
	te := newWireTestEngine(t)
	got := map[string]taskengine.TaskMeta{}
	for _, m := range te.DescribeAll() {
		got[m.ID] = m
	}
	m, ok := got[RuntimeConfigRefreshTaskID]
	if !ok {
		t.Fatalf("%s 未注册", RuntimeConfigRefreshTaskID)
	}
	if m.Kind != taskengine.KindDaemon {
		t.Fatalf("Kind=%s, want Daemon", m.Kind)
	}
	if m.Cancelable {
		t.Fatal("纯卫生清扫不可取消（与三个旧任务一致）")
	}
	for _, old := range []string{"surface-sweep", "ratelimit-bucket-sweep", "apikey-usage-flusher"} {
		if _, exists := got[old]; exists {
			t.Errorf("旧任务 %s 仍在注册表里", old)
		}
	}
}

// 合并任务默认随引擎启动（三个旧任务都在默认启动清单里）。
func TestMergedSweepTask_onByDefault(t *testing.T) {
	te := newWireTestEngine(t)
	if m, ok := te.Lookup(RuntimeConfigRefreshTaskID); !ok || !m.LoopOn {
		t.Fatalf("运行态巡检默认应运行: ok=%v LoopOn=%v", ok, m.LoopOn)
	}
}

// 「限流桶清扫未接线不得阻塞落库」由既有的 TestRuntimeLifecycleAPIKeyFlusher_flushesOnBootstrap
// 在真实引擎上证明（seed key → 标脏 → 引擎装配即落库）：合并后它跑的就是运行态巡检的清扫子步骤。
