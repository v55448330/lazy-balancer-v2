package services

// 两个 60 秒轻量清扫任务（限流桶清扫 ratelimit-bucket-sweep、API Key 使用时间落库
// apikey-usage-flusher）合并为一个常驻任务（2026-12-22 用户裁定「任务聚合全部采纳」）。
// 与 runtime-config-refresh 三合一同一先例：同一节拍、同为 RoleAny、无业务开关、都是
// 纯卫生清扫。合并后：
//   - 一个 60s 节拍里先清扫限流桶、再落库 API Key 使用时间（落库内部仍每小时做一次附表清理）；
//   - 限流桶清扫未接线（测试 / 极早窗口）时只跳过它，不得阻塞同一节拍里的落库；
//   - 两个旧任务的用户停止偏好迁移到合并任务（任一被显式停止 → 合并任务视为停止）。

import (
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

// 合并任务已注册、两个旧任务不再注册；Kind=Daemon、RunsOn=RoleAny、不可取消。
func TestMergedSweepTask_registeredAndOldIDsGone(t *testing.T) {
	te := newWireTestEngine(t)
	got := map[string]taskengine.TaskMeta{}
	for _, m := range te.DescribeAll() {
		got[m.ID] = m
	}
	m, ok := got[SurfaceSweepTaskID]
	if !ok {
		t.Fatalf("%s 未注册", SurfaceSweepTaskID)
	}
	if m.Kind != taskengine.KindDaemon {
		t.Fatalf("Kind=%s, want Daemon", m.Kind)
	}
	if m.Cancelable {
		t.Fatal("纯卫生清扫不可取消（与两个旧任务一致）")
	}
	for _, old := range []string{"ratelimit-bucket-sweep", "apikey-usage-flusher"} {
		if _, exists := got[old]; exists {
			t.Errorf("旧任务 %s 仍在注册表里", old)
		}
	}
}

// 合并任务默认随引擎启动（两个旧任务都在默认启动清单里）。
func TestMergedSweepTask_onByDefault(t *testing.T) {
	te := newWireTestEngine(t)
	if m, ok := te.Lookup(SurfaceSweepTaskID); !ok || !m.LoopOn {
		t.Fatalf("合并清扫任务默认应运行: ok=%v LoopOn=%v", ok, m.LoopOn)
	}
}

// 「限流桶清扫未接线不得阻塞落库」由既有的 TestRuntimeLifecycleAPIKeyFlusher_flushesOnBootstrap
// 在真实引擎上证明（seed key → 标脏 → 引擎装配即落库）：合并后它跑的就是这个合并任务。

// 旧任务上被显式停止的偏好迁移到合并任务：任一旧任务停止 → 合并任务停止。
func TestMergedSweepTask_migratesStoppedPreference(t *testing.T) {
	prefs := map[string]bool{"apikey-usage-flusher": false, "ratelimit-bucket-sweep": true}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled, found := prefs[SurfaceSweepTaskID]; !found || enabled {
		t.Fatalf("任一旧任务被显式停止，合并任务应视为停止: prefs=%v", prefs)
	}
	// 合并任务自己已有偏好行时以它为准。
	prefs = map[string]bool{"apikey-usage-flusher": false, SurfaceSweepTaskID: true}
	normalizeMergedTaskLoopPrefs(prefs)
	if enabled := prefs[SurfaceSweepTaskID]; !enabled {
		t.Fatalf("合并任务自己的偏好行优先: prefs=%v", prefs)
	}
}
