package services

import (
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

// 三个 30s 读 global_config 刷新进程参数的 daemon（运行日志滚动阈值、面板时区、IP 地理库
// 来源形态）是同一件事：同一触发源、同一生命周期、同为 RoleAny、无独立的用户停止价值。
// 合并为一个「运行参数热刷新」常驻任务，旧的两个 ID 不再注册。
func TestRuntimeConfigRefresh_singleDaemonReplacesTheTwoRefreshTasks(t *testing.T) {
	te := newWireTestEngine(t)
	for _, old := range []string{"runtime-log-threshold", "runtime-tz-refresh"} {
		if meta, ok := te.Lookup(old); ok {
			t.Fatalf("%s 已并入 runtime-config-refresh，不应再独立注册: %+v", old, meta)
		}
	}
	meta, ok := te.Lookup("runtime-config-refresh")
	if !ok {
		t.Fatal("runtime-config-refresh 必须注册")
	}
	if meta.Kind != taskengine.KindDaemon {
		t.Fatalf("runtime-config-refresh Kind=%v, want daemon", meta.Kind)
	}
	if !meta.LoopOn {
		t.Fatal("runtime-config-refresh 应在默认启动清单内")
	}
}

// 运行态巡检是强制安全任务（用户不可停止）：旧任务上的显式停止偏好不得让它停摆——
// 授权到期检查、配置漂移看门狗等子步骤停了，失权收敛与漂移修复在重启后随之停摆。
// 旧行照常迁移清理（不残留、不反复折算），只是合并任务不折算「停止」。
// 「显式停止在合并后保持」这条通用契约由保留期清理承接（见 task_loop_prefs_test.go）。
func TestRuntimeConfigRefresh_mandatoryIgnoresLegacyExplicitStop(t *testing.T) {
	cases := []struct {
		name    string
		stopped []string
	}{
		{name: "no explicit stop → runs", stopped: nil},
		{name: "log-threshold stopped → merged task still runs", stopped: []string{"runtime-log-threshold"}},
		{name: "tz-refresh stopped → merged task still runs", stopped: []string{"runtime-tz-refresh"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Given 旧任务上的显式停止偏好（模拟升级前用户停过其中一个）。同一库内
			// 重新装配——偏好是持久化状态，不能换成新的空库。
			StopTaskEngine()
			newWireTestEngine(t)
			for _, id := range tc.stopped {
				if err := RecordTaskLoopPref(id, false); err != nil {
					t.Fatal(err)
				}
			}
			// When 升级后重新装配引擎（库不变）。
			StopTaskEngine()
			te := InitTaskEngine("", t.TempDir()+"/app.log")
			// Then 强制安全任务无视历史停止选择：照常运行。
			meta, ok := te.Lookup("runtime-config-refresh")
			if !ok {
				t.Fatal("runtime-config-refresh 必须注册")
			}
			if !meta.LoopOn || !te.IsRunning("runtime-config-refresh") {
				t.Fatalf("强制安全任务被旧停止偏好停摆：LoopOn=%v running=%v (stopped=%v)", meta.LoopOn, te.IsRunning("runtime-config-refresh"), tc.stopped)
			}
			// And 旧行迁移后清理（不残留、不反复折算）。
			for _, id := range tc.stopped {
				if _, found, err := TaskLoopPreference(id); err != nil || found {
					t.Fatalf("旧偏好行 %s 未迁移清理：found=%v err=%v", id, found, err)
				}
			}
		})
	}
}
