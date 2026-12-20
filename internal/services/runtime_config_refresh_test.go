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

// 用户对旧任务的显式停止偏好不能因合并而丢失：任一旧 ID 被显式停止，合并后的任务在
// 重新装配后也保持停止（宁可少刷新，不可把用户停掉的东西复活）；未被显式停止的照常启动。
func TestRuntimeConfigRefresh_inheritsExplicitStopFromEitherOldTask(t *testing.T) {
	cases := []struct {
		name       string
		stopped    []string
		wantLoopOn bool
	}{
		{name: "no explicit stop → runs", stopped: nil, wantLoopOn: true},
		{name: "log-threshold stopped → merged task stays stopped", stopped: []string{"runtime-log-threshold"}, wantLoopOn: false},
		{name: "tz-refresh stopped → merged task stays stopped", stopped: []string{"runtime-tz-refresh"}, wantLoopOn: false},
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
			// Then 合并任务的调度态与用户意愿一致。
			meta, ok := te.Lookup("runtime-config-refresh")
			if !ok {
				t.Fatal("runtime-config-refresh 必须注册")
			}
			if meta.LoopOn != tc.wantLoopOn {
				t.Fatalf("LoopOn=%v, want %v (stopped=%v)", meta.LoopOn, tc.wantLoopOn, tc.stopped)
			}
		})
	}
}
