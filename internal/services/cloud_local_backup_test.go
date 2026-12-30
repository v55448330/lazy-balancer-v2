package services

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

// localBackupHost 在既有 CloudOpsHost fake 之上叠加本地备份可选接口 CloudLocalBackupTrigger。
type localBackupHost struct {
	*r6OpsHost
	calls int
}

func (h *localBackupHost) CloudRunLocalBackup(_ context.Context) (map[string]any, error) {
	h.calls++
	return map[string]any{"started": true, "action": "local_backup"}, nil
}

func TestCloudLocalBackupCommand_capabilityAndDispatch(t *testing.T) {
	setupIsolatedDB(t)
	setR6NodeRole(t, true)

	// Given: 主节点能力清单应声明本地备份指令
	if caps := CloudCommandCapabilities(); !slices.Contains(caps, "run_local_backup") {
		t.Fatalf("主节点 command_caps 必须包含 run_local_backup, got %v", caps)
	}

	// Given: 支持本地备份可选接口的宿主
	host := &localBackupHost{r6OpsHost: &r6OpsHost{fakeCloudCommandHost: &fakeCloudCommandHost{}}}
	SetCloudCommandHost(host)
	t.Cleanup(func() { SetCloudCommandHost(nil) })

	ctx := context.Background()
	res, _, err := ExecuteCloudCommand(ctx, "run_local_backup", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("主节点执行 run_local_backup 失败: %v", err)
	}
	m, ok := res.(map[string]any)
	if !ok || m["started"] != true || host.calls != 1 {
		t.Fatalf("run_local_backup 回执与调用次数不符: res=%v calls=%d", res, host.calls)
	}

	// 非 JSON 对象载荷必须拒绝
	if _, _, err := ExecuteCloudCommand(ctx, "run_local_backup", json.RawMessage(`[1,2]`)); err == nil {
		t.Fatal("run_local_backup 非对象载荷应报错")
	}

	// When: 宿主未实现本地备份接口 → 明确报错不伪造成功
	SetCloudCommandHost(&fakeCloudCommandHost{})
	if _, _, err := ExecuteCloudCommand(ctx, "run_local_backup", json.RawMessage(`{}`)); err == nil {
		t.Fatal("宿主不支持本地备份时必须返回错误")
	}

	// When: 切为从节点 → 能力清单不含且执行拒绝
	setR6NodeRole(t, false)
	if caps := CloudCommandCapabilities(); slices.Contains(caps, "run_local_backup") {
		t.Fatalf("从节点 command_caps 不得包含 run_local_backup, got %v", caps)
	}
	SetCloudCommandHost(host)
	if _, _, err := ExecuteCloudCommand(ctx, "run_local_backup", json.RawMessage(`{}`)); err == nil {
		t.Fatal("从节点执行本地备份写指令必须被拒绝")
	}
	if host.calls != 1 {
		t.Fatalf("被拒绝的执行不得触发底层备份调用, calls=%d", host.calls)
	}
}

func TestCloudHeartbeatMetrics_runtimeAndSyncFields(t *testing.T) {
	setupIsolatedDB(t)
	setR6NodeRole(t, true)

	host := &r6OpsHost{
		fakeCloudCommandHost: &fakeCloudCommandHost{},
		inv: CloudInventory{
			MemoryPercent:     23.5,
			ActiveConnections: 42,
			RPS:               12.5,
			BytesIn:           1048576,
			BytesOut:          2097152,
		},
	}
	SetCloudCommandHost(host)
	t.Cleanup(func() { SetCloudCommandHost(nil) })

	m := CloudHeartbeatMetrics()
	if m.ActiveConnections != 42 || m.RPS != 12.5 || m.BytesIn != 1048576 || m.BytesOut != 2097152 {
		t.Fatalf("心跳运行指标未透传宿主值: %+v", m)
	}
	if m.SyncStatus != "master" {
		t.Fatalf("主节点同步状态应为 master, got %q", m.SyncStatus)
	}
}
