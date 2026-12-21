package services

// 云备份保留口径（2026-12-22 用户裁定，节点侧）：云端与用户端都最多 90 份，超出后按最旧
// 优先滚动覆盖；保留份数允许用户自己设置，默认 7。节点在发起上传时把保留份数随 init
// 声明给云端，云端据此（与运营配额、硬上限取较小者）执行清理。

import (
	"context"
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

func TestCloudBackupKeep_defaultSevenAndRangeUpToNinety(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	def := DefaultCloudBackupPlan()
	if def.Keep != 7 {
		t.Fatalf("cloud backup keep must default to 7, got %d", def.Keep)
	}
	base := DefaultCloudBackupPlan()
	for _, tc := range []struct {
		keep int
		ok   bool
	}{
		{keep: 0, ok: false}, {keep: -1, ok: false},
		{keep: 1, ok: true}, {keep: 7, ok: true}, {keep: 30, ok: true}, {keep: 90, ok: true},
		{keep: 91, ok: false}, {keep: 1000, ok: false},
	} {
		plan := base
		plan.Keep = tc.keep
		err := validateCloudBackupPlan(plan)
		if tc.ok && err != nil {
			t.Fatalf("keep=%d must be accepted: %v", tc.keep, err)
		}
		if !tc.ok && err == nil {
			t.Fatalf("keep=%d must be refused", tc.keep)
		}
	}
}

// 上传时 init 必须把用户设置的保留份数声明给云端——云端此前从未收到过这个数字，
// 「保留 N 份」在两仓都无人执行。走真实上传路径（导出 → 封装 → init/分块/complete）。
func TestRunCloudBackupTask_initDeclaresConfiguredKeep(t *testing.T) {
	for _, keep := range []int{7, 42, 90} {
		t.Run(map[int]string{7: "默认", 42: "用户调大", 90: "硬上限"}[keep], func(t *testing.T) {
			setupIsolatedDBWithMetrics(t)
			newTaskLogDir(t)
			cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
			useCloudBackupCloud(t, cloud)
			useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
			dir := t.TempDir()
			SetCloudBackupDataDir(dir)
			t.Cleanup(func() { SetCloudBackupDataDir("") })
			SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) {
				return []byte("LBBAK-EXPORT"), []string{"rules"}, nil
			})
			t.Cleanup(func() { SetCloudBackupExporter(nil) })
			plan := DefaultCloudBackupPlan()
			plan.Keep = keep
			if err := SetCloudBackupSettings(true, plan); err != nil {
				t.Fatal(err)
			}
			if _, created, err := EnsureTenantKey(context.Background()); err != nil || !created {
				t.Fatalf("tenant key: created=%v err=%v", created, err)
			}

			if err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
				t.Fatalf("run: %v", err)
			}
			if cloud.lastInit.Keep != keep {
				t.Fatalf("init must declare the configured keep=%d to the cloud, got %d", keep, cloud.lastInit.Keep)
			}
		})
	}
}
