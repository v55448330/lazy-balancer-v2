package services

import (
	"context"
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

func TestRunCloudBackupTask_requiresExplicitRecoveryKeyGeneration(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	exporterCalls := 0
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) {
		exporterCalls++
		return []byte("export"), []string{"rules"}, nil
	})
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	run := func() error {
		return runCloudBackupTask(taskengine.RunContext{Ctx: ctx, Trigger: "manual"})
	}

	// Given no tenant key has ever been revealed, the automatic task must not create one.
	err := run()
	if err == nil {
		t.Fatal("backup task created a tenant key without the explicit recovery-key flow")
	}
	if got := CloudBackupErrorKeyFor(err); got != "cloudbackup.recoveryKeyRequired" {
		t.Fatalf("error key = %q, want cloudbackup.recoveryKeyRequired (err=%v)", got, err)
	}
	state, stateErr := CloudBackupRunState()
	if stateErr != nil || state.LastResult != "failed" || state.LastErrorKey != "cloudbackup.recoveryKeyRequired" {
		t.Fatalf("recovery-key-required state not persisted: %+v err=%v", state, stateErr)
	}
	if cloud.putCalls != 0 || cloud.tenantKey != "" || exporterCalls != 0 {
		t.Fatalf("task generated a key or exported data: puts=%d key=%q exports=%d", cloud.putCalls, cloud.tenantKey, exporterCalls)
	}

	// When the administrator explicitly generates and displays the key, the same task can run.
	recoveryKey, created, err := EnsureTenantKey(ctx)
	if err != nil || !created || recoveryKey == "" {
		t.Fatalf("explicit recovery-key generation failed: created=%v key=%q err=%v", created, recoveryKey, err)
	}
	if err := run(); err != nil {
		t.Fatalf("backup after explicit recovery-key generation: %v", err)
	}
	if exporterCalls != 1 || cloud.putCalls != 1 {
		t.Fatalf("unexpected post-generation calls: exports=%d key puts=%d", exporterCalls, cloud.putCalls)
	}
}
