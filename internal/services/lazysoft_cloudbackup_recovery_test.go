package services

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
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

// 首次生成恢复密钥必须先落本地公钥、再上传云端：本地写盘失败时云端还没有记录，
// 故障解除后重试仍能生成并取得私钥。若先上传后落盘，本地失败会让私钥随内存丢弃，
// 而云端已有公钥——之后只能得到「密钥只显示一次」，私钥永久不可得。
// 写盘失败用真实文件系统形态注入（同名路径是目录），不是注入的返回值。
func TestEnsureTenantKey_localKeyWriteFailureStaysRetryable(t *testing.T) {
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	dir := t.TempDir()
	SetCloudBackupDataDir(dir)
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	ctx := context.Background()
	pubPath := filepath.Join(dir, "license", "tenant_pub")

	// Given: 本地公钥写入必然失败（tenant_pub 路径被目录占据）
	if err := os.MkdirAll(pubPath, 0o700); err != nil {
		t.Fatal(err)
	}

	// When: 首次生成 → Then: 失败返回，云端没有收到任何公钥（可干净重试）
	if _, created, err := EnsureTenantKey(ctx); err == nil || created {
		t.Fatalf("本地写盘失败必须失败返回: created=%v err=%v", created, err)
	}
	if cloud.putCalls != 0 || cloud.tenantKey != "" {
		t.Fatalf("云端不得先于本地落盘收到公钥: puts=%d key=%q", cloud.putCalls, cloud.tenantKey)
	}

	// When: 故障解除后重试 → Then: 生成成功，返回可解析私钥且与云端公钥配对
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	recovery, created, err := EnsureTenantKey(ctx)
	if err != nil || !created || recovery == "" {
		t.Fatalf("故障解除后重试应成功创建: created=%v err=%v", created, err)
	}
	priv, err := ParseRecoveryKey(recovery)
	if err != nil {
		t.Fatalf("返回的恢复密钥应可解析: %v", err)
	}
	if base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) != cloud.tenantKey {
		t.Fatalf("云端公钥应与返回私钥配对: cloud=%q", cloud.tenantKey)
	}

	// When: 第三次请求 → Then: 「只显示一次」语义照常，公钥不再重复上传
	if _, created, err := EnsureTenantKey(ctx); err != nil || created {
		t.Fatalf("已存在时不得再返回恢复密钥: created=%v err=%v", created, err)
	}
	if cloud.putCalls != 1 {
		t.Fatalf("公钥只应上传一次: puts=%d", cloud.putCalls)
	}
}
