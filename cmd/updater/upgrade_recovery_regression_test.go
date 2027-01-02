package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// 守护重启后遗留 running 状态且宿主锁空闲：必须收敛到 failed（带稳定错误键、释放 active），
// 不得再被预检判为在途升级。
func TestReconcileStaleRunningConvergesLockFreeJob(t *testing.T) {
	root := t.TempDir()
	id := "0123456789abcdef0123456789abcdef"
	jobDir := filepath.Join(root, "jobs", id)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleAt := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339)
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{
		ID: id, State: appupgrade.StateRunning, Stage: appupgrade.StagePulling,
		HelperRequired: false, UpdatedAt: staleAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(t.TempDir(), "updater.lock")

	if err := reconcileStaleRunning(root, lockPath); err != nil {
		t.Fatalf("reconcileStaleRunning: %v", err)
	}
	got, err := appupgrade.ReadStatus(jobDir)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != appupgrade.StateFailed || got.Stage != appupgrade.StageFailed || got.ErrorKey == "" || got.HelperRequired {
		t.Fatalf("stale running job not converged to failed: %+v", got)
	}
}

// 宿主锁仍被在途 execute 持有时，即便 UpdatedAt 很旧也不得误杀健康升级。
func TestReconcileStaleRunningSkipsLockHeldByLiveApply(t *testing.T) {
	root := t.TempDir()
	id := "0123456789abcdef0123456789abcdef"
	jobDir := filepath.Join(root, "jobs", id)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleAt := time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339)
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{
		ID: id, State: appupgrade.StateRunning, Stage: appupgrade.StagePulling,
		UpdatedAt: staleAt,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(t.TempDir(), "updater.lock")
	unlock, err := acquireHostLock(lockPath)
	if err != nil {
		t.Fatalf("acquire test host lock: %v", err)
	}
	defer unlock()

	if err := reconcileStaleRunning(root, lockPath); err != nil {
		t.Fatalf("reconcileStaleRunning: %v", err)
	}
	got, err := appupgrade.ReadStatus(jobDir)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != appupgrade.StateRunning || got.Stage != appupgrade.StagePulling {
		t.Fatalf("lock-held live running job was overwritten: %+v", got)
	}
}

// 守护循环一轮即对账陈旧 running：不重跑该 job，先落 failed 再进入后续调度。
func TestWatchLoopReconcilesStaleRunningViaDeps(t *testing.T) {
	root := t.TempDir()
	id := "0123456789abcdef0123456789abcdef"
	jobDir := filepath.Join(root, "jobs", id)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{
		ID: id, State: appupgrade.StateRunning, Stage: appupgrade.StageHealthCheck,
		UpdatedAt: time.Now().Add(-20 * time.Minute).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(t.TempDir(), "updater.lock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	applied := make(chan string, 4)
	var reconciled atomic.Int32
	deps := watchDeps{
		claimable: claimableUpgrade,
		apply: func(_ context.Context, dir string) error {
			applied <- dir
			return nil
		},
		writeHeartbeat: func(upgradeRoot string, at time.Time) error {
			return writeGuardianHeartbeat(upgradeRoot, at)
		},
		after: func(context.Context) bool { return false },
		persistAbandonedFailure: func(string, error) {
			t.Fatal("persistAbandonedFailure should not run when apply was not called")
		},
		reconcileStale: func(root string) {
			_ = reconcileStaleRunning(root, lockPath)
			reconciled.Add(1)
			cancel()
		},
	}
	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, root, deps) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watchLoop did not exit")
	}
	if reconciled.Load() == 0 {
		t.Fatal("watchLoop never invoked reconcileStale")
	}
	select {
	case dir := <-applied:
		t.Fatalf("stale running job was re-executed instead of reconciled: %s", dir)
	default:
	}
	got, err := appupgrade.ReadStatus(jobDir)
	if err != nil || got.State != appupgrade.StateFailed {
		t.Fatalf("status after watchLoop reconciliation=%+v err=%v", got, err)
	}
}

// apply 返回错误但磁盘状态仍是 running（终态写失败一次/持续失败）时，守护补写必须把它落为 failed。
func TestPersistAbandonedFailureConvergesResidualRunning(t *testing.T) {
	root := t.TempDir()
	jobDir := filepath.Join(root, "jobs", "0123456789abcdef0123456789abcdef")
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{
		ID: "0123456789abcdef0123456789abcdef", State: appupgrade.StateRunning, Stage: appupgrade.StagePulling,
	}); err != nil {
		t.Fatal(err)
	}
	persistAbandonedFailure(jobDir, &appupgrade.Error{Key: appupgrade.ErrorStorage})
	got, err := appupgrade.ReadStatus(jobDir)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != appupgrade.StateFailed || got.Stage != appupgrade.StageFailed || got.ErrorKey != appupgrade.ErrorStorage || got.HelperRequired {
		t.Fatalf("residual running status not converged: %+v", got)
	}
}

// 状态文件瞬态写失败（如瞬时 ENOSPC/EBUSY 后恢复）应重试成功，不把在途状态卡在半途。
func TestExecuteRetriesTransientStatusWriteFailure(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string
	deps := dependenciesForTest(engine, true, &events)
	realWrite := appupgrade.WriteStatus
	var failedOnce atomic.Bool
	deps.writeStatus = func(jobDir string, status appupgrade.Status) error {
		if status.Stage == appupgrade.StagePulling && failedOnce.CompareAndSwap(false, true) {
			return errors.New("transient storage hiccup")
		}
		return realWrite(jobDir, status)
	}
	if err := execute(context.Background(), path, public, deps); err != nil {
		t.Fatalf("execute failed on single transient status write error: %v", err)
	}
	if !failedOnce.Load() {
		t.Fatal("injected transient failure was never triggered")
	}
	st, err := appupgrade.ReadStatus(filepath.Dir(path))
	if err != nil || st.State != appupgrade.StateCompleted {
		t.Fatalf("final status=%+v err=%v, want completed", st, err)
	}
	entries, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.tmp"))
	if len(entries) != 0 {
		t.Fatalf("leftover atomic tmp files: %v", entries)
	}
}
