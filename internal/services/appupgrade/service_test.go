package appupgrade

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/lazysoftsig"
)

func signedManifestForTest(t *testing.T, private ed25519.PrivateKey) Manifest {
	t.Helper()
	manifest := Manifest{
		Channel: "stable", Version: "v2.5.0", Tag: "v2.5.0",
		ImageRef:    "registry.example.test/lazysoft/lazy-balancer:v2.5.0",
		ImageDigest: "sha256:" + strings.Repeat("a", 64),
	}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	return manifest
}

func newServiceForTest(t *testing.T, public ed25519.PublicKey) *Service {
	t.Helper()
	service, err := NewService(Config{
		DataDir: t.TempDir(), CurrentVersion: "v2.4.6",
		ContainerName: "lazy-balancer", PublicKeyB64: base64.StdEncoding.EncodeToString(public),
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// newComposeServiceForTest 在基础夹具上补齐 compose 前提（守护心跳新鲜）。
// 运行形态门（2026-12-20 约定）生效后，升级流程的既有钉测测的是签名、
// 备份、单任务、交接、预检项——不是形态；它们的前提由本夹具显式满足，
// 断言保持原样。形态本身由 shape_test.go 专测。
func newComposeServiceForTest(t *testing.T, public ed25519.PublicKey) *Service {
	t.Helper()
	service := newServiceForTest(t, public)
	path := GuardianHeartbeatPath(service.root)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
	return service
}

func TestServiceCreatePlan_verifiesManifestAndPersistsBackup(t *testing.T) {
	// Given a signed newer image and a real configuration snapshot.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	backup := []byte("consistent lbbak bytes")

	// When creating the host handoff.
	plan, err := service.CreatePlan(signedManifestForTest(t, private), backup)
	if err != nil {
		t.Fatal(err)
	}

	// Then the signed digest, backup checksum and non-sensitive status survive a restart.
	if plan.ID == "" || plan.Request.ContainerName != "lazy-balancer" || plan.Request.BackupSHA256 == "" {
		t.Fatalf("incomplete plan: %+v", plan)
	}
	jobDir := filepath.Join(service.Root(), "jobs", plan.ID)
	for _, name := range []string{"request.json", "backup.lbbak", "status.json"} {
		info, err := os.Stat(filepath.Join(jobDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode=%o, want 0600", name, info.Mode().Perm())
		}
	}
	stored, err := os.ReadFile(filepath.Join(jobDir, "backup.lbbak"))
	if err != nil || string(stored) != string(backup) {
		t.Fatalf("backup changed: %q, %v", stored, err)
	}
	status, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.ID != plan.ID || status.State != StateQueued || status.Stage != StagePrepared || !status.HelperRequired {
		t.Fatalf("unexpected initial status: %+v", status)
	}
	var request Request
	raw, err := os.ReadFile(filepath.Join(jobDir, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	if request.Manifest.ImageDigest != plan.Request.Manifest.ImageDigest || request.Manifest.SignatureB64 == "" {
		t.Fatal("signed image identity was not preserved")
	}
	if strings.Contains(string(raw), base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))) {
		t.Fatal("request must not carry a replaceable trust root")
	}
}

func TestServiceCreatePlan_rejectsUntrustedOrStaleImages(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		mutate  func(*Manifest)
		key     ed25519.PrivateKey
		wantKey string
	}{
		{name: "signature", key: otherPrivate, wantKey: ErrorManifestSignature},
		{name: "digest", key: private, mutate: func(m *Manifest) { m.ImageDigest = "sha256:" + strings.Repeat("b", 64) }, wantKey: ErrorManifestSignature},
		{name: "not newer", key: private, mutate: func(m *Manifest) { m.Version = "v2.4.6"; m.Tag = "v2.4.6" }, wantKey: ErrorNoNewerVersion},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := newServiceForTest(t, private.Public().(ed25519.PublicKey))
			manifest := signedManifestForTest(t, test.key)
			if test.mutate != nil {
				test.mutate(&manifest)
				if test.wantKey != ErrorManifestSignature {
					digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
					manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
				}
			}
			_, err := service.CreatePlan(manifest, []byte("backup"))
			var upgradeErr *Error
			if !errors.As(err, &upgradeErr) || upgradeErr.Key != test.wantKey {
				t.Fatalf("error=%v, want key %s", err, test.wantKey)
			}
		})
	}
}

func TestServiceCreatePlan_singleActiveJob(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	manifest := signedManifestForTest(t, private)
	if _, err := service.CreatePlan(manifest, []byte("first")); err != nil {
		t.Fatal(err)
	}
	_, err = service.CreatePlan(manifest, []byte("second"))
	var upgradeErr *Error
	if !errors.As(err, &upgradeErr) || upgradeErr.Key != ErrorUpgradeActive {
		t.Fatalf("second active plan error=%v", err)
	}
}

func TestServiceActivate_handsOffExactlyCurrentPlan(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	plan, err := service.CreatePlan(signedManifestForTest(t, private), []byte("backup"))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Activate(plan.ID); err != nil {
		t.Fatal(err)
	}
	status, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Stage != StageAwaitingUpdater || status.State != StateQueued {
		t.Fatalf("handoff status=%+v", status)
	}
	if err := service.Activate("different-job"); err == nil {
		t.Fatal("stale task generation must not activate another plan")
	}
}

// 终态计划（已完成/已回滚）不可重复触发：任务监控的通用「运行」入口再次触发时，
// 按失败落行留痕（引擎通用 oneshot 失败语义：失败运行行 + 失败审计 + 失败通知），
// 而不是产出一次不含任何新交接的成功行与成功审计。无计划（current 为空）的语义
// 在任务体，维持引擎通用契约，不在此处理。
func TestServiceActivate_rejectsTerminalPlan(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	plan, err := service.CreatePlan(signedManifestForTest(t, private), []byte("backup"))
	if err != nil {
		t.Fatal(err)
	}
	for _, terminal := range [][2]string{
		{StateCompleted, StageCompleted},
		{StateRolledBack, StageRolledBack},
	} {
		status := plan.Status
		status.State, status.Stage = terminal[0], terminal[1]
		if err := WriteStatus(filepath.Join(service.Root(), "jobs", plan.ID), status); err != nil {
			t.Fatal(err)
		}
		err := service.Activate(plan.ID)
		var upgradeErr *Error
		if !errors.As(err, &upgradeErr) || upgradeErr.Key != ErrorPlanNotFound {
			t.Fatalf("终态计划 %s 重复触发必须拒绝: %v", terminal[0], err)
		}
		after, err := ReadStatus(filepath.Join(service.Root(), "jobs", plan.ID))
		if err != nil || after.State != terminal[0] || after.Stage != terminal[1] {
			t.Fatalf("被拒绝的触发不得改写终态: %+v err=%v", after, err)
		}
	}
}

func TestServiceActivate_acceptsWatcherAlreadyRunning(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	plan, err := service.CreatePlan(signedManifestForTest(t, private), []byte("backup"))
	if err != nil {
		t.Fatal(err)
	}
	running := plan.Status
	running.State, running.Stage = StateRunning, StageVerifying
	if err := WriteStatus(filepath.Join(service.Root(), "jobs", plan.ID), running); err != nil {
		t.Fatal(err)
	}
	if err := service.Activate(plan.ID); err != nil {
		t.Fatalf("path watcher won the handoff race: %v", err)
	}
}

func TestServicePreflight_reportsWritableBackupDestination(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	report, err := service.Preflight(signedManifestForTest(t, private))
	if err != nil {
		t.Fatal(err)
	}
	if !report.Ready || len(report.Checks) < 4 {
		t.Fatalf("preflight=%+v", report)
	}
	for _, check := range report.Checks {
		if check.Status != "passed" || check.Key == "" {
			t.Fatalf("unexpected check: %+v", check)
		}
	}
}

// Given 任意合法的容器名（主节点 lazy-balancer、从节点 lazy-balancer-slave，或用户自定义）。
// When 构造节点升级服务。
// Then 接受并原样写进升级请求；空名或含 Docker 不允许字符的名字被拒绝——容器名来自宿主配置，不再写死。
func TestNewService_acceptsAnyValidContainerName(t *testing.T) {
	for _, name := range []string{"lazy-balancer", "lazy-balancer-slave", "lb.node_1-x"} {
		service, err := NewService(Config{DataDir: t.TempDir(), CurrentVersion: "v2.5.2-beta", ContainerName: name})
		if err != nil {
			t.Fatalf("NewService(%q): %v", name, err)
		}
		if service.ContainerName() != name {
			t.Fatalf("container name = %q, want %q", service.ContainerName(), name)
		}
	}
	for _, name := range []string{"", "lazy balancer", "/lazy-balancer", "lazy-balancer:latest", "-lead"} {
		_, err := NewService(Config{DataDir: t.TempDir(), ContainerName: name})
		var upgradeErr *Error
		if !errors.As(err, &upgradeErr) || upgradeErr.Key != ErrorManifestInvalid {
			t.Fatalf("NewService(%q) error = %v, want %s", name, err, ErrorManifestInvalid)
		}
	}
}

func setStatusUpdatedAtForTest(t *testing.T, jobDir string, status Status, at time.Time) {
	t.Helper()
	status.UpdatedAt = at.UTC().Format(time.RFC3339)
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jobDir, "status.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// 守护进程已死（心跳过期）且 running 状态长时间未推进：面板读状态/预检须对账为 failed，
// 释放 upgrade.active 占用，允许重新预检并创建新计划。
func TestServiceStaleRunningReleasesPreflightLock(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	manifest := signedManifestForTest(t, private)
	plan, err := service.CreatePlan(manifest, []byte("backup-before"))
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Activate(plan.ID); err != nil {
		t.Fatal(err)
	}
	jobDir := filepath.Join(service.Root(), "jobs", plan.ID)
	running := plan.Status
	running.State, running.Stage = StateRunning, StagePulling
	setStatusUpdatedAtForTest(t, jobDir, running, time.Now().Add(-40*time.Minute))
	if err := os.WriteFile(GuardianHeartbeatPath(service.root), []byte(time.Now().Add(-15*time.Minute).UTC().Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateFailed || st.Stage != StageFailed || st.ErrorKey == "" {
		t.Fatalf("stale running status was not converged on Status(): %+v", st)
	}
	// 心跳恢复新鲜后再次预检：不得再报 upgrade.active。
	if err := os.WriteFile(GuardianHeartbeatPath(service.root), []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := service.Preflight(manifest)
	if err != nil {
		t.Fatalf("preflight after stale recovery must not stay locked: %v", err)
	}
	if !report.Ready {
		t.Fatalf("preflight report not ready after recovery: %+v", report)
	}
}

// 健康在途升级（守护心跳新鲜）不得被服务侧对账误判为中断。
func TestServiceRunningWithFreshHeartbeatNotConverged(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	plan, err := service.CreatePlan(signedManifestForTest(t, private), []byte("backup"))
	if err != nil {
		t.Fatal(err)
	}
	jobDir := filepath.Join(service.Root(), "jobs", plan.ID)
	running := plan.Status
	running.State, running.Stage = StateRunning, StagePulling
	setStatusUpdatedAtForTest(t, jobDir, running, time.Now().Add(-40*time.Minute))
	st, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateRunning {
		t.Fatalf("live running upgrade with fresh guardian heartbeat was killed: %+v", st)
	}
}

func countBackupFiles(t *testing.T, root string) int {
	t.Helper()
	entries, err := filepath.Glob(filepath.Join(root, "jobs", "*", "backup.lbbak"))
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// 连续 6 次升级计划进入终态后，backup.lbbak 有界保留（至多最近 2 份），status/request 仍留痕。
func TestTerminalUpgradesBoundRetainedBackups(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	manifest := signedManifestForTest(t, private)

	for i := range 6 {
		plan, err := service.CreatePlan(manifest, []byte(strings.Repeat("b", 1024*1024)+string(rune('a'+i))))
		if err != nil {
			t.Fatalf("CreatePlan #%d: %v", i, err)
		}
		jobDir := filepath.Join(service.Root(), "jobs", plan.ID)
		switch i % 3 {
		case 0:
			if err := service.MarkFailed(plan.ID, ErrorUpdaterUnavailable); err != nil {
				t.Fatal(err)
			}
		case 1:
			st := plan.Status
			st.State, st.Stage = StateRolledBack, StageRolledBack
			if err := WriteStatus(jobDir, st); err != nil {
				t.Fatal(err)
			}
		case 2:
			st := plan.Status
			st.State, st.Stage = StateCompleted, StageCompleted
			if err := WriteStatus(jobDir, st); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := countBackupFiles(t, service.Root()); n > 2 {
		t.Fatalf("retained backup.lbbak count=%d after 6 terminal upgrades, want <= 2", n)
	}
	// 每个 job 目录的 status.json / request.json 仍保留可追溯。
	entries, err := os.ReadDir(filepath.Join(service.Root(), "jobs"))
	if err != nil || len(entries) != 6 {
		t.Fatalf("job dirs=%d err=%v, want 6 retained job dirs", len(entries), err)
	}
	for _, entry := range entries {
		if _, err := ReadStatus(filepath.Join(service.Root(), "jobs", entry.Name())); err != nil {
			t.Fatalf("status.json must remain readable: %v", err)
		}
	}
}

// 有界清理绝不删除处于 running / 回滚保护窗口内（非终态）计划的 backup.lbbak，
// 即便它比所有终态计划都旧。
func TestBackupRetentionNeverDeletesInFlightRollbackBackup(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newComposeServiceForTest(t, private.Public().(ed25519.PublicKey))
	activeDir := filepath.Join(service.Root(), "jobs", strings.Repeat("0", 31)+"a")
	if err := os.MkdirAll(activeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(activeDir, "backup.lbbak"), []byte("rollback-safety-net"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteStatus(activeDir, Status{
		ID: strings.Repeat("0", 31) + "a", State: StateRunning, Stage: StageRollingBack,
		UpdatedAt: time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		id := strings.Repeat("0", 31) + string(rune('1'+i))
		dir := filepath.Join(service.Root(), "jobs", id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "backup.lbbak"), []byte("terminal-backup"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteStatus(dir, Status{ID: id, State: StateCompleted, Stage: StageCompleted}); err != nil {
			t.Fatal(err)
		}
		// 在 prune 内按 UpdatedAt 排序前，确保终态时间戳均新于在途计划。
		st, _ := ReadStatus(dir)
		setStatusUpdatedAtForTest(t, dir, st, time.Now().Add(-time.Duration(10-i)*time.Minute))
	}
	pruneJobBackups(service.root)
	if _, err := os.Stat(filepath.Join(activeDir, "backup.lbbak")); err != nil {
		t.Fatalf("in-flight rollback backup.lbbak was deleted: %v", err)
	}
	if n := countBackupFiles(t, service.Root()); n > 3 {
		t.Fatalf("total backups including protected active one=%d, want <= 3 (1 active + 2 terminal)", n)
	}
}
