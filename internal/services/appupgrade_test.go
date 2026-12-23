package services

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/services/appupgrade"
	"lazy-balancer-v2/internal/taskengine"
)

func configureAppUpgradeForTest(t *testing.T, private ed25519.PrivateKey) *appupgrade.Service {
	t.Helper()
	service, err := appupgrade.NewService(appupgrade.Config{
		DataDir: t.TempDir(), CurrentVersion: "v2.4.6-beta", ContainerName: "lazy-balancer",
		PublicKeyB64: base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey)),
	})
	if err != nil {
		t.Fatal(err)
	}
	// 运行形态门（2026-12-20 用户裁定）：这些用例验证任务交接与一次性生命周期，
	// 前提是 compose 形态（守护心跳新鲜）；形态本身由 appupgrade 包专测。
	// 心跳路径经 GuardianHeartbeatPath 单源拼，夹具不得各自拼接。
	writeAppUpgradeHeartbeatForTest(t, service.Root())
	SetAppUpgradeService(service)
	t.Cleanup(func() { SetAppUpgradeService(nil) })
	return service
}

// writeAppUpgradeHeartbeatForTest 在升级服务根目录写入新鲜守护心跳（compose 前提）。
func writeAppUpgradeHeartbeatForTest(t *testing.T, upgradeRoot string) {
	t.Helper()
	path := appupgrade.GuardianHeartbeatPath(upgradeRoot)
	if err := os.MkdirAll(upgradeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunAppUpgradeTask_activatesOnlyPreparedPlan(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := configureAppUpgradeForTest(t, private)
	manifest := signedManifestForServiceTest(t, private)
	plan, err := service.CreatePlan(manifest, []byte("transactional backup"))
	if err != nil {
		t.Fatal(err)
	}
	if err := RunAppUpgradeTask(taskengine.RunContext{Ctx: context.Background(), RunID: 1}); err != nil {
		t.Fatal(err)
	}
	status, err := service.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.ID != plan.ID || status.Stage != appupgrade.StageAwaitingUpdater {
		t.Fatalf("status=%+v", status)
	}
}

// 终态计划（已完成/已回滚）经任务监控通用「运行」再次触发时必须失败落行留痕，
// 不得产出无交接的成功行，也不得写「已交接」类任务日志。
func TestRunAppUpgradeTask_rejectsTerminalPlanWithoutHandoffLog(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	taskengine.SetLogDir(t.TempDir())
	t.Cleanup(func() { taskengine.SetLogDir("") })
	service := configureAppUpgradeForTest(t, private)
	plan, err := service.CreatePlan(signedManifestForServiceTest(t, private), []byte("transactional backup"))
	if err != nil {
		t.Fatal(err)
	}
	for _, terminal := range [][2]string{
		{appupgrade.StateCompleted, appupgrade.StageCompleted},
		{appupgrade.StateRolledBack, appupgrade.StageRolledBack},
	} {
		status := plan.Status
		status.State, status.Stage = terminal[0], terminal[1]
		if err := appupgrade.WriteStatus(filepath.Join(service.Root(), "jobs", plan.ID), status); err != nil {
			t.Fatal(err)
		}
		if err := RunAppUpgradeTask(taskengine.RunContext{Ctx: context.Background(), RunID: 1}); err == nil {
			t.Fatalf("终态计划 %s 重复触发必须失败落行，不得记成功", terminal[0])
		}
		after, err := service.Status()
		if err != nil || after.State != terminal[0] || after.Stage != terminal[1] {
			t.Fatalf("被拒绝的触发不得改写终态: %+v err=%v", after, err)
		}
	}
	if raw, readErr := os.ReadFile(taskengine.TaskLogPath(AppUpgradeTaskID)); readErr == nil && strings.Contains(string(raw), "更新器接收") {
		t.Fatalf("终态计划被拒后不得再写交接类日志: %s", raw)
	}
}

// 交接日志如实按状态边界记录：任务体只把计划与备份落盘并置于「等待更新器接收」，
// 守护容器接手（进入 verifying）是下一步——日志不得提前声称「更新器已接收」。
func TestRunAppUpgradeTask_logsAwaitingUpdaterNotReceived(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	taskengine.SetLogDir(t.TempDir())
	t.Cleanup(func() { taskengine.SetLogDir("") })
	service := configureAppUpgradeForTest(t, private)
	if _, err := service.CreatePlan(signedManifestForServiceTest(t, private), []byte("transactional backup")); err != nil {
		t.Fatal(err)
	}
	if err := RunAppUpgradeTask(taskengine.RunContext{Ctx: context.Background(), RunID: 1}); err != nil {
		t.Fatal(err)
	}
	status, err := service.Status()
	if err != nil || status.Stage != appupgrade.StageAwaitingUpdater {
		t.Fatalf("交接后仍是等待接收态: %+v err=%v", status, err)
	}
	raw, readErr := os.ReadFile(taskengine.TaskLogPath(AppUpgradeTaskID))
	if readErr != nil {
		t.Fatalf("交接必须留任务日志: %v", readErr)
	}
	if !strings.Contains(string(raw), "等待主机更新器接收") {
		t.Fatalf("交接日志应如实写「等待接收」: %s", raw)
	}
	if strings.Contains(string(raw), "更新器接收") && !strings.Contains(string(raw), "等待主机更新器接收") {
		t.Fatalf("日志不得越过状态边界声称已接收: %s", raw)
	}
}

func TestRunAppUpgradeTask_acceptsInProgressWatcherHandoff(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := configureAppUpgradeForTest(t, private)
	plan, err := service.CreatePlan(signedManifestForServiceTest(t, private), []byte("transactional backup"))
	if err != nil {
		t.Fatal(err)
	}
	for _, stage := range []string{appupgrade.StageVerifying, appupgrade.StagePulling, appupgrade.StageStopping, appupgrade.StageRecreating, appupgrade.StageHealthCheck, appupgrade.StageRollingBack} {
		status := plan.Status
		status.State, status.Stage = appupgrade.StateRunning, stage
		if err := appupgrade.WriteStatus(filepath.Join(service.Root(), "jobs", plan.ID), status); err != nil {
			t.Fatal(err)
		}
		if err := RunAppUpgradeTask(taskengine.RunContext{Ctx: context.Background(), RunID: 1}); err != nil {
			t.Fatalf("stage %s returned handoff failure while updater was active: %v", stage, err)
		}
	}
}

func TestRegisterAppUpgradeTask_usesUnifiedOneshotLifecycle(t *testing.T) {
	engine := taskengine.NewEngine(taskengine.Options{StartPaused: true})
	t.Cleanup(engine.Stop)
	registerAppUpgradeTask(engine)
	meta, ok := engine.Lookup(AppUpgradeTaskID)
	if !ok {
		t.Fatal("app-upgrade task not registered")
	}
	if meta.Kind != taskengine.KindOneshot || !meta.CanTrigger || meta.Cancelable {
		t.Fatalf("descriptor=%+v", meta)
	}
	// 角色门不在任务上：从节点也要能被主节点下发的升级工单接纳入队（集群服务控制通道），
	// 面板的「检查升级 / 升级」入口仍只在主节点（HTTP 层 requireMasterNode）。
	engine.SetRole(false)
	meta, _ = engine.Lookup(AppUpgradeTaskID)
	if !meta.RoleApplicable {
		t.Fatal("slave node must be admitted: the master hands signed upgrade tickets to slaves")
	}
	engine.SetRole(true)
	meta, _ = engine.Lookup(AppUpgradeTaskID)
	if !meta.RoleApplicable {
		t.Fatal("master node must be admitted")
	}
}

func signedManifestForServiceTest(t *testing.T, private ed25519.PrivateKey) appupgrade.Manifest {
	t.Helper()
	manifest := appupgrade.Manifest{
		Channel: "beta", Version: "v2.5.0-beta", Tag: "v2.5.0-beta",
		ImageRef: "registry.example.test/lazysoft/lazy-balancer:v2.5.0-beta", ImageDigest: "sha256:" + strings.Repeat("a", 64),
	}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	return manifest
}
