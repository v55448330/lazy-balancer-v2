package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/services/appupgrade"
)

type fakeEngine struct {
	mu             sync.Mutex
	operations     []string
	spec           containerSpec
	createdName    string
	createBody     createContainerRequest
	started        string
	startCount     int
	stopCount      int
	stopErrorOn    int
	inspectRunning bool
	healthy        bool
}

func (f *fakeEngine) Pull(_ context.Context, reference string) error {
	f.operations = append(f.operations, "pull:"+reference)
	return nil
}
func (f *fakeEngine) Load(_ context.Context, path string) error {
	f.operations = append(f.operations, "load:"+filepath.Base(path))
	return nil
}
func (f *fakeEngine) VerifyImage(_ context.Context, reference, digest string) error {
	if !strings.HasSuffix(reference, "@"+digest) {
		return errors.New("unpinned image")
	}
	f.operations = append(f.operations, "verify-image")
	return nil
}
func (f *fakeEngine) InspectContainer(_ context.Context, name string) (containerSpec, error) {
	f.operations = append(f.operations, "inspect:"+name)
	spec := f.spec
	spec.State.Running = f.inspectRunning
	return spec, nil
}
func (f *fakeEngine) StopContainer(_ context.Context, name string) error {
	f.operations = append(f.operations, "stop:"+name)
	f.stopCount++
	if f.stopErrorOn > 0 && f.stopCount == f.stopErrorOn {
		return errors.New("candidate did not stop")
	}
	return nil
}
func (f *fakeEngine) RenameContainer(_ context.Context, name, replacement string) error {
	f.operations = append(f.operations, "rename:"+name+":"+replacement)
	return nil
}
func (f *fakeEngine) CreateContainer(_ context.Context, name string, request createContainerRequest) error {
	f.operations = append(f.operations, "create:"+name)
	f.createdName, f.createBody = name, request
	return nil
}
func (f *fakeEngine) StartContainer(_ context.Context, name string) error {
	f.operations = append(f.operations, "start:"+name)
	f.started = name
	f.startCount++
	return nil
}
func (f *fakeEngine) RemoveContainer(_ context.Context, name string) error {
	f.operations = append(f.operations, "remove:"+name)
	return nil
}

type fakeMaintenance struct {
	jobDir string
	events *[]string
	closed bool
}

func (f *fakeMaintenance) Close() error {
	if !f.closed {
		*f.events = append(*f.events, "maintenance:stop")
		f.closed = true
	}
	return nil
}

func writeRequestForTest(t *testing.T, private ed25519.PrivateKey) (string, string) {
	t.Helper()
	dir := t.TempDir()
	backup := []byte("lbbak consistent snapshot")
	sum := sha256.Sum256(backup)
	if err := os.WriteFile(filepath.Join(dir, "backup.lbbak"), backup, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := appupgrade.Manifest{
		Channel: "stable", Version: "v2.5.0", Tag: "v2.5.0",
		ImageRef:    "registry.example.test/lazysoft/lazy-balancer:v2.5.0",
		ImageDigest: "sha256:" + strings.Repeat("a", 64),
	}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	request := appupgrade.Request{
		RequestVersion: appupgrade.RequestVersion, ID: strings.Repeat("1", 32), CreatedAt: time.Now().UTC().Format(time.RFC3339),
		CurrentVersion: "v2.4.6", ContainerName: "lazy-balancer", BackupFile: "backup.lbbak",
		BackupSHA256: hex.EncodeToString(sum[:]), Manifest: manifest,
	}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "request.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
}

func dependenciesForTest(engine dockerEngine, healthy bool, events *[]string) dependencies {
	return dependencies{
		engine:      engine,
		health:      func(context.Context) bool { return healthy },
		hostLock:    func() (func(), error) { return func() {}, nil },
		writeStatus: appupgrade.WriteStatus,
		now:         time.Now,
		startMaintenance: func(jobDir string) (maintenanceServer, error) {
			*events = append(*events, "maintenance:start")
			return &fakeMaintenance{jobDir: jobDir, events: events}, nil
		},
		healthInterval: time.Millisecond,
		healthTimeout:  20 * time.Millisecond,
	}
}

func TestExecute_pullsSignedDigestAndRecreatesWithoutBuilding(t *testing.T) {
	// Given an authenticated request and an existing container configuration.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{
		Config:     map[string]any{"Image": "old:v1", "Env": []any{"A=B", "APP_VERSION=v2.4.6", "APP_VERSION=v2.4.6"}},
		HostConfig: map[string]any{"NetworkMode": "host", "Binds": []any{"/srv/data:/app/data"}},
	}}
	var events []string

	// When the one-shot updater succeeds.
	if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err != nil {
		t.Fatal(err)
	}

	// Then production pulls and verifies the signed digest, then recreates and health-checks it.
	if engine.createdName != "lazy-balancer" || engine.started != "lazy-balancer" {
		t.Fatalf("created=%q started=%q", engine.createdName, engine.started)
	}
	pinned, _ := appupgrade.PinnedReference(appupgrade.Manifest{ImageRef: "registry.example.test/lazysoft/lazy-balancer:v2.5.0", ImageDigest: "sha256:" + strings.Repeat("a", 64)})
	if engine.createBody.Config["Image"] != pinned {
		t.Fatalf("image=%v, want %s", engine.createBody.Config["Image"], pinned)
	}
	if !reflect.DeepEqual(engine.createBody.HostConfig["Binds"], []any{"/srv/data:/app/data"}) {
		t.Fatal("original mounts were not preserved")
	}
	wantEnv := []any{"A=B", "APP_VERSION=v2.5.0", "APP_VERSION=v2.5.0"}
	if !reflect.DeepEqual(engine.createBody.Config["Env"], wantEnv) {
		t.Fatalf("recreated environment=%v, want signed target on every APP_VERSION entry", engine.createBody.Config["Env"])
	}
	joined := strings.Join(engine.operations, "\n")
	for _, forbidden := range []string{"build", "compose", "exec"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("forbidden production operation %q in %s", forbidden, joined)
		}
	}
	status, err := appupgrade.ReadStatus(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if status.State != appupgrade.StateCompleted || status.Stage != appupgrade.StageCompleted {
		t.Fatalf("status=%+v", status)
	}
	if !reflect.DeepEqual(events, []string{"maintenance:start", "maintenance:stop"}) {
		t.Fatalf("maintenance lifecycle=%v", events)
	}
}

func TestExecute_loadsOfflineImageWithoutRegistryPull(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	if err := os.WriteFile(filepath.Join(filepath.Dir(path), "image.tar"), []byte("signed digest-pinned image archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string
	if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(engine.operations, "\n")
	if !strings.Contains(joined, "load:image.tar") || strings.Contains(joined, "pull:") {
		t.Fatalf("offline execution operations=%s", joined)
	}
}

func TestExecute_failedHealthRollsBackOriginalContainer(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string

	deps := dependenciesForTest(engine, false, &events)
	deps.health = func(context.Context) bool {
		return engine.startCount > 1 // candidate fails its gate; the restored original is healthy
	}
	err = execute(context.Background(), path, public, deps)
	if err == nil || !strings.Contains(err.Error(), appupgrade.ErrorHealthGate) {
		t.Fatalf("error=%v", err)
	}
	joined := strings.Join(engine.operations, "\n")
	for _, wanted := range []string{"stop:lazy-balancer", "create:lazy-balancer", "stop:lazy-balancer", "remove:lazy-balancer", "start:lazy-balancer"} {
		if !strings.Contains(joined, wanted) {
			t.Fatalf("missing rollback operation %q in %s", wanted, joined)
		}
	}
	status, readErr := appupgrade.ReadStatus(filepath.Dir(path))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if status.State != appupgrade.StateRolledBack || status.ErrorKey != appupgrade.ErrorHealthGate {
		t.Fatalf("status=%+v", status)
	}
	if len(events) != 4 {
		t.Fatalf("rollback must not serve maintenance while either management container is running: %v", events)
	}
}

func TestExecute_neverBindsMaintenanceWhileCandidateMayBeRunning(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}, stopErrorOn: 2, inspectRunning: true}
	var events []string
	if err := execute(context.Background(), path, public, dependenciesForTest(engine, false, &events)); err == nil {
		t.Fatal("failed candidate stop must fail rollback")
	}
	if len(events) != 2 {
		t.Fatalf("maintenance bound while candidate might own port 8000: %v", events)
	}
}

func TestExecute_rejectsChangedDigestBeforeDockerMutation(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var request appupgrade.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	request.Manifest.ImageDigest = "sha256:" + strings.Repeat("f", 64)
	changed, _ := json.Marshal(request)
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string
	err = execute(context.Background(), path, public, dependenciesForTest(engine, true, &events))
	if err == nil {
		t.Fatal("untrusted request was accepted")
	}
	joined := strings.Join(engine.operations, "\n")
	for _, mutation := range []string{"pull:", "load:", "stop:", "rename:", "create:", "start:", "remove:"} {
		if strings.Contains(joined, mutation) {
			t.Fatalf("untrusted request caused Docker mutation %q: %s", mutation, joined)
		}
	}
}

func TestExecute_rejectsNonAllowlistedContainer(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var request appupgrade.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	request.ContainerName = "unrelated-production-container"
	changed, _ := json.Marshal(request)
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{}
	var events []string
	if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err == nil || len(engine.operations) != 0 {
		t.Fatalf("non-allowlisted container reached Docker: err=%v operations=%v", err, engine.operations)
	}
}

// Given 停原容器失败且回读 inspect 不可达（走「重启原容器兜底」分支），原容器已恢复
// 在跑但健康门未通过。
// When 一次性执行器收尾。
// Then 返回错误与持久化状态的原因键都必须是真实原因 healthGateFailed——不再一律写
// dockerUnavailable 把排障方向引去 Docker 链路。
func TestExecute_stopFailureWithRecoveredOriginalPersistsRealCause(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &stopFailInspectDownEngine{uncertainEngine: newUncertainEngine()}
	deps := uncertainDependencies(engine.uncertainEngine)
	deps.engine = engine
	deps.health = func(context.Context) bool { return false }

	runErr := execute(context.Background(), path, public, deps)

	var upgradeErr *appupgrade.Error
	if !errors.As(runErr, &upgradeErr) || upgradeErr.Key != appupgrade.ErrorHealthGate {
		t.Fatalf("返回错误应携带真实原因键 healthGateFailed: %v", runErr)
	}
	status, readErr := appupgrade.ReadStatus(filepath.Dir(path))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if status.State != appupgrade.StateFailed || status.ErrorKey != appupgrade.ErrorHealthGate {
		t.Fatalf("持久化原因键必须如实: state=%s key=%s, want %s", status.State, status.ErrorKey, appupgrade.ErrorHealthGate)
	}
}

// stopFailInspectDownEngine 包裹 uncertainEngine：StopContainer 恒失败；InspectContainer
// 第 1 次（execute 前置只读 inspect）放行、第 2 次（stop 失败后的回读）返回传输层错误、
// 第 3 次（兜底启动后的身份复核）放行——构成「stop 失败 + inspect 不可达 + 启动成功 +
// 健康门失败」的恢复分支组合。
type stopFailInspectDownEngine struct {
	*uncertainEngine
	inspectCalls atomic.Int32
}

func (e *stopFailInspectDownEngine) StopContainer(ctx context.Context, name string) error {
	return errors.New("stop transport failed")
}

func (e *stopFailInspectDownEngine) InspectContainer(ctx context.Context, name string) (containerSpec, error) {
	if e.inspectCalls.Add(1) == 2 {
		return containerSpec{}, errors.New("inspect transport failed")
	}
	return e.uncertainEngine.InspectContainer(ctx, name)
}

// 交接目录不可入（调用方以最小能力集运行——受限服务账号或清空能力集的容器——
// root 也进不去 0700 的数据目录链）时，启动前显式探测并以 storageUnavailable 报
// 可操作的原因，而不是等读请求失败误报 requestInvalid、或写状态半路失败。
func TestExecute_unwritableHandoffDirFailsWithStorageKey(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root（带 DAC_OVERRIDE）无视权限位；本用例需要非 root 运行面")
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	jobDir := filepath.Dir(path)
	if err := os.Chmod(jobDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(jobDir, 0o700) })
	var events []string

	runErr := execute(context.Background(), path, public, dependenciesForTest(&fakeEngine{}, true, &events))

	var upgradeErr *appupgrade.Error
	if !errors.As(runErr, &upgradeErr) || upgradeErr.Key != appupgrade.ErrorStorage {
		t.Fatalf("不可入的交接目录必须报 %s: %v", appupgrade.ErrorStorage, runErr)
	}
}

func TestMaintenanceHandler_bilingualStatusWithoutSensitiveLogs(t *testing.T) {
	dir := t.TempDir()
	status := appupgrade.Status{ID: strings.Repeat("1", 32), State: appupgrade.StateRunning, Stage: appupgrade.StagePulling, TargetVersion: "v2.5.0"}
	if err := appupgrade.WriteStatus(dir, status); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(newMaintenanceHandler(dir))
	defer server.Close()

	response, err := http.Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	page := string(body)
	for _, wanted := range []string{"系统升级中", "Upgrade in progress", "status.json", "setTimeout", "prefers-reduced-motion", "body .en{display:none}", "html.en body .en{display:inline}", "html.en body .zh{display:none}", "data.error_key&&labels[data.error_key]", "data.state==='running'&&data.stage==='rolling_back'?labels.rolling_back:", "upgrade.healthGateFailed", "upgrade.rollbackFailed"} {
		if !strings.Contains(page, wanted) {
			t.Fatalf("maintenance page missing %q", wanted)
		}
	}
	for _, forbidden := range []string{"docker.sock", "signature_b64", "backup.lbbak", "border-radius: 8", "}.en{display:none}"} {
		if strings.Contains(page, forbidden) {
			t.Fatalf("maintenance page leaked or changed shape: %q", forbidden)
		}
	}
	statusResponse, err := http.Get(server.URL + "/status.json")
	if err != nil {
		t.Fatal(err)
	}
	statusBody, _ := io.ReadAll(statusResponse.Body)
	statusResponse.Body.Close()
	if !strings.Contains(string(statusBody), appupgrade.StagePulling) || strings.Contains(string(statusBody), "backup") {
		t.Fatalf("unexpected status response: %s", statusBody)
	}
}

// Given 更新器自己的容器名是 lazy-balancer-slave（从节点守护容器），请求里写的却是 lazy-balancer。
// When 读取请求。
// Then 拒绝，且不触碰 Docker：更新器只重建宿主配置指名的那一个容器，请求不能替它选目标。
func TestExecute_rejectsRequestForAnotherContainer(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1"}}}
	events := []string{}
	deps := dependenciesForTest(engine, true, &events)
	deps.containerName = "lazy-balancer-slave"

	if err := execute(context.Background(), path, public, deps); err == nil {
		t.Fatal("a request for another container must be rejected")
	}
	if len(engine.operations) != 0 || len(events) != 0 {
		t.Fatalf("rejected request must not touch Docker or the maintenance page: ops=%v events=%v", engine.operations, events)
	}

	// 同一份请求遇到同名配置则照常进入流程（至少走到检查原容器这一步）。
	sameName := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1"}}}
	deps.engine, deps.containerName = sameName, "lazy-balancer"
	_ = execute(context.Background(), path, public, deps)
	if len(sameName.operations) == 0 {
		t.Fatal("matching container name must let the request proceed")
	}
}

// Given 环境变量。
// When 解析更新器配置。
// Then 缺省为主节点口径（lazy-balancer / 8000）；从节点经同名环境变量指明；非法值报错而不是悄悄回落。
func TestUpdaterConfigFromEnv(t *testing.T) {
	cfg, err := updaterConfigFromEnv(func(string) string { return "" })
	if err != nil || cfg.containerName != appupgrade.DefaultContainerName || cfg.port != 8000 {
		t.Fatalf("defaults: %+v err=%v", cfg, err)
	}
	cfg, err = updaterConfigFromEnv(func(key string) string {
		switch key {
		case "LB_UPGRADE_CONTAINER_NAME":
			return "lazy-balancer-slave"
		case "LB_UPGRADE_PORT":
			return "8001"
		}
		return ""
	})
	if err != nil || cfg.containerName != "lazy-balancer-slave" || cfg.port != 8001 {
		t.Fatalf("overrides: %+v err=%v", cfg, err)
	}
	for name, env := range map[string]map[string]string{
		"container name with a space": {"LB_UPGRADE_CONTAINER_NAME": "lazy balancer"},
		"port out of range":           {"LB_UPGRADE_PORT": "70000"},
		"port not a number":           {"LB_UPGRADE_PORT": "https"},
	} {
		_, err := updaterConfigFromEnv(func(key string) string { return env[key] })
		if err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}

// Given 从节点的维护端口是 8001（宿主侧映射到从节点容器的 8000）。
// When 容器替换期间启动维护页。
// Then 监听的是配置的端口，不是写死的 8000。
func TestStartMaintenance_listensOnConfiguredPort(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	server, err := startMaintenance(t.TempDir(), port)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	response, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/status.json", port))
	if err != nil {
		t.Fatalf("maintenance page must answer on the configured port: %v", err)
	}
	response.Body.Close()
}
