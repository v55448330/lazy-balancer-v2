package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// verifySnapshotIntegrity 仅为测试暴露 verifiedSnapshotIntegrity 的 error 形态
// （原生产包装函数零生产调用，Phase10 清理移入测试侧）。
func verifySnapshotIntegrity(snapshot models.ClusterSnapshot, clusterToken string, appliedVersion int) error {
	_, err := verifiedSnapshotIntegrity(snapshot, clusterToken, appliedVersion)
	return err
}

func TestVerifySnapshotConsistency_allows_zero_upstream_rule_with_warning(t *testing.T) {
	// Given：主节点存在启用但零上游的规则（历史/导入残留的数据漂移）
	snapshot := models.ClusterSnapshot{
		Rules: []models.LbRule{
			{CaddyID: "lb_drift", Enabled: true},
			{CaddyID: "lb_healthy", Enabled: true, Upstreams: []models.Upstream{{Host: "127.0.0.1", Port: 8080}}},
			{CaddyID: "lb_disabled", Enabled: false},
		},
	}

	// When
	buf := captureLogf(t)
	verifySnapshotConsistency(snapshot)

	// Then：不再拒绝快照（函数本身只留痕、无失败通道），但仍必须留下可定位
	// 告警（用例名承诺的 warning）；只断言「没有错误」时告警被删也全绿。
	logged := buf.String()
	if !strings.Contains(logged, "没有上游") || !strings.Contains(logged, "lb_drift") {
		t.Fatalf("logs=%q, want 零上游规则 lb_drift 的告警", logged)
	}
	if strings.Contains(logged, "lb_healthy") || strings.Contains(logged, "lb_disabled") {
		t.Fatalf("logs=%q, want 仅告警启用且零上游的规则", logged)
	}
}

// syncDrainLifecycle 在 lifecycleRecorder 基类上注入真实行为：StartSync 拉起
// 同步、StopSync 先落排空观察点再停止（stopOnce 保证只关一次）。
type syncDrainLifecycle struct {
	lifecycleRecorder
	sync        *SyncService
	stopEntered chan struct{}
	stopOnce    sync.Once
}

func (l *syncDrainLifecycle) StartSync() {
	l.lifecycleRecorder.StartSync()
	l.sync.Start()
}
func (l *syncDrainLifecycle) StopSync() {
	l.lifecycleRecorder.StopSync()
	l.stopOnce.Do(func() { close(l.stopEntered) })
	l.sync.Stop()
}

func waitSyncTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for synchronization point")
		var zero T
		return zero
	}
}

// waitSyncBarrier 等待并发确定性同步点：超时必须 Fatal（与 waitSyncTest 的
// 失败口径一致）——静默返回会把「对端未到达同步点」降级为无守卫的竞态通过，
// 用例在错误交错下假绿。
func waitSyncBarrier(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatal("timed out waiting for synchronization barrier")
	}
}

func TestSyncService_RegisterWithMaster_acceptsHTTP(t *testing.T) {
	// HTTP 现在是允许的（建议但非必选 HTTPS）：对不可达地址返回传输错误而非协议拒绝。
	service := &SyncService{client: &http.Client{Timeout: 500 * time.Millisecond}}
	_, err := service.RegisterWithMaster(context.Background(), "http://127.0.0.1:1", models.ClusterRegisterRequest{})
	if err == nil || strings.Contains(err.Error(), "必须使用 HTTPS") {
		t.Fatalf("registration error=%v, want transport failure not HTTPS rejection", err)
	}
}

func TestSyncService_RegisterWithMaster_rejectsOversizedResponseBody(t *testing.T) {
	// 注册响应与快照拉取同威胁模型（主节点是该链路唯一对端），
	// 超大响应体不得全量解码入内存，超限按既有解析失败路径处理。
	// Given：上限被调低，响应为超限但整体合法的 JSON
	old := maxRegistrationResponseBytes
	maxRegistrationResponseBytes = 64
	t.Cleanup(func() { maxRegistrationResponseBytes = old })
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"` + strings.Repeat("a", 4096) + `","data":{"registration_id":1}}`))
	}))
	defer master.Close()
	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	_, err := service.RegisterWithMaster(context.Background(), master.URL, models.ClusterRegisterRequest{})

	// Then
	if err == nil || !strings.Contains(err.Error(), "超过") {
		t.Fatalf("error=%v, want 注册响应体超限显式报错", err)
	}
}

func TestSyncService_RegisterWithMaster_decodesResponseWithinLimit(t *testing.T) {
	// Given
	old := maxRegistrationResponseBytes
	maxRegistrationResponseBytes = 1 << 20
	t.Cleanup(func() { maxRegistrationResponseBytes = old })
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":"ok","data":{"registration_id":7,"registration_secret":"s3"}}`))
	}))
	defer master.Close()
	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	registration, err := service.RegisterWithMaster(context.Background(), master.URL, models.ClusterRegisterRequest{})

	// Then
	if err != nil || registration.RegistrationID != 7 {
		t.Fatalf("registration=%+v err=%v, want registration_id=7 decoded", registration, err)
	}
}

func TestSyncService_pollRegistration_ignoresOversizedStatusResponse(t *testing.T) {
	// 注册状态轮询响应同样必须有上限——无 LimitReader 时超限但合法
	// 的 approved 响应会解码成功并推进 confirm 流程。
	// Given
	old := maxRegistrationResponseBytes
	maxRegistrationResponseBytes = 64
	t.Cleanup(func() { maxRegistrationResponseBytes = old })
	_, database := newClusterTestService(t)
	confirmCalled := make(chan struct{}, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/cluster/register/7/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"status":"approved","cluster_token":"stolen-token","padding":"` + strings.Repeat("a", 4096) + `"}}`))
	})
	mux.HandleFunc("/api/v1/cluster/registration/confirm", func(w http.ResponseWriter, _ *http.Request) {
		confirmCalled <- struct{}{}
		w.WriteHeader(http.StatusOK)
	})
	master := httptest.NewServer(mux)
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET master_url=?, registration_id=7, registration_secret='secret' WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	service.pollRegistration(context.Background())

	// Then：超限响应按解析失败处理，不得进入 confirm 流程
	select {
	case <-confirmCalled:
		t.Fatal("oversized status response triggered registration confirm")
	case <-time.After(100 * time.Millisecond):
	}
	var token string
	if err := database.QueryRow("SELECT COALESCE(cluster_token,'') FROM global_config WHERE id=1").Scan(&token); err != nil {
		t.Fatal(err)
	}
	if token == "stolen-token" {
		t.Fatal("oversized status response was applied")
	}
}

func TestSyncService_do_rejectsCertificateFingerprintMismatchBeforeSendingToken(t *testing.T) {
	dataDir := t.TempDir()
	receivedTokens := make(chan string, 2)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		receivedTokens <- request.Header.Get("X-Cluster-Token")
		response.WriteHeader(http.StatusOK)
	}))
	defer master.Close()
	service := NewSyncService(nil, &config.Config{DataDir: dataDir}, nil)
	req, err := http.NewRequest(http.MethodGet, master.URL+"/api/v1/cluster/sync/snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Cluster-Token", "secret-token")
	response, err := service.do(req)
	if err != nil {
		t.Fatalf("first TOFU request: %v", err)
	}
	response.Body.Close()
	if token := waitSyncTest(t, receivedTokens); token != "secret-token" {
		t.Fatalf("first request token=%q, want secret-token", token)
	}
	pinPath, err := service.clusterPinPath(req.URL.Host)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pinPath, []byte(strings.Repeat("0", sha256.Size*2)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	retry, err := http.NewRequest(http.MethodGet, master.URL+"/api/v1/cluster/sync/snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	retry.Header.Set("X-Cluster-Token", "secret-token")
	if _, err := service.do(retry); err == nil || !strings.Contains(err.Error(), "指纹不匹配") {
		t.Fatalf("mismatched certificate error=%v", err)
	}
	select {
	case token := <-receivedTokens:
		t.Fatalf("fingerprint-mismatched request sent token %q", token)
	case <-time.After(100 * time.Millisecond):
	}
}

// 只覆盖「降级到 http 的 301 不跟随」形态（本用例的 Location 目标是
// httptest 明文服务，与请求主机同名）。窄口径重定向的升级重放与跨主机拒绝
// 由 DoWithSameHostTLSUpgradeRedirect 的专项用例覆盖。
func TestSyncService_do_doesNotFollowDowngradeRedirectOrForwardCredentials(t *testing.T) {
	received := make(chan http.Header, 1)
	plaintext := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		received <- request.Header.Clone()
		response.WriteHeader(http.StatusOK)
	}))
	defer plaintext.Close()
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		http.Redirect(response, request, plaintext.URL, http.StatusFound)
	}))
	defer master.Close()

	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)
	req, err := http.NewRequest(http.MethodGet, master.URL+"/api/v1/cluster/sync/snapshot", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Cluster-Token", "cluster-secret")
	req.Header.Set("X-Registration-Secret", "registration-secret")
	response, err := service.do(req)
	if err != nil {
		t.Fatalf("redirect request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusFound {
		t.Fatalf("status=%d, want %d", response.StatusCode, http.StatusFound)
	}
	select {
	case header := <-received:
		t.Fatalf("plaintext redirect was followed with cluster_token=%q registration_secret=%q", header.Get("X-Cluster-Token"), header.Get("X-Registration-Secret"))
	case <-time.After(100 * time.Millisecond):
	}
}

func TestSyncService_clusterPinPath_normalizesDefaultHTTPSPort(t *testing.T) {
	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)
	implicit, err := service.clusterPinPath("MASTER.example")
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := service.clusterPinPath("master.example:443")
	if err != nil {
		t.Fatal(err)
	}
	if implicit != explicit {
		t.Fatalf("implicit pin path %q differs from explicit path %q", implicit, explicit)
	}
}

func TestVerifyOrStoreClusterPin_rejectsWidePermissions(t *testing.T) {
	const fingerprint = "fingerprint"
	t.Run("directory", func(t *testing.T) {
		directory := filepath.Join(t.TempDir(), "cluster_ca_pins")
		if err := os.Mkdir(directory, 0755); err != nil {
			t.Fatal(err)
		}
		if err := verifyOrStoreClusterPin(filepath.Join(directory, "pin"), fingerprint); err == nil || !strings.Contains(err.Error(), "目录权限过宽") {
			t.Fatalf("error=%v, want wide directory permission rejection", err)
		}
	})
	t.Run("file", func(t *testing.T) {
		directory := filepath.Join(t.TempDir(), "cluster_ca_pins")
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, "pin")
		if err := os.WriteFile(path, []byte(fingerprint+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := verifyOrStoreClusterPin(path, fingerprint); err == nil || !strings.Contains(err.Error(), "文件权限过宽") {
			t.Fatalf("error=%v, want wide file permission rejection", err)
		}
	})
}

func TestStoreClusterPin_writeFailureLeavesNoPartialDestination(t *testing.T) {
	// Given
	directory := filepath.Join(t.TempDir(), "cluster_ca_pins")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "pin")
	writeFailure := errors.New("injected write failure")

	// When
	err := storeClusterPin(path, "first", func(*os.File) error { return writeFailure })
	retryErr := verifyOrStoreClusterPin(path, "second")

	// Then
	if !errors.Is(err, writeFailure) || retryErr != nil {
		t.Fatalf("write error=%v retry error=%v", err, retryErr)
	}
	stored, readErr := os.ReadFile(path)
	if readErr != nil || strings.TrimSpace(string(stored)) != "second" {
		t.Fatalf("stored=%q read error=%v", stored, readErr)
	}
}

func TestSyncService_Pull_persistsEveryFailure(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url='', cluster_token='' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	_, pullErr := service.Pull(context.Background())

	// Then
	var stored string
	if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if pullErr == nil || !strings.Contains(stored, pullErr.Error()) {
		t.Fatalf("pull error=%v stored=%q", pullErr, stored)
	}
	// 未完成审批属客户端可修正的校验类失败（错误码随上报下发给主节点）。
	if code := syncErrorCode(pullErr); code != models.SyncErrorCodeValidationFailed {
		t.Fatalf("code=%q, want validation_failed", code)
	}
}

func TestSyncService_Pull_persistsFailureAfterParentContextCanceled(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	setNodeMasterRole(t, database, false) // Pull 只属于从节点语境
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	// When
	_, pullErr := service.Pull(ctx)
	var stored string
	if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatal(err)
	}

	// Then
	if pullErr == nil || !strings.Contains(stored, pullErr.Error()) {
		t.Fatalf("pull error=%v stored=%q", pullErr, stored)
	}
	// 父 ctx 取消使同步状态读取失败 → 传输域（自愈类，保留后置副作用标记）。
	if code := syncErrorCode(pullErr); code != models.SyncErrorCodeTransportError {
		t.Fatalf("code=%q, want transport_error（父 ctx 取消形态）", code)
	}
}

func TestSyncService_Pull_clearsLastSyncErrorOnNotModified(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNotModified)
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='token', applied_version=7, last_sync_error='stale failure' WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	result, pullErr := service.Pull(context.Background())
	var stored string
	if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatal(err)
	}

	// Then
	if pullErr != nil || result.Changed || result.AppliedVersion != 7 || stored != "" {
		t.Fatalf("result=%#v error=%v last_sync_error=%q", result, pullErr, stored)
	}
}

func TestDecodeSyncError_preservesLegacyPlainText(t *testing.T) {
	// Given
	const legacy = "同步拉取失败: legacy failure"

	// When
	message, code := decodeSyncError(legacy)

	// Then
	if message != legacy || code != "" {
		t.Fatalf("message=%q code=%q", message, code)
	}
}

func TestSyncService_Pull_persistsResultWhileHoldingPullMutex(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url='', cluster_token='' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	serialized := false
	service.beforeRecordSyncStatus = func() {
		if service.pullMu.TryLock() {
			service.pullMu.Unlock()
			return
		}
		serialized = true
	}

	// When
	_, pullErr := service.Pull(context.Background())

	// Then
	if pullErr == nil || !serialized {
		t.Fatalf("pull error=%v serialized=%v", pullErr, serialized)
	}
}

func TestSyncService_do_repeatedRequestsDoNotContinuouslyIncreaseGoroutines(t *testing.T) {
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	}))
	defer master.Close()
	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)

	request := func() {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, master.URL+"/api/v1/cluster/sync/snapshot", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := service.do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatalf("drain response: %v", err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatalf("close response: %v", err)
		}
	}

	// 全进程 goroutine 计数阈值断言在同一进程内不可靠（其它用例遗留的定时器/
	// 空闲连接 goroutine 会被计入波动）。改为传输层定向差分：泄漏形态=每请求
	// 一条不复用的连接（body 未关闭/连接未复用），其标志是
	// persistConn.readLoop goroutine 随请求数线性累积——预热后增量必须为 0。
	countReadLoops := func() int {
		t.Helper()
		buf := make([]byte, 2<<20)
		n := runtime.Stack(buf, true)
		return strings.Count(string(buf[:n]), "net/http.(*persistConn).readLoop")
	}

	request()
	request()
	baseline := countReadLoops()
	for range 60 {
		request()
	}
	runtime.GC()
	// 连接回收是异步的：轮询等待增量归零，而不是钉固定睡眠窗。
	waitForCond(t, 2*time.Second, func() bool { return countReadLoops() <= baseline })
	if leaked := countReadLoops() - baseline; leaked > 0 {
		t.Fatalf("transport read loops increased by %d after repeated requests（每请求泄漏一条连接 goroutine）", leaked)
	}
}

func TestSyncService_Pull_applies_old_response_after_new_snapshot_applied(t *testing.T) {
	_, database := newClusterTestService(t)
	const token = "cluster-token"
	oldRequestEntered := make(chan struct{})
	releaseOldResponse := make(chan struct{})
	requestNumber := make(chan int, 2)
	var requests atomic.Int32
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/v1/branding" {
			response.WriteHeader(http.StatusOK)
			return
		}
		number := int(requests.Add(1))
		requestNumber <- number
		version := 2
		if number == 1 {
			version = 1
			close(oldRequestEntered)
			waitSyncBarrier(t, releaseOldResponse)
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"data": signedTestSnapshot(version, token)})
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	}))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatalf("seed slave state: %v", err)
	}
	dataDir := t.TempDir()
	oldPull := NewSyncService(database, &config.Config{CaddyAdminURL: caddy.URL, DataDir: dataDir}, NewCaddyService(caddy.URL))
	newPull := NewSyncService(database, &config.Config{CaddyAdminURL: caddy.URL, DataDir: dataDir}, NewCaddyService(caddy.URL))
	oldDone := make(chan error, 1)
	go func() {
		_, err := oldPull.Pull(context.Background())
		oldDone <- err
	}()
	waitSyncTest(t, oldRequestEntered)
	newDone := make(chan error, 1)
	go func() {
		_, err := newPull.Pull(context.Background())
		newDone <- err
	}()
	if got := waitSyncTest(t, requestNumber); got != 1 {
		t.Fatalf("first request number=%d", got)
	}
	if got := waitSyncTest(t, requestNumber); got != 2 {
		t.Fatalf("second request number=%d", got)
	}
	if err := waitSyncTest(t, newDone); err != nil {
		t.Fatalf("apply newer snapshot: %v", err)
	}
	close(releaseOldResponse)

	if err := waitSyncTest(t, oldDone); err != nil {
		t.Fatalf("late older snapshot rejected: %v", err)
	}
	var appliedVersion int
	if err := database.QueryRow("SELECT applied_version FROM global_config WHERE id=1").Scan(&appliedVersion); err != nil {
		t.Fatalf("read applied version: %v", err)
	}
	if appliedVersion != 1 {
		t.Fatalf("applied version=%d, want 1（从节点跟随主节点版本回退）", appliedVersion)
	}
}

func TestVerifySnapshotIntegrity_acceptsSameAppliedVersion(t *testing.T) {
	const token = "cluster-token"
	snapshot := signedTestSnapshot(7, token)
	if err := verifySnapshotIntegrity(snapshot, token, 7); err != nil {
		t.Fatalf("same snapshot version rejected: %v", err)
	}
}

func TestVerifySnapshotIntegrity_acceptsMasterVersionRegressionWithWarning(t *testing.T) {
	// Given
	const token = "cluster-token"
	snapshot := signedTestSnapshot(3, token)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	// When
	err := verifySnapshotIntegrity(snapshot, token, 7)

	// Then
	if err != nil {
		t.Fatalf("regressed master version rejected: %v", err)
	}
	if !strings.Contains(logs.String(), "检测到主节点配置版本回退") {
		t.Fatalf("missing regression warning, logs=%q", logs.String())
	}
}

func TestSyncService_Pull_demotedMaster403RecoversWithoutTokenRevocation(t *testing.T) {
	_, database := newClusterTestService(t)
	var promoted atomic.Bool
	const token = "cluster-token"
	snapshot := signedTestSnapshot(1, token)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			if !promoted.Load() {
				response.WriteHeader(http.StatusForbidden)
				_, _ = response.Write([]byte(`{"code":403,"message":"该操作仅允许在主节点执行"}`))
				return
			}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(models.APIResponse{Code: 0, Data: snapshot})
		default:
			response.WriteHeader(http.StatusOK)
		}
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	if _, err := service.Pull(context.Background()); err == nil || errors.Is(err, errSyncTokenRevoked) {
		t.Fatalf("demoted master error=%v, want non-terminal retryable failure", err)
	}
	promoted.Store(true)
	if _, err := service.Pull(context.Background()); err != nil {
		t.Fatalf("pull after re-promotion: %v", err)
	}
	var applied int
	if err := database.QueryRow("SELECT applied_version FROM global_config WHERE id=1").Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if applied != 1 {
		t.Fatalf("applied_version=%d, want recovery to version 1", applied)
	}
}

func TestVerifySnapshotIntegrity_classifiesAuthenticHigherMinReaderVersion(t *testing.T) {
	// Given
	const token = "cluster-token"
	snapshot := signTestSnapshot(models.ClusterSnapshot{
		Version: 1, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema + 1,
	}, token)

	// When
	err := verifySnapshotIntegrity(snapshot, token, 0)

	// Then
	var schemaTooNew *SnapshotSchemaTooNewError
	if !errors.As(err, &schemaTooNew) {
		t.Fatalf("authentic higher min-reader error=%v", err)
	}
	if got := syncErrorCode(err); got != models.SyncErrorCodeSchemaTooNew {
		t.Fatalf("sync error code=%q, want %q", got, models.SyncErrorCodeSchemaTooNew)
	}
}

func TestVerifySnapshotIntegrity_rejectsTamperedOuterMinReaderWithoutTerminalSchemaError(t *testing.T) {
	// Given：canonical 与签名均合法，仅外层 min_reader_version 被在途篡改。
	const token = "cluster-token"
	snapshot := signTestSnapshot(models.ClusterSnapshot{
		Version: 1, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema,
	}, token)
	snapshot.MinReaderVersion = CurrentSnapshotSchema + 1

	// When
	err := verifySnapshotIntegrity(snapshot, token, 0)

	// Then：终止性版本判定只能使用完成 canonical 一致性绑定的值。
	var schemaTooNew *SnapshotSchemaTooNewError
	if err == nil || errors.As(err, &schemaTooNew) {
		t.Fatalf("tampered outer min-reader error=%v, want non-terminal validation failure", err)
	}
	if got := syncErrorCode(err); got != models.SyncErrorCodeValidationFailed {
		t.Fatalf("sync error code=%q, want %q", got, models.SyncErrorCodeValidationFailed)
	}
	if !strings.Contains(err.Error(), "元数据不一致") {
		t.Fatalf("error=%v, want canonical metadata mismatch", err)
	}
}

func TestVerifySnapshotIntegrity_rejectsForgedHigherMinReaderVersionAsSignatureInvalid(t *testing.T) {
	// Given：伪造快照携带超高 min_reader_version 但签名无效，永不进入 schema_too_new 终止路径
	snapshot := models.ClusterSnapshot{
		Version:          1,
		SchemaVersion:    CurrentSnapshotSchema,
		MinReaderVersion: CurrentSnapshotSchema + 1,
		Fingerprint:      strings.Repeat("0", sha256.Size*2),
		Signature:        strings.Repeat("0", sha256.Size*2),
		CanonicalPayload: json.RawMessage(`{"version":1,"schema_version":3,"min_reader_version":4}`),
	}

	// When
	err := verifySnapshotIntegrity(snapshot, "cluster-token", 0)

	// Then
	var schemaTooNew *SnapshotSchemaTooNewError
	if err == nil || errors.As(err, &schemaTooNew) || !strings.Contains(err.Error(), "签名校验失败") {
		t.Fatalf("forged higher min-reader error=%v", err)
	}
}

func TestVerifySnapshotIntegrity_rejectsUnsignedHigherMinReaderVersionAsSignatureInvalid(t *testing.T) {
	// Given：未签名快照携带超高 min_reader_version，同样不得进入 schema_too_new 终止路径
	snapshot := models.ClusterSnapshot{
		Version: 1, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema + 1,
	}

	// When
	err := verifySnapshotIntegrity(snapshot, "cluster-token", 0)

	// Then
	var schemaTooNew *SnapshotSchemaTooNewError
	if err == nil || errors.As(err, &schemaTooNew) || !strings.Contains(err.Error(), "缺少签名") {
		t.Fatalf("unsigned higher min-reader error=%v", err)
	}
}

func TestVerifySnapshotIntegrity_rejects_tamperedACMECredentials(t *testing.T) {
	// Given
	const token = "cluster-token"
	snapshot := models.ClusterSnapshot{
		Version: 3, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema,
		ACME: &models.ClusterACMEState{CAProviders: []models.CAProvider{{ID: 7, Credentials: `{"eab_kid":"kid","eab_hmac_key":"secret"}`}}},
	}
	snapshot = signTestSnapshot(snapshot, token)

	// When
	snapshot.CanonicalPayload = bytes.Replace(snapshot.CanonicalPayload, []byte("secret"), []byte("tampered"), 1)
	err := verifySnapshotIntegrity(snapshot, token, 0)

	// Then
	if err == nil || !strings.Contains(err.Error(), "签名校验失败") {
		t.Fatalf("tampered ACME credentials error=%v", err)
	}
}

func TestVerifySnapshotIntegrity_rejectsForgedHigherSchemaAsSignatureInvalid(t *testing.T) {
	// Given
	snapshot := models.ClusterSnapshot{
		Version:          1,
		SchemaVersion:    CurrentSnapshotSchema + 1,
		MinReaderVersion: CurrentSnapshotSchema,
		Fingerprint:      strings.Repeat("0", sha256.Size*2),
		Signature:        strings.Repeat("0", sha256.Size*2),
		CanonicalPayload: json.RawMessage(`{"version":1,"schema_version":4,"min_reader_version":3}`),
	}

	// When
	err := verifySnapshotIntegrity(snapshot, "cluster-token", 0)

	// Then
	var schemaTooNew *SnapshotSchemaTooNewError
	if err == nil || errors.As(err, &schemaTooNew) || !strings.Contains(err.Error(), "签名校验失败") {
		t.Fatalf("forged higher-schema error=%v", err)
	}
}

func TestVerifySnapshotIntegrity_classifiesAuthenticatedHigherSchema(t *testing.T) {
	// Given
	const token = "cluster-token"
	snapshot := signTestSnapshot(models.ClusterSnapshot{
		Version: 1, SchemaVersion: CurrentSnapshotSchema + 1, MinReaderVersion: CurrentSnapshotSchema,
	}, token)

	// When
	err := verifySnapshotIntegrity(snapshot, token, 0)

	// Then
	var schemaTooNew *SnapshotSchemaTooNewError
	if !errors.As(err, &schemaTooNew) {
		t.Fatalf("authenticated higher-schema error=%v", err)
	}
}

func TestSyncService_run_stopsAfterReportingHigherMasterSchema(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	var snapshotRequests atomic.Int32
	reported := make(chan models.ClusterReport, 1)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			snapshotRequests.Add(1)
			_ = json.NewEncoder(response).Encode(map[string]any{"data": signTestSnapshot(models.ClusterSnapshot{
				Version: 1, SchemaVersion: CurrentSnapshotSchema + 1, MinReaderVersion: CurrentSnapshotSchema,
			}, "cluster-token")})
		case "/api/v1/cluster/nodes/report":
			var report models.ClusterReport
			_ = json.NewDecoder(request.Body).Decode(&report)
			reported <- report
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=5 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	waits := 0
	service.waitRunDelay = func(context.Context, time.Duration) bool {
		waits++
		return false
	}

	// When
	service.run(context.Background())
	report := waitSyncTest(t, reported)
	insert, err := database.Exec(`INSERT INTO nodes (name,ip_address,is_approved,status) VALUES ('slave-a','127.0.0.1',1,'online')`)
	if err != nil {
		t.Fatal(err)
	}
	nodeID, err := insert.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	cluster := NewClusterService(database, "")
	// ReportNode 现在带 SQL 级主节点角色条件（降级竞态不可写）。
	// 本用例在同一库上模拟「主节点接收从节点上报」，必须先把角色落成主节点，
	// 否则会被角色守卫按降级拒绝（从端上报本身由 HTTP requireMaster 先行门禁）。
	if _, err := database.Exec("UPDATE global_config SET is_master=1 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := cluster.ReportNode(context.Background(), int(nodeID), report, time.Now()); err != nil {
		t.Fatal(err)
	}
	nodes, err := cluster.Nodes(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Then
	want := fmt.Sprintf("主节点快照版本 v%d 超出本节点支持范围 v%d，请升级从节点", CurrentSnapshotSchema+1, CurrentSnapshotSchema)
	if snapshotRequests.Load() != 1 || waits != 0 || !strings.Contains(report.LastSyncError, want) || report.SyncErrorCode != models.SyncErrorCodeSchemaTooNew || report.ServiceStatus != "degraded" || len(nodes) != 1 || nodes[0].Health == nil || nodes[0].Health.SyncErrorCode != models.SyncErrorCodeSchemaTooNew {
		t.Fatalf("requests=%d waits=%d report=%#v nodes=%#v", snapshotRequests.Load(), waits, report, nodes)
	}
}

func TestSyncService_run_haltsOnAuthenticHigherMinReaderVersion(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	var snapshotRequests atomic.Int32
	reported := make(chan models.ClusterReport, 1)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			snapshotRequests.Add(1)
			_ = json.NewEncoder(response).Encode(map[string]any{"data": signTestSnapshot(models.ClusterSnapshot{
				Version: 1, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema + 1,
			}, "cluster-token")})
		case "/api/v1/cluster/nodes/report":
			var report models.ClusterReport
			_ = json.NewDecoder(request.Body).Decode(&report)
			reported <- report
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=5 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	waits := 0
	service.waitRunDelay = func(context.Context, time.Duration) bool {
		waits++
		return false
	}

	// When
	service.run(context.Background())
	report := waitSyncTest(t, reported)

	// Then
	want := fmt.Sprintf("主节点快照版本 v%d 超出本节点支持范围 v%d，请升级从节点", CurrentSnapshotSchema+1, CurrentSnapshotSchema)
	if snapshotRequests.Load() != 1 || waits != 0 || !strings.Contains(report.LastSyncError, want) || report.SyncErrorCode != models.SyncErrorCodeSchemaTooNew || syncLifecycleState(service.state.Load()) != syncStateHalted {
		t.Fatalf("requests=%d waits=%d state=%d report=%#v", snapshotRequests.Load(), waits, service.state.Load(), report)
	}
}

func TestSyncService_manualPullResumesHaltedWorker(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	const token = "cluster-token"
	var version atomic.Int32
	version.Store(-1)
	reported := make(chan models.ClusterReport, 4)
	snapshotRequested := make(chan int, 4)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			current := int(version.Load())
			snapshotRequested <- current
			if current < 0 {
				_ = json.NewEncoder(response).Encode(map[string]any{"data": signTestSnapshot(models.ClusterSnapshot{
					Version: 1, SchemaVersion: CurrentSnapshotSchema + 1, MinReaderVersion: CurrentSnapshotSchema,
				}, token)})
				return
			}
			_ = json.NewEncoder(response).Encode(map[string]any{"data": signedTestSnapshot(current, token)})
		case "/api/v1/cluster/nodes/report":
			var report models.ClusterReport
			_ = json.NewDecoder(request.Body).Decode(&report)
			reported <- report
		default:
			response.WriteHeader(http.StatusOK)
		}
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=?, sync_interval=60 WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	service.Start()
	t.Cleanup(service.Stop)
	waitSyncTest(t, reported)
	version.Store(1)

	// When
	manual, pullErr := service.Pull(context.Background())
	version.Store(2)
	service.Resume()
	resumedVersion := waitSyncTest(t, snapshotRequested)
	for resumedVersion != 2 {
		resumedVersion = waitSyncTest(t, snapshotRequested)
	}

	// Then
	if pullErr != nil || !manual.Changed {
		t.Fatalf("manual result=%#v error=%v", manual, pullErr)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var applied int
		if err := database.QueryRow("SELECT applied_version FROM global_config WHERE id=1").Scan(&applied); err != nil {
			t.Fatal(err)
		}
		if applied == 2 {
			return
		}
		runtime.Gosched()
	}
	t.Fatal("resumed worker did not apply the next master version")
}

func TestSyncService_Pull_manualSuccessClearsHigherSchemaTerminalError(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	const token = "cluster-token"
	higherSchema := atomic.Bool{}
	higherSchema.Store(true)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		if higherSchema.Load() {
			// 必须签名（canonical 与签名自洽）：未签名快照会先命中「缺少签名」，
			// 终止 schema 分支从未被验证——删掉该分支测试仍绿。
			terminal := signedTestSnapshot(1, token)
			terminal.MinReaderVersion = CurrentSnapshotSchema + 1
			terminal = signTestSnapshot(terminal, token)
			_ = json.NewEncoder(response).Encode(map[string]any{"data": terminal})
			return
		}
		_ = json.NewEncoder(response).Encode(map[string]any{"data": signedTestSnapshot(1, token)})
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	if _, err := service.Pull(context.Background()); err == nil {
		t.Fatal("higher schema pull unexpectedly succeeded")
	} else {
		var schemaTooNew *SnapshotSchemaTooNewError
		if !errors.As(err, &schemaTooNew) {
			t.Fatalf("err=%v, want SnapshotSchemaTooNewError（终止类语义）", err)
		}
	}
	higherSchema.Store(false)

	// When
	result, err := service.Pull(context.Background())
	var stored string
	if queryErr := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); queryErr != nil {
		t.Fatal(queryErr)
	}

	// Then
	if err != nil || !result.Changed || stored != "" {
		t.Fatalf("result=%#v error=%v last_sync_error=%q", result, err, stored)
	}
}

func TestClusterSnapshot_decode_ignores_unknownACMEFields(t *testing.T) {
	// Given
	payload := []byte(`{"version":2,"acme":{"ca_providers":[{"id":7,"name":"provider"}],"future_field":{"enabled":true}},"future_root":"ignored"}`)

	// When
	var snapshot models.ClusterSnapshot
	err := json.Unmarshal(payload, &snapshot)

	// Then
	if err != nil || snapshot.ACME == nil || len(snapshot.ACME.CAProviders) != 1 || snapshot.ACME.CAProviders[0].ID != 7 {
		t.Fatalf("decoded snapshot=%#v error=%v", snapshot, err)
	}
}

func TestSyncService_Pull_rejectsSchemaV1SnapshotWithoutWritingDatabase(t *testing.T) {
	// Given
	_, database := newClusterTestService(t)
	const token = "cluster-token"
	v1 := models.ClusterSnapshot{
		Version:       1,
		SchemaVersion: 1,
		Users:         []models.ClusterUser{{ID: 99, Username: "v1-user", PasswordHash: "hash", Role: "admin", IsEnabled: true}},
	}
	v1 = signTestSnapshot(v1, token)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"data": v1})
	}))
	defer master.Close()
	if _, err := database.Exec("INSERT INTO users (id,username,password_hash,role,is_enabled) VALUES (10,'local-user','hash','admin',1)"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)

	// When
	_, pullErr := service.Pull(context.Background())
	var username string
	if err := database.QueryRow("SELECT username FROM users WHERE id=10").Scan(&username); err != nil {
		t.Fatal(err)
	}

	// Then
	// 移除 v1/v2 legacy 回退后，v1 快照因缺少 canonical_payload
	// 在签名校验阶段被拒绝。验证关键不变量：拒绝发生 + 本地数据未被覆盖。
	if pullErr == nil || username != "local-user" {
		t.Fatalf("pull error=%v local username=%q", pullErr, username)
	}
}

func TestSyncService_Promote_drains_blocked_manual_pull_without_applying(t *testing.T) {
	_, database := newClusterTestService(t)
	const token = "cluster-token"
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/v1/branding" {
			response.WriteHeader(http.StatusOK)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"data": signedTestSnapshot(8, token)})
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatalf("seed slave state: %v", err)
	}
	syncService := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(master.URL))
	beforeApply := make(chan struct{})
	releaseApply := make(chan struct{})
	// 屏障 hook 必须幂等：该 hook 由 Pull 调用，而同一实例可能有引擎 daemon 的
	// 后台 run 循环或重试轮进来（多一次调用不得 panic——close of closed channel
	// 会直接崩掉整个测试进程）
	var beforeApplyOnce sync.Once
	syncService.beforeApplySnapshot = func() {
		beforeApplyOnce.Do(func() { close(beforeApply) })
		waitSyncBarrier(t, releaseApply)
	}
	lifecycle := &syncDrainLifecycle{sync: syncService, stopEntered: make(chan struct{})}
	cluster := NewClusterService(database, "")
	wireClusterLifecycleEngineForTest(t, lifecycle, false)
	pullDone := make(chan error, 1)
	go func() {
		_, err := syncService.Pull(context.Background())
		pullDone <- err
	}()
	waitSyncTest(t, beforeApply)
	promoteDone := make(chan error, 1)
	go func() { promoteDone <- cluster.Promote(context.Background()) }()
	waitSyncTest(t, lifecycle.stopEntered)
	select {
	case err := <-promoteDone:
		t.Fatalf("promote returned before active pull drained: %v", err)
	default:
	}

	close(releaseApply)
	if err := waitSyncTest(t, pullDone); err == nil {
		t.Fatal("pull applied snapshot after promotion")
	}
	if err := waitSyncTest(t, promoteDone); err != nil {
		t.Fatalf("promote: %v", err)
	}
	var isMaster bool
	var appliedVersion int
	if err := database.QueryRow("SELECT is_master,applied_version FROM global_config WHERE id=1").Scan(&isMaster, &appliedVersion); err != nil {
		t.Fatalf("read promoted state: %v", err)
	}
	if !isMaster || appliedVersion != 0 {
		t.Fatalf("promoted state is_master=%v applied_version=%d", isMaster, appliedVersion)
	}
	if _, err := syncService.Pull(context.Background()); err == nil {
		t.Fatal("new pull was accepted after sync stopped")
	}
}

func TestSyncService_Stop_returns_when_run_is_waiting_before_pull_admission(t *testing.T) {
	beforeAdmission := make(chan struct{})
	releaseAdmission := make(chan struct{})
	admissionStopped := make(chan struct{})
	service := &SyncService{}
	service.beforeBeginPull = func() {
		close(beforeAdmission)
		waitSyncBarrier(t, releaseAdmission)
	}
	service.afterStopAdmission = func() { close(admissionStopped) }
	service.runFn = func(ctx context.Context) {
		_, _ = service.Pull(ctx)
	}

	service.Start()
	waitSyncTest(t, beforeAdmission)
	stopped := make(chan struct{})
	go func() {
		service.Stop()
		close(stopped)
	}()
	waitSyncTest(t, admissionStopped)
	close(releaseAdmission)
	waitSyncTest(t, stopped)
}

func TestSyncService_StartStop_resetsWafRepullFailures(t *testing.T) {
	// 回归：角色切换/ 复用同一 SyncService 实例时，
	// wafRepullFailures 必须清零，否则陈旧计数会让新会话首次漂移重拉被降频延迟。
	service := &SyncService{}
	service.runFn = func(ctx context.Context) { <-ctx.Done() }

	service.wafRepullFailures.Store(7)
	service.Start()
	if got := service.wafRepullFailures.Load(); got != 0 {
		t.Fatalf("wafRepullFailures=%d after Start, want 0", got)
	}

	service.wafRepullFailures.Store(9)
	service.Stop()
	if got := service.wafRepullFailures.Load(); got != 0 {
		t.Fatalf("wafRepullFailures=%d after Stop, want 0", got)
	}
}

func TestSyncService_Halted_concurrentPullAndResume_noCounterRace(t *testing.T) {
	// 回归：Halted 态下手动 Pull 与 Resume 并发时，wafRepullFailures
	// 的复位（startLocked，持 s.mu）与读取（Pull defer → recordSyncError，
	// 持 pullMu）无共同互斥锁——计数器必须原子访问；旧实现（裸 int）在本
	// 测试下 go test -race 必然报数据竞争。
	_, database := newClusterTestService(t)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNotModified)
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='token', applied_version=9 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddyServer.Close()
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))
	service.runFn = func(ctx context.Context) { <-ctx.Done() }
	// 模拟 Halted 终态：worker 已退出（cancel/done 为 nil），等待人工介入。
	service.state.Store(uint32(syncStateHalted))

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := service.Pull(context.Background()); err != nil {
				t.Errorf("concurrent pull: %v", err)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		service.Resume()
	}()
	wg.Wait()
	t.Cleanup(service.Stop)

	// 本场景无 WAF 漂移（未 seed waf_files 已应用哈希），Pull 不增计数，
	// Resume 复位后计数器必须一致为 0。
	if got := service.wafRepullFailures.Load(); got != 0 {
		t.Fatalf("wafRepullFailures=%d after concurrent pull/resume, want 0", got)
	}
}

func TestSyncService_Pull_onMaster_skipsSyncErrorPersistence(t *testing.T) {
	// 回归：主节点经 API/MCP 调到 Pull 时错误只返回调用方，不得经
	// recordSyncError 写入 last_sync_error（该错误无自动清除路径）。
	_, database := newClusterTestService(t)
	if _, err := database.Exec("UPDATE global_config SET is_master=1, last_sync_error='' WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)

	if _, err := service.Pull(context.Background()); err == nil {
		t.Fatal("pull on master must fail")
	}
	var stored string
	if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "" {
		t.Fatalf("last_sync_error=%q, want empty（主节点 Pull 不得落库）", stored)
	}
}

// 签名合法但指纹被单独篡改：HMAC 只覆盖 canonical 载荷，攻击者在途替换
// Fingerprint 不会破坏签名——非空指纹必须与载荷 sha256 一致，不一致按
// validation_failed 拒绝（完整性纵深，不得静默放行）。
func TestVerifySnapshotIntegrity_validSignatureMismatchedFingerprintRejected(t *testing.T) {
	const token = "cluster-token"
	snapshot := signTestSnapshot(models.ClusterSnapshot{
		Version: 1, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema,
	}, token)
	snapshot.Fingerprint = strings.Repeat("ab", sha256.Size) // 合法 hex、值错误

	err := verifySnapshotIntegrity(snapshot, token, 0)
	if err == nil || !strings.Contains(err.Error(), "指纹校验失败") {
		t.Fatalf("mismatched fingerprint error=%v, want 指纹校验失败", err)
	}
	if got := syncErrorCode(err); got != models.SyncErrorCodeValidationFailed {
		t.Fatalf("code=%q, want %q", got, models.SyncErrorCodeValidationFailed)
	}
}
func signedTestSnapshot(version int, token string) models.ClusterSnapshot {
	snapshot := models.ClusterSnapshot{
		Version: version, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema,
		ACME: &models.ClusterACMEState{CAProviders: []models.CAProvider{}, CertificateConfigs: []models.CertificateConfig{}, DNSOwnership: json.RawMessage(`{"version":1,"records":[]}`)},
	}
	return signTestSnapshot(snapshot, token)
}

func signTestSnapshot(snapshot models.ClusterSnapshot, token string) models.ClusterSnapshot {
	canonical := snapshot
	canonical.Fingerprint = ""
	canonical.Signature = ""
	canonical.CanonicalPayload = nil
	content, err := json.Marshal(canonical)
	if err != nil {
		panic(err)
	}
	if snapshot.SchemaVersion >= 3 {
		hash := sha256.Sum256(content)
		snapshot.Fingerprint = hex.EncodeToString(hash[:])
		snapshot.CanonicalPayload = content
	}
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write(content)
	snapshot.Signature = hex.EncodeToString(mac.Sum(nil))
	return snapshot
}

func TestSyncService_Pull_refetchesFullSnapshotOnLocalDrift(t *testing.T) {
	// Given：主节点对增量请求回 304；从节点记录的 rules 哈希与主节点一致
	// 但本地 lb_rules 为空（数据丢失）——304 后必须以 since_version=0 重拉
	// 全量快照并强制重放，而不是被「配置无变化」永久掩盖。
	_, database := newClusterTestService(t)
	snapshot := signedTestSnapshot(9, "token")
	snapshot.Rules = []models.LbRule{{
		CaddyID: "lb_drift", Name: "drift", Protocol: "http", Domain: "drift.example.com",
		ListenPort: 80, Enabled: true,
	}}
	snapshot.SectionHashes = ComputeSnapshotSectionHashes(&snapshot)
	snapshot = signTestSnapshot(snapshot, "token")

	requestedVersions := make(chan string, 2)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		requestedVersions <- request.URL.Query().Get("since_version")
		if request.URL.Query().Get("since_version") == "0" {
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(models.APIResponse{Code: 0, Data: snapshot})
			return
		}
		response.WriteHeader(http.StatusNotModified)
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='token', applied_version=9 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO cluster_applied_sections (section, hash, applied_version) VALUES ('rules', ?, 9)`,
		snapshot.SectionHashes["rules"]); err != nil {
		t.Fatal(err)
	}
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	}))
	defer caddyServer.Close()
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))

	// When
	result, pullErr := service.Pull(context.Background())

	// Then
	if pullErr != nil {
		t.Fatalf("pull: %v", pullErr)
	}
	if !result.Changed || result.AppliedVersion != 9 {
		t.Fatalf("result=%#v, want changed full-snapshot apply", result)
	}
	if v := waitSyncTest(t, requestedVersions); v != "9" {
		t.Fatalf("first request since_version=%q, want 9", v)
	}
	if v := waitSyncTest(t, requestedVersions); v != "0" {
		t.Fatalf("second request since_version=%q, want 0 (drift re-pull)", v)
	}
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM lb_rules WHERE caddy_id='lb_drift'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("drift 未自愈: lb_rules 行数=%d, want 1", count)
	}
}

// dbConsistentWafDriftFixture 构造与本地库重建口径一致的签名快照基底
// (三分类合并后 users 节含全局配置:手造夹具的零值 BasicSettings 与库内
// COALESCE 默认值恒分叉,会把 waf 文件漂移用例拖入无关的表漂移重放,
// wafRepullFailures 计数被 driftedSections 通道抢走)。携带库内当前
// 全局设置/用户/密钥/安全表,版本号由调用方指定;WafFiles 由调用方覆盖。
func dbConsistentWafDriftFixture(t *testing.T, clusterSvc *ClusterService, version int, token string) models.ClusterSnapshot {
	t.Helper()
	base, err := clusterSvc.clusterSnapshotBypassingCache(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	base.Version = version
	base.SchemaVersion = CurrentSnapshotSchema
	base.MinReaderVersion = CurrentSnapshotSchema
	base.Fingerprint = ""
	base.Signature = ""
	base.CanonicalPayload = nil
	return base
}

func TestSyncService_Pull_refetchesFullSnapshotOnWafFileDrift(t *testing.T) {
	// 端到端：apply 期安全数据拉取/落盘失败仅记日志不返回错误
	// （cluster_apply.go），记录哈希已提交但本地文件未收敛；主节点无新变更
	// → 下轮 304。304 分支的 WAF 兜底必须比对 cluster_applied_sections 的
	// waf_files 节哈希与本地文件态，不一致则 since_version=0 全量重拉并
	// 重新拉取安全数据，直至收敛。
	clusterSvc, database := newClusterTestService(t)

	// 主节点文件树：快照引用与文件包的真实来源。
	masterTree := t.TempDir()
	writeTestFile(t, filepath.Join(masterTree, "crs", "rules", "a.conf"), "SecRule X 1")
	writeTestFile(t, filepath.Join(masterTree, "crs", "VERSION"), "v4.28.0")
	masterXdb := filepath.Join(masterTree, "ip2region.xdb")
	writeTestFile(t, masterXdb, "master-xdb-bytes")

	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(masterTree, "crs"), masterXdb))
	ref := BuildWafFileRef()
	bundle := BuildWafFileBundle()
	// 模拟 apply 期失败后的从节点：本地文件树为空（从未收敛）。
	slaveTree := t.TempDir()
	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(slaveTree, "crs"), filepath.Join(slaveTree, "ip2region.xdb")))
	if ref == nil || bundle == nil {
		t.Fatal("master ref/bundle must build")
	}

	snapshot := dbConsistentWafDriftFixture(t, clusterSvc, 9, "token")
	snapshot.WafFiles = ref
	snapshot.SectionHashes = ComputeSnapshotSectionHashes(&snapshot)
	snapshot = signTestSnapshot(snapshot, "token")

	requestedVersions := make(chan string, 2)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/v1/cluster/sync/waf-files" {
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(map[string]any{"data": bundle})
			return
		}
		requestedVersions <- request.URL.Query().Get("since_version")
		if request.URL.Query().Get("since_version") == "0" {
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(models.APIResponse{Code: 0, Data: snapshot})
			return
		}
		response.WriteHeader(http.StatusNotModified)
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='token', applied_version=9 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	// 三分类合并·方案A:文件态记账落 global_config 专用列(哈希域=纯 ref
	// 含标签),不再由 ComputeSnapshotSectionHashes 产出/节行承载。
	wafAppliedHash, hashErr := wafFilesSectionHash(ref)
	if hashErr != nil {
		t.Fatal(hashErr)
	}
	seedAppliedWafRefHash(t, database, wafAppliedHash)
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddyServer.Close()
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))

	// When
	result, pullErr := service.Pull(context.Background())

	// Then
	if pullErr != nil {
		t.Fatalf("pull: %v", pullErr)
	}
	if !result.Changed || result.AppliedVersion != 9 {
		t.Fatalf("result=%#v, want changed full-snapshot apply", result)
	}
	if v := waitSyncTest(t, requestedVersions); v != "9" {
		t.Fatalf("first request since_version=%q, want 9", v)
	}
	if v := waitSyncTest(t, requestedVersions); v != "0" {
		t.Fatalf("second request since_version=%q, want 0 (WAF drift re-pull)", v)
	}
	if got, err := os.ReadFile(filepath.Join(crsLiveDir, "rules", "a.conf")); err != nil || string(got) != "SecRule X 1" {
		t.Fatalf("CRS not converged: content=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(ip2regionLivePath); err != nil || string(got) != "master-xdb-bytes" {
		t.Fatalf("xdb not converged: content=%q err=%v", got, err)
	}
}

func TestSyncService_Pull_convergesVersionTagOnlyWafDrift(t *testing.T) {
	// N+9 根因回归：内容哈希一致、仅 .version 标签分叉时（生产实例：
	// 主 v3.17.0audit / 从 v3.16.0audit，xdb 字节相同），漂移判定
	// wafFilesDrifted（节哈希含标签）为 true，而应用侧门控
	// wafFilesRefDiffers（仅内容 sha）为 false —— fetchWafFiles 分支
	// 被短路，rewriteVersionIfMissingOrStale 永不执行，
	// 304 分支兜底重拉 → 应用跳过 → 死循环（每周期全量重拉 + 主节点
	// 「同步下发」审计刷屏）。修复后应用侧门控以漂移态开路，标签收敛。
	clusterSvc, database := newClusterTestService(t)

	masterTree := t.TempDir()
	writeTestFile(t, filepath.Join(masterTree, "crs", "rules", "a.conf"), "SecRule X 1")
	writeTestFile(t, filepath.Join(masterTree, "crs", "VERSION"), "v4.28.0")
	masterXdb := filepath.Join(masterTree, "ip2region.xdb")
	writeTestFile(t, masterXdb, "same-xdb-bytes")
	writeTestFile(t, masterXdb+".version", "v3.17.0audit")

	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(masterTree, "crs"), masterXdb))
	ref := BuildWafFileRef()
	bundle := BuildWafFileBundle()

	// 从节点：内容与主节点完全一致（tar/xdb sha 相同），仅 .version 标签陈旧。
	slaveTree := t.TempDir()
	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(slaveTree, "crs"), filepath.Join(slaveTree, "ip2region.xdb")))
	writeTestFile(t, filepath.Join(crsLiveDir, "rules", "a.conf"), "SecRule X 1")
	writeTestFile(t, filepath.Join(crsLiveDir, "VERSION"), "v4.28.0")
	writeTestFile(t, ip2regionLivePath, "same-xdb-bytes")
	writeTestFile(t, ip2regionLivePath+".version", "v3.16.0audit")
	if ref == nil || bundle == nil || ref.IP2RegionTag != "v3.17.0audit" {
		t.Fatalf("master ref=%+v bundle=%v, want tag v3.17.0audit", ref, bundle)
	}

	snapshot := dbConsistentWafDriftFixture(t, clusterSvc, 9, "token")
	snapshot.WafFiles = ref
	snapshot.SectionHashes = ComputeSnapshotSectionHashes(&snapshot)
	snapshot = signTestSnapshot(snapshot, "token")

	requestedVersions := make(chan string, 4)
	wafFetches := make(chan struct{}, 4)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/v1/cluster/sync/waf-files" {
			wafFetches <- struct{}{}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(map[string]any{"data": bundle})
			return
		}
		requestedVersions <- request.URL.Query().Get("since_version")
		if request.URL.Query().Get("since_version") == "0" {
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(models.APIResponse{Code: 0, Data: snapshot})
			return
		}
		response.WriteHeader(http.StatusNotModified)
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='token', applied_version=9 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	// 记录哈希 == 快照节哈希：应用侧按节比较全部跳过（哈希一致），
	// 与生产死循环形态一致。
	// 三分类合并·方案A:文件态记账落 global_config 专用列(哈希域=纯 ref
	// 含标签),不再由 ComputeSnapshotSectionHashes 产出/节行承载。
	wafAppliedHash, hashErr := wafFilesSectionHash(ref)
	if hashErr != nil {
		t.Fatal(hashErr)
	}
	seedAppliedWafRefHash(t, database, wafAppliedHash)
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddyServer.Close()
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))

	// When：首轮 304 → 漂移 → 全量重拉 → 应用（修复后门控开路 → 拉包 → 标签收敛）。
	result, pullErr := service.Pull(context.Background())

	// Then
	if pullErr != nil {
		t.Fatalf("pull: %v", pullErr)
	}
	if !result.Changed || result.AppliedVersion != 9 {
		t.Fatalf("result=%#v, want changed full-snapshot apply", result)
	}
	if v := waitSyncTest(t, requestedVersions); v != "9" {
		t.Fatalf("first request since_version=%q, want 9", v)
	}
	if v := waitSyncTest(t, requestedVersions); v != "0" {
		t.Fatalf("second request since_version=%q, want 0 (tag drift re-pull)", v)
	}
	if len(wafFetches) == 0 {
		t.Fatal("waf bundle not fetched: version-tag drift never converges without the drift-opened gate")
	}
	if got, err := os.ReadFile(ip2regionLivePath + ".version"); err != nil || strings.TrimSpace(string(got)) != "v3.17.0audit" {
		t.Fatalf("version tag not converged: content=%q err=%v", got, err)
	}
	if service.wafFilesDrifted(context.Background()) {
		t.Fatal("wafFilesDrifted still true after convergence")
	}

	// 收敛后：不得再次拉取安全数据包（标签已收敛，门控关闭）。
	// 第二轮可能因夹具合成节哈希与本地重建口径的固有分叉做一次性
	// 漂移重放（生产真实快照节收敛后无此轮）；关键是重放也不再拉包、
	// 标签保持收敛，且随后一轮必须是净 304——循环终止。
	fetchesAfterConvergence := len(wafFetches)
	if _, pullErr := service.Pull(context.Background()); pullErr != nil {
		t.Fatalf("second pull: %v", pullErr)
	}
	if got := len(wafFetches); got != fetchesAfterConvergence {
		t.Fatalf("waf bundle fetched %d times after tag convergence, want %d", got, fetchesAfterConvergence)
	}
	third, pullErr := service.Pull(context.Background())
	if pullErr != nil || third.Changed {
		t.Fatalf("third pull=%#v err=%v, want unchanged 304 (loop terminated)", third, pullErr)
	}
	if v := waitSyncTest(t, requestedVersions); v != "9" {
		t.Fatalf("post-convergence request since_version=%q, want 9 (no re-pull)", v)
	}
	if got := len(wafFetches); got != fetchesAfterConvergence {
		t.Fatalf("waf bundle fetched %d times total, want %d", got, fetchesAfterConvergence)
	}
	if got, err := os.ReadFile(ip2regionLivePath + ".version"); err != nil || strings.TrimSpace(string(got)) != "v3.17.0audit" {
		t.Fatalf("version tag regressed: content=%q err=%v", got, err)
	}
	if service.wafFilesDrifted(context.Background()) {
		t.Fatal("wafFilesDrifted true after loop termination")
	}
}

func TestSyncService_Pull_wafRepullPersistentFailureBackoffAndRecovery(t *testing.T) {
	// 端到端：apply 期安全数据拉取持续失败时，304 分支的 WAF 兜底重拉
	// 每 60s 一轮无限循环打主从负载。连续 ≥wafRepullMaxFailures 轮未收敛后
	// 必须：1) last_sync_error 上表面「安全数据持续同步失败（已连续 N 轮未收敛）」
	// （节点页面可见）；2) 兜底重拉降频为每 wafRepullEvery 轮一次；3) 恢复
	// 收敛后计数清零、last_sync_error 清空、重拉恢复正常。
	clusterSvc, database := newClusterTestService(t)

	// 主节点文件树：快照引用与文件包的真实来源（与既有 WAF 漂移测试同口径）。
	masterTree := t.TempDir()
	writeTestFile(t, filepath.Join(masterTree, "crs", "rules", "a.conf"), "SecRule X 1")
	writeTestFile(t, filepath.Join(masterTree, "crs", "VERSION"), "v4.28.0")
	masterXdb := filepath.Join(masterTree, "ip2region.xdb")
	writeTestFile(t, masterXdb, "master-xdb-bytes")

	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(masterTree, "crs"), masterXdb))
	// 安全节应用后置会重建爬虫运行快照（写进程级默认路径
	// /app/data/crawler-ip-lists.json）。测试宿主不存在该目录时重建恒失败，
	// crawlerSnapshotFailures 会在本用例的 9 轮内达到阈值，
	// persistCrawlerSnapshotFailure 的文案随即覆盖 last_sync_error，
	// 抢走本用例要断言的 WAF 持续失败文案。指向临时目录让该副作用成功
	// （无爬虫名单行时写空集合），本用例只钉 WAF 兜底重拉的状态机与可见性。
	oldCrawlerFile := crawlerIPListFile
	crawlerIPListFile = filepath.Join(t.TempDir(), "crawler-ip-lists.json")
	t.Cleanup(func() { crawlerIPListFile = oldCrawlerFile })
	ref := BuildWafFileRef()
	bundle := BuildWafFileBundle()
	// 从节点本地文件树为空（从未收敛），持续拉取失败期间保持分叉。
	slaveTree := t.TempDir()
	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(slaveTree, "crs"), filepath.Join(slaveTree, "ip2region.xdb")))
	if ref == nil || bundle == nil {
		t.Fatal("master ref/bundle must build")
	}

	// 三分类合并:夹具必须与本地库重建口径一致(users 节含全局配置,
	// 空表手造夹具的零值 BasicSettings 会把 WAF 兜底重拉用例拖入无关的
	// 表漂移通道,wafRepullFailures 计数被抢走)——改用库内真实状态构建。
	snapshot := dbConsistentWafDriftFixture(t, clusterSvc, 9, "token")
	snapshot.WafFiles = ref
	snapshot.SectionHashes = ComputeSnapshotSectionHashes(&snapshot)
	snapshot = signTestSnapshot(snapshot, "token")

	var mu sync.Mutex
	fetchHealthy := false
	requestedVersions := make(chan string, 64)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/api/v1/cluster/sync/waf-files" {
			mu.Lock()
			healthy := fetchHealthy
			mu.Unlock()
			if !healthy {
				response.WriteHeader(http.StatusInternalServerError)
				return
			}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(map[string]any{"data": bundle})
			return
		}
		requestedVersions <- request.URL.Query().Get("since_version")
		if request.URL.Query().Get("since_version") == "0" {
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(models.APIResponse{Code: 0, Data: snapshot})
			return
		}
		response.WriteHeader(http.StatusNotModified)
	}))
	defer master.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='token', applied_version=9 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	// 三分类合并·方案A:文件态记账落 global_config 专用列(哈希域=纯 ref
	// 含标签),不再由 ComputeSnapshotSectionHashes 产出/节行承载。
	wafAppliedHash, hashErr := wafFilesSectionHash(ref)
	if hashErr != nil {
		t.Fatal(hashErr)
	}
	seedAppliedWafRefHash(t, database, wafAppliedHash)
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddyServer.Close()
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))

	lastSyncError := func() (string, models.SyncErrorCode) {
		var stored string
		if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		return decodeSyncError(stored)
	}
	pullRound := func(round int, wantRepull bool) {
		t.Helper()
		if _, err := service.Pull(context.Background()); err != nil {
			t.Fatalf("round %d pull: %v", round, err)
		}
		if v := waitSyncTest(t, requestedVersions); v != "9" {
			t.Fatalf("round %d first request since_version=%q, want 9", round, v)
		}
		if wantRepull {
			if v := waitSyncTest(t, requestedVersions); v != "0" {
				t.Fatalf("round %d second request since_version=%q, want 0 (WAF drift re-pull)", round, v)
			}
			return
		}
		select {
		case v := <-requestedVersions:
			t.Fatalf("round %d unexpected second request since_version=%q, want none（降频期不重拉）", round, v)
		default:
		}
	}

	// 到达阈值:每轮 304 检出文件漂移 → 计数+1 → 全量重拉(拉取失败不
	// 收敛)。按计数驱动(轮次与阈值的耦合留给实现,wafRepullDue 语义
	// 才是被测契约),上限防死循环。
	round := 0
	for service.wafRepullFailures.Load() < wafRepullMaxFailures {
		round++
		if round > wafRepullMaxFailures+3 {
			t.Fatalf("wafRepullFailures=%d after %d rounds, threshold %d never reached", service.wafRepullFailures.Load(), round, wafRepullMaxFailures)
		}
		pullRound(round, true)
	}
	if msg, code := lastSyncError(); !strings.Contains(msg, "安全数据持续同步失败") || !strings.Contains(msg, fmt.Sprintf("已连续 %d 轮未收敛", wafRepullMaxFailures)) {
		t.Fatalf("last_sync_error=%q, want 持续失败文案（已连续 %d 轮未收敛）", msg, wafRepullMaxFailures)
	} else if code != models.SyncErrorCodeTransportError {
		t.Fatalf("code=%q, want transport_error（持续失败属自愈类，须保留后置副作用标记）", code)
	}

	// 降频期：兜底重拉被跳过，每轮只有一次 304 请求，持续失败消息保持可见。
	for service.wafRepullFailures.Load() < wafRepullEvery-1 {
		round++
		pullRound(round, false)
		if msg, _ := lastSyncError(); !strings.Contains(msg, "安全数据持续同步失败") {
			t.Fatalf("round %d last_sync_error=%q, want 持续失败文案保持可见", round, msg)
		}
	}

	// 下一轮：计数器达到 wafRepullEvery，重拉一次并刷新计数文案。
	round++
	pullRound(round, true)
	if msg, _ := lastSyncError(); !strings.Contains(msg, fmt.Sprintf("已连续 %d 轮未收敛", wafRepullEvery)) {
		t.Fatalf("last_sync_error=%q, want 已连续 %d 轮未收敛", msg, wafRepullEvery)
	}

	// 主节点恢复：降频期继续(下下一次重拉才收敛)。
	mu.Lock()
	fetchHealthy = true
	mu.Unlock()
	for service.wafRepullFailures.Load() < 2*wafRepullEvery-1 {
		round++
		pullRound(round, false)
	}
	// 计数器达到 2*wafRepullEvery：重拉成功 → 收敛 → 计数清零。
	round++
	pullRound(round, true)

	if service.wafRepullFailures.Load() != 0 {
		t.Fatalf("wafRepullFailures=%d after convergence, want 0", service.wafRepullFailures.Load())
	}
	if msg, _ := lastSyncError(); msg != "" {
		t.Fatalf("last_sync_error=%q after convergence, want cleared", msg)
	}
	if got, err := os.ReadFile(filepath.Join(crsLiveDir, "rules", "a.conf")); err != nil || string(got) != "SecRule X 1" {
		t.Fatalf("CRS not converged: content=%q err=%v", got, err)
	}
	if got, err := os.ReadFile(ip2regionLivePath); err != nil || string(got) != "master-xdb-bytes" {
		t.Fatalf("xdb not converged: content=%q err=%v", got, err)
	}

	// 收敛后的稳态轮：单次 304 请求，无重拉，计数保持 0。
	pullRound(2*wafRepullEvery+1, false)
	if service.wafRepullFailures.Load() != 0 {
		t.Fatalf("wafRepullFailures=%d in steady state, want 0", service.wafRepullFailures.Load())
	}
}

func TestSyncService_driftedSections_bypassesStaleSnapshotCache(t *testing.T) {
	// 回归：本地规则在同步之外被删改但不递增 cluster_version，快照缓存
	// 键（version/所有权/开关）不变 → 命中缓存会返回陈旧快照掩盖漂移。
	// driftedSections 必须绕过缓存、直接重建本地快照才能检测到漂移。
	_, database := newClusterTestService(t)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_a','a','http','a.example',80,1)`); err != nil {
		t.Fatal(err)
	}
	// 预热快照缓存：记录与主节点一致的 rules 已应用哈希。
	cluster := NewClusterService(database, "")
	snap, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	seedAppliedSection(t, database, "rules", snap.SectionHashes["rules"])

	// 稳态下本地规则被删（不 bump cluster_version）。
	if _, err := database.Exec(`DELETE FROM lb_rules WHERE caddy_id='lb_a'`); err != nil {
		t.Fatal(err)
	}

	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	if drifted := service.driftedSections(context.Background()); drifted != "rules" {
		t.Fatalf("drifted=%q, want rules（缓存命中掩盖了漂移）", drifted)
	}
}

func TestSyncService_driftedSections_skipsDisabledSwitch(t *testing.T) {
	// 回归：曾同步过的节随后开关关闭 + 本地改动，若漂移检测不看开关会
	// 每轮都报告漂移并全量重拉，而 apply 又跳过该节 → 永久死循环。
	_, database := newClusterTestService(t)
	// 系统数据恒同步(2026-09-11 裁定)不可关——用 rules 验证开关跳过语义。
	seedAppliedSection(t, database, "rules", "stale-applied-hash")
	if _, err := database.Exec("UPDATE global_config SET sync_rules=0 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enable_tls,tls_source,enabled) VALUES ('drift-r','drift','http','drift.test',80,0,'none',1)`); err != nil {
		t.Fatal(err)
	}

	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	if drifted := service.driftedSections(context.Background()); drifted != "" {
		t.Fatalf("drifted=%q, want \"\"（开关关闭的节不得触发重拉循环）", drifted)
	}

	// 开关重新打开且本地数据缺失 → 仍应检测漂移。
	if _, err := database.Exec("UPDATE global_config SET sync_rules=1 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	cluster := NewClusterService(database, "")
	snap, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	seedAppliedSection(t, database, "rules", snap.SectionHashes["rules"])
	if _, err := database.Exec(`DELETE FROM lb_rules`); err != nil {
		t.Fatal(err)
	}
	if drifted := service.driftedSections(context.Background()); drifted != "rules" {
		t.Fatalf("drifted=%q, want rules（开关打开且数据缺失应检测）", drifted)
	}
}

func TestSyncService_run_clampsInvalidSyncInterval(t *testing.T) {
	// 发现1 防御：存量库可能残留 sync_interval<=0，run 循环必须 clamp 到 60s，
	// 否则 time.NewTimer(<=0) 立即触发 → 零间隔 Pull 风暴。
	_, database := newClusterTestService(t)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			response.WriteHeader(http.StatusNotModified)
		case "/api/v1/cluster/nodes/report":
			_ = json.NewEncoder(response).Encode(map[string]any{"data": map[string]any{}})
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=0 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	// 钉住时钟远离统计上报日槽（00:05）：等待收口取「既定等待与到槽点」的
	// 更小值，挂钟贴近槽点时本用例会随真实时间缩窄——断言必须与时刻无关。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	delays := make(chan time.Duration, 4)
	service.waitRunDelay = func(_ context.Context, d time.Duration) bool {
		delays <- d
		return false
	}

	service.run(context.Background())

	select {
	case got := <-delays:
		if got != 60*time.Second {
			t.Fatalf("delay=%s, want 60s（sync_interval=0 应被 clamp）", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run 循环未在 5s 内进入首个 waitDelay")
	}
}

func TestSyncService_run_clampsSubMinimumSyncInterval(t *testing.T) {
	// 前存量库可残留 sync_interval ∈ [1,9]（低于校验下限 10 但 >=1），
	// 经 buildSnapshot→updateSnapshotSettings 逐字下发后从节点 run 循环若不 clamp
	// 会以秒级频率 Pull master（Pull 风暴）。clamp 下限必须与校验下限一致。
	_, database := newClusterTestService(t)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			response.WriteHeader(http.StatusNotModified)
		case "/api/v1/cluster/nodes/report":
			_ = json.NewEncoder(response).Encode(map[string]any{"data": map[string]any{}})
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	defer master.Close()
	caddy := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) { response.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token', sync_interval=5 WHERE id=1", master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddy.URL))
	// 同口径钉钟：距日槽远，收口不影响既定 60s（见上一用例注释）。
	if _, err := ConfigureLocation("UTC"); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	service.nodeStatsNow = clock.Now
	delays := make(chan time.Duration, 4)
	service.waitRunDelay = func(_ context.Context, d time.Duration) bool {
		delays <- d
		return false
	}

	service.run(context.Background())

	select {
	case got := <-delays:
		if got < 10*time.Second {
			t.Fatalf("delay=%s, want >=10s（sync_interval=5 低于校验下限，应被 clamp 到 60s）", got)
		}
		if got != 60*time.Second {
			t.Fatalf("delay=%s, want 60s（sync_interval=5 应被 clamp 到默认 60s）", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run 循环未在 5s 内进入首个 waitDelay")
	}
}

func TestDecodeSnapshotEnvelope_rejectsBodyOverSizeLimit(t *testing.T) {
	// 发现4：Pull 快照响应体必须有大小上限——恶意/膨胀主节点下发的超大
	// body 不得全量解码入内存，超限按解析失败（ValidationFailed）处理。
	// Given：上限被调低，合法 envelope 超过该上限
	old := maxSnapshotResponseBytes
	maxSnapshotResponseBytes = 64
	t.Cleanup(func() { maxSnapshotResponseBytes = old })
	oversized := `{"data":{"version":1,"fingerprint":"` + strings.Repeat("a", 128) + `"}}`

	// When
	_, err := decodeSnapshotEnvelope(strings.NewReader(oversized))

	// Then
	if err == nil {
		t.Fatal("oversized snapshot body decoded without error")
	}
}

func TestDecodeSnapshotEnvelope_overflowNamesByteLimit(t *testing.T) {
	// 超限必须与网络截断/损坏区分——LimitReader 静默截断会让两者
	// 共用「unexpected EOF」，节点页面无法分辨主节点异常膨胀与链路故障。
	// Given
	old := maxSnapshotResponseBytes
	maxSnapshotResponseBytes = 64
	t.Cleanup(func() { maxSnapshotResponseBytes = old })
	oversized := `{"data":{"version":1,"fingerprint":"` + strings.Repeat("a", 128) + `"}}`

	// When
	_, err := decodeSnapshotEnvelope(strings.NewReader(oversized))

	// Then
	if err == nil || !strings.Contains(err.Error(), "超过") || !strings.Contains(err.Error(), "64") {
		t.Fatalf("error=%v, want 明确命名字节上限的超限文案", err)
	}
}

func TestDecodeSnapshotEnvelope_truncatedBodyDistinctFromOverflow(t *testing.T) {
	// Given：上限充足但 body 被网络截断
	old := maxSnapshotResponseBytes
	maxSnapshotResponseBytes = 1 << 20
	t.Cleanup(func() { maxSnapshotResponseBytes = old })
	truncated := `{"data":{"version":1,"fingerprint":"abc`

	// When
	_, err := decodeSnapshotEnvelope(strings.NewReader(truncated))

	// Then：解析失败但不得误报为超限
	if err == nil {
		t.Fatal("truncated snapshot body decoded without error")
	}
	if strings.Contains(err.Error(), "超过") {
		t.Fatalf("error=%v, 网络截断不得与超限共用文案", err)
	}
}

func TestDecodeSnapshotEnvelope_decodesBodyWithinLimit(t *testing.T) {
	// Given
	const token = "cluster-token"
	payload, err := json.Marshal(map[string]any{"data": signedTestSnapshot(1, token)})
	if err != nil {
		t.Fatal(err)
	}

	// When
	snapshot, err := decodeSnapshotEnvelope(strings.NewReader(string(payload)))

	// Then
	if err != nil || snapshot.Version != 1 {
		t.Fatalf("snapshot=(version=%d) err=%v, want version=1 decoded", snapshot.Version, err)
	}
}

// startRunLoopTestMaster 启动一个假主节点：/snapshot 始终下发给定快照，
// /report 一律 200。返回的 pullRequests 每收到一次快照请求发送一个信号。
func startRunLoopTestMaster(t *testing.T, snapshot any) (master *httptest.Server, pullRequests chan struct{}) {
	t.Helper()
	pullRequests = make(chan struct{}, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/cluster/sync/snapshot", func(response http.ResponseWriter, _ *http.Request) {
		pullRequests <- struct{}{}
		_ = json.NewEncoder(response).Encode(models.APIResponse{Code: 0, Data: snapshot})
	})
	mux.HandleFunc("/api/v1/cluster/nodes/report", func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	})
	master = httptest.NewTLSServer(mux)
	t.Cleanup(master.Close)
	return master, pullRequests
}

func TestSyncService_Run_schemaTooOldDoesNotHalt_retriesNextCycle(t *testing.T) {
	// 回归：v3 从节点拉到签名合法的 v2 主节点快照（SchemaTooOld）是可自愈
	// 的降级错误——主节点升级后自动恢复（与同类的 v2 无 canonical 形态一致，
	// cluster_sync.go:1116-1118 刻意非终止）。滚动升级先升从节点时若进 Halted
	// 终态，主节点升级后从节点不会自动恢复，只能人工 Resume/改模式/重启。
	// Given：从节点 + 主节点始终下发签名合法的 schema v2 快照
	const token = "cluster-token"
	_, database := newClusterTestService(t)
	master, pullRequests := startRunLoopTestMaster(t, signedSnapshotV2Fixture(1, token))
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	}))
	defer caddyServer.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddyServer.URL))
	t.Cleanup(service.Stop)
	delayCalls := make(chan struct{}, 8)
	var delayCount atomic.Int32
	service.waitRunDelay = func(_ context.Context, _ time.Duration) bool {
		delayCalls <- struct{}{}
		// 第二轮拉取证明「未终止」后即退出循环，避免测试依赖真实退避时长。
		return delayCount.Add(1) < 2
	}

	// When
	service.Start()

	// Then：首轮拉取失败后循环必须继续（degraded 重试），而非 Halted 终止
	// （终止路径在 waitDelay 之前 return，永远不会产生 delay 信号）。
	waitSyncTest(t, pullRequests)
	waitSyncTest(t, delayCalls)
	waitSyncTest(t, pullRequests)
	waitSyncTest(t, delayCalls)
	// 循环退出后状态不得停留在 Halted（finishRun 对非 Halted 会复位为 Stopped）。
	deadline := time.Now().Add(time.Second)
	for {
		state := syncLifecycleState(service.state.Load())
		if state == syncStateHalted {
			t.Fatal("schema too old 被当作终止错误：同步进入 Halted 终态")
		}
		if state == syncStateStopped {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run loop state=%v, want Stopped after bounded retries", state)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSyncService_Run_schemaTooNewStillHalts(t *testing.T) {
	// 回归护栏：min_reader_version 超出本节点支持范围的签名合法快照仍是
	// 终止错误——无法安全解析 canonical_payload，必须 Halted 等待本节点升级，
	// 不得降级重试（cluster_sync.go:1122-1127 的语义不变）。
	// Given：从节点 + 主节点下发签名合法、min_reader_version 超前的快照
	const token = "cluster-token"
	_, database := newClusterTestService(t)
	snapshot := signTestSnapshot(models.ClusterSnapshot{
		Version: 1, SchemaVersion: CurrentSnapshotSchema, MinReaderVersion: CurrentSnapshotSchema + 1,
	}, token)
	master, pullRequests := startRunLoopTestMaster(t, snapshot)
	caddyServer := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
	}))
	defer caddyServer.Close()
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService(caddyServer.URL))
	t.Cleanup(service.Stop)
	delayCalls := make(chan struct{}, 8)
	service.waitRunDelay = func(_ context.Context, _ time.Duration) bool {
		delayCalls <- struct{}{}
		return true
	}

	// When
	service.Start()

	// Then：首轮拉取即终止——进入 Halted 且循环退出，永不进入重试等待。
	waitSyncTest(t, pullRequests)
	deadline := time.Now().Add(time.Second)
	for {
		service.mu.Lock()
		exited := service.cancel == nil
		service.mu.Unlock()
		if syncLifecycleState(service.state.Load()) == syncStateHalted && exited {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state=%v exited=%v, want Halted with run loop exited",
				syncLifecycleState(service.state.Load()), exited)
		}
		time.Sleep(time.Millisecond)
	}
	if got := len(delayCalls); got != 0 {
		t.Fatalf("waitDelay calls=%d, want 0（终止路径不得进入重试等待）", got)
	}
	if got := len(pullRequests); got != 0 {
		t.Fatalf("extra pull requests=%d, want 0（终止后不得再次拉取）", got)
	}
}

// 主节点无 WAF 文件(applied 节哈希=nullRef 基准)+
// 从节点残留文件 → 漂移检测必须豁免(false),否则 404 重拉死循环。
func TestWafFilesDrifted_nullRefAppliedHashExempt(t *testing.T) {
	_, database := newClusterTestService(t)
	// 模拟主节点无文件的已应用哈希(payload=纯 ref=nil → sha256("null"))
	seedAppliedWafRefHash(t, database, wafFilesNullRefHash)
	// 从节点残留一个文件(本地 ref 非 nil)
	tmp := t.TempDir()
	t.Cleanup(OverrideWafLivePathsForTest(filepath.Join(tmp, "crs"), filepath.Join(tmp, "ip2region.xdb")))
	writeTestFile(t, filepath.Join(crsLiveDir, "rules", "a.conf"), "residual")

	service := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	if service.wafFilesDrifted(context.Background()) {
		t.Fatal("null-ref applied hash must be exempt (master has no files; slave residuals must not loop)")
	}
}

// 同主机 http→https 301(主节点启用管理 HTTPS 后明文端口 301)必须自动跟随
// 并保留方法与集群凭证——否则从节点 ErrUseLastResponse 拿到空 body 走
// JSON 解析,报「解析集群快照: unexpected end of JSON input」且永不自愈
// (用户 2026-09-18 实测:启用 admin TLS 后从节点同步持续失败)。
// 跨主机重定向仍不得跟随(凭证外泄防护,见 TestDoWithSameHostTLSUpgradeRedirect_doesNotFollowCrossHostHTTPSRedirect)。
func TestSyncService_do_followsSameHostTLSUpgradeRedirect(t *testing.T) {
	received := make(chan string, 2)
	var targetURL string
	tlsMaster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method=%q, want POST preserved across redirect", r.Method)
		}
		received <- r.Header.Get("X-Cluster-Token")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`ok`))
	}))
	defer tlsMaster.Close()
	targetURL = tlsMaster.URL

	plaintext := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetURL, http.StatusMovedPermanently)
	}))
	defer plaintext.Close()

	service := NewSyncService(nil, &config.Config{DataDir: t.TempDir()}, nil)
	body := strings.NewReader(`{"since_version":0}`)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, plaintext.URL+"/api/v1/cluster/nodes/report", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Cluster-Token", "cluster-secret")
	resp, err := service.do(req)
	if err != nil {
		t.Fatalf("same-host TLS upgrade redirect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d, want 200", resp.StatusCode)
	}
	select {
	case token := <-received:
		if token != "cluster-secret" {
			t.Fatalf("token=%q, want cluster-secret", token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("redirect target never received the request")
	}
}

func countAuditRows(t *testing.T, database *sql.DB, action, resource string) int {
	t.Helper()
	if database == nil {
		t.Fatal("audit database not initialized")
	}
	var count int
	if err := database.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action=? AND resource=?", action, resource).Scan(&count); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	return count
}

// 同一失败内容只写一条操作审计；内容变化重记；恢复后清空状态。
func TestSyncFailureAudit_throttlesIdenticalFailuresAndRerecords(t *testing.T) {
	newClusterTestService(t)
	sync := NewSyncService(nil, nil, nil)
	t.Cleanup(func() { unregisterSyncDrainer(sync) })
	auditDB := db.AuditDB

	// When：同一失败内容记录三次
	record := func(detail string) {
		if sync.syncFailureAuditDue("同步失败", "集群同步", AuditRawDetail(detail)) {
			RecordAuditLog("system", "同步失败", "集群同步", AuditRawDetail(detail), "")
		}
	}
	for range 3 {
		record("版本：7 签名校验失败")
	}
	// Then：只留一条
	if got := countAuditRows(t, auditDB, "同步失败", "集群同步"); got != 1 {
		t.Fatalf("identical failures wrote %d audit rows, want 1", got)
	}

	// When：失败内容变化（版本递增/错误形态变化）
	record("版本：8 签名校验失败")
	if got := countAuditRows(t, auditDB, "同步失败", "集群同步"); got != 2 {
		t.Fatalf("changed failure content rows=%d, want 2", got)
	}

	// When：同步恢复后再次失败（状态被清空）
	sync.resetSyncFailureAuditThrottle()
	record("版本：8 签名校验失败")
	if got := countAuditRows(t, auditDB, "同步失败", "集群同步"); got != 3 {
		t.Fatalf("failure after recovery rows=%d, want 3", got)
	}

	// 类别隔离：安全数据/重载失败不与被抑制的集群同步内容互相吞并
	if sync.syncFailureAuditDue("同步失败", "安全数据", AuditRawDetail("拉取安全数据失败: x")) {
		RecordAuditLog("system", "同步失败", "安全数据", AuditRawDetail("拉取安全数据失败: x"), "")
	}
	if sync.syncFailureAuditDue("重载失败", "Caddy服务", AuditRawDetail("同步应用后自动重载失败: y")) {
		RecordAuditLog("system", "重载失败", "Caddy服务", AuditRawDetail("同步应用后自动重载失败: y"), "")
	}
	if got := countAuditRows(t, auditDB, "同步失败", "安全数据"); got != 1 {
		t.Fatalf("security data failure rows=%d, want 1", got)
	}
	if got := countAuditRows(t, auditDB, "重载失败", "Caddy服务"); got != 1 {
		t.Fatalf("reload failure rows=%d, want 1", got)
	}
}

// 多类别交替失败（安全数据失败与重载失败同轮先后出现）时每类仍只写一条：
// 单槽键在 A→B→A→B 交替下每轮各记一条，按类别记键后互不干扰。
func TestSyncFailureAudit_throttlesAlternatingCategoriesIndependently(t *testing.T) {
	newClusterTestService(t)
	sync := NewSyncService(nil, nil, nil)
	t.Cleanup(func() { unregisterSyncDrainer(sync) })
	auditDB := db.AuditDB

	record := func(action, category string, detail AuditDetail) {
		if sync.syncFailureAuditDue(action, category, detail) {
			RecordAuditLog("system", action, category, detail, "")
		}
	}
	for range 3 {
		record("同步失败", "安全数据", AuditRawDetail("拉取安全数据失败: x"))
		record("重载失败", "Caddy服务", AuditRawDetail("同步应用后自动重载失败: y"))
	}
	if got := countAuditRows(t, auditDB, "同步失败", "安全数据"); got != 1 {
		t.Fatalf("alternating security data failures wrote %d audit rows, want 1", got)
	}
	if got := countAuditRows(t, auditDB, "重载失败", "Caddy服务"); got != 1 {
		t.Fatalf("alternating reload failures wrote %d audit rows, want 1", got)
	}

	// 同类别内容变化仍重记（节流只抑制同一失败内容）。
	record("同步失败", "安全数据", AuditRawDetail("拉取安全数据失败: y"))
	if got := countAuditRows(t, auditDB, "同步失败", "安全数据"); got != 2 {
		t.Fatalf("changed security data failure rows=%d, want 2", got)
	}
}

// 集成面：主节点持续返回签名无效快照时，两轮 Pull 只写一条审计。
func TestSyncService_Pull_throttlesRepeatedIntegrityFailureAudit(t *testing.T) {
	_, database := newClusterTestService(t)
	const token = "cluster-token"
	now := time.Now().UTC()
	broken := signedTestSnapshot(7, token)
	broken.Signature = strings.Repeat("0", 64)
	master := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"data": broken})
	}))
	defer master.Close()
	if _, err := database.Exec("INSERT OR REPLACE INTO nodes (id,name,ip_address,port,status,is_approved,cluster_token_hash,last_seen) VALUES (1,'master','127.0.0.1',443,'online',1,?,?)", tokenHash(token), now.Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=? WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	sync := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, nil)
	t.Cleanup(func() { unregisterSyncDrainer(sync) })
	auditDB := db.AuditDB

	for i := range 2 {
		if _, err := sync.Pull(context.Background()); err == nil {
			t.Fatalf("pull %d accepted a tampered snapshot", i)
		}
	}
	if got := countAuditRows(t, auditDB, "同步失败", "集群同步"); got != 1 {
		t.Fatalf("two failed pulls wrote %d audit rows, want 1 (audit throttle)", got)
	}
}

// 按库登记全部同步服务实例，支持显式注销；注销后 Promote/BecomeSlave
// 的排干面随之收缩（不再只排干最后注册的一个）。
func TestSyncDrainers_registersAllInstancesAndUnregisters(t *testing.T) {
	_, database := newClusterTestService(t)
	first := NewSyncService(database, nil, nil)
	second := NewSyncService(database, nil, nil)

	drainers := syncDrainersFor(database)
	if len(drainers) < 2 {
		t.Fatalf("registered drainers=%d, want >=2 (per-database slice)", len(drainers))
	}
	found := map[*SyncService]bool{}
	for _, drainer := range drainers {
		found[drainer] = true
	}
	if !found[first] || !found[second] {
		t.Fatal("both services must be registered (last-registered overwrite regression)")
	}

	unregisterSyncDrainer(first)
	drainers = syncDrainersFor(database)
	if len(drainers) != 1 || drainers[0] != second {
		t.Fatalf("after unregister drainers=%v, want only second service", drainers)
	}
	unregisterSyncDrainer(second)
	if got := syncDrainersFor(database); len(got) != 0 {
		t.Fatalf("registry not cleaned: %v", got)
	}

	// clusterServices 同样支持逐个注销。
	clusterA := NewClusterService(database, "")
	clusterB := NewClusterService(database, "")
	unregisterClusterService(clusterA)
	remaining := clusterServicesFor(database)
	for _, service := range remaining {
		if service == clusterA {
			t.Fatal("unregistered cluster service still returned")
		}
	}
	foundB := false
	for _, service := range remaining {
		if service == clusterB {
			foundB = true
		}
	}
	if !foundB {
		t.Fatal("unregister must only remove the target instance")
	}
	unregisterClusterService(clusterB)
}

func TestVerifiedSnapshotIntegrity_acceptsSignedSnapshotWithoutFingerprint(t *testing.T) {
	// 旧主节点可能只签名不写指纹：签名（HMAC 覆盖 canonical）已保证来源与
	// 完整性，指纹是加值校验——空指纹沿用旧语义跳过指纹比对（否则升级从节点
	// 先于主节点时同步永久 validation_failed）。
	const token = "tok-legacy"
	snapshot := signedTestSnapshot(5, token)
	snapshot.Fingerprint = ""
	if err := verifySnapshotIntegrity(snapshot, token, 0); err != nil {
		t.Fatalf("空指纹但签名有效的快照被拒: %v（want 兼容旧主节点）", err)
	}
}
