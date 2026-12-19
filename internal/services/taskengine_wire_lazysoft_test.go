package services

// 云端任务族的装配测试：代理任务只在「有运行体 + 授权含纳管 + 有凭据」时连接，
// 其余时间空闲等待并能被唤醒；授权消失即断开；六条云端指令逐条核对（重启
// 必须先回执后执行）；心跳指标全部取自本机真实状态。

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

type fakeCloudCommandHost struct {
	mu        sync.Mutex
	snapshot  CloudHostSnapshot
	reloadErr error
	reloads   int
	restarts  []string
	// 云端下发的名单与策略：记录收到的载荷，syncErr 非空时如实拒绝。
	ipListsPayloads []json.RawMessage
	policyPayloads  []json.RawMessage
	syncErr         error
}

func (h *fakeCloudCommandHost) SyncIPLists(payload json.RawMessage) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.syncErr != nil {
		return nil, h.syncErr
	}
	h.ipListsPayloads = append(h.ipListsPayloads, append(json.RawMessage(nil), payload...))
	return map[string]any{"synced": "ip_lists"}, nil
}

func (h *fakeCloudCommandHost) SyncPolicy(payload json.RawMessage) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.syncErr != nil {
		return nil, h.syncErr
	}
	h.policyPayloads = append(h.policyPayloads, append(json.RawMessage(nil), payload...))
	return map[string]any{"synced": "policy"}, nil
}

func (h *fakeCloudCommandHost) ReloadConfig() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reloads++
	return h.reloadErr
}

func (h *fakeCloudCommandHost) RestartService(operator string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.restarts = append(h.restarts, operator)
}

func (h *fakeCloudCommandHost) Snapshot() CloudHostSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.snapshot
}

func useFakeCloudHost(t *testing.T, host *fakeCloudCommandHost) {
	t.Helper()
	SetCloudCommandHost(host)
	t.Cleanup(func() { SetCloudCommandHost(nil) })
}

func shortenAgentTicks(t *testing.T) {
	t.Helper()
	previousTick, previousDelay := cloudAgentEligibilityTick, cloudAgentRecheckDelay
	cloudAgentEligibilityTick, cloudAgentRecheckDelay = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { cloudAgentEligibilityTick, cloudAgentRecheckDelay = previousTick, previousDelay })
}

// recordingAgentRun 记录启动次数并在 ctx 取消时返回的代理运行体。
func recordingAgentRun(started chan<- struct{}, runs *atomic.Int32) func(context.Context) error {
	return func(ctx context.Context) error {
		runs.Add(1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}
}

func startAgentLoop() (context.CancelFunc, <-chan error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runCloudAgentLoop(ctx) }()
	return cancel, done
}

func awaitSignal(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatalf("等待 %s 超时", what)
	}
}

func awaitLoopExit(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("代理任务随停止返回时应为 nil，实际 %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("代理任务未随 ctx 取消返回")
	}
}

// 没有注入运行体：任务保持空闲（不退出、不烧自愈预算），ctx 取消即返回。
func TestRunCloudAgentLoop_idlesQuietlyWithoutHook(t *testing.T) {
	shortenAgentTicks(t)
	cancel, done := startAgentLoop()
	time.Sleep(80 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("空闲态不得自行返回（会被引擎当成异常退出重拉），实际 %v", err)
	default:
	}
	cancel()
	awaitLoopExit(t, done)
}

func TestRunCloudAgentLoop_runsInjectedAgentOnlyWhenEligible(t *testing.T) {
	setupIsolatedDB(t)
	shortenAgentTicks(t)

	t.Run("社区版（无凭据）即使有运行体也不连接", func(t *testing.T) {
		entitlement.SetProvider(nil)
		t.Cleanup(func() { entitlement.SetProvider(nil) })
		started := make(chan struct{}, 1)
		var runs atomic.Int32
		SetCloudAgentRun(recordingAgentRun(started, &runs))
		t.Cleanup(func() { SetCloudAgentRun(nil) })
		cancel, done := startAgentLoop()
		time.Sleep(120 * time.Millisecond)
		if runs.Load() != 0 {
			t.Fatalf("无凭据不得启动代理，实际启动 %d 次", runs.Load())
		}
		cancel()
		awaitLoopExit(t, done)
	})

	t.Run("已激活且授权含纳管：立即连接，停止时随 ctx 退出", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		if err := SetCloudOptIn(true); err != nil {
			t.Fatal(err)
		}
		started := make(chan struct{}, 1)
		var runs atomic.Int32
		SetCloudAgentRun(recordingAgentRun(started, &runs))
		t.Cleanup(func() { SetCloudAgentRun(nil) })
		cancel, done := startAgentLoop()
		awaitSignal(t, started, "代理启动")
		if runs.Load() != 1 {
			t.Fatalf("应恰好连接一次，实际 %d", runs.Load())
		}
		cancel()
		awaitLoopExit(t, done)
	})

	t.Run("空闲中被唤醒：激活后立即连接，不等兜底复查", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: ""})
		cancel, done := startAgentLoop()
		started := make(chan struct{}, 1)
		var runs atomic.Int32
		SetCloudAgentRun(recordingAgentRun(started, &runs))
		t.Cleanup(func() { SetCloudAgentRun(nil) })
		// 用户明确选择云端服务且凭据出现（enroll 完成）后唤醒。
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		if err := SetCloudOptIn(true); err != nil {
			t.Fatal(err)
		}
		WakeCloudAgent()
		awaitSignal(t, started, "唤醒后的代理启动")
		cancel()
		awaitLoopExit(t, done)
	})
}

// 连接期间清除授权：资格复核发现后立即断开，而不是等连接自己掉线。
func TestRunCloudAgentLoop_dropsConnectionWhenLicenseIsCleared(t *testing.T) {
	setupIsolatedDB(t)
	shortenAgentTicks(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	stopped := make(chan struct{}, 1)
	var runs atomic.Int32
	SetCloudAgentRun(func(ctx context.Context) error {
		runs.Add(1)
		started <- struct{}{}
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	})
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	cancel, done := startAgentLoop()
	awaitSignal(t, started, "代理启动")

	entitlement.SetProvider(nil) // 清除授权 → 回到社区版
	awaitSignal(t, stopped, "授权清除后断开连接")
	time.Sleep(100 * time.Millisecond)
	if runs.Load() != 1 {
		t.Fatalf("授权已清除不得重连，实际启动 %d 次", runs.Load())
	}
	cancel()
	awaitLoopExit(t, done)
}

// 云端集中纳管的写指令与更新检查：黑白名单、策略模板经宿主的写入口落地（与面板同一套
// 校验），载荷原样转交、结果带回执；宿主拒绝、宿主未装配、载荷不是 JSON 对象、指令未知
// 都如实失败。更新检查返回真实的版本清单结果。
func TestExecuteCloudCommand_syncAndCheckCommands(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	host := &fakeCloudCommandHost{snapshot: CloudHostSnapshot{Version: "v2.4.6", NodeName: "edge-1"}}
	useFakeCloudHost(t, host)
	ctx := context.Background()

	t.Run("sync_ip_lists 载荷原样交给宿主", func(t *testing.T) {
		result, after, err := ExecuteCloudCommand(ctx, "sync_ip_lists", json.RawMessage(`{"blacklist":["203.0.113.0/24"],"whitelist":[]}`))
		if err != nil || after != nil || result.(map[string]any)["synced"] != "ip_lists" {
			t.Fatalf("sync_ip_lists: result=%v after_set=%v err=%v", result, after != nil, err)
		}
		host.mu.Lock()
		got := string(host.ipListsPayloads[len(host.ipListsPayloads)-1])
		host.mu.Unlock()
		if got != `{"blacklist":["203.0.113.0/24"],"whitelist":[]}` {
			t.Fatalf("载荷必须原样转交，实际 %s", got)
		}
	})

	t.Run("sync_policy 载荷原样交给宿主", func(t *testing.T) {
		if _, _, err := ExecuteCloudCommand(ctx, "sync_policy", json.RawMessage(`{"name":"cloud-baseline","policy_type":"stage3"}`)); err != nil {
			t.Fatalf("sync_policy: %v", err)
		}
		host.mu.Lock()
		got := string(host.policyPayloads[len(host.policyPayloads)-1])
		host.mu.Unlock()
		if got != `{"name":"cloud-baseline","policy_type":"stage3"}` {
			t.Fatalf("载荷必须原样转交，实际 %s", got)
		}
	})

	t.Run("宿主拒绝时错误带回执", func(t *testing.T) {
		host.mu.Lock()
		host.syncErr = errors.New("名单含无法解析的网段")
		host.mu.Unlock()
		t.Cleanup(func() {
			host.mu.Lock()
			host.syncErr = nil
			host.mu.Unlock()
		})
		for _, command := range []string{"sync_ip_lists", "sync_policy"} {
			if _, _, err := ExecuteCloudCommand(ctx, command, json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "无法解析的网段") {
				t.Fatalf("%s 宿主拒绝时必须带回原因，got %v", command, err)
			}
		}
	})

	t.Run("载荷不是 JSON 对象", func(t *testing.T) {
		for _, command := range []string{"sync_ip_lists", "sync_policy"} {
			if _, _, err := ExecuteCloudCommand(ctx, command, json.RawMessage(`["not","an","object"]`)); err == nil {
				t.Fatalf("%s 的载荷必须是 JSON 对象", command)
			}
		}
	})

	t.Run("宿主未装配时如实失败", func(t *testing.T) {
		SetCloudCommandHost(nil)
		t.Cleanup(func() { SetCloudCommandHost(host) })
		for _, command := range []string{"sync_ip_lists", "sync_policy", "check_update"} {
			if _, _, err := ExecuteCloudCommand(ctx, command, json.RawMessage(`{}`)); err == nil {
				t.Fatalf("%s 在宿主未装配时必须失败", command)
			}
		}
	})

	t.Run("check_update 返回版本清单检查结果", func(t *testing.T) {
		resetReleaseInfoForTest(t)
		private, public := lazySoftSigningKeyForTest(t)
		body := signedReleaseBodyForTest(t, private, LazySoftRelease{
			Channel: "stable", Version: "v2.4.7", Tag: "v2.4.7", ImageRef: "lazy-balancer/lazy-balancer", ImageDigest: "sha256:repeat",
		})
		useReleaseCloud(t, &releaseCloud{body: body}, public)
		result, after, err := ExecuteCloudCommand(ctx, "check_update", nil)
		if err != nil || after != nil {
			t.Fatalf("check_update: after_set=%v err=%v", after != nil, err)
		}
		info, ok := result.(ReleaseInfo)
		if !ok || info.CurrentVersion != "v2.4.6" || !info.SignatureVerified || !info.UpdateAvailable || info.LatestVersion != "v2.4.7" || info.CheckedAt == "" {
			t.Fatalf("更新检查必须返回以宿主版本为基准的真实清单结果，got %#v", result)
		}
	})

	t.Run("check_update 检查失败时如实带回原因", func(t *testing.T) {
		ConfigureLazySoftCloud("", "")
		t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
		if _, _, err := ExecuteCloudCommand(ctx, "check_update", nil); err == nil {
			t.Fatal("云端未配置时更新检查必须失败并带原因")
		}
	})

	t.Run("未知指令", func(t *testing.T) {
		if _, _, err := ExecuteCloudCommand(ctx, "format_disk", nil); err == nil {
			t.Fatal("未知指令必须报错")
		}
	})
}

func TestExecuteCloudCommand_catalog(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	host := &fakeCloudCommandHost{snapshot: CloudHostSnapshot{Version: "v2.4.6", NodeName: "edge-1", UptimeSec: 42, CPUPercent: 3.5}}
	useFakeCloudHost(t, host)
	ctx := context.Background()

	t.Run("reload_config", func(t *testing.T) {
		result, after, err := ExecuteCloudCommand(ctx, "reload_config", nil)
		if err != nil || after != nil || result.(map[string]any)["reloaded"] != true {
			t.Fatalf("reload_config: result=%v after_set=%v err=%v", result, after != nil, err)
		}
		host.mu.Lock()
		reloads := host.reloads
		host.mu.Unlock()
		if reloads != 1 {
			t.Fatalf("应调用宿主重载一次，实际 %d", reloads)
		}
	})

	t.Run("reload_config 失败如实返回", func(t *testing.T) {
		host.mu.Lock()
		host.reloadErr = errors.New("caddy unreachable")
		host.mu.Unlock()
		t.Cleanup(func() {
			host.mu.Lock()
			host.reloadErr = nil
			host.mu.Unlock()
		})
		if _, _, err := ExecuteCloudCommand(ctx, "reload_config", nil); err == nil {
			t.Fatal("重载失败必须返回错误（云端显示失败）")
		}
	})

	t.Run("restart_service 先回执后重启", func(t *testing.T) {
		result, after, err := ExecuteCloudCommand(ctx, "restart_service", nil)
		if err != nil || result.(map[string]any)["restarting"] != true || after == nil {
			t.Fatalf("restart_service: result=%v after_set=%v err=%v", result, after != nil, err)
		}
		host.mu.Lock()
		restarts := append([]string(nil), host.restarts...)
		host.mu.Unlock()
		if len(restarts) != 0 {
			t.Fatalf("回执送达前不得重启（回执会随进程消失），实际 %v", restarts)
		}
		after()
		host.mu.Lock()
		restarts = append([]string(nil), host.restarts...)
		host.mu.Unlock()
		if len(restarts) != 1 || restarts[0] != "cloud" {
			t.Fatalf("回执后应执行重启并归因云端，实际 %v", restarts)
		}
	})

	t.Run("upgrade 如实报告不支持", func(t *testing.T) {
		result, after, err := ExecuteCloudCommand(ctx, "upgrade", []byte(`{"version":"v9","channel":"stable"}`))
		if !errors.Is(err, ErrCloudUpgradeUnsupported) || result != nil || after != nil {
			t.Fatalf("upgrade: result=%v after_set=%v err=%v", result, after != nil, err)
		}
	})

	t.Run("collect_diagnostics 只收集本机状态", func(t *testing.T) {
		result, _, err := ExecuteCloudCommand(ctx, "collect_diagnostics", nil)
		if err != nil {
			t.Fatal(err)
		}
		diag := result.(map[string]any)
		if diag["version"] != "v2.4.6" || diag["node_name"] != "edge-1" || diag["uptime_seconds"] != int64(42) || diag["node_mode"] != "master" {
			t.Fatalf("宿主快照未进入诊断: %v", diag)
		}
		if diag["edition"] != "pro" {
			t.Fatalf("授权状态未进入诊断: %v", diag["edition"])
		}
		for _, key := range []string{"rule_packs", "ip_feed", "metrics", "release", "tasks"} {
			if _, ok := diag[key]; !ok {
				t.Errorf("诊断缺 %s", key)
			}
		}
	})

	t.Run("未知指令拒绝", func(t *testing.T) {
		if _, _, err := ExecuteCloudCommand(ctx, "rm -rf", nil); err == nil {
			t.Fatal("未知指令必须拒绝")
		}
	})

	t.Run("未激活时内容同步类指令不可用", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "", inactive: true})
		for _, command := range []string{"update_rule_packs", "update_ip_feed"} {
			if _, _, err := ExecuteCloudCommand(ctx, command, nil); !errors.Is(err, ErrLazySoftNotActivated) {
				t.Errorf("%s: 未激活应报 ErrLazySoftNotActivated，实际 %v", command, err)
			}
		}
	})

	t.Run("未注入宿主时重载与重启明确拒绝", func(t *testing.T) {
		SetCloudCommandHost(nil)
		for _, command := range []string{"reload_config", "restart_service"} {
			if _, _, err := ExecuteCloudCommand(ctx, command, nil); err == nil {
				t.Errorf("%s: 无宿主应报错", command)
			}
		}
	})
}

func TestCloudHeartbeatMetrics_readsLocalState(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", catalog: []entitlement.RulePackInfo{
		{PackID: "api-shield", Version: "2026.11.20"}, {PackID: "cve", Version: "2026.12.14"},
	}})
	useFakeCloudHost(t, &fakeCloudCommandHost{snapshot: CloudHostSnapshot{CPUPercent: 12.5}})
	if _, err := db.DB.Exec(`INSERT INTO nodes (name, mode, ip_address, is_approved) VALUES ('s1','slave','10.0.0.2',1), ('pending','slave','10.0.0.3',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (name, protocol, listen_port, enabled) VALUES ('r1','http',8001,1), ('r0','http',8002,0)`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	insertMetricsSample := func(ago time.Duration, total int) {
		t.Helper()
		if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total) VALUES (NULL, ?, ?)`,
			now.Add(-ago).Format("2006-01-02 15:04:05"), total); err != nil {
			t.Fatal(err)
		}
	}
	// 26 小时前 900、23 小时前 1000、半小时前 1200、现在 1500：基线取「不晚于 24 小时前」
	// 的最近样本（900），23 小时前的样本在窗口之内，不作基线——近 24h = 600。
	insertMetricsSample(26*time.Hour, 900)
	insertMetricsSample(23*time.Hour, 1000)
	insertMetricsSample(30*time.Minute, 1200)
	insertMetricsSample(0, 1500)
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/a")
	insertSecurityEventForCrowd(t, "203.0.113.8", "tcp", "blocked", "", "/b")
	insertSecurityEventForCrowd(t, "203.0.113.9", "waf", "logged", "949110", "/c")
	// 云端覆盖判定消费启用策略实际选择的包，而不是已安装版本串；禁用策略和畸形行不参与。
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name,mode,anomaly_threshold,crs_rule_groups,enabled,rule_pack_refs) VALUES
		('p1','blocking',80,'[]',1,'[{"pack_id":"cve"}]'),
		('p2','blocking',80,'[]',0,'[{"pack_id":"disabled-pack"}]'),
		('p3','blocking',80,'[]',1,'not-json'),
		('p4','blocking',80,'[]',1,'[{"pack_id":"api-shield"}]')`); err != nil {
		t.Fatal(err)
	}

	metrics := CloudHeartbeatMetrics()
	if metrics.SlaveCount != 1 {
		t.Errorf("从节点数应只计已审批节点: %d", metrics.SlaveCount)
	}
	if metrics.ActiveRules != 1 {
		t.Errorf("启用规则数只计 enabled=1 的规则: %d", metrics.ActiveRules)
	}
	if metrics.Requests24h != 600 {
		t.Errorf("近 24h 请求量应为 600: %d", metrics.Requests24h)
	}
	if metrics.Blocked24h != 2 {
		t.Errorf("近 24h 拦截数应为 2（只计 blocked）: %d", metrics.Blocked24h)
	}
	if metrics.RulePackVersion != "api-shield@2026.11.20,cve@2026.12.14" {
		t.Errorf("规则包版本串不符: %q", metrics.RulePackVersion)
	}
	if got := strings.Join(metrics.RulePacks, ","); got != "api-shield,cve" {
		t.Errorf("启用策略实际选择的规则包=%q，应为 api-shield,cve（去重、排除禁用）", got)
	}
	if metrics.CPUPercent != 12.5 {
		t.Errorf("CPU 取自宿主快照: %v", metrics.CPUPercent)
	}

	// 计数器归零（/load 后累计从头开始）：当前累计全部视为新增。
	if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total) VALUES (NULL, ?, ?)`,
		now.Format("2006-01-02 15:04:05"), 7); err != nil {
		t.Fatal(err)
	}
	if got := requestsLast24h(); got != 7 {
		t.Errorf("计数器归零后近 24h 应取当前累计 7: %d", got)
	}
}

// 新装实例没有一天前的样本：以最早样本为基线（即开站以来的量）。
func TestRequestsLast24h_withoutADayOldSample(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	now := time.Now().UTC()
	for _, sample := range []struct {
		ago   time.Duration
		total int64
	}{{3 * time.Hour, 100}, {1 * time.Hour, 220}} {
		if _, err := db.MetricsDB.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total) VALUES (NULL, ?, ?)`,
			now.Add(-sample.ago).Format("2006-01-02 15:04:05"), sample.total); err != nil {
			t.Fatal(err)
		}
	}
	if got := requestsLast24h(); got != 220-100 {
		t.Errorf("应以最早样本为基线（220-100=120），实际 %d", got)
	}
}

func TestManagedDefenseTask_hasStableDisplayKey(t *testing.T) {
	if got := taskDisplayKeys[RulePackUpdateTaskID]; got != "task.managedDefenseUpdate" {
		t.Fatalf("display key=%q, want task.managedDefenseUpdate", got)
	}
}

func TestLazySoftTasks_registeredWithExpectedContracts(t *testing.T) {
	te := newWireTestEngine(t)
	want := map[string]struct {
		kind        taskengine.Kind
		role        taskengine.Role
		interval    time.Duration
		triggerable bool
	}{
		CloudAgentTaskID: {taskengine.KindDaemon, taskengine.RoleAny, 0, false},
		// 定时任务（星期 + 时间排程）不带固定间隔：下一槽由 NextSlotFn 给出。
		RulePackUpdateTaskID: {taskengine.KindScheduled, taskengine.RoleMasterOnly, 0, true},
		CrowdTelemetryTaskID: {taskengine.KindPeriodic, taskengine.RoleMasterOnly, crowdTelemetryInterval, true},
		ReleaseCheckTaskID:   {taskengine.KindPeriodic, taskengine.RoleAny, lazySoftContentInterval, true},
	}
	for id, expect := range want {
		meta, ok := te.Lookup(id)
		if !ok {
			t.Fatalf("任务 %s 未注册", id)
		}
		if meta.Kind != expect.kind || meta.IntervalSec != int(expect.interval.Seconds()) || meta.CanTrigger != expect.triggerable {
			t.Errorf("%s: kind=%v interval=%ds triggerable=%v，与任务契约不符", id, meta.Kind, meta.IntervalSec, meta.CanTrigger)
		}
		if meta.LoopOn {
			t.Errorf("%s loop_on=true，want false（社区版 Pro 周期任务与无资格 cloud-agent 都必须真实停调）", id)
		}
	}
	if !IsBusinessDrivenTask(CrowdTelemetryTaskID) {
		t.Error("众包上报应是业务驱动任务（任务页开关只读）")
	}
	if _, ok := te.Lookup("commercial-ip-feed"); ok {
		t.Fatal("商业情报不得再有独立的引擎任务；它与规则包共用托管防护更新任务")
	}
	if meta, _ := te.Lookup(RulePackUpdateTaskID); meta.LoopOn {
		t.Fatal("仅安装专业版内容不得自动开启托管防护更新调度")
	}
}
