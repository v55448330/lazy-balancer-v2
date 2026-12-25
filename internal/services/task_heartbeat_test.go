package services

// 常驻任务的业务日志口径：并入过子步骤的常驻任务，无事件时每小时一条心跳行，
// 覆盖那些「只在状态变化时留痕」的子步骤；事件行照旧立即写。在此之前这些任务
// 在健康节点上只有 [start]/[done] 启停行（用户反馈：运行态巡检只有启停、没有
// 业务日志）。心跳口径沿用既有裁定：一致轮不逐轮记录，收敛为小时级心跳。

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// ---- 运行态巡检 ----

// Given 巡检常驻且各子步骤健康（参数刷新无变化、清扫无脏数据、无 Caddy 重启）
// ——这些子步骤只在状态变化时留痕。
// When 启动后墙钟推进满一小时，再推进一小时。
// Then 宿主日志每小时出现一条心跳行，给出静默子步骤的执行次数；未满一小时不写；
// 心跳后计数归零重新累计。
func TestRuntimePatrol_heartbeatCoversSilentSteps(t *testing.T) {
	newTaskLogDir(t)
	clock := freezeRuntimePatrolClock(t)
	stubRuntimePatrolSteps(t)
	ctx := context.Background()
	runtimePatrolRearm()
	tick := func(advance time.Duration) {
		clock.Advance(advance)
		_ = runtimePatrolTick(ctx)
	}

	tick(0)
	tick(59 * time.Minute)
	if text := readTaskLogIfExists(t, RuntimeConfigRefreshTaskID); strings.Contains(text, "巡检心跳") {
		t.Fatalf("未满一小时不得写心跳行: %q", text)
	}

	tick(time.Minute)
	text := readTaskLog(t, RuntimeConfigRefreshTaskID)
	want := "巡检心跳（近 1 小时）：参数刷新 3 次、请求面清扫 3 次（清理过期登录限流桶 0 个）"
	if !strings.Contains(text, want) {
		t.Fatalf("满一小时缺心跳行，want %q，log:\n%s", want, text)
	}

	tick(time.Hour)
	text = readTaskLog(t, RuntimeConfigRefreshTaskID)
	if got := strings.Count(text, "巡检心跳"); got != 2 {
		t.Fatalf("第二小时应有第二条心跳，got %d 条:\n%s", got, text)
	}
	want = "参数刷新 1 次、请求面清扫 1 次（清理过期登录限流桶 0 个）"
	if !strings.HasSuffix(strings.TrimSpace(text), want) {
		t.Fatalf("心跳后计数应归零重新累计，want 行尾 %q，log:\n%s", want, text)
	}
}

// Given 巡检 Run 启动时写一行节奏说明。When 窗口说明由 heartbeatWindowText 拼接。
// Then 文案读起来是「每 1 小时一条心跳」——格式串与窗口说明的衔接不得连写或双空格
// （实录：两次改格式串分别得到「每 1 小时 一条」与「每1 小时一条」）。
func TestRuntimePatrol_startedLineReadsNaturally(t *testing.T) {
	newTaskLogDir(t)
	logRuntimePatrolStarted()
	line := readTaskLog(t, RuntimeConfigRefreshTaskID)
	if want := "无事件时每 1 小时一条心跳"; !strings.Contains(line, want) {
		t.Fatalf("启动行文案 want 含 %q，got %q", want, strings.TrimSpace(line))
	}
}

// ---- 云端集中纳管 ----

// Given 社区版节点上调度被拉起（启动早于授权对账）。
// When 授权对账发现不满足连接条件而停止调度。
// Then 任务日志留下一行可读原因——不能只有一对 0ms 的启停行。
func TestSyncCloudAgentTaskDriver_stopWritesReasonToTaskLog(t *testing.T) {
	newTaskLogDir(t)
	te := newWireTestEngine(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })

	te.StartLoop(CloudAgentTaskID)
	SyncEntitlementTaskDrivers()

	if meta, _ := te.Lookup(CloudAgentTaskID); meta.LoopOn {
		t.Fatal("社区版节点的云端集中纳管应保持停止")
	}
	log := readTaskLog(t, CloudAgentTaskID)
	if want := "不满足连接条件，调度已停止：未获云端纳管授权"; !strings.Contains(log, want) {
		t.Fatalf("停止调度时缺原因行，want %q，log:\n%s", want, log)
	}
}

// Given 已授权并开启云服务的在线节点。When 授权对账。Then 调度保持运行，日志里
// 没有任何「调度已停止」行。
func TestSyncCloudAgentTaskDriver_eligibleNodeWritesNoStopReason(t *testing.T) {
	newTaskLogDir(t)
	te := newWireTestEngine(t)
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})

	SyncEntitlementTaskDrivers()

	if meta, _ := te.Lookup(CloudAgentTaskID); !meta.LoopOn {
		t.Fatal("前提：在线已授权节点应保持运行")
	}
	if log := readTaskLog(t, CloudAgentTaskID); strings.Contains(log, "调度已停止") {
		t.Fatalf("满足连接条件的节点不得写停止原因行:\n%s", log)
	}
}

// Given 社区版节点启动。When 默认启动清单执行。
// Then 云端集中纳管不启动（未授权即关闭），它的任务日志一个字都不写——没有启停
// 行对，也没有原因行。装配段不得往一个没在运行的任务日志里写业务行：用户看到
// 「调度开关关着的任务出现了新日志」会以为调度被绕过（2026-12-24 用户实录）。
func TestCloudAgent_communityBootLogsReasonWithoutStartStopPair(t *testing.T) {
	newTaskLogDir(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	te := newWireTestEngine(t)

	if meta, _ := te.Lookup(CloudAgentTaskID); meta.LoopOn {
		t.Fatal("社区版节点的云端集中纳管不应启动")
	}
	if data, err := os.ReadFile(taskengine.TaskLogPath(CloudAgentTaskID)); err == nil && len(data) > 0 {
		t.Fatalf("未授权节点的云端集中纳管日志不得有任何内容（任务从未启动），实际:\n%s", data)
	}
}

// Given 已授权并开启云服务的节点，代理回报在线。
// When 首拍对齐心跳到期、59 分钟、满一小时；随后连接断开再过一小时。
// Then 每小时一条心跳行：已连接时给出最近心跳时刻，未连接时如实写状态；未满一小时不写。
func TestCloudAgentHeartbeat_reportsConnectionState(t *testing.T) {
	newTaskLogDir(t)
	setupIsolatedDB(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	resetCloudAgentHeartbeatForTest()
	heartbeatAt := time.Date(2026, 12, 24, 4, 5, 6, 0, time.UTC)
	SetCloudAgentConnectionState("online", true, heartbeatAt, "")
	now := time.Date(2026, 12, 24, 4, 10, 0, 0, time.UTC)

	cloudAgentHeartbeat(now)
	cloudAgentHeartbeat(now.Add(59 * time.Minute))
	if text := readTaskLogIfExists(t, CloudAgentTaskID); strings.Contains(text, "云端心跳") {
		t.Fatalf("未满一小时不得写心跳行: %q", text)
	}

	cloudAgentHeartbeat(now.Add(time.Hour))
	want := "云端心跳：已连接（最近心跳 " + heartbeatAt.In(CurrentLocation()).Format("15:04:05") + "）"
	if text := readTaskLog(t, CloudAgentTaskID); !strings.Contains(text, want) {
		t.Fatalf("缺已连接心跳行，want %q，log:\n%s", want, text)
	}

	SetCloudAgentConnectionState("connecting", false, time.Time{}, "")
	cloudAgentHeartbeat(now.Add(2 * time.Hour))
	if text := readTaskLog(t, CloudAgentTaskID); !strings.HasSuffix(strings.TrimSpace(text), "云端心跳：未连接（连接中）") {
		t.Fatalf("连接断开后的心跳应如实写未连接，log:\n%s", text)
	}
}

// ---- 安全事件采集 ----

// Given 采集循环逐拍上报本摄入库条数。
// When 首拍对齐心跳到期，59 分钟，满一小时，再一小时。
// Then 满一小时写一条心跳行给出窗口内摄取总数与威胁大屏预热轮数；未满一小时不写；
// 写出后计数归零。
func TestIngestionHeartbeat_hourlyLineWithCounts(t *testing.T) {
	newTaskLogDir(t)
	resetIngestionHeartbeatForTest()
	now := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)

	ingestionHeartbeat(5, now)
	ingestionHeartbeat(3, now.Add(59*time.Minute))
	if text := readTaskLogIfExists(t, securityEventsIngestionTaskID); strings.Contains(text, "采集心跳") {
		t.Fatalf("未满一小时不得写心跳行: %q", text)
	}

	ingestionHeartbeat(2, now.Add(time.Hour))
	want := "采集心跳（近 1 小时）：摄取 10 条安全事件、威胁大屏预热 0 轮"
	if text := readTaskLog(t, securityEventsIngestionTaskID); !strings.Contains(text, want) {
		t.Fatalf("缺心跳行，want %q，log:\n%s", want, text)
	}

	ingestionHeartbeat(4, now.Add(2*time.Hour))
	if text := readTaskLog(t, securityEventsIngestionTaskID); !strings.HasSuffix(strings.TrimSpace(text), "摄取 4 条安全事件、威胁大屏预热 0 轮") {
		t.Fatalf("心跳后计数应归零重新累计，log:\n%s", text)
	}
}

// Given 已注入威胁大屏预热工作体。When 预热子步骤真实执行一轮后满一小时。
// Then 心跳行计入这一轮。
func TestThreatRollupWarmerStep_countsRoundsForHeartbeat(t *testing.T) {
	newTaskLogDir(t)
	resetIngestionHeartbeatForTest()
	SetThreatRollupWarmerRound(func() error { return nil })
	t.Cleanup(func() { SetThreatRollupWarmerRound(nil) })
	now := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)

	ingestionHeartbeat(0, now)
	threatRollupWarmerStep(context.Background())
	waitForCond(t, time.Second, func() bool { return !threatRollupWarmerRoundRunning.Load() })
	ingestionHeartbeat(0, now.Add(time.Hour))

	if text := readTaskLog(t, securityEventsIngestionTaskID); !strings.Contains(text, "威胁大屏预热 1 轮") {
		t.Fatalf("心跳行应计入已执行的预热轮，log:\n%s", text)
	}
}

// ---- 证书签发 ----

// Given 签发泵常驻，窗口内真实执行过一轮 CA 补扫；队列快照为待派发 2、执行中 1。
// When 首拍对齐心跳到期，59 分钟，满一小时，再一小时（队列为空）。
// Then 满一小时写一条心跳行给出补扫轮数与队列快照；未满一小时不写；写出后计数归零。
func TestCertIssuanceHeartbeat_hourlyLineWithQueueSnapshot(t *testing.T) {
	newTaskLogDir(t)
	resetCertIssuanceHeartbeatForTest()
	oldRescan := certIssuanceRescan
	certIssuanceRescan = func(context.Context) error { return nil }
	t.Cleanup(func() { certIssuanceRescan = oldRescan })
	runCertIssuanceRescanAsync(context.Background())
	waitForCond(t, time.Second, func() bool { return !certIssuanceRescanRunning.Load() })

	now := time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)
	busy := func() CAQueueStatusSnapshot { return CAQueueStatusSnapshot{Pending: 2, Running: 1} }
	certIssuanceHeartbeat(now, busy)
	certIssuanceHeartbeat(now.Add(59*time.Minute), busy)
	if text := readTaskLogIfExists(t, "cert-issuance"); strings.Contains(text, "签发心跳") {
		t.Fatalf("未满一小时不得写心跳行: %q", text)
	}

	certIssuanceHeartbeat(now.Add(time.Hour), busy)
	want := "签发心跳（近 1 小时）：CA 补扫 1 轮；当前待派发 2、执行中 1"
	if text := readTaskLog(t, "cert-issuance"); !strings.Contains(text, want) {
		t.Fatalf("缺心跳行，want %q，log:\n%s", want, text)
	}

	certIssuanceHeartbeat(now.Add(2*time.Hour), nil)
	if text := readTaskLog(t, "cert-issuance"); !strings.HasSuffix(strings.TrimSpace(text), "CA 补扫 0 轮；当前待派发 0、执行中 0") {
		t.Fatalf("心跳后计数应归零；无队列快照时按 0 计，log:\n%s", text)
	}
}

func resetIngestionHeartbeatForTest() {
	ingestionHeartbeatNextDue.Store(0)
	ingestionHeartbeatIngested.Store(0)
	ingestionHeartbeatRollupRounds.Store(0)
	threatRollupWarmerRoundLastTick.Store(0)
}

func resetCertIssuanceHeartbeatForTest() {
	certIssuanceHeartbeatNextDue.Store(0)
	certIssuanceRescanRounds.Store(0)
}

func resetCloudAgentHeartbeatForTest() {
	cloudAgentHeartbeatNextDue.Store(0)
}
