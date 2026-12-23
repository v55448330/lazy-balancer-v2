package services

// 在途批与批次幂等的单元级契约（行为级端到端见 autoban_slave_evidence_batch_test.go）：
//   - take=出队：被选身份移出活动缓冲成为不可变在途批；ack 只删指定批次；
//     失败重发沿用原批次号，期间新事件进新批（新批次号）；
//   - 主端 (节点, 批次号) 幂等：同批重发只并入一次、按节点隔离；无批次号的
//     旧版本载荷保持既有纯加法语义；
//   - 合并错误契约：配置读失败=可重试错误（不 ACK），用户停用=按处置 ACK；
//   - 在途批总量闸：未确认在途批达到预算后不再取新批（内存上界）。

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func bufferSlaveEvidenceDirect(t *testing.T, ip string, times int) {
	t.Helper()
	cfg := mustAutobanConfig(t)
	scopeSet := AutobanScopeSet(cfg.Scope)
	for range times {
		autobanBufferSlaveEvidence(cfg, scopeSet, ip, "blocked", "900100", autobanNow())
	}
}

// Given 活动缓冲有 1 个身份 2 条确证。
// When take → 同身份再发生 1 条 → ack。
// Then take 后活动缓冲为空（出队不是拷贝）；新事件形成新活动项且不污染在途批；
// ack 后活动项保留；重发路径再次 take 时携带**同一**批次号。
func TestAutobanSlaveEvidence_takeMovesToInflightAndAckDropsOnlyBatch(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	bufferSlaveEvidenceDirect(t, "45.33.40.1", 2)

	evidence, batchIDs, truncated := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	if len(evidence) != 1 || evidence[0].Confirmed != 2 || len(batchIDs) != 1 || truncated {
		t.Fatalf("应取出 1 身份 2 条、1 个批次号、未截断, got evidence=%+v ids=%v truncated=%v", evidence, batchIDs, truncated)
	}
	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) != 0 {
		t.Fatalf("取数必须把选中身份移出活动缓冲, got %+v", got)
	}

	// 在途期间同身份新事件：新活动项，且不污染已冻结的在途批。
	bufferSlaveEvidenceDirect(t, "45.33.40.1", 1)
	if evidence[0].Confirmed != 2 {
		t.Fatalf("在途批必须不可变, got %+v", evidence[0])
	}
	snap := autobanSlaveEvidenceSnapshotForTest()
	if snap["45.33.40.1"] == nil || snap["45.33.40.1"].Confirmed != 1 {
		t.Fatalf("在途期间的新事件必须落进新的活动项, got %+v", snap["45.33.40.1"])
	}

	// 确认只丢在途批：活动项保留。
	autobanAckSlaveEvidenceBatches(batchIDs)
	if snap = autobanSlaveEvidenceSnapshotForTest(); snap["45.33.40.1"] == nil || snap["45.33.40.1"].Confirmed != 1 {
		t.Fatalf("确认在途批不得清掉活动缓冲的新事件, got %+v", snap["45.33.40.1"])
	}

	// 未确认的批原号重发：手工制造一个未确认批（重新入队同批）验证重发形态。
	retryEvidence, retryIDs, _ := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	if len(retryEvidence) != 1 || retryEvidence[0].Confirmed != 1 {
		t.Fatalf("下一批只携带新事件, got %+v", retryEvidence)
	}
	if len(retryIDs) != 1 || retryIDs[0] == batchIDs[0] {
		t.Fatalf("新事件必须是新批次号, got %v (旧批 %v)", retryIDs, batchIDs)
	}
}

// Given 从节点取出证据批后未获确认（响应丢失形态）。
// When 再次 take（无新事件）。
// Then 返回**同一批次号**与同一内容——重发同批同号，主端据此幂等去重。
func TestAutobanSlaveEvidence_retryKeepsSameBatchId(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	bufferSlaveEvidenceDirect(t, "45.33.40.2", 3)
	first, firstIDs, _ := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	second, secondIDs, _ := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	if len(firstIDs) != 1 || len(secondIDs) != 1 || firstIDs[0] == "" || firstIDs[0] != secondIDs[0] {
		t.Fatalf("未确认在途批必须原批原号重发, first=%v second=%v", firstIDs, secondIDs)
	}
	raw1, _ := json.Marshal(first)
	raw2, _ := json.Marshal(second)
	if string(raw1) != string(raw2) {
		t.Fatalf("重发载荷内容必须一致, first=%s second=%s", raw1, raw2)
	}
}

// Given 同一 (节点, 批次号) 的证据重复到达。
// When 同节点重发两次、另一节点携带同号一次、旧版本载荷（无批次号）重复两次。
// Then 同节点同号只并入一次；跨节点独立并入；无批次号保持既有纯加法。
func TestAutobanMergeSlaveEvidence_duplicateBatchIgnoredOncePerNode(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	batch := slaveEvidence("45.33.40.3", 2, 0, clock.Now())
	batch.BatchID = "dup-unit-1"
	if err := MergeSlaveAutobanEvidence(11, 0, []models.ClusterAutobanEvidence{batch}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if err := MergeSlaveAutobanEvidence(11, 0, []models.ClusterAutobanEvidence{batch}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if w := masterBucket("45.33.40.3"); w == nil || w.Count != 2 {
		t.Fatalf("同节点同批次号只并入一次, got %+v", w)
	}
	if err := MergeSlaveAutobanEvidence(12, 0, []models.ClusterAutobanEvidence{batch}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if w := masterBucket("45.33.40.3"); w == nil || w.Count != 4 {
		t.Fatalf("批次幂等按节点隔离（另一节点同号照常并入）, got %+v", w)
	}
	next := slaveEvidence("45.33.40.3", 1, 0, clock.Now())
	next.BatchID = "dup-unit-2"
	if err := MergeSlaveAutobanEvidence(11, 0, []models.ClusterAutobanEvidence{next}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if w := masterBucket("45.33.40.3"); w == nil || w.Count != 5 {
		t.Fatalf("同节点新批次号照常并入, got %+v", w)
	}

	legacy := slaveEvidence("45.33.40.4", 2, 0, clock.Now())
	if err := MergeSlaveAutobanEvidence(13, 0, []models.ClusterAutobanEvidence{legacy}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if err := MergeSlaveAutobanEvidence(13, 0, []models.ClusterAutobanEvidence{legacy}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if w := masterBucket("45.33.40.4"); w == nil || w.Count != 4 {
		t.Fatalf("旧版本载荷（无批次号）保持纯加法语义, got %+v", w)
	}
}

// Given 证据行的原因分布（合法键 / 未知键 / 超额计数）。
// When 并入桶。
// Then 合法键按计数并入；未知键忽略（有限键域）；各键计数钳在
// Confirmed+Suspicion 之内；无分布（旧版本）不动桶 Reasons。
func TestAutobanMergeSlaveEvidence_reasonCountsClampedToEvidenceBudget(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	item := slaveEvidence("45.33.40.5", 2, 1, clock.Now())
	item.Reasons = map[string]int{"CRS拦截": 2, "未知伪造": 99, "自定义规则拦截": 50}
	if err := MergeSlaveAutobanEvidence(21, 0, []models.ClusterAutobanEvidence{item}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	w := masterBucket("45.33.40.5")
	if w == nil || w.Reasons == nil {
		t.Fatalf("原因分布必须并入桶, got %+v", w)
	}
	if w.Reasons["CRS拦截"] != 2 {
		t.Fatalf("CRS拦截应按证据计数并入 2, got %d", w.Reasons["CRS拦截"])
	}
	if w.Reasons["自定义规则拦截"] != 1 {
		t.Fatalf("超额计数必须钳在 Confirmed+Suspicion=3 之内（自定义规则拦截应取剩余额度 1）, got %d", w.Reasons["自定义规则拦截"])
	}
	if _, exists := w.Reasons["未知伪造"]; exists {
		t.Fatalf("未知键不得入桶（备注值域=有限词表）, got %+v", w.Reasons)
	}

	// 旧版本从节点：无分布 ⇒ 桶 Reasons 不被碰（备注回落既有占位符）。
	legacy := slaveEvidence("45.33.40.6", 2, 0, clock.Now())
	if err := MergeSlaveAutobanEvidence(21, 0, []models.ClusterAutobanEvidence{legacy}); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if w := masterBucket("45.33.40.6"); w == nil || w.Reasons != nil {
		t.Fatalf("无原因分布时桶 Reasons 保持空, got %+v", w)
	}
}

// Given 自动封禁配置读取失败（库句柄未装配）。
// When 合并证据。
// Then 返回可重试错误（调用方不得 ACK），且不产生批次去重登记（恢复后重发
// 不会被误判为重复）；用户停用则返回 nil（可确认清空）。
func TestAutobanMergeSlaveEvidence_configReadFailureReturnsErrorAndDisabledAcks(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	item := slaveEvidence("45.33.40.7", 2, 0, clock.Now())
	item.BatchID = "cfg-fail-unit"

	oldHandle := db.GetDB()
	db.SetDB(nil)
	err := MergeSlaveAutobanEvidence(31, 0, []models.ClusterAutobanEvidence{item})
	db.SetDB(oldHandle)
	if err == nil {
		t.Fatal("配置读失败必须返回错误（调用方据此拒绝 ACK，从端保留重发）")
	}
	if w := masterBucket("45.33.40.7"); w != nil {
		t.Fatalf("配置读失败时证据不得入桶, got %+v", w)
	}
	// 恢复后重发同一批：去重登记未产生，恰好计一次。
	if err := MergeSlaveAutobanEvidence(31, 0, []models.ClusterAutobanEvidence{item}); err != nil {
		t.Fatalf("恢复后合并: %v", err)
	}
	if w := masterBucket("45.33.40.7"); w == nil || w.Count != 2 {
		t.Fatalf("恢复后重发必须恰好计一次, got %+v", w)
	}

	// 用户停用：合并按处置 ACK（nil），不入桶。
	setAutobanConfigRaw(t, false, 100000, 10, "1h", "blocked,logged", false)
	disabled := slaveEvidence("45.33.40.8", 2, 0, clock.Now())
	disabled.BatchID = "disabled-unit"
	if err := MergeSlaveAutobanEvidence(31, 0, []models.ClusterAutobanEvidence{disabled}); err != nil {
		t.Fatalf("用户停用必须按处置 ACK（nil）, got %v", err)
	}
	if w := masterBucket("45.33.40.8"); w != nil {
		t.Fatalf("停用期间证据不得入桶, got %+v", w)
	}
}

// Given 缓冲 2 个身份（现网常态：一次取数生成一个批次号、整批共用）。
// When 主端合并该批 → 同载荷整批重发。
// Then 两个身份的桶均并入（批内条目不互斥——同批条目不得互相判为重复）；
// 整批重发不重复计数。
func TestAutobanMergeSlaveEvidence_multiIdentityBatchMergesAllAndResendIdempotent(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	bufferSlaveEvidenceDirect(t, "45.33.43.1", 2)
	bufferSlaveEvidenceDirect(t, "45.33.43.2", 3)
	evidence, batchIDs, _ := autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
	if len(evidence) != 2 || len(batchIDs) != 1 {
		t.Fatalf("应取出 2 个身份、1 个批次号, got evidence=%+v ids=%v", evidence, batchIDs)
	}
	if evidence[0].BatchID == "" || evidence[0].BatchID != evidence[1].BatchID {
		t.Fatalf("同批条目必须共用同一批次号, got %q / %q", evidence[0].BatchID, evidence[1].BatchID)
	}

	// 主端合并（handler 调用的同一入口）。
	autobanIsMaster = oldMaster
	if err := MergeSlaveAutobanEvidence(41, 0, evidence); err != nil {
		t.Fatalf("merge: %v", err)
	}
	if w := masterBucket("45.33.43.1"); w == nil || w.Count != 2 {
		t.Fatalf("批内第 1 个身份应并入 Count=2, got %+v", w)
	}
	if w := masterBucket("45.33.43.2"); w == nil || w.Count != 3 {
		t.Fatalf("批内其余身份不得被同批条目判为重复（丢失=200 确认后永久丢证据）, got %+v", w)
	}

	// 同载荷整批重发：恰好各计一次。
	if err := MergeSlaveAutobanEvidence(41, 0, evidence); err != nil {
		t.Fatalf("merge resend: %v", err)
	}
	if w := masterBucket("45.33.43.1"); w == nil || w.Count != 2 {
		t.Fatalf("整批重发不得重复计数（身份 1 应 Count=2）, got %+v", w)
	}
	if w := masterBucket("45.33.43.2"); w == nil || w.Count != 3 {
		t.Fatalf("整批重发不得重复计数（身份 2 应 Count=3）, got %+v", w)
	}
	_ = clock
}

// Given 从节点缓冲了证据，本地自动封禁配置为 X。
// When 主端快照 users 节重放（快照恒携带自动封禁全组，但值与本地 X 相同）。
// Then 与自动封禁无关的重放不得清从节点证据缓冲（否则每次无关变更丢
// ≤1 个同步周期的证据）；自动封禁列值真正变化时仍必须清（对照组）。
func TestApplySnapshot_usersReplayKeepsSlaveEvidenceWhenAutobanUnchanged(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	bufferSlaveEvidenceDirect(t, "45.33.43.3", 2)
	if len(autobanSlaveEvidenceSnapshotForTest()) != 1 {
		t.Fatal("前置失败：证据未缓冲")
	}

	// 快照携带自动封禁全组、值与本地逐项相同（主端快照恒携带全组的现网形态）。
	local := mustAutobanConfig(t)
	enabled := local.Enabled
	threshold := local.Threshold
	window := local.WindowMinutes
	duration := local.Duration
	scope := local.Scope
	dryRun := local.DryRun
	escalation := local.Escalation
	countingMode := local.CountingMode
	multiplier := local.SuspicionMultiplier
	floorRatio := local.ConfirmFloorRatio
	snapshot := models.ClusterSnapshot{Version: 3}
	snapshot.BasicSettings.AutobanEnabled = &enabled
	snapshot.BasicSettings.AutobanThreshold = &threshold
	snapshot.BasicSettings.AutobanWindowMinutes = &window
	snapshot.BasicSettings.AutobanDuration = &duration
	snapshot.BasicSettings.AutobanScope = &scope
	snapshot.BasicSettings.AutobanDryRun = &dryRun
	snapshot.BasicSettings.AutobanEscalation = &escalation
	snapshot.BasicSettings.AutobanCountingMode = &countingMode
	snapshot.BasicSettings.AutobanSuspicionMultiplier = &multiplier
	snapshot.BasicSettings.AutobanConfirmFloorRatio = &floorRatio
	service := NewSyncService(db.GetDB(), &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	if err := service.applySnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("applySnapshot: %v", err)
	}
	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) == 0 {
		t.Fatal("与自动封禁无关的 users 节重放不得清从节点证据缓冲（值未变化）")
	}

	// 对照组：scope 真变化 → 必须清。
	scope = local.Scope + ",challenge_failed"
	snapshot2 := models.ClusterSnapshot{Version: 4}
	snapshot2.BasicSettings.AutobanScope = &scope
	if err := service.applySnapshot(context.Background(), snapshot2); err != nil {
		t.Fatalf("applySnapshot(对照): %v", err)
	}
	if got := autobanSlaveEvidenceSnapshotForTest(); len(got) != 0 {
		t.Fatalf("口径真实变化仍必须清从节点证据缓冲, got %+v", got)
	}
	_ = clock
}

// Given 活动缓冲积累大量身份。
// When 以小预算反复取批且从不确认。
// Then 在途批总量到达预算闸后不再取新批：活动缓冲证据保留（不丢），在途批
// 原号重发（内存上界有界）。
func TestAutobanSlaveEvidence_outboxCapStopsNewBatchesWithoutLoss(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	oldMaster := autobanIsMaster
	autobanIsMaster = func() bool { return false }
	t.Cleanup(func() { autobanIsMaster = oldMaster })
	setAutobanConfigRaw(t, true, 100000, 10, "1h", "blocked,logged", false)

	// 真实预算下逐轮取批、从不 ack：未确认在途积压总量必须收敛到预算内
	//（积压+新批受单轮预算约束）；收敛后新证据留在活动缓冲（不丢、不重）。
	taken := 0
	prevBacklog := -1
	for taken < 600 {
		ip := fmt.Sprintf("45.33.41.%d", 10+taken%200)
		bufferSlaveEvidenceDirect(t, ip, 1)
		autobanTakeSlaveEvidence(autobanSlaveEvidenceBudget)
		taken++
		autobanMu.Lock()
		backlog := 0
		for _, batch := range autobanSlaveOutbox {
			backlog += batch.Bytes
		}
		autobanMu.Unlock()
		// 上界不变量：未确认在途积压总量不得超过单轮预算（越闸后新证据留在
		// 活动缓冲随确认窗口消化，而不是继续膨胀）。
		if backlog > autobanSlaveOutboxBudget {
			t.Fatalf("在途积压总量越过预算闸（内存无界增长风险）, backlog=%d budget=%d", backlog, autobanSlaveOutboxBudget)
		}
		// 收敛检测：积压不再增长 ⇒ 每轮新事件只能留在活动缓冲（不丢、不重）。
		if taken > 1 && backlog == prevBacklog {
			if got := autobanSlaveEvidenceSnapshotForTest(); got[ip] == nil {
				t.Fatalf("积压收敛后新事件必须留在活动缓冲（不得丢弃）, got %+v", got)
			}
			return
		}
		prevBacklog = backlog
	}
	t.Fatal("在途积压未在预算内收敛（既不增长也不越闸）")
}
