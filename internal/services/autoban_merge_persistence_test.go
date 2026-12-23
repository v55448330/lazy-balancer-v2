package services

// 主端合并簿记持久化钉测：批次幂等登记与合并代际地板落库（节点本地表
// autoban_merged_batches + global_config.autoban_merge_floor_version）。
//
// 进程重启后两类簿记不得清零：
//  1. 批次幂等——「已合并但应答丢失」后主节点重启，从节点重发同批仍只并一次
//     （否则把未达阈值的真实事件放大成封禁）；
//  2. 代际地板——计数代际重置推进的地板重启后仍生效（否则重置前已发出的
//     旧口径证据在重启后并入新口径桶）。
//
// 持久化是尽力而为的簿记：落库失败只降级回进程内语义（合并永不因簿记失败而
// 拒绝）；剪枝按 merged_at 定序保留每节点最近 1024 行（与进程内 FIFO 同帽）。

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// wipeAutobanMergeBookkeepingForTest 模拟主节点重启：只清进程内合并簿记
// （批次登记与代际地板），保留库中持久化行——重启后应从库回灌。
func wipeAutobanMergeBookkeepingForTest() {
	autobanMu.Lock()
	defer autobanMu.Unlock()
	autobanMergedEvidenceBatches = make(map[int]*autobanEvidenceBatchSeenSet)
	autobanMergeFloorVersion = 0
	autobanMergeFloorLoaded = false
	autobanMergeFloorDirty = false
}

func autobanMergedBatchRowCount(t *testing.T, nodeID int) int {
	t.Helper()
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM autoban_merged_batches WHERE node_id=?`, nodeID).Scan(&count); err != nil {
		t.Fatalf("read autoban_merged_batches rows: %v", err)
	}
	return count
}

func autobanPersistedMergeFloor(t *testing.T) int {
	t.Helper()
	var floor int
	if err := db.DB.QueryRow(`SELECT autoban_merge_floor_version FROM global_config WHERE id=1`).Scan(&floor); err != nil {
		t.Fatalf("read autoban_merge_floor_version: %v", err)
	}
	return floor
}

func evidenceWithBatch(identity string, confirmed, suspicion int, earliest time.Time, batchID string) models.ClusterAutobanEvidence {
	item := slaveEvidence(identity, confirmed, suspicion, earliest)
	item.BatchID = batchID
	return item
}

// Given 主节点已合并从节点批次 b1（2 条确证），应答丢失后主节点重启。
// When 从节点重发同批 b1。
// Then 不得二次并入（桶 Count 保持 2，不放大成 4）；库中该批登记恰 1 行。
func TestAutobanMergeSlaveEvidence_resentBatchIgnoredAfterInMemoryReset(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	batch := []models.ClusterAutobanEvidence{
		evidenceWithBatch("45.33.32.90", 2, 0, clock.Now(), "b1aaaaaaaaaaaaaaaaaaaa"),
	}
	mergeSlaveEvidenceForTest(7, 0, batch)
	if w := masterBucket("45.33.32.90"); w == nil || w.Count != 2 {
		t.Fatalf("首次并入 Count=2, got %+v", w)
	}
	if got := autobanMergedBatchRowCount(t, 7); got != 1 {
		t.Fatalf("合并后批次登记行数=%d, want 1", got)
	}

	wipeAutobanMergeBookkeepingForTest() // 主节点重启：进程内簿记清零，库保留

	mergeSlaveEvidenceForTest(7, 0, batch)
	if w := masterBucket("45.33.32.90"); w == nil || w.Count != 2 {
		t.Fatalf("重启后重发同批不得二次并入（Count 恒 2）, got %+v", w)
	}
	if got := autobanMergedBatchRowCount(t, 7); got != 1 {
		t.Fatalf("重发后批次登记行数=%d, want 1（主键幂等）", got)
	}
}

// Given 主节点在 cluster_version=7 发生计数代际重置，地板随后持久化。
// When 主节点重启（进程内地板清零）后从节点上送证据。
// Then 代际门仍生效：applied_version=6 跳过、=7 并入；库值经合并落库为 7。
func TestAutobanMergeFloorVersion_persistedAndAppliedAfterInMemoryReset(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)
	if _, err := db.DB.Exec(`UPDATE global_config SET cluster_version=7 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	ResetAutobanCounters()

	mergeSlaveEvidenceForTest(1, 6, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.60", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.60"); w != nil {
		t.Fatalf("低于地板的证据必须跳过, got %+v", w)
	}
	if got := autobanPersistedMergeFloor(t); got != 7 {
		t.Fatalf("合并面落库地板=%d, want 7（重置推进必须可恢复）", got)
	}

	wipeAutobanMergeBookkeepingForTest()

	mergeSlaveEvidenceForTest(1, 6, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.61", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.61"); w != nil {
		t.Fatalf("重启后地板必须从库回灌并继续拦截旧代证据, got %+v", w)
	}
	mergeSlaveEvidenceForTest(1, 7, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.62", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.62"); w == nil || w.Count != 3 {
		t.Fatalf("追平当前代际的证据照常并入, got %+v", w)
	}
}

// Given 库中地板为越界值 99（带外直写/旧库残留），当前集群代 7。
// When 重启后首个合并回灌地板。
// Then 地板钳到当前代 7：applied_version=50 照常并入（不越界误堵）、=6 跳过。
func TestAutobanMergeFloorVersion_clampedToCurrentClusterVersionOnLoad(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)
	if _, err := db.DB.Exec(`UPDATE global_config SET cluster_version=7, autoban_merge_floor_version=99 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	wipeAutobanMergeBookkeepingForTest()

	mergeSlaveEvidenceForTest(1, 50, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.50", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.50"); w == nil || w.Count != 3 {
		t.Fatalf("越界地板必须钳到当前代，applied_version=50 不得被误堵, got %+v", w)
	}
	mergeSlaveEvidenceForTest(1, 6, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.51", 3, 0, clock.Now())})
	if w := masterBucket("45.33.32.51"); w != nil {
		t.Fatalf("钳制后的地板（7）仍拦旧代证据, got %+v", w)
	}
}

// Given 单节点登记超过 1024 行帽。
// When 继续登记新批次。
// Then 库内该节点恒保留最近 1024 行（最旧批次被挤出、不再拦截重发；最新批次
// 仍生效），与进程内 FIFO 同帽同语义。
func TestAutobanMergedBatches_pruneKeepsNewestPerNode(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	for i := range autobanMergedBatchKeysPerNode + 6 {
		autobanMu.Lock()
		autobanMarkEvidenceBatchSeen(3, fmt.Sprintf("b%04d", i))
		autobanMu.Unlock()
	}
	if got := autobanMergedBatchRowCount(t, 3); got != autobanMergedBatchKeysPerNode {
		t.Fatalf("剪枝后行数=%d, want %d", got, autobanMergedBatchKeysPerNode)
	}
	autobanMu.Lock()
	oldest := autobanEvidenceBatchSeen(3, "b0000") // 最旧：已被挤出
	newest := autobanEvidenceBatchSeen(3, "b1029") // 最新：仍生效
	autobanMu.Unlock()
	if oldest {
		t.Fatal("被剪枝挤出的最旧批次不得仍判已登记（重发必须重新可并入）")
	}
	if !newest {
		t.Fatal("保留窗口内的最新批次必须仍判已登记")
	}
}

// Given 库内存在 merged_at 完全相同的登记行（时钟停摆/同刻批量登记）。
// When 剪枝触发。
// Then 保留集必须确定（batch_id 降序取前 1024），行数恰 1024——平局不得让
// 剪枝结果随扫描顺序漂移。
func TestAutobanMergedBatches_pruneTieBreakDeterministic(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	stamp := "2026-12-20T12:00:00.000000000Z"
	for i := range autobanMergedBatchKeysPerNode + 6 {
		if _, err := db.DB.Exec(`INSERT OR IGNORE INTO autoban_merged_batches (node_id, batch_id, merged_at) VALUES (3, ?, ?)`, fmt.Sprintf("b%04d", i), stamp); err != nil {
			t.Fatalf("seed row: %v", err)
		}
	}
	autobanMu.Lock()
	autobanMarkEvidenceBatchSeen(3, "b-new")
	autobanMu.Unlock()

	if got := autobanMergedBatchRowCount(t, 3); got != autobanMergedBatchKeysPerNode {
		t.Fatalf("平局剪枝后行数=%d, want %d", got, autobanMergedBatchKeysPerNode)
	}
	// 1030 粒种子 + b-new = 1031 行，保留 1024 = b-new（merged_at 最新）+
	// 平局种子按 batch_id 降序的前 1023 行（b0007..b1029）；b0000..b0006 挤出。
	for _, evicted := range []string{"b0000", "b0005", "b0006"} {
		var count int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM autoban_merged_batches WHERE node_id=3 AND batch_id=?`, evicted).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("平局判据下 %s 必须被挤出（batch_id 降序）", evicted)
		}
	}
	var kept int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM autoban_merged_batches WHERE node_id=3 AND batch_id IN ('b0007','b1029','b-new')`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 3 {
		t.Fatalf("平局判据下保留集缺行（b0007/b1029/b-new=%d）", kept)
	}
}

// Given 批次登记落库失败（库句柄不可写）。
// When 合并继续进行。
// Then 合并不报错、证据照常入桶，进程内幂等照常生效（重发同批仍只并一次）
// ——簿记持久化是尽力而为，绝不因库抖动拒绝合并。
func TestAutobanMergeSlaveEvidence_persistFailureKeepsMergingIntact(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	broken, err := sql.Open("sqlite", "file:autoban-persist-failure?mode=memory")
	if err != nil {
		t.Fatal(err)
	}
	broken.Close() // 关闭句柄：任何 Exec/Query 立即失败
	oldStore := autobanMergeStoreDB
	autobanMergeStoreDB = func() *sql.DB { return broken }
	t.Cleanup(func() { autobanMergeStoreDB = oldStore })

	batch := []models.ClusterAutobanEvidence{
		evidenceWithBatch("45.33.32.70", 2, 0, clock.Now(), "b1bbbbbbbbbbbbbbbbbbbb"),
	}
	if err := MergeSlaveAutobanEvidence(9, 0, batch); err != nil {
		t.Fatalf("落库失败不得拒绝合并: %v", err)
	}
	if w := masterBucket("45.33.32.70"); w == nil || w.Count != 2 {
		t.Fatalf("落库失败时证据必须照常入桶, got %+v", w)
	}
	mergeSlaveEvidenceForTest(9, 0, batch)
	if w := masterBucket("45.33.32.70"); w == nil || w.Count != 2 {
		t.Fatalf("落库失败时进程内幂等必须照常生效（重发只并一次）, got %+v", w)
	}
}
