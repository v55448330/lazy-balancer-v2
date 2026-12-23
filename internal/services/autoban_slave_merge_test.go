package services

// 主节点合并从节点自动封禁证据钉测（2026-12-20 用户裁定）。从节点上报的
// autoban_evidence 在主节点按「纯加法」并入对应身份的计数桶：
//   - 同一身份的 Confirmed/Suspicion 直接相加；Count 跟随；
//   - 证据的 earliest 早于主节点当前窗口 ⇒ 整批丢弃（与主节点对积压回放同口径）；
//   - 入桶后按主节点当前配置重算 Reached，封禁决策仍由既有 Run 周期完成
//     （合并函数不落笔、不写名单——判定逻辑零改动）；
//   - 畸形条目（负数计数 / 空身份 / 非法时间）逐条丢弃，不影响同批其余条目；
//   - 身份按 autobanNormalizeIP 归一后入桶（从节点上送未归一的 IPv6 也按 /64 合并）。
//
// 合并是节点状态上报的附带动作：任何条目级问题都不得让上报本身失败。

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// slaveEvidence 构造一条从节点证据。
func slaveEvidence(identity string, confirmed, suspicion int, earliest time.Time) models.ClusterAutobanEvidence {
	return models.ClusterAutobanEvidence{Identity: identity, Confirmed: confirmed, Suspicion: suspicion, Earliest: earliest.UTC().Format(time.RFC3339Nano)}
}

// masterBucket 读主节点某身份的计数桶（不存在返回 nil）。
func masterBucket(identity string) *autobanCounter {
	autobanMu.Lock()
	defer autobanMu.Unlock()
	return autobanWindows[identity]
}

// Given 主节点阈值 3、classic 计数，从节点一次上报 3 条确证。
// When 合并。
// Then 该身份的桶 Count=3 且 Reached=true（主从证据让阈值在主节点达成）。
func TestAutobanMergeSlaveEvidence_reachesThreshold(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.30", 3, 0, clock.Now())})

	w := masterBucket("45.33.32.30")
	if w == nil || w.Count != 3 || !w.Reached {
		t.Fatalf("合并后桶应 Count=3 Reached=true, got %+v", w)
	}
}

// Given 主节点本地已有 1 条确证，从节点上报同一身份 2 条确证（阈值 3）。
// When 合并。
// Then 主从证据相加 Count=3、Reached=true——只打从节点的攻击也能在主节点达成封禁。
func TestAutobanMergeSlaveEvidence_addsToMasterLocalEvidence(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	autobanObserveEventScopedAt(mustAutobanConfig(t), AutobanScopeSet("blocked,logged"), "45.33.32.31", "blocked", "900100", clock.Now())
	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.31", 2, 0, clock.Now())})

	w := masterBucket("45.33.32.31")
	if w == nil || w.Count != 3 || !w.Reached {
		t.Fatalf("主 1 + 从 2 应 Count=3 Reached=true, got %+v", w)
	}
}

// Given 从节点证据的最早时间早于主节点当前窗口（窗口 10 分钟，证据是 11 分钟前的）。
// When 合并。
// Then 整批丢弃，不建桶（与主节点对积压回放的口径一致：早于窗口的事件不计数）。
func TestAutobanMergeSlaveEvidence_dropsEvidenceOlderThanWindow(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.32", 5, 0, clock.Now().Add(-11*time.Minute))})

	if w := masterBucket("45.33.32.32"); w != nil {
		t.Fatalf("早于窗口的证据必须整批丢弃, got %+v", w)
	}
}

// Given 一批证据里混有畸形条目（负数、空身份、非法时间、全零计数）与一条好条目。
// When 合并。
// Then 畸形逐条丢弃、好条目照常入桶、合并不 panic 不返回错误。
func TestAutobanMergeSlaveEvidence_skipsMalformedEntries(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{
		slaveEvidence("45.33.32.33", -1, 0, clock.Now()),                // negative confirmed
		slaveEvidence("", 2, 0, clock.Now()),                            // empty identity
		slaveEvidence("45.33.32.34", 2, 0, clock.Now()),                 // valid
		{Identity: "45.33.32.35", Confirmed: 2, Earliest: "not-a-time"}, // unparsable time
		slaveEvidence("45.33.32.36", 0, 0, clock.Now()),                 // zero counts
	})

	if w := masterBucket("45.33.32.33"); w != nil {
		t.Fatalf("负数计数必须丢弃, got %+v", w)
	}
	if w := masterBucket(""); w != nil {
		t.Fatal("空身份必须丢弃")
	}
	if w := masterBucket("45.33.32.34"); w == nil || w.Count != 2 {
		t.Fatalf("同批的好条目必须照常入桶 Count=2, got %+v", w)
	}
	if w := masterBucket("45.33.32.35"); w != nil {
		t.Fatalf("非法时间必须丢弃, got %+v", w)
	}
	if w := masterBucket("45.33.32.36"); w != nil {
		t.Fatalf("全零计数必须丢弃（不建空桶）, got %+v", w)
	}
}

// Given 从节点上送一个未归一的 IPv6 地址。
// When 合并。
// Then 按 /64 归一后入桶（与主节点自己的计数粒度一致）。
func TestAutobanMergeSlaveEvidence_normalisesIPv6(t *testing.T) {
	clock := installAutobanFixture(t, "2026-12-20 12:00:00")
	setAutobanConfigRaw(t, true, 3, 10, "1h", "blocked,logged", false)

	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{
		slaveEvidence("2606:4700:abcd:1234::1", 1, 0, clock.Now()),
		slaveEvidence("2606:4700:abcd:1234::ffff", 2, 0, clock.Now()),
	})

	if w := masterBucket("2606:4700:abcd:1234::"); w == nil || w.Count != 3 {
		t.Fatalf("未归一的 IPv6 必须按 /64 归一后合并 Count=3, got %+v", w)
	}
}

// Given evidence 模式（确证/嫌疑双累加器），阈值 3、倍率 4、打底 40%
// （打底 = ceil(3×40%) = 2，慢通道门槛 = 3×4 = 12）。
// When 从节点上报 2 确证 + 10 嫌疑。
// Then 桶的 Confirmed/Suspicion 分别相加，且按主节点证据规则达标
// （2 ≥ 打底 2 且 2+10 = 12 ≥ 慢通道门槛 12）。
func TestAutobanMergeSlaveEvidence_evidenceModeSplits(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_enabled=1, autoban_threshold=3, autoban_window_minutes=10, autoban_duration='1h', autoban_scope='blocked,logged,challenge_issued,challenge_failed', autoban_dry_run=0, autoban_counting_mode='evidence'`); err != nil {
		t.Fatal(err)
	}
	now := autobanNow()

	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.37", 2, 10, now)})

	w := masterBucket("45.33.32.37")
	if w == nil || w.Confirmed != 2 || w.Suspicion != 10 {
		t.Fatalf("evidence 模式应分别相加 Confirmed=2 Suspicion=10, got %+v", w)
	}
	if !w.Reached {
		t.Fatalf("2 确证 + 10 嫌疑（打底 2，慢通道门槛 12）应达阈值, got %+v", w)
	}
}

// Given 同上配置。
// When 从节点上报 1 确证 + 4 嫌疑。
// Then 不达标：确证 1 低于打底 2（纯嫌疑永不限达，单条确证垫底不够）——
// 合并必须原样沿用主节点的证据分层规则，不得因「来自从节点」而放松。
func TestAutobanMergeSlaveEvidence_evidenceModeKeepsFloor(t *testing.T) {
	installAutobanFixture(t, "2026-12-20 12:00:00")
	if _, err := db.DB.Exec(`UPDATE global_config SET autoban_enabled=1, autoban_threshold=3, autoban_window_minutes=10, autoban_duration='1h', autoban_scope='blocked,logged,challenge_issued,challenge_failed', autoban_dry_run=0, autoban_counting_mode='evidence'`); err != nil {
		t.Fatal(err)
	}
	now := autobanNow()

	autobanMergeSlaveEvidence(0, 0, []models.ClusterAutobanEvidence{slaveEvidence("45.33.32.38", 1, 4, now)})

	w := masterBucket("45.33.32.38")
	if w == nil || w.Confirmed != 1 || w.Suspicion != 4 {
		t.Fatalf("应分别相加 Confirmed=1 Suspicion=4, got %+v", w)
	}
	if w.Reached {
		t.Fatalf("1 确证低于打底 2，不得达标, got %+v", w)
	}
}

// mustAutobanConfig 读取当前配置（测试辅助）。
func mustAutobanConfig(t *testing.T) AutobanConfig {
	t.Helper()
	cfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read autoban config: %v", err)
	}
	return cfg
}
