package services

// 主节点合并从节点自动封禁证据的分桶锚点契约：桶起点取主节点接收到达时间 now
// （与本地喂入一致），而非远端批次的 earliest。近窗口边缘证据不得只剩秒级寿命
// 被提前丢弃；远端时钟偏快也不得让桶起点/LastSeen 落在未来、跨本应滚动的窗口不清零。

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/models"
)

// Given 主端阈值 5、窗口 10m，从端上报 4 条确证（未达阈值），earliest=now-9m59s（距窗口下界仅 1 秒，通过准入）
// When 合并后推进主端时钟 2s 并执行窗口修剪评估
// Then 从端桶的 WindowStart 以主端到达时间 now 锚定，且 2s 后桶仍存活、Count=4（与同年龄本地喂入一致）
func TestAutobanMergeSlaveEvidence_masterArrivalWindowAnchor(t *testing.T) {
	t.Run("near_window_edge_evidence_keeps_full_arrival_window", func(t *testing.T) {
		clock := installAutobanFixture(t, "2026-12-27 12:00:00")
		setAutobanConfigRaw(t, true, 5, 10, "1h", "blocked,logged", false)
		cfg := mustAutobanConfig(t)

		now := clock.Now()
		edgeEarliest := now.Add(-10*time.Minute + time.Second)
		if err := autobanMergeSlaveEvidence(7, 0, []models.ClusterAutobanEvidence{
			slaveEvidence("45.33.32.50", 4, 0, edgeEarliest),
		}); err != nil {
			t.Fatalf("合并近窗口边缘证据: %v", err)
		}

		w := masterBucket("45.33.32.50")
		if w == nil || w.Count != 4 {
			t.Fatalf("4 条有效证据应建桶且 Count=4，实际 %+v", w)
		}
		if w.WindowStart.Before(now.Add(-time.Second)) || w.WindowStart.After(now.Add(time.Second)) {
			t.Errorf("从端合并桶 WindowStart=%s 未按主端到达时间 %s 锚定（被远端 earliest=%s 提前压低）", w.WindowStart, now, edgeEarliest)
		}

		// 同到达时刻本地喂入的对照桶（同样 4 次未达阈值）。
		for range 4 {
			autobanObserveEventScopedAt(cfg, AutobanScopeSet("blocked,logged"), "45.33.32.60", "blocked", "942100", clock.Now())
		}

		clock.Advance(2 * time.Second)
		_ = autobanCandidates(mustAutobanConfig(t), 10*time.Minute)

		sw := masterBucket("45.33.32.50")
		lw := masterBucket("45.33.32.60")
		if lw == nil || lw.Count != 4 {
			t.Fatalf("对照本地桶应仍在且 Count=4，实际 %+v", lw)
		}
		if sw == nil || sw.Count != 4 {
			t.Fatalf("近窗口边缘从端证据在到达 2s 后被提前丢弃：slaveBucket=%+v（本地同年龄桶存活 Count=4）", sw)
		}
	})

	// Given 从端时钟比主端快 5 分钟（earliest=now+5m），窗口 10m、阈值 5
	// When 合并 4 条确证，随后主端时钟推进 12m 再并入 1 条新证据
	// Then 桶起点与 LastSeen 不落在未来；推进 12m（已跨 10m 窗口）后旧计数清零重计为 1
	t.Run("future_clock_skew_does_not_stretch_window_across_generations", func(t *testing.T) {
		clock := installAutobanFixture(t, "2026-12-27 12:00:00")
		setAutobanConfigRaw(t, true, 5, 10, "1h", "blocked,logged", false)

		now := clock.Now()
		futureEarliest := now.Add(5 * time.Minute)
		if err := autobanMergeSlaveEvidence(8, 0, []models.ClusterAutobanEvidence{
			slaveEvidence("45.33.32.70", 4, 0, futureEarliest),
		}); err != nil {
			t.Fatalf("合并未来时钟偏差证据: %v", err)
		}

		w := masterBucket("45.33.32.70")
		if w == nil || w.Count != 4 {
			t.Fatalf("窗口内（未超龄）未来偏差证据准入后应有桶 Count=4，实际 %+v", w)
		}
		if w.WindowStart.After(now.Add(time.Second)) {
			t.Errorf("桶起点不得落在主端未来：WindowStart=%s，主端 now=%s", w.WindowStart, now)
		}
		if w.LastSeen.After(now.Add(time.Second)) {
			t.Errorf("LastSeen 不得因远端时钟偏快落在未来：LastSeen=%s，主端 now=%s", w.LastSeen, now)
		}

		clock.Advance(12 * time.Minute)
		afterNow := clock.Now()
		if err := autobanMergeSlaveEvidence(8, 0, []models.ClusterAutobanEvidence{
			slaveEvidence("45.33.32.70", 1, 0, afterNow),
		}); err != nil {
			t.Fatalf("推进 12m 后并入新证据: %v", err)
		}
		rolled := masterBucket("45.33.32.70")
		if rolled == nil || rolled.Count != 1 {
			t.Fatalf("距到达锚点推进 12m（超过 10m 窗口）后旧计数应清零、只计新到 1 次，实际 %+v", rolled)
		}
	})
}
