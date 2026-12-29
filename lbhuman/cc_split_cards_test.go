package lbhuman

import "testing"

// 双卡拆分引擎判据组合契约：卡 1（速率 RPSLimit）与卡 2（4xx 比例/次数/多 UA）独立生效。
func TestEvalCCSplitCardThresholdCombinations(t *testing.T) {
	// 样本窗口 10s、Count=500（50 RPS）、Status4xx=100、UASetSize=12（多 UA 超阈）。
	stats := CCWindowStats{Count: 500, Status4xx: 100, WindowSec: 10, UASetSize: 12}

	// 1. 只开卡 1（速率）：RPSLimit=20 触发 rps_spike；4xx 与多 UA 关闭绝不命中。
	rateOnly := ccThresholds{RPSLimit: 20, MinRequests: 5, Ratio4xx: 0, Count4xx: 0, SessionAnomaly: false}
	got := evalCC(stats, rateOnly)
	if !got.Triggered || got.Reason != "rps_spike" {
		t.Fatalf("rate-only must trigger rps_spike, got %+v", got)
	}
	for _, r := range got.MatchedReasons {
		if r != "rps_spike" {
			t.Fatalf("rate-only must not include other reasons, got %v", got.MatchedReasons)
		}
	}

	// 2. 只开卡 2（异常行为限制）：RPSLimit=0 时速率判据关闭，4xx 比例/次数/多 UA 独立触发。
	anomalyOnly := ccThresholds{RPSLimit: 0, MinRequests: 5, Ratio4xx: 15, Count4xx: 80, SessionAnomaly: true, SessionUACount: 3}
	gotA := evalCC(stats, anomalyOnly)
	if !gotA.Triggered || gotA.Reason != "4xx_ratio" {
		t.Fatalf("anomaly-only must trigger 4xx_ratio first, got %+v", gotA)
	}
	for _, r := range gotA.MatchedReasons {
		if r == "rps_spike" {
			t.Fatalf("RPSLimit=0 must never produce rps_spike even at 50 RPS, got %v", gotA.MatchedReasons)
		}
	}
	if len(gotA.MatchedReasons) != 3 {
		t.Fatalf("all three anomaly checks expected active, got %v", gotA.MatchedReasons)
	}

	// 3. 卡 1 开但速率未达阈值、卡 2 关：即使 4xx 很高也不触发（4xx 判据归卡 2）。
	lowRateWithErrors := ccThresholds{RPSLimit: 100, Ratio4xx: 0, Count4xx: 0, SessionAnomaly: false}
	if r := evalCC(stats, lowRateWithErrors); r.Triggered {
		t.Fatalf("card 2 off must disable 4xx checks even with high 4xx, got %+v", r)
	}

	// 4. 仅 4xx 次数开（比例 0、RPS 0）：小样本绝对次数命中 4xx_count，不触发 rps_spike 或比例。
	cntOnly := ccThresholds{RPSLimit: 0, Ratio4xx: 0, Count4xx: 90, SessionAnomaly: false}
	gotC := evalCC(CCWindowStats{Count: 100, Status4xx: 90, WindowSec: 10}, cntOnly)
	if !gotC.Triggered || gotC.Reason != "4xx_count" || len(gotC.MatchedReasons) != 1 {
		t.Fatalf("count-only must trigger exactly 4xx_count, got %+v", gotC)
	}
}
