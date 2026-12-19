package lbhuman

import "testing"

// CC 阈值两项新维度（2026-12 用户裁定 A+B）：
//   - cc_min_requests：4xx 比例与会话异常共用的样本下限（替代写死的 >=20）；
//   - cc_4xx_count：窗口内 4xx 次数 ≥ N 即触发，独立于比例、不受样本下限约束。
// evalCC 以 ccThresholds 结构接收阈值；原因优先级 rps_spike > 4xx_ratio >
// 4xx_count > session_anomaly。

// Given 只开 4xx 次数阈值（比例/速率/会话全关）。
// When 窗口内 4xx 数依次为 4、5；以及 4xx 被正常请求稀释到 20% 的形态。
// Then 4 不触发、5 触发且主原因为 4xx_count；稀释形态仍按次数触发；
// 阈值 0（关）时仅凭 4xx 数永不触发。
func TestEvalCC_4xxCountTriggersWithoutFloor(t *testing.T) {
	th := ccThresholds{Count4xx: 5}
	if evalCC(CCWindowStats{Count: 4, Status4xx: 4, WindowSec: 10}, th).Triggered {
		t.Fatal("4 个 4xx 不应触发（阈值 5）")
	}
	if got := evalCC(CCWindowStats{Count: 5, Status4xx: 5, WindowSec: 10}, th); !got.Triggered || got.Reason != "4xx_count" {
		t.Fatalf("5 个 4xx 应触发 4xx_count，实际 %+v", got)
	}
	diluted := ccThresholds{Count4xx: 10}
	if got := evalCC(CCWindowStats{Count: 50, Status4xx: 10, WindowSec: 10}, diluted); !got.Triggered || got.Reason != "4xx_count" {
		t.Fatalf("4xx 次数触发不得受比例稀释影响，实际 %+v", got)
	}
	if evalCC(CCWindowStats{Count: 100, Status4xx: 100, WindowSec: 10}, ccThresholds{}).Triggered {
		t.Fatal("cc_4xx_count=0（关）时仅凭 4xx 数不得触发")
	}
}

// Given 4xx 比例阈值 80%、样本下限 5；以及下限缺省（≤0）形态。
// When 窗口内 4 个全 4xx、5 个中 4 个 4xx、5 个中 3 个 4xx。
// Then 下限 5 时 4 个不触发、4/5=80% 触发 4xx_ratio、3/5=60% 不触发；
// 缺省下限回落 20：19 个全 4xx 不触发、20 个中 16 个 4xx 触发。
func TestEvalCC_minRequestsGoverns4xxRatioFloor(t *testing.T) {
	th := ccThresholds{Ratio4xx: 80, MinRequests: 5}
	if evalCC(CCWindowStats{Count: 4, Status4xx: 4, WindowSec: 10}, th).Triggered {
		t.Fatal("下限 5 时 4 个请求不应触发")
	}
	if got := evalCC(CCWindowStats{Count: 5, Status4xx: 4, WindowSec: 10}, th); !got.Triggered || got.Reason != "4xx_ratio" {
		t.Fatalf("下限 5、4/5=80%% 应触发 4xx_ratio，实际 %+v", got)
	}
	if evalCC(CCWindowStats{Count: 5, Status4xx: 3, WindowSec: 10}, th).Triggered {
		t.Fatal("下限 5、3/5=60%% 不应触发")
	}
	def := ccThresholds{Ratio4xx: 80}
	if evalCC(CCWindowStats{Count: 19, Status4xx: 19, WindowSec: 10}, def).Triggered {
		t.Fatal("min_requests 缺省（≤0→20）时 19 个请求不应触发")
	}
	if got := evalCC(CCWindowStats{Count: 20, Status4xx: 16, WindowSec: 10}, def); !got.Triggered || got.Reason != "4xx_ratio" {
		t.Fatalf("缺省下限 20、16/20=80%% 应触发 4xx_ratio，实际 %+v", got)
	}
}

// Given 会话异常开启、UA 阈值 5、样本下限 10。
// When 窗口内 9 个 / 10 个请求且 UA 数 6。
// Then 9 个不触发、10 个触发 session_anomaly（下限对会话异常同样生效）。
func TestEvalCC_minRequestsAppliesToSessionAnomaly(t *testing.T) {
	th := ccThresholds{MinRequests: 10, SessionAnomaly: true, SessionUACount: 5}
	if evalCC(CCWindowStats{Count: 9, UASetSize: 6, WindowSec: 10}, th).Triggered {
		t.Fatal("下限 10 时 9 个请求不应触发会话异常")
	}
	if got := evalCC(CCWindowStats{Count: 10, UASetSize: 6, WindowSec: 10}, th); !got.Triggered || got.Reason != "session_anomaly" {
		t.Fatalf("下限 10、UA 6>5 应触发 session_anomaly，实际 %+v", got)
	}
}

// Given 四条件同时命中的窗口快照。
// When evalCC 判定。
// Then 主原因仍为 rps_spike，MatchedReasons 按固定优先级含 4xx_count。
func TestEvalCC_reasonPriorityIncludes4xxCount(t *testing.T) {
	th := ccThresholds{RPSLimit: 5, Ratio4xx: 50, MinRequests: 5, Count4xx: 5, SessionAnomaly: true, SessionUACount: 5}
	got := evalCC(CCWindowStats{Count: 60, Status4xx: 60, UASetSize: 8, WindowSec: 10}, th)
	want := []string{"rps_spike", "4xx_ratio", "4xx_count", "session_anomaly"}
	if !got.Triggered || got.Reason != "rps_spike" {
		t.Fatalf("primary trigger changed: %+v", got)
	}
	if len(got.MatchedReasons) != len(want) {
		t.Fatalf("matched reasons=%v, want %v", got.MatchedReasons, want)
	}
	for i := range want {
		if got.MatchedReasons[i] != want[i] {
			t.Fatalf("matched reasons=%v, want %v", got.MatchedReasons, want)
		}
	}
}

// Given 带外下发的越界阈值（旧配置 / 逃逸口直写 / 集群同步）。
// When Validate 归一。
// Then 下限 ≤0→20、[1,4]→5、>500→500；次数 <0→0（关）、[1,4]→5、>500→500。
func TestValidate_normalizesMinRequestsAnd4xxCount(t *testing.T) {
	cases := []struct{ min, count, wantMin, wantCount int }{
		{0, 0, 20, 0},
		{-7, -1, 20, 0},
		{3, 2, 5, 5},
		{5, 5, 5, 5},
		{500, 500, 500, 500},
		{99999, 99999, 500, 500},
		{30, 42, 30, 42},
	}
	for _, c := range cases {
		h := &HumanHandler{HumanConfig: HumanConfig{Mode: "auto", Secret: "s", CCMinRequests: c.min, CC4xxCount: c.count}}
		if err := h.Validate(); err != nil {
			t.Fatalf("Validate(min=%d,count=%d): %v", c.min, c.count, err)
		}
		if h.CCMinRequests != c.wantMin || h.CC4xxCount != c.wantCount {
			t.Fatalf("Validate(min=%d,count=%d) → %d/%d, want %d/%d", c.min, c.count, h.CCMinRequests, h.CC4xxCount, c.wantMin, c.wantCount)
		}
	}
}

// Given 4xx_count 触发。
// When recordCCTrigger 计数并读取 stats 端点。
// Then 4xx_count 独立计数并以 cc_triggers.4xx_count 可观测。
func TestRecordCCTrigger_4xxCountCounter(t *testing.T) {
	before := humanCCTriggers.Count4xx.Load()
	recordCCTrigger("4xx_count")
	if got := humanCCTriggers.Count4xx.Load() - before; got != 1 {
		t.Fatalf("4xx_count trigger counter delta=%d, want 1", got)
	}
	payload := ccTriggerStatsSnapshot(t)
	triggers, _ := payload["cc_triggers"].(map[string]any)
	if triggers["4xx_count"] != float64(humanCCTriggers.Count4xx.Load()) {
		t.Fatalf("cc_triggers.4xx_count=%v, want %d", triggers["4xx_count"], humanCCTriggers.Count4xx.Load())
	}
}

// Given 策略下限 7 / 次数阈值 9 触发 4xx_count。
// When stashCCTriggerEvidence 定格证据快照。
// Then 阈值快照携带 min_requests=7 与 4xx_count=9（事件详情展示口径）。
func TestStashCCTriggerEvidence_carriesFloorAndCount(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	h := &HumanHandler{HumanConfig: HumanConfig{Mode: "auto", Secret: "s", RuleID: "floor-ev", CCEnabled: true, CCWindowSec: 10, CC4xxRatio: 80, CCMinRequests: 7, CC4xxCount: 9}}
	stashCCTriggerEvidence(h, "203.0.113.77", CCWindowStats{Count: 9, Status4xx: 9, WindowSec: 10}, []string{"4xx_count"})
	ev := takeCCTriggerEvidence("floor-ev", "203.0.113.77", "challenge")
	if ev == nil {
		t.Fatal("evidence snapshot missing")
	}
	if ev.Thresholds.MinRequests != 7 || ev.Thresholds.Count4xx != 9 {
		t.Fatalf("thresholds=%+v, want min_requests=7 4xx_count=9", ev.Thresholds)
	}
}
