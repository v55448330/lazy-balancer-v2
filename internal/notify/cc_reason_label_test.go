package notify

import "testing"

// CC 触发原因 token → 中文标签（与自动封禁备注同一词表）。4xx_count 是
// 4xx 次数触发维度的新 token；未知 token 返回空串（不污染聚合归因）。
func TestCCChallengeReasonLabel_valueDomain(t *testing.T) {
	cases := map[string]string{
		"session_anomaly": "会话异常",
		"rps_spike":       "突刺",
		"4xx_ratio":       "4xx激增",
		"4xx_count":       "4xx次数",
		"unknown_token":   "",
		"":                "",
	}
	for token, want := range cases {
		if got := ccChallengeReasonLabel(token); got != want {
			t.Fatalf("ccChallengeReasonLabel(%q)=%q, want %q", token, got, want)
		}
	}
}
