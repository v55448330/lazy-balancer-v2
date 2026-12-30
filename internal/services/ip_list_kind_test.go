package services

import "testing"

func TestResolveIPListKind_stableMapping(t *testing.T) {
	cases := []struct {
		name string
		in   CloudIPListSummary
		want string
	}{
		{"黑名单分类带场景引用仍标黑名单", CloudIPListSummary{ScenarioKey: "cc", Category: "黑名单", System: false}, "blacklist"},
		{"白名单分类带场景引用仍标白名单", CloudIPListSummary{ScenarioKey: "acl", Category: "白名单", System: false}, "whitelist"},
		{"纯场景专属列表标场景", CloudIPListSummary{ScenarioKey: "trustedProxy", Category: "内网", System: true}, "scenario"},
		{"白名单分类无场景标签", CloudIPListSummary{Category: "白名单", System: false}, "whitelist"},
		{"白名单风险标记兜底", CloudIPListSummary{Category: "", RiskKind: IPListRiskTrustWhitelist}, "whitelist"},
		{"黑名单分类无场景标签", CloudIPListSummary{Category: "黑名单", System: false}, "blacklist"},
		{"黑名单风险标记兜底", CloudIPListSummary{Category: "", RiskKind: IPListRiskBlacklistBlock}, "blacklist"},
		{"用户自建自定义列表", CloudIPListSummary{Category: "自定义", System: false}, "custom"},
		{"内网分类归自定义标签", CloudIPListSummary{Category: "内网", System: false}, "custom"},
	}
	for _, tc := range cases {
		got := ResolveIPListKind(tc.in)
		if got != tc.want {
			t.Errorf("%s: ResolveIPListKind() = %q, want %q", tc.name, got, tc.want)
		}
	}
}
