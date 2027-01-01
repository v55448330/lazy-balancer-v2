package services

// 保留检测（id=12）大信任名单归因缓存契约：
//   - 正确性：合并大名单下命中/未命中/4in6 归一/IPv6/空客户端 IP 判定与逐条解析一致；
//   - 缓存：同一策略在首次判定构建前缀集快照后，后续事件归因不得每次重新解析
//     整个信任名单（通过既有引擎解析计数缝观测 ParseIPEntry 调用增量）。

import (
	"fmt"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func buildTrustCacheWhitelistPolicy(entries []string) *models.SecurityPolicy {
	return &models.SecurityPolicy{
		ID:                 101,
		PolicyType:         models.PolicyTypeStage0,
		TrustDetection:     true,
		IPWhitelistEnabled: true,
		MergedWhitelist:    entries,
	}
}

// Given 由 2000 条互不归并的 IPv4 网段、IPv6 网段、4in6 条目和少量重复/空白项组成的大信任名单策略，已预热一次判定
// When 连续对命中与未命中的客户端 IP 执行多次 id=12 归因
// Then 每次判定结果与逐条解析基准一致，且后续判定的名单条目解析总次数不随事件数线性重排重解析
func TestSecurityEventsRule12TrustWhitelist_cachedPrefixSet(t *testing.T) {
	entries := make([]string, 0, 2100)
	// 步长 4 个 /24 取一个，保证相邻条目不因同父段兄弟归并而缩成极少量前缀。
	for i := range 2000 {
		entries = append(entries, fmt.Sprintf("10.%d.%d.0/24", (i/64)%250, (i%64)*4))
	}
	entries = append(entries,
		"2001:db8:1234::/64",
		"::ffff:198.51.100.0/120",
		"  192.0.2.55  ",
		"10.0.0.0/24", // 重复覆盖项
		"",            // 空白项跳过
	)
	policy := buildTrustCacheWhitelistPolicy(entries)

	type probe struct {
		ip   string
		want bool
	}
	probes := []probe{
		{"10.0.0.77", true},           // 首个网段命中
		{"10.12.124.99", true},        // 中段网段命中
		{"10.99.99.1", false},         // 不在名单内
		{"11.0.0.1", false},           // 相邻网段之外
		{"2001:db8:1234::abcd", true}, // IPv6 命中
		{"2001:db8:1235::1", false},   // IPv6 未命中
		{"198.51.100.9", true},        // 4in6 名单归一后命中 v4 查询
		{"192.0.2.55", true},          // 带空白条目 Trim 后命中
		{"192.0.2.56", false},         // 裸 IP /32 之外的地址不命中
	}
	exclusions := securityEventsPolicyCRSExclusions{}

	// 正确性 + 顺序稳定：预热前先校验一次（预热本身不得改变结果），再重复两轮。
	for pass := range 2 {
		for _, p := range probes {
			if got := securityEventsPolicyContainsRuleWithExclusions(policy, "12", p.ip, exclusions); got != p.want {
				t.Fatalf("预热/判定第 %d 遍 id=12 归因 clientIP=%s = %v，期望 %v", pass+1, p.ip, got, p.want)
			}
		}
		// 与逐条解析基准交叉核对（含 clientIP 为空的「名单非空即认领」口径）。
		for _, p := range probes {
			if p.ip != "" {
				legacyHit := legacyIPInList(p.ip, entries)
				if got := securityEventsPolicyContainsRuleWithExclusions(policy, "12", p.ip, exclusions); got != legacyHit {
					t.Fatalf("clientIP=%s 归因 %v 与逐条解析基准 %v 不一致", p.ip, got, legacyHit)
				}
			}
		}
		if got := securityEventsPolicyContainsRuleWithExclusions(policy, "12", "", exclusions); !got {
			t.Fatalf("clientIP 为空且名单非空时应按既有口径认领 id=12")
		}
	}

	// 已预热策略后续事件判定不应再触发全名单 ParseIPEntry 重解析。
	before := wafiplistParseEntryCallsForTest.Load()
	const events = 50
	for i := range events {
		_ = securityEventsPolicyContainsRuleWithExclusions(policy, "12", probes[i%len(probes)].ip, exclusions)
	}
	parsedDelta := wafiplistParseEntryCallsForTest.Load() - before
	if parsedDelta >= int64(len(entries)) {
		t.Fatalf("大信任名单（%d 条）在 %d 次已预热事件归因中重新解析了 %d 个条目——前缀集未缓存、逐事件重排重解析", len(entries), events, parsedDelta)
	}
}
