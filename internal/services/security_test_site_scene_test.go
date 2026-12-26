package services

// 场景防护批次 A：策略测试面板对路径规则与等待室明示「模拟不了」——
// 与 crs / cc_human 同口径，分类用语言无关标识（cc_path_rules / cc_queue），
// 展示文案归前端词条。

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestSiteTestNotSimulated_sceneCCFeatures(t *testing.T) {
	withCarrier := func(ccPathRules, queueConfig string) *models.SecurityPolicy {
		p := &models.SecurityPolicy{PolicyType: models.PolicyTypeStage2, HumanVerifyMode: "auto"}
		if ccPathRules != "" {
			p.CCPathRules = json.RawMessage(ccPathRules)
		}
		if queueConfig != "" {
			p.QueueConfig = json.RawMessage(queueConfig)
		}
		return p
	}

	got := siteTestNotSimulated([]*models.SecurityPolicy{withCarrier(`[{"id":"a","path_prefixes":["/x"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`, "")})
	if !sceneContains(got, SiteTestStageCCPathRules) {
		t.Fatalf("路径规则必须点名模拟不了: %v", got)
	}

	got = siteTestNotSimulated([]*models.SecurityPolicy{withCarrier("", `{"max_active":5,"capacity":20,"ttl_minutes":10}`)})
	if !sceneContains(got, SiteTestStageCCQueue) {
		t.Fatalf("等待室启用时必须点名模拟不了: %v", got)
	}

	// 关闭态（max_active=0 / 无路径规则）不点名。
	got = siteTestNotSimulated([]*models.SecurityPolicy{withCarrier("", `{"max_active":0,"capacity":0,"ttl_minutes":0}`)})
	if sceneContains(got, SiteTestStageCCPathRules) || sceneContains(got, SiteTestStageCCQueue) {
		t.Fatalf("关闭态不得点名: %v", got)
	}

	// 无载体（human off）：与 cc_human 同门，路径规则/等待室随载体失效，不点名。
	dormant := &models.SecurityPolicy{
		PolicyType: models.PolicyTypeStage2, HumanVerifyMode: "off",
		CCPathRules: json.RawMessage(`[{"id":"a","path_prefixes":["/x"],"methods":["GET"],"window_sec":60,"max_requests":10,"status_codes":[401],"action":"challenge"}]`),
		QueueConfig: json.RawMessage(`{"max_active":5,"capacity":20,"ttl_minutes":10}`),
	}
	got = siteTestNotSimulated([]*models.SecurityPolicy{dormant})
	if sceneContains(got, SiteTestStageCCPathRules) || sceneContains(got, SiteTestStageCCQueue) {
		t.Fatalf("human off 无载体不得点名: %v", got)
	}
}

func sceneContains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
