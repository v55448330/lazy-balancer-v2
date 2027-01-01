package services

import (
	"encoding/json"
	"sort"
	"strings"

	"lazy-balancer-v2/internal/models"
)

// policyAuxConfig 是 security_policies.policy_aux_config 的受管 JSON 结构。
// 承载非请求拦截列无法表达的托管参数（隐藏 Server 标识）；受信代理参数归 Caddy 原生安全配置列，
// 不再写入本结构。
type policyAuxConfig struct {
	HideServerTokens bool `json:"hide_server_tokens"`
}

func marshalPolicyAuxConfig(cfg policyAuxConfig) string {
	b, err := json.Marshal(cfg)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// ccPolicyAuxConfig 是 CC 合并承载行 policy_aux_config 的受管子集：cc_hosts 记录主卡 CC 对该行
// 生效的站点域名集合。键存在即显式作用域（空数组 = 该承载行上没有任何站点开启基础 CC，
// 不回落全站）；键不存在（存量行）才是 nil = 不限定。
type ccPolicyAuxConfig struct {
	CCHosts []string `json:"cc_hosts"`
}

func marshalCCPolicyAuxConfig(hosts []string) json.RawMessage {
	sorted := append([]string{}, hosts...)
	sort.Strings(sorted)
	b, err := json.Marshal(ccPolicyAuxConfig{CCHosts: sorted})
	if err != nil {
		return nil
	}
	return json.RawMessage(b)
}

// ccHostsScopeFromPolicyAux 返回 cc_hosts 列表与「是否显式声明了 cc_hosts」。
func ccHostsScopeFromPolicyAux(raw json.RawMessage) ([]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil, false
	}
	rawHosts, ok := fields["cc_hosts"]
	if !ok || len(rawHosts) == 0 || string(rawHosts) == "null" {
		return nil, false
	}
	var hosts []string
	if json.Unmarshal(rawHosts, &hosts) != nil {
		return nil, false
	}
	return hosts, true
}

// PolicyCarriedScenarioKeys 返回一条策略行实际承载的场景键列表（顺序稳定、去重）。
// 供安全策略列表如实展示「合并承载行里装了哪些场景」，避免用户误以为未创建策略。
func PolicyCarriedScenarioKeys(p *models.SecurityPolicy) []string {
	if p == nil {
		return []string{}
	}
	key := strings.TrimSpace(p.ScenarioKey)
	switch key {
	case "":
		return []string{}
	case models.SecurityScenarioCC:
		hasPathRate := false
		hasLogin := false
		var rules []scenarioPathRule
		if len(p.CCPathRules) > 0 && json.Unmarshal(p.CCPathRules, &rules) == nil {
			for _, r := range rules {
				if strings.HasPrefix(r.ID, "pathratelimit") {
					hasPathRate = true
				}
				if strings.HasPrefix(r.ID, "loginprotect") {
					hasLogin = true
				}
			}
		}
		out := []string{models.SecurityScenarioCC}
		if hasPathRate {
			out = append(out, models.SecurityScenarioPathRateLimit)
		}
		if hasLogin {
			out = append(out, models.SecurityScenarioLoginProtect)
		}
		if models.QueueConfigWaitingRoomOn(p.QueueConfig) {
			out = append(out, models.SecurityScenarioWaitingRoom)
		}
		return out
	case models.SecurityScenarioSiteRule:
		out := make([]string, 0, 2)
		if scenarioSiteRuleHasRule(p, scenarioRuleNameHotlink) {
			out = append(out, models.SecurityScenarioHotlink)
		}
		if scenarioSiteRuleHasRule(p, scenarioRuleNameCSRF) {
			out = append(out, models.SecurityScenarioCSRF)
		}
		if len(out) == 0 {
			out = append(out, models.SecurityScenarioSiteRule)
		}
		return out
	default:
		return []string{key}
	}
}

// hideServerTokensFromPolicyRows 读取绑定策略行里托管扩展配置指定的隐藏 Server 标志。
// 返回 (值, 是否有策略行显式给出)；没有显式策略行时由调用方回退全局默认。
func hideServerTokensFromPolicyRows(policies []*models.SecurityPolicy) (bool, bool) {
	for _, p := range policies {
		if p == nil || !p.Enabled {
			continue
		}
		if p.ScenarioKey != models.SecurityScenarioDataLeak && p.ScenarioKey != models.SecurityScenarioResponseHeaders {
			continue
		}
		var probe struct {
			HideServerTokens *bool `json:"hide_server_tokens"`
		}
		if len(p.PolicyAuxConfig) > 0 && json.Unmarshal(p.PolicyAuxConfig, &probe) == nil && probe.HideServerTokens != nil {
			return *probe.HideServerTokens, true
		}
	}
	return false, false
}
