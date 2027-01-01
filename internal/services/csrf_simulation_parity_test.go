package services

// CSRF 场景下「策略测试」模拟结论必须与真实 Coraza 引擎一致：
// CSRF 模板对 Origin 条件发射 treat_missing_as_empty=true（缺失 Origin 预置为空串参与否定比较）。
// 模拟求值层对缺失头同样应以单元素空串参与比较（RefHostOnly 下保留该空串），
// 否则面板显示放行而真实引擎 403 拦截。

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestSimulateRuleSecurity_CSRFMissingOriginParity(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)

	forms := []struct {
		name   string
		params string
	}{
		{"session_cookie默认档", ""},
		{"all_requests严格档", `{"strictness":"all_requests"}`},
		{"allowed_origins白名单档", `{"allowed_origins":["https://partner.example.com"]}`},
	}

	type probe struct {
		name      string
		method    string
		uri       string
		host      string
		origin    string
		cookie    string
		wantBlock bool
	}

	for _, form := range forms {
		t.Run(form.name, func(t *testing.T) {
			// Given 开启 CSRF 场景的共享策略（模板原样装载到模拟器与真实 Coraza 引擎）。
			rules := csrfSharedRuleFromIntent(t, form.params)
			negateSeedRule(t, rules[0].ConditionLogic, rules[0].Conditions)
			siteTestSeed(t, `UPDATE security_custom_rules SET action='block', enabled=1 WHERE id=1`)
			siteTestSeed(t, `UPDATE security_policies SET mode='blocking', custom_rules='[1]', enabled=1 WHERE id=1`)
			p := policyByID(t, 1)

			cases := []probe{
				{name: "缺失Origin且带会话Cookie", method: "POST", uri: "/submit", host: "shop.example.com", cookie: "sid=abc", wantBlock: true},
				{name: "缺失Origin且不带Cookie", method: "POST", uri: "/submit", host: "shop.example.com", wantBlock: strings.Contains(form.params, "all_requests")},
				{name: "同源Origin带Cookie放行", method: "POST", uri: "/submit", host: "shop.example.com", origin: "https://shop.example.com", cookie: "sid=abc", wantBlock: false},
				{name: "跨站Origin带Cookie拦截", method: "POST", uri: "/submit", host: "shop.example.com", origin: "https://evil.example.com", cookie: "sid=abc", wantBlock: true},
			}
			if form.name == "allowed_origins白名单档" {
				cases = append(cases, probe{name: "白名单Origin放行", method: "POST", uri: "/submit", host: "shop.example.com", origin: "https://partner.example.com", cookie: "sid=abc", wantBlock: false})
			}

			for _, tc := range cases {
				// When 同一请求分别交给真实 Coraza 阶段引擎与策略测试模拟器。
				hdrMap := map[string]string{}
				sampleHeaders := []CustomRuleSampleHeader{{Name: "Host", Value: tc.host}}
				if tc.cookie != "" {
					hdrMap["Cookie"] = tc.cookie
					sampleHeaders = append(sampleHeaders, CustomRuleSampleHeader{Name: "Cookie", Value: tc.cookie})
				}
				if tc.origin != "" {
					hdrMap["Origin"] = tc.origin
					sampleHeaders = append(sampleHeaders, CustomRuleSampleHeader{Name: "Origin", Value: tc.origin})
				}
				engineBlocked := runCSRFCorazaRule(t, rules, tc.method, tc.uri, tc.host, hdrMap)
				sampleReq := CustomRuleSampleRequest{
					Method: tc.method, URI: tc.uri, ClientIP: "203.0.113.50", Headers: sampleHeaders,
				}
				res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, sampleReq)
				panelBlocked := res.Outcome == "blocked"

				// Then 面板结论与真实引擎判定一致，且与场景预期一致。
				if panelBlocked != engineBlocked {
					t.Errorf("%s：模拟器 outcome=%s（blocked=%v）但真实 Coraza 引擎拦截=%v（engineBlocked 期望=%v）not_simulated=%v",
						tc.name, res.Outcome, panelBlocked, engineBlocked, tc.wantBlock, res.NotSimulated)
				}
				if panelBlocked != tc.wantBlock || engineBlocked != tc.wantBlock {
					t.Errorf("%s：拦截结论与 CSRF 预期不符：模拟 blocked=%v 引擎 blocked=%v，期望 blocked=%v",
						tc.name, panelBlocked, engineBlocked, tc.wantBlock)
				}
			}
		})
	}
}
