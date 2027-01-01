package services

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

// customRuleRefEmitRuns 把自定义规则发射为 SecLang 并跑真实 Coraza 事务判定是否中断。
func customRuleRefEmitRuns(t *testing.T, rules []models.CustomRule, method, host, uri string, headers map[string]string) bool {
	t.Helper()
	var sb strings.Builder
	emitCustomRules(&sb, rules, 0, 77)
	directives := "SecRuleEngine On\nSecRequestBodyAccess On\n" + sb.String()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("coraza must compile emitted directives, got err: %v\ndirectives:\n%s", err, directives)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("10.1.2.3", 5555, "127.0.0.1", 80)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", host)
	for k, v := range headers {
		tx.AddRequestHeader(k, v)
	}
	return tx.ProcessRequestHeaders() != nil
}

func TestCustomRuleRefTarget_ValidationRules(t *testing.T) {
	valid := []models.CustomRuleCondition{
		{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "request_host", RefHostOnly: true, Negate: true},
		{Target: "headers", HeaderName: "Origin", Operator: "equals", RefTarget: "request_host", RefHostOnly: true},
		{Target: "user_agent", Operator: "equals", RefTarget: "header", RefHeaderName: "X-Expected-UA"},
		{Target: "uri", Operator: "contains", RefTarget: "method"},
	}
	if err := ValidateCustomRuleConditions(valid); err != nil {
		t.Fatalf("valid ref_target conditions must pass validation, got: %v", err)
	}

	invalid := []struct {
		name string
		cond models.CustomRuleCondition
	}{
		{"未知 ref_target", models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "no_such_field"}},
		{"ref_target 禁 regex 右值引用", models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", Operator: "regex", RefTarget: "request_host"}},
		{"ref_target header 缺头名", models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "header"}},
		{"ref_target header 非法头名", models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "header", RefHeaderName: "Bad\"Header"}},
		{"ref_target 配 IPListIDs 拒绝", models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "request_host", IPListIDs: []int64{1}}},
		{"ref_target 左值 args 多值集合暂不支持", models.CustomRuleCondition{Target: "args", Operator: "equals", RefTarget: "method"}},
		{"ref_target header 非 headers 目标携带", models.CustomRuleCondition{Target: "uri", Operator: "equals", RefTarget: "header", RefHeaderName: "X-A", HeaderName: "AlsoHeader"}},
		{"非 ref 模式用户手写宏仍拒绝", models.CustomRuleCondition{Target: "uri", Operator: "regex", Pattern: "^/api/%{REQUEST_URI}$"}},
	}
	for _, tc := range invalid {
		err := ValidateCustomRuleConditions([]models.CustomRuleCondition{tc.cond})
		if err == nil {
			t.Errorf("%s: 必须拒绝，实际通过: %+v", tc.name, tc.cond)
		}
	}
}

func TestCustomRuleRefTarget_HostOnlyAndEqualsEngineAndSimulatorAgree(t *testing.T) {
	// 防盗链共用条件集：GET/HEAD + 静态扩展名 + Referer 非空 + Referer 主机 != 当前请求 Host（可再叠额外白名单排除）。
	conds := []models.CustomRuleCondition{
		{Target: "method", Operator: "in", Pattern: "GET,HEAD"},
		{Target: "uri", Operator: "regex", Pattern: `\.(?:jpg|png)$`},
		{Target: "headers", HeaderName: "Referer", Operator: "regex", Pattern: ".+"},
		{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "request_host", RefHostOnly: true, Negate: true},
	}
	rule := models.CustomRule{ID: 501, Name: "scenario.hotlink", Enabled: true, Conditions: conds, ConditionLogic: "and", Action: "block", Score: 5}
	cases := []struct {
		name   string
		method string
		host   string
		uri    string
		ref    string
		want   bool // 期望拦截（true）还是放行（false）
	}{
		{"同域放行", "GET", "shop-a.example.com", "/static/a.jpg", "https://shop-a.example.com/page", false},
		{"带端口与大小写同域放行", "GET", "Shop-A.example.com:8443", "/static/a.jpg", "https://shop-a.EXAMPLE.com:8443/x", false},
		{"跨子站盗链拦截", "GET", "shop-a.example.com", "/static/a.jpg", "https://shop-b.example.com/a.jpg", true},
		{"不同主域盗链拦截", "GET", "shop-a.example.com", "/static/a.jpg", "https://evil.test/x", true},
		{"欺骗后缀域名拦截", "GET", "shop-a.example.com", "/static/a.jpg", "https://shop-a.example.com.evil.test/x", true},
		{"非受保护扩展名放行", "GET", "shop-a.example.com", "/index.html", "https://evil.test/x", false},
		{"POST 方法不受防盗链拦截", "POST", "shop-a.example.com", "/static/a.jpg", "https://evil.test/x", false},
		{"空 Referer 不拦（Referer 非空条件）", "GET", "shop-a.example.com", "/static/a.jpg", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{}
			if tc.ref != "" {
				headers["Referer"] = tc.ref
			}
			// 真实引擎：通过完整自定义规则发射（注意 policy.Action 作为策略级开关，emitCustomRules 用 rule.Action）。
			var sb strings.Builder
			emitCustomRules(&sb, []models.CustomRule{rule}, 0, 91)
			directives := "SecRuleEngine On\n" + sb.String()
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
			if err != nil {
				t.Fatalf("coraza compile failed: %v\n%s", err, directives)
			}
			tx := waf.NewTransaction()
			tx.ProcessConnection("10.1.2.3", 4444, "127.0.0.1", 80)
			tx.ProcessURI(tc.uri, tc.method, "HTTP/1.1")
			tx.AddRequestHeader("Host", tc.host)
			for k, v := range headers {
				tx.AddRequestHeader(k, v)
			}
			engineBlocked := tx.ProcessRequestHeaders() != nil
			_ = tx.Close()

			// 模拟器：完整规则条件求值（与面板策略测试同源 siteTestConditionHit）。
			req := CustomRuleSampleRequest{Method: tc.method, URI: tc.uri, ClientIP: "10.1.2.3", Headers: []CustomRuleSampleHeader{{Name: "Host", Value: tc.host}}}
			if tc.ref != "" {
				req.Headers = append(req.Headers, CustomRuleSampleHeader{Name: "Referer", Value: tc.ref})
			}
			simAll := true
			for _, c := range conds {
				if !siteTestConditionHit(c, req, siteTestBody{}, req.ClientIP, false) {
					simAll = false
					break
				}
			}
			simBlocked := simAll && rule.Action == "block"

			if engineBlocked != tc.want || simBlocked != tc.want {
				t.Fatalf("engineBlocked=%v simulatorBlocked=%v want=%v", engineBlocked, simBlocked, tc.want)
			}
		})
	}
}

func TestCustomRuleRefTarget_NonHostAndOrLogic(t *testing.T) {
	// 非 host 模式：user_agent equals 引用请求头 X-Expected-UA；OR 分支与另一条 uri starts_with 组合。
	condRef := models.CustomRuleCondition{Target: "user_agent", Operator: "equals", RefTarget: "header", RefHeaderName: "X-Expected-UA"}
	rule := models.CustomRule{
		ID: 502, Name: "ua-match-ref", Enabled: true,
		Conditions: []models.CustomRuleCondition{
			condRef,
			{Target: "uri", Operator: "starts_with", Pattern: "/special/"},
		},
		ConditionLogic: "or", Action: "block", Score: 5,
	}

	// 分支 1：user_agent == X-Expected-UA（字段引用相等）
	got1 := customRuleRefEmitRuns(t, []models.CustomRule{rule}, "GET", "example.com", "/static/a.jpg", map[string]string{"User-Agent": "AgentBot/1.0", "X-Expected-UA": "AgentBot/1.0"})
	if !got1 {
		t.Fatalf("OR 分支1：User-Agent 与 X-Expected-UA 相同应命中")
	}
	// 分支 2：uri 以 /special/ 开头（UA 不满足引用相等时仍应命中）
	got2 := customRuleRefEmitRuns(t, []models.CustomRule{rule}, "GET", "example.com", "/special/page", map[string]string{"User-Agent": "Other", "X-Expected-UA": "AgentBot/1.0"})
	if !got2 {
		t.Fatalf("OR 分支2：URI 以 /special/ 开头应命中")
	}
	// 都不满足时不命中（验证字段引用与手写 pattern 混排互不串扰）
	got3 := customRuleRefEmitRuns(t, []models.CustomRule{rule}, "GET", "example.com", "/static/a.jpg", map[string]string{"User-Agent": "Other", "X-Expected-UA": "AgentBot/1.0"})
	if got3 {
		t.Fatalf("两个 OR 条件都不满足时不应命中")
	}
	// 模拟器同步检查 condRef 单条判定
	reqMatch := CustomRuleSampleRequest{Headers: []CustomRuleSampleHeader{{Name: "User-Agent", Value: "AgentBot/1.0"}, {Name: "X-Expected-UA", Value: "AgentBot/1.0"}}}
	if !siteTestConditionHit(condRef, reqMatch, siteTestBody{}, "", false) {
		t.Fatalf("模拟器应判定 User-Agent == X-Expected-UA 为命中")
	}
	reqDiff := CustomRuleSampleRequest{Headers: []CustomRuleSampleHeader{{Name: "User-Agent", Value: "Other"}, {Name: "X-Expected-UA", Value: "AgentBot/1.0"}}}
	if siteTestConditionHit(condRef, reqDiff, siteTestBody{}, "", false) {
		t.Fatalf("模拟器应判定不同值不命中")
	}
}

func TestCustomRuleRefTarget_EmitIDsUniqueAcrossRules(t *testing.T) {
	rules := []models.CustomRule{
		{ID: 11, Name: "r1", Enabled: true, Action: "block", ConditionLogic: "and", Score: 5, Conditions: []models.CustomRuleCondition{
			{Target: "headers", HeaderName: "Referer", Operator: "equals", RefTarget: "request_host", RefHostOnly: true},
			{Target: "headers", HeaderName: "Origin", Operator: "equals", RefTarget: "request_host", RefHostOnly: true},
		}},
		{ID: 12, Name: "r2", Enabled: true, Action: "block", ConditionLogic: "or", Score: 5, Conditions: []models.CustomRuleCondition{
			{Target: "headers", HeaderName: "Referer", Operator: "contains", RefTarget: "request_host", RefHostOnly: true},
			{Target: "headers", HeaderName: "X-Tag", Operator: "starts_with", RefTarget: "user_agent"},
		}},
	}
	// 不 panic、真实 Coraza 编译通过（内部若 ID 重复 coraza 会报错）。
	customRuleRefEmitRuns(t, rules, "GET", "example.com", "/static/a.jpg", map[string]string{"Referer": "https://example.com/a", "Origin": "https://example.com"})
}
