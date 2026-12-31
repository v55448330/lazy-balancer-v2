package services

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

// CSRF Origin 校验与严格度：单条托管策略与单条共用规则，扁平 AND 德摩根条件。
// 默认 session_cookie 档：只校验携带 Cookie 的状态变更请求，同源 Origin 或 allowed_origins 放行，
// 其余（跨站 Origin / 空 Origin / 后缀伪造）一律拦截；无 Cookie 的 Webhook/API 请求不误伤。
// all_requests 严格档：不附加 Cookie 条件，所有受保护方法请求均须同源或白名单，支持 exempt_paths 豁免。

func runCSRFCorazaRule(t *testing.T, rules []models.CustomRule, method, uri, host string, headers map[string]string) bool {
	t.Helper()
	var sb strings.Builder
	emitCustomRules(&sb, rules, 0, 77)
	directives := "SecRuleEngine On\nSecRequestBodyAccess On\n" + sb.String()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("coraza must compile emitted CSRF directives: %v\ndirectives:\n%s", err, directives)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("203.0.113.9", 5555, "127.0.0.1", 80)
	tx.ProcessURI(uri, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", host)
	for k, v := range headers {
		tx.AddRequestHeader(k, v)
	}
	return tx.ProcessRequestHeaders() != nil
}

func csrfSharedRuleFromIntent(t *testing.T, paramsJSON string) []models.CustomRule {
	t.Helper()
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioCSRF] = true
	if paramsJSON != "" {
		intent.Params[models.SecurityScenarioCSRF] = json.RawMessage(paramsJSON)
	}
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCSRF, intent)
	if err != nil {
		t.Fatalf("CSRF template failed: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("CSRF must produce exactly 1 shared policy row, got %d", len(policies))
	}
	var rules []models.CustomRule
	if err := json.Unmarshal(policies[0].CustomRules, &rules); err != nil {
		t.Fatalf("unmarshal CSRF custom_rules: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("CSRF must contain exactly 1 shared custom rule, got %d", len(rules))
	}
	return rules
}

func TestTreatMissingAsEmpty_GeneralConditionSemantics(t *testing.T) {
	// 通用条件能力：treat_missing_as_empty=true 时左值头缺失按空字符串参与比较。
	cond := models.CustomRuleCondition{Target: "headers", HeaderName: "X-Client-Tag", Operator: "regex", Pattern: "^trusted$", Negate: true}
	plain := models.CustomRule{ID: 902, Name: "plain", Enabled: true, Conditions: []models.CustomRuleCondition{cond}, ConditionLogic: "and", Action: "block", Score: 5}
	missingSafe := cond
	missingSafe.TreatMissingAsEmpty = true
	safeRule := models.CustomRule{ID: 903, Name: "safe", Enabled: true, Conditions: []models.CustomRuleCondition{missingSafe}, ConditionLogic: "and", Action: "block", Score: 5}

	// 存量行为不变（false）：头缺失时变量集合为空，规则不命中。
	if runCSRFCorazaRule(t, []models.CustomRule{plain}, "POST", "/x", "shop.example.com", nil) {
		t.Fatal("存量 treat_missing_as_empty 缺省 false 时，缺失头不得命中规则")
	}
	// 开启 true：头缺失按空串求值，空串不匹配 ^trusted$ → !@rx 命中；值为 trusted 时不命中。
	if !runCSRFCorazaRule(t, []models.CustomRule{safeRule}, "POST", "/x", "shop.example.com", nil) {
		t.Fatal("treat_missing_as_empty=true 时缺失头应按空串求值命中否定正则")
	}
	if runCSRFCorazaRule(t, []models.CustomRule{safeRule}, "POST", "/x", "shop.example.com", map[string]string{"X-Client-Tag": "trusted"}) {
		t.Fatal("值为 trusted 时不应命中否定正则")
	}
}

func TestCSRFTemplate_OriginEnforcedInCorazaEngine(t *testing.T) {
	rules := csrfSharedRuleFromIntent(t, "")

	cases := []struct {
		name    string
		method  string
		host    string
		origin  string
		cookie  string
		wantHit bool
	}{
		{"同源表单POST放行", "POST", "shop.example.com", "https://shop.example.com", "sid=abc", false},
		{"跨站CSRF拦截", "POST", "shop.example.com", "https://evil.example.com", "sid=abc", true},
		{"no-referrer空Origin且带Cookie仍拦截", "POST", "shop.example.com", "", "sid=abc", true},
		{"后缀伪造Origin拦截", "POST", "shop.example.com", "https://shop.example.com.evil.test", "sid=abc", true},
		{"Origin大小写与端口归一放行", "POST", "shop.example.com:443", "HTTPS://SHOP.EXAMPLE.COM", "sid=abc", false},
		{"无Cookie外部回调无Origin放行", "POST", "api.example.com", "", "", false},
		{"OPTIONS预检不拦截", "OPTIONS", "shop.example.com", "https://evil.example.com", "sid=abc", false},
		{"普通GET浏览不拦截", "GET", "shop.example.com", "https://evil.example.com", "sid=abc", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := map[string]string{}
			if tc.origin != "" {
				h["Origin"] = tc.origin
			}
			if tc.cookie != "" {
				h["Cookie"] = tc.cookie
			}
			got := runCSRFCorazaRule(t, rules, tc.method, "/submit", tc.host, h)
			if got != tc.wantHit {
				t.Fatalf("CSRF rule matched=%v, want %v (method=%s host=%s origin=%q cookie=%q)", got, tc.wantHit, tc.method, tc.host, tc.origin, tc.cookie)
			}
		})
	}
}

func TestCSRFTemplate_AllRequestsStrictnessAndExemptPaths(t *testing.T) {
	rules := csrfSharedRuleFromIntent(t, `{"strictness":"all_requests","allowed_origins":["https://partner.example.com","*.cdn.example.com"],"exempt_paths":["/api/webhook"]}`)

	cases := []struct {
		name    string
		uri     string
		origin  string
		wantHit bool
	}{
		{"严格档无Cookie无Origin也拦截", "/api/order", "", true},
		{"严格档跨站拦截", "/api/order", "https://evil.test", true},
		{"豁免路径前缀放行", "/api/webhook/pay", "", false},
		{"通配白名单子域放行", "/api/order", "https://app.cdn.example.com", false},
		{"通配白名单不接受拼接前缀欺骗", "/api/order", "https://evilcdn.example.com", true},
		{"通配白名单不接受后缀欺骗", "/api/order", "https://cdn.example.com.evil.test", true},
		{"精确白名单带端口路径放行", "/api/order", "https://partner.example.com:8443/app", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := map[string]string{}
			if tc.origin != "" {
				h["Origin"] = tc.origin
			}
			got := runCSRFCorazaRule(t, rules, "POST", tc.uri, "shop.example.com", h)
			if got != tc.wantHit {
				t.Fatalf("CSRF strict rule matched=%v, want %v (uri=%s origin=%q)", got, tc.wantHit, tc.uri, tc.origin)
			}
		})
	}

	// 畸形参数校验
	for _, bad := range []string{
		`{"strictness":"weird"}`,
		`{"exempt_paths":["no-leading-slash"]}`,
		`{"exempt_paths":["/bad\"quote"]}`,
		`{"exempt_paths":["/p1","/p2","/p3","/p4","/p5","/p6","/p7","/p8","/p9"]}`,
	} {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Params[models.SecurityScenarioCSRF] = json.RawMessage(bad)
		if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCSRF, intent); err == nil {
			t.Fatalf("invalid CSRF params must be rejected: %s", bad)
		}
	}
	// 边界：恰 8 条豁免路径（与前端保存门 exemptPathsTooMany >8 上限同域）必须接受。
	ok8 := models.DefaultSecurityScenarioIntent()
	ok8.Params[models.SecurityScenarioCSRF] = json.RawMessage(`{"exempt_paths":["/p1","/p2","/p3","/p4","/p5","/p6","/p7","/p8"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCSRF, ok8); err != nil {
		t.Fatalf("8 exempt_paths must be accepted: %v", err)
	}
}

func TestHotlinkTemplate_WildcardAllowedOriginsInCoraza(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"allowed_origins":["*.partner.example.com"]}`)
	policies, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioHotlink, intent)
	if err != nil {
		t.Fatal(err)
	}
	var rules []models.CustomRule
	if err := json.Unmarshal(policies[0].CustomRules, &rules); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ref     string
		wantHit bool
	}{
		{"https://img.partner.example.com/a.jpg", false},
		// *. 子域通配只覆盖子域，不含裸 apex partner.example.com（裸域非本站且不在白名单 → 拦截）。
		{"https://partner.example.com/a.jpg", true},
		{"https://evilpartner.example.com/a.jpg", true},
		{"https://partner.example.com.evil.test/a.jpg", true},
	} {
		got := runCSRFCorazaRule(t, rules, "GET", "/a.jpg", "shop.example.com", map[string]string{"Referer": tc.ref})
		if got != tc.wantHit {
			t.Fatalf("hotlink wildcard Referer %q matched=%v, want %v", tc.ref, got, tc.wantHit)
		}
	}
}
