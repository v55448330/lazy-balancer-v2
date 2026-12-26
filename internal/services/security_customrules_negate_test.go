package services

// 自定义规则条件的「不匹配」（negate）开关三侧一致性：
//   - 存储缺省=false，渲染逐字节不变；
//   - negate=true = 该条件判定结果取非，对全部算子统一生效（Coraza 算子前置 !，
//     internal/corazawaf/rule.go executeOperator 按值翻转算子结果）；与「不属于」
//     叠加即双重否定（=属于），不特殊处理；
//   - 策略测试模拟按同一判据求值（面板 vs 活引擎逐形态对照），取反正则与引擎
//     !@rx 同口径：解析期给模式加 (?-m)（internal/seclang/rule_parser.go）。

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

// ---------- 渲染形状（发射文本逐字节） ----------

func TestCustomRuleNegate_rendering(t *testing.T) {
	cases := []struct {
		name string
		cond models.CustomRuleCondition
		want string
	}{
		{"contains 取反", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/admin", Negate: true}, `REQUEST_URI "!@contains /admin"`},
		{"regex 取反", models.CustomRuleCondition{Target: "uri", Operator: "regex", Pattern: `^/adm`, Negate: true}, `REQUEST_URI "!@rx ^/adm"`},
		{"equals 取反", models.CustomRuleCondition{Target: "args", Operator: "equals", Pattern: "debug=1", Negate: true}, `ARGS "!@streq debug=1"`},
		{"starts_with 取反", models.CustomRuleCondition{Target: "user_agent", Operator: "starts_with", Pattern: "curl", Negate: true}, `REQUEST_HEADERS:User-Agent "!@beginsWith curl"`},
		{"方法 属于+取反", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET,POST", Negate: true}, `REQUEST_METHOD "!@rx ^(?:GET|POST)$"`},
		{"方法 不属于+取反=属于", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "DELETE", Negate: true}, `REQUEST_METHOD "@rx ^(?:DELETE)$"`},
		{"来源 IP 属于+取反", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.5", Negate: true}, `REMOTE_ADDR "!@ipListFast `},
		{"来源 IP 不属于+取反=属于", models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", Pattern: "10.0.0.0/8", Negate: true}, `REMOTE_ADDR "@ipListFast `},
	}
	for _, c := range cases {
		got := emitSingleRule(customRuleFor(601, "and", c.cond))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s：发射形状不含 %s：\n%s", c.name, c.want, got)
		}
	}
	// 存量形态（negate 缺省 false）逐字节不变：与既有算子写法完全一致，无 ! 前缀。
	for _, c := range []struct {
		name string
		cond models.CustomRuleCondition
		want string
	}{
		{"contains 缺省", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/admin"}, `REQUEST_URI "@contains /admin"`},
		{"方法 属于", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET"}, `REQUEST_METHOD "@rx ^(?:GET)$"`},
		{"方法 不属于", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "DELETE"}, `REQUEST_METHOD "!@rx ^(?:DELETE)$"`},
	} {
		got := emitSingleRule(customRuleFor(602, "and", c.cond))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s：缺省渲染必须与改动前逐字节一致：\n%s", c.name, got)
		}
	}
	// 文本算子缺省不得带否定前缀（「不属于」缺省形态本就发射 !@rx，勿纳入此断言）。
	if got := emitSingleRule(customRuleFor(602, "and", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/admin"})); strings.Contains(got, "!@contains") {
		t.Errorf("contains 缺省渲染不得带否定前缀：\n%s", got)
	}
	// OR 分支同样携带取反算子。
	or := emitSingleRule(customRuleFor(603, "or", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/x", Negate: true}))
	if !strings.Contains(or, `"!@contains /x"`) {
		t.Errorf("OR 分支取反：发射形状不含 !@contains：\n%s", or)
	}
}

// ---------- 引擎行为（真实 coraza 事务） ----------

func TestCustomRuleNegate_engineBehavior(t *testing.T) {
	withIPListDataDir(t)
	type tc struct {
		name string
		cond models.CustomRuleCondition
		req  sampleRequest
		want bool
	}
	cases := []tc{
		{"contains 取反 命中", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/admin", Negate: true}, sampleRequest{Method: "GET", URI: "/other", ClientIP: "10.0.0.1"}, true},
		{"contains 取反 不命中", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/admin", Negate: true}, sampleRequest{Method: "GET", URI: "/admin/x", ClientIP: "10.0.0.1"}, false},
		{"equals 取反 命中", models.CustomRuleCondition{Target: "args", Operator: "equals", Pattern: "debug=1", Negate: true}, sampleRequest{Method: "GET", URI: "/?x=1", ClientIP: "10.0.0.1"}, true},
		{"starts_with 取反 命中", models.CustomRuleCondition{Target: "user_agent", Operator: "starts_with", Pattern: "curl", Negate: true}, sampleRequest{Method: "GET", URI: "/", ClientIP: "10.0.0.1", Headers: map[string]string{"User-Agent": "Mozilla/5.0"}}, true},
		{"starts_with 取反 不命中", models.CustomRuleCondition{Target: "user_agent", Operator: "starts_with", Pattern: "curl", Negate: true}, sampleRequest{Method: "GET", URI: "/", ClientIP: "10.0.0.1", Headers: map[string]string{"User-Agent": "curl/8"}}, false},
		{"方法 属于+取反", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET,POST", Negate: true}, sampleRequest{Method: "DELETE", URI: "/x", ClientIP: "10.0.0.1"}, true},
		{"方法 属于+取反 不命中", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET,POST", Negate: true}, sampleRequest{Method: "GET", URI: "/x", ClientIP: "10.0.0.1"}, false},
		{"方法 不属于+取反=属于", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "DELETE", Negate: true}, sampleRequest{Method: "DELETE", URI: "/x", ClientIP: "10.0.0.1"}, true},
		{"方法 不属于+取反 不命中", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "DELETE", Negate: true}, sampleRequest{Method: "GET", URI: "/x", ClientIP: "10.0.0.1"}, false},
		{"来源 IP 属于+取反 命中", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.0/24", Negate: true}, sampleRequest{Method: "GET", URI: "/x", ClientIP: "10.0.0.1"}, true},
		{"来源 IP 属于+取反 不命中", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.0/24", Negate: true}, sampleRequest{Method: "GET", URI: "/x", ClientIP: "203.0.113.5"}, false},
		{"来源 IP 不属于+取反=属于 命中", models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", Pattern: "10.0.0.0/8", Negate: true}, sampleRequest{Method: "GET", URI: "/x", ClientIP: "10.1.2.3"}, true},
		{"来源 IP 不属于+取反=属于 不命中", models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", Pattern: "10.0.0.0/8", Negate: true}, sampleRequest{Method: "GET", URI: "/x", ClientIP: "203.0.113.5"}, false},
		// 多值目标按值翻转：任一取值取反命中即命中（args 双参数，仅一个不含模式）。
		{"多值 取反按值翻转", models.CustomRuleCondition{Target: "args", Operator: "contains", Pattern: "1", Negate: true}, sampleRequest{Method: "GET", URI: "/?a=1&b=2", ClientIP: "10.0.0.1"}, true},
		{"多值 取反全含才不命中", models.CustomRuleCondition{Target: "args", Operator: "contains", Pattern: "1", Negate: true}, sampleRequest{Method: "GET", URI: "/?a=1&c=1", ClientIP: "10.0.0.1"}, false},
	}
	for _, c := range cases {
		_, matched := runRuleAgainstRequest(t, customRuleFor(701, "and", c.cond), c.req)
		if matched != c.want {
			t.Errorf("%s：引擎命中=%v want %v", c.name, matched, c.want)
		}
	}
}

// TestCustomRuleNegate_regexMultilineFlag 引擎对 !@rx 的模式加 (?-m)（整值锚定，
// internal/seclang/rule_parser.go）：否定形态下 ^x$ 不再按行锚定。判别取值用查询参数
// %0A（URL 解码出换行、ARGS 单值）：肯定形态按行命中 x\ny，否定形态整值不命中 →
// 取反规则命中。
func TestCustomRuleNegate_regexMultilineFlag(t *testing.T) {
	req := sampleRequest{Method: "GET", URI: "/?a=x%0Ay", ClientIP: "10.0.0.1"}
	negated := customRuleFor(702, "and", models.CustomRuleCondition{Target: "args", Operator: "regex", Pattern: "^x$", Negate: true})
	if _, matched := runRuleAgainstRequest(t, negated, req); !matched {
		t.Fatalf("!@rx 应按整值锚定（x\\ny 不命中肯定式 → 取反规则命中）")
	}
	positive := customRuleFor(703, "and", models.CustomRuleCondition{Target: "args", Operator: "regex", Pattern: "^x$"})
	if _, posMatched := runRuleAgainstRequest(t, positive, req); !posMatched {
		t.Fatalf("前置失效：肯定式 @rx ^x$ 应按行命中 x\\ny（(?sm) 口径）")
	}
}

// ---------- 面板 vs 活引擎一致性 ----------

// negateSeedRule 把一条规则种进策略 1（模拟面板的装载路径走库行 JSON）。
func negateSeedRule(t *testing.T, logic string, conds []models.CustomRuleCondition) {
	t.Helper()
	raw, err := jsonMarshalConditions(conds)
	if err != nil {
		t.Fatalf("marshal conditions: %v", err)
	}
	siteTestSeed(t, `UPDATE security_custom_rules SET condition_logic=?, conditions=? WHERE id=1`, logic, raw)
}

func TestSimulateRuleSecurity_negateMatchesEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	withIPListDataDir(t)
	type tc struct {
		name    string
		conds   []models.CustomRuleCondition
		req     CustomRuleSampleRequest
		wantHit bool
	}
	cases := []tc{
		{"contains 取反 命中", []models.CustomRuleCondition{{Target: "uri", Operator: "contains", Pattern: "/admin", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/other", ClientIP: "10.0.0.1"}, true},
		{"contains 取反 不命中", []models.CustomRuleCondition{{Target: "uri", Operator: "contains", Pattern: "/admin", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/admin/x", ClientIP: "10.0.0.1"}, false},
		{"regex 取反 命中", []models.CustomRuleCondition{{Target: "uri", Operator: "regex", Pattern: `^/adm`, Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/list", ClientIP: "10.0.0.1"}, true},
		{"equals 取反 命中", []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "debug=1", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/?x=1", ClientIP: "10.0.0.1"}, true},
		{"starts_with 取反 不命中", []models.CustomRuleCondition{{Target: "user_agent", Operator: "starts_with", Pattern: "curl", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "10.0.0.1", Headers: []CustomRuleSampleHeader{{Name: "User-Agent", Value: "curl/8"}}}, false},
		{"方法 属于+取反 命中", []models.CustomRuleCondition{{Target: "method", Operator: "in", Pattern: "GET,POST", Negate: true}}, CustomRuleSampleRequest{Method: "DELETE", URI: "/x", ClientIP: "10.0.0.1"}, true},
		{"方法 不属于+取反=属于 命中", []models.CustomRuleCondition{{Target: "method", Operator: "not_in", Pattern: "DELETE", Negate: true}}, CustomRuleSampleRequest{Method: "DELETE", URI: "/x", ClientIP: "10.0.0.1"}, true},
		{"方法 不属于+取反 不命中", []models.CustomRuleCondition{{Target: "method", Operator: "not_in", Pattern: "DELETE", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/x", ClientIP: "10.0.0.1"}, false},
		{"来源 IP 属于+取反 命中", []models.CustomRuleCondition{{Target: "client_ip", Operator: "in", Pattern: "203.0.113.0/24", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/x", ClientIP: "10.0.0.1"}, true},
		{"来源 IP 不属于+取反=属于 命中", []models.CustomRuleCondition{{Target: "client_ip", Operator: "not_in", Pattern: "10.0.0.0/8", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/x", ClientIP: "10.1.2.3"}, true},
		{"来源 IP 不属于+取反=属于 不命中", []models.CustomRuleCondition{{Target: "client_ip", Operator: "not_in", Pattern: "10.0.0.0/8", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/x", ClientIP: "203.0.113.5"}, false},
		// 引擎 !@rx 模式加 (?-m)（整值锚定）：面板正则须同口径编译，否则取反形态
		// 会把按行命中的取值误判成不命中。
		{"正则取反 整值锚定", []models.CustomRuleCondition{{Target: "args", Operator: "regex", Pattern: "^x$", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/?a=x%0Ay", ClientIP: "10.0.0.1"}, true},
		{"正则肯定 按行锚定", []models.CustomRuleCondition{{Target: "args", Operator: "regex", Pattern: "^x$"}}, CustomRuleSampleRequest{Method: "GET", URI: "/?a=x%0Ay", ClientIP: "10.0.0.1"}, true},
		{"AND 链含取反 整链命中", []models.CustomRuleCondition{{Target: "uri", Operator: "contains", Pattern: "/admin"}, {Target: "method", Operator: "in", Pattern: "GET", Negate: true}}, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "10.0.0.1"}, true},
		{"AND 链含取反 整链不命中", []models.CustomRuleCondition{{Target: "uri", Operator: "contains", Pattern: "/admin"}, {Target: "method", Operator: "in", Pattern: "GET", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/admin/x", ClientIP: "10.0.0.1"}, false},
		{"OR 分支取反 命中", []models.CustomRuleCondition{{Target: "method", Operator: "in", Pattern: "POST"}, {Target: "uri", Operator: "contains", Pattern: "/admin", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/other", ClientIP: "10.0.0.1"}, true},
		// 多值按值翻转：/?a=1&b=2 只有一个参数含 1 → 取反命中。
		{"多值 取反按值翻转", []models.CustomRuleCondition{{Target: "args", Operator: "contains", Pattern: "1", Negate: true}}, CustomRuleSampleRequest{Method: "GET", URI: "/?a=1&b=2", ClientIP: "10.0.0.1"}, true},
		{"negate=false 回归=肯定命中", []models.CustomRuleCondition{{Target: "uri", Operator: "contains", Pattern: "/admin"}}, CustomRuleSampleRequest{Method: "GET", URI: "/admin/x", ClientIP: "10.0.0.1"}, true},
		{"negate=false 回归=肯定不命中", []models.CustomRuleCondition{{Target: "uri", Operator: "contains", Pattern: "/admin"}}, CustomRuleSampleRequest{Method: "GET", URI: "/other", ClientIP: "10.0.0.1"}, false},
	}
	for _, c := range cases {
		logic := "and"
		if strings.Contains(c.name, "OR") {
			logic = "or"
		}
		negateSeedRule(t, logic, c.conds)
		siteTestSeed(t, `UPDATE security_policies SET custom_rules='[1]' WHERE id=1`)
		p := policyByID(t, 1)
		res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, c.req)
		panelHit := false
		var panelConds []CustomRuleConditionResult
		for _, pol := range res.Policies {
			for _, r := range pol.Rules {
				if r.IsCustom && r.RuleID == 1+10000 {
					panelHit = true
					panelConds = r.Conditions
				}
			}
		}
		// 引擎侧：同一条规则发射进真实事务。
		engineConds := make([]models.CustomRuleCondition, len(c.conds))
		copy(engineConds, c.conds)
		_, engineMatched := runRuleAgainstRequest(t, customRuleFor(1, logic, engineConds...), sampleRequest{
			Method: c.req.Method, URI: c.req.URI, ClientIP: c.req.ClientIP, Body: c.req.Body,
		})
		if engineMatched != panelHit {
			t.Errorf("%s：引擎命中=%v 面板命中=%v 不一致", c.name, engineMatched, panelHit)
		}
		if panelHit != c.wantHit {
			t.Errorf("%s：命中=%v want %v（条件明细 %+v）", c.name, panelHit, c.wantHit, panelConds)
		}
		// 结果逐条件携带取反标记（界面摘要据此可见）。
		for _, cc := range panelConds {
			if cc.Negated != c.conds[cc.Index].Negate {
				t.Errorf("%s：条件 %d 取反标记=%v want %v", c.name, cc.Index, cc.Negated, c.conds[cc.Index].Negate)
			}
		}
	}
}

// jsonMarshalConditions 测试缝：条件数组 → 库行 JSON 文本。
func jsonMarshalConditions(conds []models.CustomRuleCondition) (string, error) {
	b, err := json.Marshal(conds)
	return string(b), err
}
