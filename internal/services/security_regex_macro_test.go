package services

// coraza v3.8.2 行为变化：@rx 运算符开始做 %{...} 宏展开（v3.8.1 不展开）。
// 1) 引擎级事实钉测试：合法变量名的宏在运行期展开为变量值，字面文本不再自匹配；
// 2) 写侧口径：宏无转义形态（%%{ 与 \%{ 都会展开），合法变量宏在保存侧拒绝，
//    非法变量名（如 %{2}）引擎按普通正则保留字面量，不受影响。

import (
	"errors"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

// runRxMacroTransaction 把宏规则指令送入真实引擎并返回 URI 是否被中断。
func runRxMacroTransaction(t *testing.T, uri string) bool {
	t.Helper()
	directives := strings.Join([]string{
		"SecRuleEngine On",
		`SecAction "id:1,phase:1,nolog,pass,setvar:tx.blocked_path=secret"`,
		`SecRule REQUEST_URI "@rx ^/api/%{TX.blocked_path}$" "id:2,phase:1,deny,log"`,
	}, "\n")
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		t.Fatalf("引擎必须接受带宏的正则规则: %v", err)
	}
	tx := waf.NewTransaction()
	defer func() { _ = tx.Close() }()
	tx.ProcessConnection("10.0.0.1", 5555, "127.0.0.1", 80)
	tx.ProcessURI(uri, "GET", "HTTP/1.1")
	return tx.ProcessRequestHeaders() != nil
}

// 事实钉测试：3.8.2 下正则模式里的 %{TX.blocked_path} 按变量值展开命中
// /api/secret，字面文本不再自匹配（变量未设置时展开为空串的行为由
// coraza 上游 rx_macro_test.go 覆盖）。
func TestEngineBehavior_rxOperatorExpandsMacros(t *testing.T) {
	if !runRxMacroTransaction(t, "/api/secret") {
		t.Fatalf("正则模式中的宏必须按变量值展开并命中 /api/secret")
	}
	if runRxMacroTransaction(t, "/api/other") {
		t.Fatalf("宏展开后不得命中无关 URI")
	}
	if runRxMacroTransaction(t, "/api/%{TX.blocked_path}") {
		t.Fatalf("3.8.2 起宏字面文本不再自匹配（模式被展开）")
	}
}

// 写侧口径：合法变量宏拒绝；非法变量名（引擎保留字面量）放行；
// 非 regex 运算符维持既有一律拒绝。
func TestValidateCustomRulePattern_regexMacroRejection(t *testing.T) {
	cases := []struct {
		name     string
		operator string
		pattern  string
		wantErr  bool
	}{
		{"合法变量宏", "regex", "^/api/%{TX.blocked_path}$", true},
		{"合法变量宏无键", "regex", "%{REQUEST_URI}", true},
		{"宏混在字符类外", "regex", "a%{TX.a}b", true},
		{"量化花括号保留", "regex", "a%{2}", false},
		{"未知变量名保留", "regex", "%{notavar.x}", false},
		{"无宏正则", "regex", "^/api/v2$", false},
		{"非 regex 一律拒绝", "contains", "%{2}", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateCustomRulePattern(tc.operator, tc.pattern)
			if tc.wantErr && err == nil {
				t.Fatalf("operator=%s pattern=%q 必须被写侧拒绝", tc.operator, tc.pattern)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("operator=%s pattern=%q 必须放行，得到: %v", tc.operator, tc.pattern, err)
			}
		})
	}
}

// 校验失败必须是稳定键（键 + 条件序号下发，前端按界面语言渲染）。
func TestValidateConditions_regexMacroRejectionKeyed(t *testing.T) {
	err := validateConditions([]models.CustomRuleCondition{
		{Target: "uri", Operator: "regex", Pattern: "^/api/%{TX.blocked_path}$"},
	}, customRuleMaxPatternBytes)
	if err == nil {
		t.Fatal("合法变量宏必须被拒绝")
	}
	var keyed *ValidationError
	if !errors.As(err, &keyed) || keyed.Key != "security.customRuleCondPatternRegexMacro" {
		t.Fatalf("拒绝必须是带序号稳定键 security.customRuleCondPatternRegexMacro，得到: %#v", err)
	}
	if len(keyed.Args) != 1 || keyed.Args[0] != 1 {
		t.Fatalf("键参数必须是条件序号 1，得到: %#v", keyed.Args)
	}
}
