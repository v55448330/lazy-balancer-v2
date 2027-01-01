package services

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

func p3w3_15ExprMentionsIdent(expr ast.Expr, name string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return true
	})
	return found
}

func TestP3CustomRuleRefBranch2RuntimeControl(t *testing.T) {
	rule := models.CustomRule{
		ID: 9502, Name: "ua-ref-or-uri-prefix", Enabled: true,
		Conditions: []models.CustomRuleCondition{
			{Target: "user_agent", Operator: "equals", RefTarget: "header", RefHeaderName: "X-Expected-UA"},
			{Target: "uri", Operator: "starts_with", Pattern: "/special/"},
		},
		ConditionLogic: "or", Action: "block", Score: 5,
	}
	var sb strings.Builder
	emitCustomRules(&sb, []models.CustomRule{rule}, 0, 77)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRequestBodyAccess On\n" + sb.String()))
	if err != nil {
		t.Fatalf("compile emitted directives: %v", err)
	}
	run := func(uri string, headers map[string]string) bool {
		tx := waf.NewTransaction()
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("10.1.2.3", 5555, "127.0.0.1", 80)
		tx.ProcessURI(uri, "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", "example.com")
		for k, v := range headers {
			tx.AddRequestHeader(k, v)
		}
		return tx.ProcessRequestHeaders() != nil
	}
	if !run("/special/page", map[string]string{"User-Agent": "Other", "X-Expected-UA": "AgentBot/1.0"}) {
		t.Fatalf("branch 2 uri starts_with /special/ must block /special/page even when UA does not match ref")
	}
	if run("/static/a.jpg", map[string]string{"User-Agent": "Other", "X-Expected-UA": "AgentBot/1.0"}) {
		t.Fatalf("neither branch matches /static/a.jpg with Other UA")
	}
	if !run("/static/a.jpg", map[string]string{"User-Agent": "AgentBot/1.0", "X-Expected-UA": "AgentBot/1.0"}) {
		t.Fatalf("branch 1 user_agent equals ref header must block matching UA")
	}
}

func TestP3CustomRuleRefOrTestPinsBranch2PositiveCase(t *testing.T) {
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, "custom_rule_ref_target_test.go", nil, 0)
	if err != nil {
		t.Fatalf("parse custom_rule_ref_target_test.go: %v", err)
	}
	var target *ast.FuncDecl
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if ok && strings.Contains(fn.Name.Name, "NonHost") && strings.Contains(fn.Name.Name, "Or") {
			target = fn
			break
		}
	}
	if target == nil {
		t.Fatalf("OR-logic field-reference custom rule test function not found")
	}
	problems := []string{}
	assignedURIByVar := map[string]bool{}
	ast.Inspect(target.Body, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, lhs := range assign.Lhs {
			id, isID := lhs.(*ast.Ident)
			if isID && id.Name == "_" {
				problems = append(problems, "discards computed result into _ assignment")
			}
			if isID && i < len(assign.Rhs) {
				if call, ok := assign.Rhs[i].(*ast.CallExpr); ok {
					for _, arg := range call.Args {
						lit, ok := arg.(*ast.BasicLit)
						if ok && lit.Kind == token.STRING {
							if s, uerr := strconv.Unquote(lit.Value); uerr == nil && strings.HasPrefix(s, "/special/") {
								assignedURIByVar[id.Name] = true
							}
						}
					}
				}
			}
		}
		return true
	})
	branch2Asserted := false
	ast.Inspect(target.Body, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		for varName := range assignedURIByVar {
			if p3w3_15ExprMentionsIdent(ifs.Cond, varName) {
				branch2Asserted = true
			}
		}
		return true
	})
	if !branch2Asserted {
		problems = append(problems, "no positive assertion on a request whose URI is under /special/ (branch 2)")
	}
	if len(problems) > 0 {
		t.Fatalf("TestCustomRuleRefTarget_NonHostAndOrLogic does not pin OR branch 2: %s", strings.Join(problems, "; "))
	}
}
