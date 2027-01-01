package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// 策略写侧缺省值的机器守卫（AST，不钉源码字面量）：创建/更新归一函数、拆分
// 闭包 completeChild 与 cc_session_ua_threshold 的归一实参必须引用 db.Default*
// 治理常量，禁止整数缺省字面量回流。
//
// 背景：治理常量调整（人机有效期 30→15、4xx 比例 70→80）时阶段归零与惰性判定
// 改了常量，写侧缺省函数与拆分闭包仍是旧字面量——API/MCP 省略字段落到旧值、
// 存量 mixed 拆分出的子策略带旧配置，而 db_truth_defaults 的字面量通道只扫
// 字符串/ int64(n) 换算，抓不到这类裸整数。
const securitySourceForDefaultsGuard = "security.go"

// governedWriteSideDefaultFuncs 首个 return（缺省回落路径）必须是 db.Default*
// 选择器的归一函数；后续 return 是合法域透传/上界钳制，整数字面量合法。
var governedWriteSideDefaultFuncs = map[string]bool{
	"humanTTLOrDefault":   true,
	"ccRPSLimitOrDefault": true,
	"ccWindowOrDefault":   true,
	"cc4xxRatioOrDefault": true,
}

// governedSpecFields 拆分闭包里受治理的 spec 字段 → 整数缺省必须引用的常量名
// （stage2 分支从父策略取值 p.XXX 合法，不在此拦）。
var governedSpecFields = map[string]string{
	"spec.humanTTL":    "db.DefaultHumanVerifyTTL",
	"spec.ccRPS":       "db.DefaultCCRPSLimit",
	"spec.ccWindow":    "db.DefaultCCRPSWindow",
	"spec.cc4xx":       "db.DefaultCC4xxRatio",
	"spec.ccUASession": "db.DefaultCCSessionUAThreshold",
}

// governedCallDefaultArgs 形如 fn(v, <缺省>) 的第二实参必须引用的常量名。
var governedCallDefaultArgs = map[string]string{
	"ccIntOrDefault": "db.DefaultCCSessionUAThreshold",
}

func TestSecurityPolicyWriteSideDefaults_bindGovernedConstants(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, securitySourceForDefaultsGuard, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", securitySourceForDefaultsGuard, err)
	}
	selectorName := func(expr ast.Expr) string {
		if sel, ok := expr.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok {
				return x.Name + "." + sel.Sel.Name
			}
		}
		return ""
	}
	selectorValue := func(expr ast.Expr) string {
		if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
			// new(db.DefaultX) 形态取实参。
			return selectorName(call.Args[0])
		}
		return selectorName(expr)
	}
	isIntLiteral := func(expr ast.Expr) bool {
		lit, ok := expr.(*ast.BasicLit)
		return ok && lit.Kind == token.INT
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncDecl:
			if n.Body == nil || !governedWriteSideDefaultFuncs[n.Name.Name] {
				return true
			}
			var first *ast.ReturnStmt
			ast.Inspect(n.Body, func(inner ast.Node) bool {
				if _, isNested := inner.(*ast.FuncLit); isNested {
					return false
				}
				if ret, ok := inner.(*ast.ReturnStmt); ok && first == nil {
					first = ret
				}
				return true
			})
			if first == nil || len(first.Results) != 1 {
				t.Errorf("%s: %s 缺少单值 return（缺省回落路径形态变了，守卫需同步）", fset.Position(n.Pos()), n.Name.Name)
				return true
			}
			if got := selectorName(first.Results[0]); !strings.HasPrefix(got, "db.Default") {
				t.Errorf("%s: %s 缺省回落返回 %s（应引用 db.Default* 治理常量）",
					fset.Position(first.Pos()), n.Name.Name, governedExprText(first.Results[0]))
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				name := selectorName(lhs)
				want, ok := governedSpecFields[name]
				if !ok || i >= len(n.Rhs) {
					continue
				}
				got := selectorName(n.Rhs[i])
				if isIntLiteral(n.Rhs[i]) {
					t.Errorf("%s: %s 赋值整数缺省 %s（应引用 %s）",
						fset.Position(n.Pos()), name, governedExprText(n.Rhs[i]), want)
					continue
				}
				// 跳过 stage2 分支从父策略 p.XXX 复制的取值，只核对缺省分支绑定的常量名。
				if strings.HasPrefix(got, "p.") {
					continue
				}
				if got != want {
					t.Errorf("%s: %s 赋值常量 %s（应精确引用 %s）",
						fset.Position(n.Pos()), name, governedExprText(n.Rhs[i]), want)
				}
			}
		case *ast.CallExpr:
			fn, ok := n.Fun.(*ast.Ident)
			if !ok || len(n.Args) != 2 {
				return true
			}
			want, ok := governedCallDefaultArgs[fn.Name]
			if !ok {
				return true
			}
			// 第二实参是变量形参（透传 def）时不算回流。
			if _, isIdent := n.Args[1].(*ast.Ident); isIdent {
				return true
			}
			if got := selectorValue(n.Args[1]); got != want {
				t.Errorf("%s: %s 缺省实参 %s（应引用 %s）",
					fset.Position(n.Pos()), fn.Name, governedExprText(n.Args[1]), want)
			}
		}
		return true
	})
}

// governedExprText 把 AST 节点还原成紧凑文本（仅用于失败消息）。
func governedExprText(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return e.Value
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return governedExprText(e.X) + "." + e.Sel.Name
	case *ast.CallExpr:
		return governedExprText(e.Fun) + "(...)"
	default:
		return "<expr>"
	}
}
