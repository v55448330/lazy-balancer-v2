package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

var p3w3_10DirectHandlerMethods = map[string]bool{
	"BindRuleToPolicy":         true,
	"DeleteSecurityPolicy":     true,
	"CreateSecurityPolicy":     true,
	"UpdateSecurityPolicy":     true,
	"DeleteSecurityCustomRule": true,
	"DeleteSecurityBlockPage":  true,
	"DeleteRule":               true,
}

// p3w3_10FuncDrivesHandlersReports：函数体内直接经生产路由 ServeHTTP（或直接调用生产 handler
// 方法）发起请求，且不在测试体内自行开启 SQL 写事务模拟生产事务。
func p3w3_10FuncDrivesHandlersReports(fn *ast.FuncDecl) (callsHandler bool, opensRawTx bool) {
	if fn == nil || fn.Body == nil {
		return false, false
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "ServeHTTP" || p3w3_10DirectHandlerMethods[sel.Sel.Name] {
			callsHandler = true
		}
		if sel.Sel.Name == "Begin" || sel.Sel.Name == "BeginTx" {
			opensRawTx = true
		}
		return true
	})
	return callsHandler, opensRawTx
}

func p3w3_10FindTestFunc(t *testing.T, fset *token.FileSet, files map[string]*ast.File, name string) *ast.FuncDecl {
	t.Helper()
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Name.Name == name {
				return fn
			}
		}
	}
	t.Fatalf("test function %s not found", name)
	return nil
}

func TestP3RaceRegressionTestsDriveRealHandlers(t *testing.T) {
	fset := token.NewFileSet()
	files := make(map[string]*ast.File)
	for _, path := range []string{
		"security_regression_01_test.go",
		"security_regression_03_test.go",
		"security_regression_04_test.go",
		"security_regression_15_test.go",
	} {
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		files[path] = f
	}

	targets := []string{
		"TestBindDeleteRace_immediateTxBlocksConcurrentDelete",
		"TestDeleteCustomRuleRace_immediateTxBlocksConcurrentPolicyEnable",
		"TestDeleteBlockPageRace_immediateTxBlocksConcurrentPolicyEnable",
		"TestPolicyWriteTx_immediateTxBlocksConcurrentRuleDelete",
		"TestBindRuleToPolicy_concurrentRuleDeleteLeavesNoDanglingBinding",
	}
	for _, name := range targets {
		callsHandler, opensRawTx := p3w3_10FuncDrivesHandlersReports(p3w3_10FindTestFunc(t, fset, files, name))
		if !callsHandler || opensRawTx {
			t.Errorf("%s must race real production route/handler calls on both sides without hand-written SQL transactions in the test body: got calls_production_handler_or_route=%v opens_raw_sql_tx=%v",
				name, callsHandler, opensRawTx)
		}
	}
}

func TestP3RaceHandlerContractPredicateControl(t *testing.T) {
	fset := token.NewFileSet()
	src := `package handlers
import ("net/http/httptest"; "lazy-balancer-v2/internal/db")
func GoodCase() { rec := httptest.NewRecorder(); router.ServeHTTP(rec, req); _ = db.DB.QueryRow("SELECT 1") }
func BadCase() { tx, _ := db.DB.BeginTx(ctx, nil); tx.Exec("DELETE FROM lb_rules") }
`
	f, err := parser.ParseFile(fset, "fixture_test.go", src, 0)
	if err != nil {
		t.Fatalf("parse synthetic source: %v", err)
	}
	files := map[string]*ast.File{"fixture_test.go": f}

	goodCalls, goodTx := p3w3_10FuncDrivesHandlersReports(p3w3_10FindTestFunc(t, fset, files, "GoodCase"))
	if !goodCalls || goodTx {
		t.Fatalf("predicate misjudged real-route function: calls=%v rawTx=%v", goodCalls, goodTx)
	}
	badCalls, badTx := p3w3_10FuncDrivesHandlersReports(p3w3_10FindTestFunc(t, fset, files, "BadCase"))
	if badCalls || !badTx {
		t.Fatalf("predicate misjudged raw-SQL-transaction function: calls=%v rawTx=%v", badCalls, badTx)
	}

	// 仓库内既有直接走真实路由、不开 SQL 事务的用例也必须被判定为合规。
	realFile, err := parser.ParseFile(fset, "security_regression_15_test.go", nil, 0)
	if err != nil {
		t.Fatalf("parse security_regression_15_test.go: %v", err)
	}
	calls, rawTx := p3w3_10FuncDrivesHandlersReports(p3w3_10FindTestFunc(t, fset, map[string]*ast.File{"security_regression_15_test.go": realFile}, "TestListSecurityEvents_hugePageDoesNot500"))
	if !calls || rawTx {
		t.Fatalf("existing real-route test misjudged: calls=%v rawTx=%v", calls, rawTx)
	}
}
