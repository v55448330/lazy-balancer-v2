package services

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func TestPermissionFailureTests_guardRootBeforeChmod(t *testing.T) {
	targets := map[string][]string{
		"crawlerbot_update_test.go": {
			"TestCrawlerUpdate_partialCommitFailureMessage",
			"TestPrimeCrawlerIPLists_partialFailureKeepsSnapshotAndHeals",
		},
		"crs_rule_index_test.go": {"TestBuildCRSRuleIndex_logsReadFailure"},
		"crsinstall_test.go": {
			"TestCopyDir_copiesProbeLastSoPartialTreeFailsGate",
			"TestMoveTree_copyFallbackLeavesNoPartialTreeOnFailure",
		},
	}
	for path, names := range targets {
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, name := range names {
			var fn *ast.FuncDecl
			for _, decl := range parsed.Decls {
				if candidate, ok := decl.(*ast.FuncDecl); ok && candidate.Name.Name == name {
					fn = candidate
					break
				}
			}
			if fn == nil {
				t.Errorf("%s: missing %s", path, name)
				continue
			}
			var chmodPos token.Pos
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "os" && sel.Sel.Name == "Chmod" {
					if chmodPos == token.NoPos {
						chmodPos = call.Pos()
					}
				}
				return true
			})
			// 逐个 os.Geteuid() 调用核验：不得被裸赋值/裸语句丢弃返回值，必须位于
			// if 条件内且该 if 分支体含 t.Skip/t.Skipf，并在 Chmod 之前完成保护。
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				assign, ok := node.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for _, rhs := range assign.Rhs {
					if call, ok := rhs.(*ast.CallExpr); ok && isOSEGeteuid(call) {
						t.Errorf("%s: %s must not discard os.Geteuid() result in assignment (must guard with if os.Geteuid() == 0 { t.Skip })", path, name)
					}
				}
				return true
			})
			guardedRootBeforeChmod := false
			for _, stmt := range fn.Body.List {
				ifExpr, ok := stmt.(*ast.IfStmt)
				if !ok || !condCallsGeteuid(ifExpr.Cond) {
					continue
				}
				hasSkip := false
				ast.Inspect(ifExpr.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf") {
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == "t" {
							hasSkip = true
						}
					}
					return true
				})
				if hasSkip && (chmodPos == token.NoPos || ifExpr.End() < chmodPos) {
					guardedRootBeforeChmod = true
				}
			}
			if chmodPos == token.NoPos || !guardedRootBeforeChmod {
				t.Errorf("%s: %s must skip root before relying on permission-bit failure", path, name)
			}
		}
	}
}
func isOSEGeteuid(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Geteuid" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "os"
}

func condCallsGeteuid(cond ast.Expr) bool {
	found := false
	ast.Inspect(cond, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && isOSEGeteuid(call) {
			found = true
		}
		return !found
	})
	return found
}
