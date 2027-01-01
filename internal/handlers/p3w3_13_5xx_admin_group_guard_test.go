package handlers

// admin 5xx 细节白名单的路由组政策门加固契约：
// 1) 路由组派生必须覆盖带内联中间件参数的注册形态（任意中间件参数列表），
//    不得只认「路径后紧跟 , h.Handler」的单参数调用；
// 2) 白名单中的路由处理器不得出现在 admin 以外的任何路由组（含双挂载）。

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// 独立真值源：用 AST 枚举 middleware.go 中 group.METHOD("path", ..., h.Fn) 的全部注册，
// 不依赖被测提取器自身的正则/解析实现。
func p3w13ASTRouteGroups(t *testing.T) map[string]map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join("..", "middleware", "middleware.go"), nil, 0)
	if err != nil {
		t.Fatalf("parse middleware.go: %v", err)
	}
	methods := map[string]bool{"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true}
	out := map[string]map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !methods[sel.Sel.Name] {
			return true
		}
		grp, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		last, ok := call.Args[len(call.Args)-1].(*ast.SelectorExpr)
		if !ok {
			return true
		}
		hObj, ok := last.X.(*ast.Ident)
		if !ok || hObj.Name != "h" {
			return true
		}
		fn := last.Sel.Name
		if out[fn] == nil {
			out[fn] = map[string]bool{}
		}
		out[fn][grp.Name] = true
		return true
	})
	if len(out) < 50 {
		t.Fatalf("AST 路由表解析只命中 %d 个 handler——真值源提取退化", len(out))
	}
	return out
}

func TestRouteGroupRegistrationsCoverMiddlewareWrappedHandlers(t *testing.T) {
	want := p3w13ASTRouteGroups(t)
	got := caddyRouteGroupRegistrations(t)

	wrappedPairs := 0
	var missing []string
	for fn, groups := range want {
		for grp := range groups {
			wrappedPairs++
			if !got[fn][grp] {
				missing = append(missing, fn+"@"+grp)
			}
		}
	}
	if len(missing) > 0 {
		t.Errorf("caddyRouteGroupRegistrations 漏掉 %d/%d 条真实路由注册（多为带内联中间件参数的注册），例如：%s",
			len(missing), wrappedPairs, strings.Join(missing[:min(12, len(missing))], ", "))
	}
}

func TestAdminBusiness5xxWhitelistHandlersOnlyRegisteredInAdmin(t *testing.T) {
	astGroups := p3w13ASTRouteGroups(t)
	registrations := caddyRouteGroupRegistrations(t)
	checked := 0
	for key := range adminBusiness5xxDetailFunctions {
		_, fn, ok := strings.Cut(key, ":")
		if !ok || fn == "" {
			continue
		}
		// 无独立路由入口的内部辅助函数由调用方处理器承载政策，跳过路由组断言。
		if len(astGroups[fn]) == 0 {
			continue
		}
		checked++
		groups := registrations[fn]
		if !groups["admin"] {
			t.Errorf("白名单处理器 %q 在 admin 组无有效注册（解析结果 %v）", fn, groups)
		}
		for grp := range groups {
			if grp != "admin" {
				t.Errorf("白名单处理器 %q 额外注册在非 admin 组 %q——5xx 内部细节会暴露给非管理员", fn, grp)
			}
		}
	}
	if checked < 7 {
		t.Fatalf("仅核对 %d 个路由处理器（<7）——真值源对照异常", checked)
	}
}
