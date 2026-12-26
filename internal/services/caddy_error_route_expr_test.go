package services

// 拦截页错误路由表达式的真实编译求值门禁：caddyhttp.MatchExpression 真实编译
// 渲染产物中的表达式，并按错误路由运行时的占位符来源（WithError 注入的
// {http.error.status_code}/{http.error.message}）真实求值。字符串形状断言
// 不构成行为验证，本文件保证：coraza 升级把中断消息从「interruption
// triggered」变为「interruption triggered by rule <id> (<action>)」后，兜底
// 403 与逐策略归因路由仍然命中，且与 WAF 无关的 403 不被误捕。

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// evalErrorRouteExpression 按 Caddy 错误路由的运行时形态编译并求值表达式：
// replacer 与错误信息经 HTTPErrorConfig.WithError 注入请求上下文，与
// server.go 处理 errors.routes 时完全一致。
func evalErrorRouteExpression(t *testing.T, expr string, statusCode int, message string) bool {
	t.Helper()
	caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	matcher := &caddyhttp.MatchExpression{Expr: expr}
	if err := matcher.Provision(caddyCtx); err != nil {
		t.Fatalf("编译表达式失败: %q: %v", expr, err)
	}
	req, err := http.NewRequest(http.MethodGet, "http://lb.test/", nil)
	if err != nil {
		t.Fatalf("构造请求失败: %v", err)
	}
	repl := caddy.NewReplacer()
	req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))
	req = (&caddyhttp.HTTPErrorConfig{}).WithError(req, caddyhttp.HandlerError{
		Err: errors.New(message), StatusCode: statusCode, ID: "expr-eval-test",
	})
	return matcher.Match(req)
}

// 兜底 403 表达式必须同时命中 coraza v3.8.1 的缺省中断文本与 v3.8.2 起的
// 带归因文本（前缀匹配）；与 WAF 无关的 403 与其它状态码不得命中。
func TestInterruption403Expression_matchesRuleAttributedText(t *testing.T) {
	if !evalErrorRouteExpression(t, securityInterruption403Expression, 403, "interruption triggered") {
		t.Fatalf("403 兜底表达式必须命中旧中断文本")
	}
	if !evalErrorRouteExpression(t, securityInterruption403Expression, 403, "interruption triggered by rule 949110 (deny)") {
		t.Fatalf("403 兜底表达式必须命中 v3.8.2 带归因中断文本（interruption triggered by rule <id> (<action>)）")
	}
	for _, tc := range []struct {
		code int
		msg  string
	}{
		{403, "upstream read error"},
		{403, "interruption"},
		{500, "interruption triggered by rule 949110 (deny)"},
	} {
		if evalErrorRouteExpression(t, securityInterruption403Expression, tc.code, tc.msg) {
			t.Fatalf("非 WAF 错误不得命中兜底表达式: code=%d msg=%q", tc.code, tc.msg)
		}
	}
}

// 归因路由表达式（合成码 483 示例）必须命中带归因文本、拒绝其它状态码。
func TestBlockPageAttributionExpression_matchesRuleAttributedText(t *testing.T) {
	routes := buildBlockPageAttributionRoute(483, "<html>attr</html>", "{}", 403, "text/html", "")
	if len(routes) == 0 {
		t.Fatalf("attribution routes must not be empty")
	}
	for _, route := range routes {
		expr, _ := routeMatcher(t, route)["expression"].(string)
		if expr == "" {
			t.Fatalf("归因路由缺少表达式: %#v", route)
		}
		if !evalErrorRouteExpression(t, expr, 483, "interruption triggered by rule 949110 (deny)") {
			t.Fatalf("483 归因表达式必须命中 v3.8.2 带归因中断文本: %q", expr)
		}
		if evalErrorRouteExpression(t, expr, 403, "interruption triggered by rule 949110 (deny)") {
			t.Fatalf("483 归因表达式不得命中其它状态码: %q", expr)
		}
	}
}
