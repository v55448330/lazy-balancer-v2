package models

// 存量「禁用 WebSocket」CSP 的渲染期归一（不写库迁移）：旧引导产物把 connect-src
// 整条写成 'self'——CSP3 升级语义下同宿主 wss/ws 仍放行，界面宣称「禁用」与
// 实际不符。发射前把「整条指令恰等于旧形态」的段替换为显式主机源（占位符由
// 引擎按请求 Host 展开）；允许形态与用户手写的其它含 'self' 写法一律不动。

import (
	"strings"
	"testing"
)

func TestNormalizeLegacyDisabledWebSocketCSP(t *testing.T) {
	newDirective := "connect-src https://{http.request.hostport} http://{http.request.hostport}"
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{
			name:  "恰为旧禁用形态整段替换",
			value: "default-src 'self'; connect-src 'self'; object-src 'none'",
			want:  "default-src 'self'; " + newDirective + "; object-src 'none'",
		},
		{
			name:  "首段旧禁用形态同样替换",
			value: "connect-src 'self'",
			want:  newDirective,
		},
		{
			name:  "允许形态不动",
			value: "default-src 'self'; connect-src 'self' wss:; object-src 'none'",
			want:  "default-src 'self'; connect-src 'self' wss:; object-src 'none'",
		},
		{
			name:  "用户手写其它含 self 的 CSP 不误改",
			value: "default-src 'self'; script-src 'self'; connect-src 'self' https://api.example.com; frame-ancestors 'self'",
			want:  "default-src 'self'; script-src 'self'; connect-src 'self' https://api.example.com; frame-ancestors 'self'",
		},
		{
			name:  "已归一形态幂等",
			value: "connect-src " + "https://{http.request.hostport} http://{http.request.hostport}",
			want:  "connect-src https://{http.request.hostport} http://{http.request.hostport}",
		},
		{
			name:  "空值透传",
			value: "",
			want:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeLegacyDisabledWebSocketCSP(tc.value); got != tc.want {
				t.Fatalf("NormalizeLegacyDisabledWebSocketCSP(%q) = %q, want %q", tc.value, got, tc.want)
			}
		})
	}
}

// ManagedHeaders 是全部通道的唯一发射源（主链 deferred/错误链/单规则/跳转
// static_response/包装器头集）：归一必须落在这个单点，各通道零复制。
func TestManagedHeaders_normalizesLegacyDisabledWebSocketCSP(t *testing.T) {
	legacy := SecurityHeaderValues{CSPMode: SecurityHeadersCSPEnforce, CSPValue: "default-src 'self'; connect-src 'self'"}
	headers := legacy.ManagedHeaders()
	if got := headers["Content-Security-Policy"]; got != "default-src 'self'; connect-src https://{http.request.hostport} http://{http.request.hostport}" {
		t.Fatalf("enforce CSP=%q, want 归一后的显式主机源形态", got)
	}
	reportOnly := SecurityHeaderValues{CSPMode: SecurityHeadersCSPReportOnly, CSPValue: "connect-src 'self'"}
	if got := reportOnly.ManagedHeaders()["Content-Security-Policy-Report-Only"]; got != "connect-src https://{http.request.hostport} http://{http.request.hostport}" {
		t.Fatalf("report-only CSP=%q, want 同一归一", got)
	}
	allowed := SecurityHeaderValues{CSPMode: SecurityHeadersCSPEnforce, CSPValue: "connect-src 'self' wss:"}
	if got := allowed.ManagedHeaders()["Content-Security-Policy"]; got != "connect-src 'self' wss:" {
		t.Fatalf("允许形态不得被改写: %q", got)
	}
	if !strings.Contains("connect-src 'self'", "'self'") {
		t.Fatal("unreachable guard")
	}
}

// 明文跳转通道（HTTP→HTTPS 301）的托管头口径：剔除 Strict-Transport-Security
// （RFC 6797 §7.2：明文响应 MUST NOT 发射 HSTS）与 CSP/Report-Only（301 无文档
// 消费者）；nosniff/XFO/Referrer-Policy 保留。两个跳转通道（:80 路由与监听包装
// 器）共用本口径，不另写头集。
func TestRedirectManagedHeaders_dropsHSTSAndCSP(t *testing.T) {
	v := SecurityHeaderValues{
		XContentTypeOptions: "nosniff", ReferrerPolicy: "no-referrer", XFrameOptions: "SAMEORIGIN",
		HSTSEnabled: 1, HSTSMaxAge: 31536000, HSTSIncludeSubdomains: 1,
		CSPMode: SecurityHeadersCSPEnforce, CSPValue: "default-src 'self'",
	}
	redirect := v.RedirectManagedHeaders()
	for _, dropped := range []string{"Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		if _, ok := redirect[dropped]; ok {
			t.Fatalf("明文 301 不得发射 %s", dropped)
		}
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"X-Frame-Options":        "SAMEORIGIN",
	} {
		if got := redirect[name]; got != want {
			t.Fatalf("%s=%q, want %q（跳转通道保留非传输语义头）", name, got, want)
		}
	}
	// 全响应通道口径不受影响（HSTS/CSP 仍在）。
	full := v.ManagedHeaders()
	if _, ok := full["Strict-Transport-Security"]; !ok {
		t.Fatal("ManagedHeaders 口径不得被跳转口径连带收窄")
	}
	if _, ok := full["Content-Security-Policy"]; !ok {
		t.Fatal("ManagedHeaders 口径不得被跳转口径连带收窄（CSP）")
	}
}
