package caddygeoip

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
)

func rawRedirectGet(t *testing.T, ln net.Listener, host, path string) *http.Response {
	t.Helper()
	client := dialRaw(t, ln)
	if _, err := io.WriteString(client, fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, host)); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	return readResponse(t, client)
}

// TestHTTPSRedirectSplit_rejectsUserinfoAndNonNumericPortHost 锁定 Location 拼接的
// authority 与通过白名单校验的主机一致：含 userinfo 分隔符 @（如 shop.example.test:80@evil.com
// 经 SplitHostPort 拆出白名单主机、但 Location 回显完整串后真实目标主机变成 evil.com）或
// 非数字端口必须按既有 fail-closed 口径回 400，绝不下发指向外部域名的 301 Location。
func TestHTTPSRedirectSplit_rejectsUserinfoAndNonNumericPortHost(t *testing.T) {
	ln := newRedirectSplitListener(t, 666, []string{"shop.example.test"})
	startAccept(t, ln)

	for _, host := range []string{
		"shop.example.test:80@evil.com",
		"shop.example.test@evil.com:666",
		"evil.com@shop.example.test",
		"shop.example.test:abc",
	} {
		resp := rawRedirectGet(t, ln, host, "/hello?a=1")
		if loc := resp.Header.Get("Location"); loc != "" {
			if u, err := url.Parse(loc); err == nil {
				if got := normalizeRedirectHost(u.Hostname()); got != "shop.example.test" {
					t.Errorf("Host %q: Location %q 目标主机=%q，白名单外开放重定向", host, loc, got)
				}
			}
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("Host %q: status=%d Location=%q, want 400（userinfo/非数字端口不得 301）", host, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// 正常白名单 Host（不带端口自动补 HTTPSPort）正常 301 到对应 HTTPS 地址。
	resp := rawRedirectGet(t, ln, "shop.example.test", "/page?x=1")
	if resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "https://shop.example.test:666/page?x=1" {
		t.Fatalf("正常 Host: status=%d Location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// TestHTTPSRedirectSplit_mixedCaseAndTrailingDotHostRedirects301 防回归变异钉测：
// normalizeRedirectHost 的大小写折叠与尾点剥离若被删改（变异为原样返回），以下用例
// 会从 301 退化为 400（当前实现已具备归一化，本组在当前代码上应 PASS）。
func TestHTTPSRedirectSplit_mixedCaseAndTrailingDotHostRedirects301(t *testing.T) {
	if got := normalizeRedirectHost("SHOP.EXAMPLE.TEST."); got != "shop.example.test" {
		t.Fatalf("normalizeRedirectHost 大写+尾点=%q, want shop.example.test", got)
	}
	if got := normalizeRedirectHost("Shop.Example.Test"); got != "shop.example.test" {
		t.Fatalf("normalizeRedirectHost 混合大小写=%q, want shop.example.test", got)
	}

	ln := newRedirectSplitListener(t, 666, []string{"shop.example.test"})
	startAccept(t, ln)

	for _, host := range []string{
		"SHOP.EXAMPLE.TEST",
		"shop.example.test.",
		"SHOP.EXAMPLE.TEST.",
		"Shop.Example.Test.:666",
	} {
		resp := rawRedirectGet(t, ln, host, "/p")
		if resp.StatusCode != http.StatusMovedPermanently {
			t.Fatalf("Host %q: status=%d, want 301（大小写/尾点应命中白名单）", host, resp.StatusCode)
		}
		u, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatalf("Host %q: Location 解析失败: %v", host, err)
		}
		if got := normalizeRedirectHost(u.Hostname()); got != "shop.example.test" {
			t.Fatalf("Host %q: Location 主机归一=%q, want shop.example.test", host, got)
		}
		if u.Port() != "666" {
			t.Fatalf("Host %q: Location 端口=%q, want 666", host, u.Port())
		}
	}

	for _, host := range []string{"EVIL.EXAMPLE.TEST", "EVIL.EXAMPLE.TEST."} {
		resp := rawRedirectGet(t, ln, host, "/p")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("非白名单 Host %q: status=%d, want 400", host, resp.StatusCode)
		}
	}
}
