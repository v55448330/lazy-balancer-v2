package notify

// 出站拨号闸：非管理员属主的 webhook 通道不得让面板向非公网地址发请求。
//
// 背景（2026-12-07，通道对非管理员放开前的加固）：通道目标此前只校验 http(s)://，
// 面板会向任意地址发请求并回显非 2xx 响应体——本机 Caddy 管理接口就在回环上且无
// 鉴权（/stop 停全部代理、/load 整份替换配置），云元数据地址也在链路本地 / CGNAT 段。
//
// 口径：
//   - 「受限」按通道属主算（属主不是管理员），与谁在操作无关；管理员属主的通道不变
//     （内网 webhook 是合法用法）。
//   - 目标是 IP 字面量直接判；是主机名则解析，任一结果非公网即拒绝；拨号用校验过的
//     IP，不让系统解析器再解析一次（防 DNS 重绑定）。
//   - 不跟随重定向、不走环境代理——两者都会让实际连接目标脱离本闸的校验。
//   - 保存通道时 handler 另有一道校验（回稳定键 400）；本闸是发送时的权威判定。

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"lazy-balancer-v2/internal/i18n"
)

// errWebhookTargetNotAllowed 受限通道的目标不是公网地址（或解析不出公网地址）。
// 文案取词条目录，与保存时的 400 同一句。
var errWebhookTargetNotAllowed = errors.New(i18n.T("notify.webhookTargetNotAllowed"))

// nonPublicV4Blocks 标准库判定之外仍非公网可路由的 IPv4 段：
// 0.0.0.0/8（「本网络」）、100.64.0.0/10（CGNAT，含阿里云元数据 100.100.100.200）、
// 192.0.0.0/24（IETF 协议分配，含 Oracle 元数据 192.0.0.192）、240.0.0.0/4（保留）。
var nonPublicV4Blocks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// nat64WellKnownPrefix NAT64 已知前缀（RFC 6052）：内嵌的 IPv4 要拆出来判，否则
// 私网地址换个写法就绕过判定。
var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// nat64LocalUsePrefix NAT64 本地用前缀（RFC 8215）：站点内自定义，内嵌 IPv4 的位置
// 不固定（/40、/48、/56、/64 都合法），无法可靠拆出内嵌地址——整段按非公网处理。
var nat64LocalUsePrefix = netip.MustParsePrefix("64:ff9b:1::/48")

// isPublicRoutableIP 报告地址是否公网可路由：拒绝回环、RFC1918 / ULA、链路本地、
// 未指定、多播与广播，以及 nonPublicV4Blocks；IPv4 映射的 IPv6 与 NAT64 已知前缀
// 内嵌的 IPv4 先还原再判，NAT64 本地用前缀整段拒绝。
func isPublicRoutableIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is6() && nat64LocalUsePrefix.Contains(ip) {
		return false
	}
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip.Is6() && nat64WellKnownPrefix.Contains(ip) {
		var v4 [4]byte
		a16 := ip.As16()
		copy(v4[:], a16[12:])
		return isPublicRoutableIP(netip.AddrFrom4(v4))
	}
	if ip.Is4() {
		for _, block := range nonPublicV4Blocks {
			if block.Contains(ip) {
				return false
			}
		}
	}
	return true
}

// webhookURLHost 取 webhook 目标的主机名（去掉端口与方括号）；不是 http(s) URL 或
// 没有主机时返回空串。
func webhookURLHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	return u.Hostname()
}

type ipLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// outboundGuard 受限连接的拨号器：解析与拨号都是可注入的缝（测试里把公网域名指到
// 本机接收端，单独验证闸的各个分支）。
type outboundGuard struct {
	lookupIPAddr ipLookupFunc
	dial         dialFunc
}

func newOutboundGuard(lookup ipLookupFunc, dial dialFunc) *outboundGuard {
	return &outboundGuard{lookupIPAddr: lookup, dial: dial}
}

// hostAllowed 报告主机（IP 字面量或主机名）是否只解析到公网地址，并返回校验过的地址。
func (g *outboundGuard) hostAllowed(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if !isPublicRoutableIP(ip) {
			return nil, fmt.Errorf("%w: %s", errWebhookTargetNotAllowed, host)
		}
		return []netip.Addr{ip}, nil
	}
	addrs, err := g.lookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s（解析失败）", errWebhookTargetNotAllowed, host)
	}
	for _, addr := range addrs {
		if !isPublicRoutableIP(addr) {
			return nil, fmt.Errorf("%w: %s", errWebhookTargetNotAllowed, host)
		}
	}
	return addrs, nil
}

// dialContext 校验目标后拨号：拨的是校验过的 IP 而不是主机名。
func (g *outboundGuard) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", errWebhookTargetNotAllowed, address)
	}
	addrs, err := g.hostAllowed(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, addr := range addrs {
		conn, err := g.dial(ctx, network, net.JoinHostPort(addr.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// defaultLookupIPAddr 系统解析器（含 /etc/hosts）；结果转成 netip.Addr（保留 IPv6 zone）。
func defaultLookupIPAddr(ctx context.Context, host string) ([]netip.Addr, error) {
	ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addrs := make([]netip.Addr, 0, len(ipAddrs))
	for _, ipAddr := range ipAddrs {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		addrs = append(addrs, addr.WithZone(ipAddr.Zone))
	}
	return addrs, nil
}

// WebhookTargetPublic 报告 webhook 目标 URL 是否只指向公网地址（保存通道时的校验，
// 属主为非管理员时调用）。URL 不合法或主机解析不出公网地址一律 false。
func WebhookTargetPublic(ctx context.Context, rawURL string) bool {
	host := webhookURLHost(rawURL)
	if host == "" {
		return false
	}
	guard := newOutboundGuard(defaultLookupIPAddr, (&net.Dialer{Timeout: webhookTimeout}).DialContext)
	_, err := guard.hostAllowed(ctx, host)
	return err == nil
}

// newRestrictedHTTPClient 受限通道专用的 HTTP 客户端。
func newRestrictedHTTPClient(g *outboundGuard) *http.Client {
	return &http.Client{
		Timeout: webhookTimeout,
		Transport: &http.Transport{
			// 不走环境代理：经代理时由代理解析并连接目标，本闸的校验会被绕过。
			Proxy:                 nil,
			DialContext:           g.dialContext,
			TLSHandshakeTimeout:   webhookTimeout,
			MaxIdleConns:          8,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: webhookTimeout,
		},
		// 不跟随重定向：跟随会让实际落点脱离本闸的校验。3xx 即为最终响应。
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// restrictedWebhookClient 受限通道的进程级客户端（解析与拨号缝可被测试替换）。
var restrictedWebhookClient = newRestrictedHTTPClient(
	newOutboundGuard(defaultLookupIPAddr, (&net.Dialer{Timeout: webhookTimeout}).DialContext))

type outboundRestrictionKey struct{}

// withRestrictedOutbound 标记这次发送来自受限通道（属主不是管理员）：发送器据此
// 换用受限客户端。
func withRestrictedOutbound(ctx context.Context) context.Context {
	return context.WithValue(ctx, outboundRestrictionKey{}, true)
}

func outboundRestricted(ctx context.Context) bool {
	restricted, _ := ctx.Value(outboundRestrictionKey{}).(bool)
	return restricted
}
