package caddygeoip

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// Go 标准库对「明文请求打到 HTTPS 端口」的既有应答文本（net/http TLS
// 握手失败路径）——非白名单 Host / 解析失败沿用同一文案，避免两套口径。
const plainHTTPOnTLSPortMessage = "Client sent an HTTP request to an HTTPS server."

// 请求到达时已经是 HTTPS（前置代理终止 TLS 后以明文回源到本端口）时不得再 301
// ——同一 https 地址上的 301 就是浏览器里的无限跳转；改为 400 + 诊断正文。
// 两个常量与渲染层（internal/services/caddy.go）同字面量，改动必须成对
// （守卫：services 侧 caddy_https_redirect_loop_test.go）。
const forwardedHTTPSHeaderPattern = "(?i)^\\s*https\\s*(,|$)"

const httpsRedirectLoopBody = "HTTP to HTTPS redirect skipped: this request already arrived over HTTPS (X-Forwarded-Proto: https), so redirecting to the same https:// address again would loop.\nThe HTTPS site for this host is served on this instance's TLS port. Forward requests to that port over HTTPS from the proxy or CDN in front (\"Full\" SSL mode), or turn off \"HTTP to HTTPS redirect\" on the rule.\n"

// ForwardedProtoIsHTTPS 报告 X-Forwarded-Proto 是否表明客户端已在 HTTPS 上。
// 该头逐跳追加，首个 token 是客户端实际使用的协议；多行取值任一命中即成立
// （与路由匹配器 header_regexp 的「任一取值匹配」同口径）。
func ForwardedProtoIsHTTPS(values ...string) bool {
	for _, value := range values {
		first := strings.TrimSpace(strings.SplitN(value, ",", 2)[0])
		if strings.EqualFold(first, "https") {
			return true
		}
	}
	return false
}

func init() {
	caddy.RegisterModule(HTTPSRedirectSplitWrapper{})
}

// HTTPSRedirectSplitWrapper 同端口 http→https 跳转监听包装器：挂在 TLS
// 之前（listener_wrappers 首位，caddy.listeners.tls 占位符居后）逐连接嗅探
// 首字节——TLS 握手（0x16）连接原样透传给后续 TLS 包装器；明文连接由本
// 包装器以 301 应答到 https://同域名:同端口（保留原路径与查询串），永不
// 进入代理路由（fail-closed：明文流量不产生任何上游转发）。
//
// 安全约束（渲染侧与配置一一对应）：
//   - Domains 必须非空且为该端口全部跳转域名的归一小写集——301 的
//     Location 只回显命中白名单的 Host，任意 Host（反射型开放重定向）
//     与解析失败一律 Go 标准文案 400；
//   - HTTPSPort 必须 >0（跳转目标端口必须显式）；
//   - HeadersByDomain 的键必须 ⊆ Domains，头名为 HTTP token、头值不含
//     CRLF（跳转应答是连接层裸写，坏头集即响应注入面）。
//
// 渲染口径（services/caddy.go）：端口上任意 TLS 规则开启「HTTP→HTTPS 跳转」
// 即挂载本包装器，Domains=开启跳转规则域名的并集；未开启跳转的 TLS 端口
// 不挂载（明文姿态与既有行为一致）。
type HTTPSRedirectSplitWrapper struct {
	// HTTPSPort 是跳转目标 https 端口（=规则监听端口，渲染期注入）。
	HTTPSPort int `json:"https_port,omitempty"`

	// Domains 是允许跳转的域名集（归一小写；Host 限定白名单）。
	Domains []string `json:"domains,omitempty"`

	// HeadersByDomain 是「归一小写域名 → 受管响应安全头集」（渲染期注入，
	// 来自规则唯一启用的响应安全头策略）：301 与正常代理/拦截页同待遇管头。
	// 缺省/空=该域名跳转不带托管头（既有形状）。头值中的
	// {http.request.hostport}/{http.request.host} 占位符在应答时按请求 Host
	// 展开（见 expandRedirectHeaderPlaceholders）。
	HeadersByDomain map[string]map[string]string `json:"headers_by_domain,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (HTTPSRedirectSplitWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "caddy.listeners.lb_https_redirect",
		New: func() caddy.Module { return new(HTTPSRedirectSplitWrapper) },
	}
}

// isTokenHeaderName 报告 name 是否为 RFC 9110 token（HTTP 字段名字符集）。
// caddygeoip 是独立引擎模块（不引 x/net），与主仓身份头判据同语义的本地实现。
func isTokenHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		switch {
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		default:
			return false
		}
	}
	return true
}

// expandRedirectHeaderPlaceholders 展开向导生成的两个主机占位符（包装器在连接
// 层应答，没有 Caddy replacer 可用）：{http.request.hostport}=请求 Host 原值
// （含非默认端口），{http.request.host}=仅主机名——与引擎 headers 处理器的
// 同名占位符同语义。其余占位符字面量原样保留（渲染侧只下发这两个占位符，
// 其余字面出现即配置缺陷，fail-visible）。
func expandRedirectHeaderPlaceholders(value, requestHost string) string {
	value = strings.ReplaceAll(value, "{http.request.hostport}", requestHost)
	hostOnly := requestHost
	if h, _, err := net.SplitHostPort(requestHost); err == nil {
		hostOnly = h
	}
	return strings.ReplaceAll(value, "{http.request.host}", hostOnly)
}

// Provision validates the wrapper config fail-closed.
func (p *HTTPSRedirectSplitWrapper) Provision(ctx caddy.Context) error {
	if p.HTTPSPort <= 0 {
		return fmt.Errorf("lb_https_redirect: https_port 必须 >0（跳转目标端口必须显式）")
	}
	if len(p.Domains) == 0 {
		return fmt.Errorf("lb_https_redirect: domains 必须非空（Host 白名单=防反射开放重定向）")
	}
	allowed := make(map[string]struct{}, len(p.Domains))
	for _, d := range p.Domains {
		allowed[normalizeRedirectHost(d)] = struct{}{}
	}
	for domain, headers := range p.HeadersByDomain {
		if _, ok := allowed[normalizeRedirectHost(domain)]; !ok {
			return fmt.Errorf("lb_https_redirect: headers_by_domain 键 %q 不在 domains 白名单内（防反射语义同一集合）", domain)
		}
		for name, value := range headers {
			if strings.ContainsAny(name, "\r\n") || !isTokenHeaderName(name) {
				return fmt.Errorf("lb_https_redirect: 头名 %q 不是合法 HTTP 头名（token 字符集，禁换行）", name)
			}
			if strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("lb_https_redirect: 头 %q 的值含换行（响应注入面）", name)
			}
		}
	}
	return nil
}

// Validate implements caddy.Validator.
func (p *HTTPSRedirectSplitWrapper) Validate() error { return p.Provision(caddy.Context{}) }

// WrapListener implements caddy.ListenerWrapper.
func (p *HTTPSRedirectSplitWrapper) WrapListener(ln net.Listener) net.Listener {
	allowed := make(map[string]struct{}, len(p.Domains))
	for _, d := range p.Domains {
		allowed[normalizeRedirectHost(d)] = struct{}{}
	}
	return &httpsRedirectListener{Listener: ln, cfg: p, allowed: allowed,
		plainSlots: make(chan struct{}, maxPlainRedirectWorkers)}
}

// acceptSniffDeadline 首字节嗅探读死线（生产 5s；测试经包级变量缩窗到毫秒
// 级防 CI 挂钟抖动）：静默客户端（connect 后不发字节）若无死线会让 Accept
// 单循环永久阻塞——该端口全部后续连接（含合法 TLS 握手）排队饿死（整端口
// DoS）。读到首字节后清死线再分发：TLS 握手节奏交还 caddy，明文路径由
// servePlain 自设 10s 双死线。超时/EOF 连接直接关闭（与既有 rerr 分支同构）。
var acceptSniffDeadline = 5 * time.Second

// maxPlainRedirectWorkers 是明文应答 goroutine 的并发上限（生产 128，与
// cmd/server 协议嗅探 worker 上限 maxProtocolSniffers 同量级；测试经包级
// 变量缩窗）。每连接一个 goroutine 无上限会让慢客户端洪峰无限堆积
// goroutine/内存；槽满时新明文连接直接关闭（fail-closed，不排队、不阻塞
// Accept——TLS 透传路径不受影响）。
var maxPlainRedirectWorkers = 128

// plainRedirectSlots 是明文 worker 信号量（容量=maxPlainRedirectWorkers，
// WrapListener 时按当前上限构造）。plainWorkersInFlight 仅测试观测在役数。
var plainWorkersInFlight atomic.Int64

// plainHeaderMaxBytes 是明文请求头的读取上限（1MiB，与主 server
// MaxHeaderBytes 同量级）。http.ReadRequest 本身无头帽（Go 1.27.1
// readRequest 以 math.MaxInt64 调 readMIMEHeader），必须先以 io.LimitReader
// 封顶再解析——超大头按解析失败回 400，不得把任意大小的头读进内存。
const plainHeaderMaxBytes = 1 << 20

// httpsRedirectListener 分类 Accept：TLS 连接透传，明文连接就地应答。
type httpsRedirectListener struct {
	net.Listener
	cfg     *HTTPSRedirectSplitWrapper
	allowed map[string]struct{}
	// plainSlots 明文 worker 信号量（容量=maxPlainRedirectWorkers）：
	// 非阻塞获取，槽满即关闭新明文连接（fail-closed）。
	plainSlots chan struct{}
}

// Accept 逐连接嗅探首字节：0x16=TLS ClientHello 透传（首字节经
// peekedConn 重放，TLS 握手完整）；其余字节=明文 HTTP，起 goroutine 应答
// （301/400 terminal，连接即闭）后继续 Accept。
//
// 已知残余（有意设计，约定保留）：嗅探在 Accept 单循环内串行——
// 静默客户端（connect 后不发字节）占住循环至多 acceptSniffDeadline（5s），
// 持续多条此类连接会累积延迟后续 TLS 握手（低速 DoS 面）。死线已把单连接
// 占用封顶；彻底消除需把嗅探移出 Accept 循环（每连接 goroutine 预读），
// 代价是连接建立路径的 goroutine/内存放大，权衡后维持现状。
func (l *httpsRedirectListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		// 首字节显式消费+重放：直接读 1 字节（消费）并由 peekedConn 重放。
		// 读前设死线（静默客户端防饿死整端口），读到后清死线再分发：TLS
		// 握手节奏交还 caddy（Go http 默认不设/不清握手死线——包装器遗留
		// 死线会成为握手唯一上界）。
		_ = conn.SetReadDeadline(time.Now().Add(acceptSniffDeadline))
		var firstBuf [1]byte
		nread, rerr := conn.Read(firstBuf[:])
		if rerr != nil || nread == 0 {
			_ = conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(time.Time{})
		first := firstBuf[0]
		pc := &peekedConn{Conn: conn, first: first}
		if first == 0x16 {
			return pc, nil
		}
		select {
		case l.plainSlots <- struct{}{}:
			go l.servePlain(pc)
		default:
			// 槽满：不起新 goroutine、不排队，直接关闭（明文流量本就
			// fail-closed，丢跳转不产生上游转发；TLS 透传不受影响）。
			_ = pc.Close()
		}
	}
}

// servePlain 应答明文连接：解析请求 → Host 白名单 → 301 到 https 同端口
// （保留 path+query）；白名单外/解析失败 → Go 标准文案 400。pc 的首字节
// 重放保证请求行完整。
func (l *httpsRedirectListener) servePlain(pc *peekedConn) {
	plainWorkersInFlight.Add(1)
	defer func() {
		plainWorkersInFlight.Add(-1)
		<-l.plainSlots
		_ = pc.Close()
	}()
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = pc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	// 头帽先于解析：ReadRequest 无界（math.MaxInt64），LimitReader 把
	// 请求行+头总量封顶在 plainHeaderMaxBytes，超限按解析失败回 400。
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(pc, plainHeaderMaxBytes)))
	if err != nil {
		l.respond(pc, plainHTTPOnTLSPortMessage)
		return
	}
	hostOnly, hasPort, ok := validRedirectAuthority(req.Host)
	if !ok {
		l.respond(pc, plainHTTPOnTLSPortMessage)
		return
	}
	if _, ok := l.allowed[normalizeRedirectHost(hostOnly)]; !ok {
		l.respond(pc, plainHTTPOnTLSPortMessage)
		return
	}
	// 请求到达时已经是 HTTPS（前置代理终止 TLS 后以明文回源）：再 301 到同一
	// https 地址即无限跳转，改答诊断 400。
	if ForwardedProtoIsHTTPS(req.Header.Values("X-Forwarded-Proto")...) {
		l.respondLoopDiagnostic(pc)
		return
	}
	// Location 目标：客户端 Host 原样保留（含其自带端口）；Host 未带端口
	// 且 https 端口非 443 时补端口——避免 666 端口规则漏写端口跳到 443。
	host := req.Host
	if !hasPort && l.cfg.HTTPSPort != 443 {
		host = net.JoinHostPort(hostOnly, strconv.Itoa(l.cfg.HTTPSPort))
	}
	l.respondRedirect(pc, "https://"+host+req.RequestURI, l.managedHeadersFor(hostOnly, req.Host))
}

// validRedirectAuthority 校验请求 Host 可安全拼入 Location 的 authority：
// 拒绝 userinfo（@，如 shop.example.test:80@evil.com 会把真实目标主机变成
// evil.com）、反斜杠、控制/空白字符与非数字端口（或越界端口）；通过时返回
// 去括号主机名与是否显式携带端口。
func validRedirectAuthority(authority string) (host string, hasPort bool, ok bool) {
	if authority == "" || strings.ContainsAny(authority, "@\\/?#") {
		return "", false, false
	}
	for i := 0; i < len(authority); i++ {
		if authority[i] <= 0x20 || authority[i] == 0x7f {
			return "", false, false
		}
	}
	if h, p, err := net.SplitHostPort(authority); err == nil {
		if p == "" || len(p) > 5 {
			return "", false, false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return "", false, false
			}
		}
		if n, _ := strconv.Atoi(p); n < 1 || n > 65535 {
			return "", false, false
		}
		return h, true, true
	}
	if strings.Contains(authority, ":") {
		// 仅放行不带端口的方括号 IPv6 字面量，其余含冒号形态一律拒绝。
		if strings.HasPrefix(authority, "[") && strings.HasSuffix(authority, "]") &&
			net.ParseIP(authority[1:len(authority)-1]) != nil {
			return authority[1 : len(authority)-1], false, true
		}
		return "", false, false
	}
	return authority, false, true
}

// managedHeadersFor 返回该域名绑定的受管响应安全头（按头名排序保证应答字节
// 确定），主机占位符按请求 Host 原值展开。域名键与白名单同归一口径。
func (l *httpsRedirectListener) managedHeadersFor(domain, requestHost string) [][2]string {
	headers, ok := l.cfg.HeadersByDomain[normalizeRedirectHost(domain)]
	if !ok {
		return nil
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([][2]string, 0, len(names))
	for _, name := range names {
		out = append(out, [2]string{name, expandRedirectHeaderPlaceholders(headers[name], requestHost)})
	}
	return out
}

// respondRedirect 应答跳转 301：Location + Cache-Control: no-store（跳转受规则
// 开关控制——可缓存的 301 会被浏览器永久缓存，开关关闭后仍沿用旧跳转；no-store
// 恒由本通道自有语义保留）+ 该域名绑定的受管响应安全头。
func (l *httpsRedirectListener) respondRedirect(conn net.Conn, location string, managed [][2]string) {
	var b strings.Builder
	b.WriteString("HTTP/1.1 301 Moved Permanently\r\nLocation: ")
	b.WriteString(location)
	b.WriteString("\r\nCache-Control: no-store\r\n")
	for _, header := range managed {
		b.WriteString(header[0])
		b.WriteString(": ")
		b.WriteString(header[1])
		b.WriteString("\r\n")
	}
	b.WriteString("Connection: close\r\nContent-Length: 0\r\n\r\n")
	_, _ = io.WriteString(conn, b.String())
}

// respond 应答 400（解析失败/白名单外 Host/回环诊断之外的畸形请求）。
func (l *httpsRedirectListener) respond(conn net.Conn, body string) {
	fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

// respondLoopDiagnostic 应答「已是 HTTPS 不再跳转」诊断：400 + 说明正文，不可缓存。
func (l *httpsRedirectListener) respondLoopDiagnostic(conn net.Conn) {
	fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(httpsRedirectLoopBody), httpsRedirectLoopBody)
}

// normalizeRedirectHost 归一小写（域名匹配与白名单同一口径）。
func normalizeRedirectHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

// peekedConn 重放嗅探字节后直连（TLS 握手路径：首字节必须回到流首）。
type peekedConn struct {
	net.Conn
	first byte
	sent  bool
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if !c.sent {
		if len(p) == 0 {
			return 0, nil
		}
		p[0] = c.first
		c.sent = true
		return 1, nil
	}
	return c.Conn.Read(p)
}

// Interface guards.
var (
	_ caddy.Module          = (*HTTPSRedirectSplitWrapper)(nil)
	_ caddy.ListenerWrapper = (*HTTPSRedirectSplitWrapper)(nil)
	_ caddy.Validator       = (*HTTPSRedirectSplitWrapper)(nil)
)
