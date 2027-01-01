package services

// 安全策略测试（真实请求）：面板从本节点向站点监听端口发一个真实请求，完整走线上
// 链路（安全链 + 转发到上游），正常计入安全事件。来源地址由 X-Forwarded-For 承载
// （约定：不判断受信代理配置——节点不在站点受信代理网段内时该头被忽略，生效的
// 来源就是节点自身地址）；发送前只拒绝回环与系统自身地址，防误封。

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SiteTestRealTimeout 真实请求的整体超时；SiteTestRealBodyPreview 响应正文截取长度。
const (
	SiteTestRealTimeout     = 10 * time.Second
	SiteTestRealBodyPreview = 2048
)

// SiteRealTestHTTP 真实请求的 HTTP 结果。
type SiteRealTestHTTP struct {
	StatusCode    int                 `json:"status_code"`
	Header        map[string][]string `json:"-"` // 不回传：含 Set-Cookie 等上游敏感头，前端也不消费
	BodyPreview   string              `json:"body_preview"`
	BodyTruncated bool                `json:"body_truncated"`
	DurationMs    int64               `json:"duration_ms"`
	// Error 非空=请求没有拿到响应（连接失败 / 超时 / 被重置）。
	Error string `json:"error,omitempty"`
}

// 来源地址门的错误（handler 按稳定键回执）。
var (
	ErrSiteTestSourceInvalid  = errors.New("请求 IP 不是合法的 IP 地址")
	ErrSiteTestSourceReserved = errors.New("请求 IP 不能是未指定、链路本地或组播地址")
	ErrSiteTestSourceLocal    = errors.New("请求 IP 不能是本机地址")
	// ErrSiteTestEndpointInvalid 规则没有可用的站点监听地址 / 域名。
	ErrSiteTestEndpointInvalid = errors.New("站点没有可用的监听地址")
)

// ValidateSiteTestSourceIP 真实请求的来源地址门：必须是合法 IP，且不能是回环、未指定、
// 链路本地、组播地址或本机任一网卡上的地址（防止把面板自己封掉）。
func ValidateSiteTestSourceIP(raw string) error {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return ErrSiteTestSourceInvalid
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return ErrSiteTestSourceReserved
	}
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ifc, ok := a.(*net.IPNet); ok && ifc.IP.Equal(ip) {
				return ErrSiteTestSourceLocal
			}
		}
	}
	return nil
}

// SendSiteRealTest 从本节点向站点监听端口发真实请求。useTLS 时按域名做 SNI 并跳过
// 证书校验（目标是本机监听，证书按域名签发）。返回 HTTP 结果与等价的 curl 命令
// （用户可在自己机器上复制执行、重复验证）。
func SendSiteRealTest(domain string, listenPort int, useTLS bool, req CustomRuleSampleRequest, sourceIP string) (SiteRealTestHTTP, string, error) {
	out := SiteRealTestHTTP{Header: map[string][]string{}}
	if listenPort <= 0 || listenPort > 65535 || strings.TrimSpace(domain) == "" {
		return out, "", ErrSiteTestEndpointInvalid
	}
	host := strings.TrimSpace(domain)
	// 多域名 / 通配域名取第一个能当 Host 用的
	if i := strings.IndexAny(host, ", "); i >= 0 {
		host = host[:i]
	}
	if strings.HasPrefix(host, "*.") {
		host = "test." + strings.TrimPrefix(host, "*.")
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	uri := strings.TrimSpace(req.URI)
	if uri == "" || !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "GET"
	}

	dialer := &net.Dialer{Timeout: SiteTestRealTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// 恒连本机监听端口：Host 头与 SNI 承载站点身份
			return dialer.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", listenPort))
		},
		TLSClientConfig:   &tls.Config{ServerName: host, InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: SiteTestRealTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	url := fmt.Sprintf("%s://%s%s", scheme, host, uri)
	var body io.Reader
	if req.Body != "" {
		body = bytes.NewReader([]byte(req.Body))
	}
	httpReq, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		return out, "", fmt.Errorf("请求无法构造: %v", err)
	}
	httpReq.Header.Set("X-Forwarded-For", strings.TrimSpace(sourceIP))
	httpReq.Header.Set("X-Forwarded-Proto", scheme)
	for _, h := range req.Headers {
		if siteTestHeaderDropped(h.Name) {
			continue
		}
		httpReq.Header.Set(h.Name, h.Value)
	}
	// curl 供用户在本机之外直接复制执行：必须显式带实际监听端口，否则打到默认 80/443 端口。
	curlURL := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(listenPort)), uri)
	start := time.Now()
	resp, err := client.Do(httpReq)
	out.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		// 被安全链中断（连接重置 / 超时）也落在这里：如实报告，事件由调用方回查
		out.Error = err.Error()
		return out, buildSiteTestCurl(method, curlURL, httpReq.Header, req.Body), nil
	}
	defer resp.Body.Close()
	out.StatusCode = resp.StatusCode
	for k, v := range resp.Header {
		out.Header[k] = v
	}
	preview, err := io.ReadAll(io.LimitReader(resp.Body, SiteTestRealBodyPreview+1))
	if err != nil {
		out.Error = "读取响应失败: " + err.Error()
	} else {
		if len(preview) > SiteTestRealBodyPreview {
			out.BodyPreview = string(preview[:SiteTestRealBodyPreview])
			out.BodyTruncated = true
		} else {
			out.BodyPreview = string(preview)
		}
	}
	return out, buildSiteTestCurl(method, curlURL, httpReq.Header, req.Body), nil
}

// siteTestHeaderDropped 真实请求里由面板接管、不允许用户自带的头：Host / 来源相关
// （X-Forwarded-For / X-Real-IP / Forwarded——站点若以它们判来源就能绕过来源门）/ 长度。
func siteTestHeaderDropped(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "host", "x-forwarded-for", "x-real-ip", "forwarded", "content-length":
		return true
	}
	return false
}

// buildSiteTestCurl 等价的 curl 命令（与实际发出的请求同方法 / 地址 / 头 / 体）。
// 直接取实际请求头（含默认与覆盖后的 X-Forwarded-Proto、X-Forwarded-For），避免 curl 漏头或重复。
func buildSiteTestCurl(method, curlURL string, header http.Header, body string) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	parts := []string{"curl", "-i", "-X", quote(method), quote(curlURL)}
	keys := make([]string, 0, len(header))
	for k := range header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range header[k] {
			parts = append(parts, "-H", quote(k+": "+v))
		}
	}
	if body != "" {
		parts = append(parts, "--data-raw", quote(body))
	}
	return strings.Join(parts, " ")
}

// SameSiteTestAddr 比较事件里的来源与填写的来源地址是否同一个地址（Caddy 会把
// ::ffff:x.x.x.x 与非压缩 IPv6 规范化，字符串直接比会对不上）。
func SameSiteTestAddr(a, b string) bool {
	na, err := netip.ParseAddr(strings.TrimSpace(a))
	if err != nil {
		return false
	}
	nb, err := netip.ParseAddr(strings.TrimSpace(b))
	if err != nil {
		return false
	}
	return na.Unmap() == nb.Unmap()
}

// SiteTestEventDesc 真实请求产生的一条安全事件（归到策略后的事件行）。
type SiteTestEventDesc struct {
	PolicyID   int    `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	RuleID     string `json:"rule_id"`
	RuleMsg    string `json:"rule_msg"`
	RuleName   string `json:"rule_name"`
	Action     string `json:"action"`
	EventType  string `json:"event_type"`
	ClientIP   string `json:"client_ip"`
}

// LookupSiteTestEvents 回查一次真实请求产生的安全事件：取发送时刻之后的新事件，
// 归到本规则。最多等 5 秒（每 500ms 查一次，查到即返回）。
func LookupSiteTestEvents(ctx context.Context, querier *sql.DB, ruleCaddyID string, lastID int64) ([]SiteTestEventDesc, int64, error) {
	rows, err := querier.QueryContext(ctx, `SELECT id, COALESCE(policy_id,0), COALESCE(policy_name,''), COALESCE(rule_triggered,''), COALESCE(rule_msg,''), COALESCE(rule_name,''), COALESCE(action,''), COALESCE(event_type,''), COALESCE(client_ip,'') FROM security_events WHERE id>? AND rule_caddy_id=? ORDER BY id`, lastID, ruleCaddyID)
	if err != nil {
		return nil, lastID, err
	}
	defer rows.Close()
	var out []SiteTestEventDesc
	maxID := lastID
	for rows.Next() {
		var id int64
		var e SiteTestEventDesc
		if err := rows.Scan(&id, &e.PolicyID, &e.PolicyName, &e.RuleID, &e.RuleMsg, &e.RuleName, &e.Action, &e.EventType, &e.ClientIP); err != nil {
			return nil, lastID, err
		}
		if id > maxID {
			maxID = id
		}
		out = append(out, e)
	}
	return out, maxID, rows.Err()
}
