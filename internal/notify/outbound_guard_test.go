package notify

// 出站拨号闸（通道放开给非管理员后的防护）：非管理员属主的 webhook 通道不得让面板
// 向回环 / 私网 / 链路本地 / CGNAT 等非公网地址发请求——本机 Caddy 管理接口就在回环上
// 且无鉴权。主机名解析后任一结果非公网即拒绝，并用校验过的 IP 直接拨号（防 DNS 重
// 绑定）；不跟随重定向。管理员属主的通道不受影响（内网 webhook 是合法用法）。

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
)

var errStopDial = errors.New("stop after dial")

func TestIsPublicRoutableIP_classifiesEveryRange(t *testing.T) {
	// Given 全部形状：非公网各段 + 公网对照
	cases := []struct {
		ip     string
		public bool
	}{
		{"127.0.0.1", false}, {"127.8.8.8", false}, // 回环
		{"10.1.2.3", false}, {"172.16.0.1", false}, {"172.31.255.254", false}, {"192.168.1.1", false}, // RFC1918
		{"169.254.169.254", false},             // 链路本地（云元数据）
		{"100.100.100.200", false},             // CGNAT（阿里云元数据）
		{"192.0.0.192", false},                 // IETF 协议分配段（Oracle 元数据）
		{"0.0.0.0", false}, {"0.1.2.3", false}, // 未指定 / 0.0.0.0/8
		{"224.0.0.1", false}, {"239.1.1.1", false}, // 多播
		{"240.0.0.1", false}, {"255.255.255.255", false}, // 保留 / 广播
		{"::1", false}, {"fc00::1", false}, {"fd12::1", false}, // v6 回环 / ULA
		{"fe80::1", false}, {"::", false}, {"ff02::1", false}, // v6 链路本地 / 未指定 / 多播
		{"::ffff:127.0.0.1", false}, {"::ffff:10.0.0.1", false}, {"::ffff:169.254.169.254", false}, // v4 映射
		{"64:ff9b::a00:1", false}, {"64:ff9b::a9fe:a9fe", false}, // NAT64 已知前缀内嵌的私网 / 链路本地
		{"64:ff9b::5db8:d822", true},                                 // NAT64 内嵌公网
		{"64:ff9b:1::a00:1", false}, {"64:ff9b:1::5db8:d822", false}, // NAT64 本地用前缀（RFC 8215）：整段非公网
		{"172.32.0.1", true}, {"100.128.0.1", true}, {"192.0.1.1", true}, // 刚好出非公网范围的对照
		{"1.1.1.1", true}, {"93.184.216.34", true}, {"8.8.8.8", true},
		{"2606:4700::1111", true}, {"2001:4860:4860::8888", true}, {"::ffff:8.8.8.8", true},
	}
	for _, tc := range cases {
		if got := isPublicRoutableIP(netip.MustParseAddr(tc.ip)); got != tc.public {
			t.Errorf("isPublicRoutableIP(%s)=%v, want %v", tc.ip, got, tc.public)
		}
	}
}

func TestOutboundGuard_dialRejectsNonPublicAndDialsValidatedIP(t *testing.T) {
	// Given 解析结果可控、拨号可观测的闸
	lookups := map[string][]netip.Addr{
		"meta.example":   {netip.MustParseAddr("169.254.169.254")},
		"mixed.example":  {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.1")},
		"public.example": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("2606:4700::1111")},
	}
	var mu sync.Mutex
	var dialed []string
	guard := newOutboundGuard(func(ctx context.Context, host string) ([]netip.Addr, error) {
		if addrs, ok := lookups[host]; ok {
			return addrs, nil
		}
		return nil, errors.New("lookup failed")
	}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, addr)
		mu.Unlock()
		conn, _ := net.Pipe() // 拨通即返回，不再试下一个地址
		return conn, nil
	})

	cases := []struct {
		name     string
		addr     string
		wantDial bool
	}{
		{"回环字面量", "127.0.0.1:2019", false},
		{"私网字面量", "10.0.0.5:8080", false},
		{"v6 回环字面量", "[::1]:443", false},
		{"解析为元数据地址", "meta.example:80", false},
		{"解析出公网与私网混合", "mixed.example:443", false},
		{"解析失败", "nx.example:443", false},
		{"解析为公网 → 用校验过的 IP 拨号", "public.example:443", true},
	}
	for _, tc := range cases {
		_, err := guard.dialContext(context.Background(), "tcp", tc.addr)
		if tc.wantDial {
			if err != nil {
				t.Errorf("%s: err=%v, want 走到拨号并拨通", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "webhook") {
			t.Errorf("%s: err=%v, want 拨号前被拒并写明原因", tc.name, err)
		}
	}
	// Then 只有公网解析的那一次走到拨号，且拨的是校验过的 IP 而不是主机名
	mu.Lock()
	defer mu.Unlock()
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("拨号记录=%v, want [93.184.216.34:443]", dialed)
	}
}

func TestOutboundGuard_triesNextValidatedAddressWhenDialFails(t *testing.T) {
	// Given 主机名解析出两个公网地址，第一个拨不通（IPv6 出口缺失的常见形态反之亦然）
	addrs := []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("2606:4700::1111")}
	var dialed []string
	guard := newOutboundGuard(func(ctx context.Context, host string) ([]netip.Addr, error) { return addrs, nil },
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr == "93.184.216.34:443" {
				return nil, errors.New("connect: network unreachable")
			}
			conn, _ := net.Pipe()
			return conn, nil
		})

	// When/Then 逐个用校验过的地址重试，拨的是 IP 而不是主机名
	conn, err := guard.dialContext(context.Background(), "tcp", "public.example:443")
	if err != nil || conn == nil {
		t.Fatalf("err=%v conn=%v, want 第二个地址拨通", err, conn)
	}
	if len(dialed) != 2 || dialed[0] != "93.184.216.34:443" || dialed[1] != "[2606:4700::1111]:443" {
		t.Fatalf("拨号记录=%v, want 依次拨两个校验过的 IP", dialed)
	}
}

// passThroughGuard 解析缝把任意主机名解析成公网 IP、拨号缝把连接转到指定地址：
// 用于单独证明「不跟随重定向」与「受限通道对公网目标照常可发」，与拨号闸本身无关。
func passThroughGuard(target string) *outboundGuard {
	return newOutboundGuard(func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial("tcp", target)
	})
}

func TestRestrictedWebhookClient_doesNotFollowRedirects(t *testing.T) {
	// Given 一个会 302 到 /landing 的接收端
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/landing", http.StatusFound)
		}
	}))
	defer srv.Close()
	client := newRestrictedHTTPClient(passThroughGuard(srv.Listener.Addr().String()))

	// When
	resp, err := client.Post("http://public.example/start", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()

	// Then 3xx 即为最终响应，不跟到 /landing
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status=%d, want 302（不跟随重定向）", resp.StatusCode)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("接收端请求数=%d, want 1（不得跟随到 /landing）", got)
	}
}

func TestWebhookSender_restrictedChannelCannotReachLoopback(t *testing.T) {
	// Given 回环接收端
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	target := `{"url":"http://127.0.0.1:` + strconv.Itoa(port) + `/hook"}`
	msg := Message{EventType: "cert.failed", Level: "warn", Title: "t", Body: "b"}

	// When 非管理员属主的通道（受限）向它发送
	err := (webhookSender{}).Send(withRestrictedOutbound(context.Background()), target, msg)

	// Then 拨号前被拒并写明原因，接收端零请求
	if err == nil || !strings.Contains(err.Error(), "webhook") {
		t.Fatalf("受限通道 err=%v, want 拨号前被拒", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("受限通道打到回环接收端 %d 次, want 0", got)
	}

	// 回归形状：管理员属主的通道（不受限）照常送达
	if err := (webhookSender{}).Send(context.Background(), target, msg); err != nil {
		t.Fatalf("不受限通道发送: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("不受限通道应送达 1 次, got %d", got)
	}
}

func TestWebhookSender_restrictedChannelReachesPublicTargets(t *testing.T) {
	// Given 回环接收端；受限客户端的缝：公网解析 + 拨号转到接收端
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	old := restrictedWebhookClient
	restrictedWebhookClient = newRestrictedHTTPClient(passThroughGuard(srv.Listener.Addr().String()))
	t.Cleanup(func() { restrictedWebhookClient = old })

	// When 受限通道向公网域名发送
	err := (webhookSender{}).Send(withRestrictedOutbound(context.Background()), `{"url":"http://public.example/hook"}`, Message{Title: "t", Body: "b"})

	// Then 照常送达（闸只拦非公网目标）
	if err != nil {
		t.Fatalf("受限通道发往公网目标: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("接收端请求数=%d, want 1", got)
	}
}

func TestChannelsForUser_marksRestrictedByOwnerRole(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (1,'alice','admin',1),(2,'bob','user',1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(1, 'webhook', 'admin-hook', '{"url":"http://x/a"}', 1),
		(2, 'webhook', 'bob-hook', '{"url":"http://x/b"}', 1),
		(3, 'webhook', 'ghost-hook', '{"url":"http://x/c"}', 1)`)

	cases := []struct {
		name       string
		userID     int64
		restricted bool
	}{
		{"管理员属主不受限", 1, false},
		{"非管理员属主受限", 2, true},
		{"账号行缺失不算受限（行缺失≠停用）", 3, false},
	}
	for _, tc := range cases {
		channels, err := channelsForUser(tc.userID)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(channels) != 1 || channels[0].Restricted != tc.restricted {
			t.Errorf("%s: channels=%+v, want 1 条且 Restricted=%v", tc.name, channels, tc.restricted)
		}
	}
}

func TestResendDelivery_ignoresSentRows(t *testing.T) {
	newNotifyTestDB(t)
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, error, created_at)
		VALUES (7, 'cert.failed', 'warn', 't', 'b', 'sent', 1, '', datetime('now'))`)
	if err != nil {
		t.Fatal(err)
	}
	sentID, _ := res.LastInsertId()

	// When 对已送达的行重发
	found, reset, err := ResendDelivery(sentID, false)

	// Then 不重置（已送达的投递没有重发语义；界面也只对 failed/dead/partial 给重发）
	if err != nil || found || reset {
		t.Fatalf("sent 行重发 found=%v reset=%v err=%v, want 全否", found, reset, err)
	}
	var status string
	if err := db.DB.QueryRow(`SELECT status FROM notification_deliveries WHERE id=?`, sentID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "sent" {
		t.Fatalf("sent 行被改成 %s", status)
	}

	// 回归形状：failed / dead / partial 可重发
	for i, st := range []string{"failed", "dead", "partial"} {
		res, err := db.DB.Exec(`INSERT INTO notification_deliveries (user_id, event_type, level, title, body, status, attempts, error, created_at)
			VALUES (7, 'cert.failed', 'warn', ?, 'b', ?, 1, 'x', datetime('now'))`, "r"+strconv.Itoa(i), st)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		found, reset, err := ResendDelivery(id, false)
		if err != nil || !found || !reset {
			t.Errorf("%s 行重发 found=%v reset=%v err=%v, want 全是", st, found, reset, err)
		}
	}
}
