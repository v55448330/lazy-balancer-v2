package services

// 安全策略测试（模拟 / 真实）的服务层行为：模拟结果按策略 / 阶段 / 规则 / 条件归属，
// 规则库缺失时不得给出「通过」；真实请求的来源地址门、请求发送与等价 curl。

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// seedSiteTestSite 规则 r1 绑定策略 1（规则 1：POST 且 /admin）；规则 2=OR 逻辑（POST 或 /login）；策略 2 启用人机验证（有状态，模拟不了）。
func seedSiteTestSite(t *testing.T) {
	t.Helper()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed %s: %v", q[:36], err)
		}
	}
	exec(`INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (1,'后台只许 POST','block','and',?)`,
		`[{"target":"method","operator":"in","pattern":"POST"},{"target":"uri","operator":"contains","pattern":"/admin"}]`)
	exec(`INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (2,'登录页或 POST','block','or',?)`,
		`[{"target":"method","operator":"in","pattern":"POST"},{"target":"uri","operator":"contains","pattern":"/login"}]`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (1,'站点防护','blocking','waf',1,'[1]')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,human_verify_mode) VALUES (2,'含人机验证','blocking','waf',1,'[2]','force')`)
	exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES ('r1',1,0)`)
}

func siteTestRule() SingleRuleConfig {
	return SingleRuleConfig{CaddyID: "r1", Protocol: "http", Domain: "site.test", ListenPort: 80, Strategy: "weighted_round_robin", RequestBodyMaxSizeMB: 1, HealthCheckPath: "/", HealthCheckInterval: 10, HealthCheckTimeout: 5, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2}
}

func siteTestUpstreams() []UpstreamConfig {
	return []UpstreamConfig{{Host: "127.0.0.1", Port: 9000, Weight: 1, Enabled: true, Protocol: "http"}}
}

func siteTestCtx(t *testing.T) *SecurityPolicyContext {
	t.Helper()
	ctx, err := NewSiteTestContext(db.DB)
	if err != nil {
		t.Fatalf("site test context: %v", err)
	}
	return ctx
}

func mustSimulate(t *testing.T, ctx *SecurityPolicyContext, policies []*models.SecurityPolicy, req CustomRuleSampleRequest) SiteTestResult {
	t.Helper()
	res, err := SimulateRuleSecurity(siteTestRule(), siteTestUpstreams(), ctx, policies, req)
	if err != nil {
		t.Fatalf("simulate: %v", err)
	}
	return res
}

func policyByID(t *testing.T, id int) *models.SecurityPolicy {
	t.Helper()
	p := PolicyForSiteTest(id)
	if p == nil {
		t.Fatalf("policy %d not found", id)
	}
	return p
}

// 命中归属：结果落到所属策略，自定义规则带名称与逐条件命中；未命中=passed。
func TestSimulateRuleSecurity_attributesHitToPolicyRuleAndCondition(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)

	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 1)}, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"})
	if res.Outcome != "blocked" || res.BlockedBy != "站点防护" {
		t.Fatalf("outcome=%s blocked_by=%q", res.Outcome, res.BlockedBy)
	}
	if len(res.Policies) != 1 || res.Policies[0].Status != SiteTestStatusHit || len(res.Policies[0].Rules) != 1 {
		t.Fatalf("policies=%+v", res.Policies)
	}
	r := res.Policies[0].Rules[0]
	if !r.IsCustom || r.Name != "后台只许 POST" || r.Stage != SiteTestStageWAF || !r.Disruptive || r.Status != 403 {
		t.Fatalf("rule hit=%+v", r)
	}
	if len(r.Conditions) != 2 || !r.Conditions[0].Hit || !r.Conditions[1].Hit {
		t.Fatalf("conditions=%+v", r.Conditions)
	}

	// OR 逻辑：只第二个条件成立也能命中，并归到命中的那个条件
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 2)}, CustomRuleSampleRequest{Method: "GET", URI: "/login"})
	if res.Outcome != "blocked" || len(res.Policies[0].Rules) != 1 {
		t.Fatalf("OR outcome=%s rules=%+v", res.Outcome, res.Policies[0].Rules)
	}
	// 逐条件结果全部列出：任一满足时只有命中的那个条件标命中
	conds := res.Policies[0].Rules[0].Conditions
	if len(conds) != 2 || conds[0].Hit || !conds[1].Hit {
		t.Fatalf("OR 条件结果不对: %+v", conds)
	}

	// 全部未命中
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 1)}, CustomRuleSampleRequest{Method: "GET", URI: "/public"})
	if res.Outcome != "passed" || res.Policies[0].Status != SiteTestStatusMiss || len(res.Policies[0].Rules) != 0 {
		t.Fatalf("miss: outcome=%s %+v", res.Outcome, res.Policies)
	}
}

// 前面的策略中断后，后面的策略标「未执行」而不是「未命中」。
func TestSimulateRuleSecurity_laterPolicyNotExecutedAfterInterrupt(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)
	// 执行序：策略 2 在前并中断；站点还启用了人机验证（模拟不了，须点名）
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 2), policyByID(t, 1)}, CustomRuleSampleRequest{Method: "GET", URI: "/login"})
	if res.Outcome != "blocked" || len(res.Policies) != 2 {
		t.Fatalf("outcome=%s policies=%+v", res.Outcome, res.Policies)
	}
	if res.Policies[0].Status != SiteTestStatusHit || res.Policies[1].Status != SiteTestStatusNotExecuted {
		t.Fatalf("status: %s / %s", res.Policies[0].Status, res.Policies[1].Status)
	}
	found := false
	for _, s := range res.NotSimulated {
		if s == SiteTestStageCC {
			found = true
		}
	}
	if !found {
		t.Fatalf("CC 防护应在 not_simulated 里: %v", res.NotSimulated)
	}
}

// 入参门：非 HTTP 规则 / 没有策略都拒绝。
func TestSimulateRuleSecurity_rejectsNonHTTPAndNoPolicies(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)
	tcp := siteTestRule()
	tcp.Protocol = "tcp"
	if _, err := SimulateRuleSecurity(tcp, siteTestUpstreams(), ctx, []*models.SecurityPolicy{policyByID(t, 1)}, CustomRuleSampleRequest{Method: "GET", URI: "/"}); err == nil {
		t.Fatal("TCP 规则应拒绝")
	}
	if _, err := SimulateRuleSecurity(siteTestRule(), siteTestUpstreams(), ctx, nil, CustomRuleSampleRequest{Method: "GET", URI: "/"}); err == nil {
		t.Fatal("没有策略应拒绝")
	}
}

func TestValidateSiteTestSourceIP(t *testing.T) {
	for _, ok := range []string{"203.0.113.9", "2001:db8::1", " 198.51.100.7 "} {
		if err := ValidateSiteTestSourceIP(ok); err != nil {
			t.Fatalf("%q 应允许: %v", ok, err)
		}
	}
	// 127.0.0.2 不在任何网卡上，只有回环段判定能拦住
	for _, bad := range []string{"", "not-an-ip", "127.0.0.1", "::1", "127.0.0.2", "0.0.0.0", "fe80::1", "224.0.0.1", "169.254.1.1", "203.0.113.9/32"} {
		if err := ValidateSiteTestSourceIP(bad); err == nil {
			t.Fatalf("%q 应拒绝", bad)
		}
	}
	// 本机网卡地址拒绝（防误封）
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || n.IP.IsLoopback() {
			continue
		}
		if err := ValidateSiteTestSourceIP(n.IP.String()); err == nil {
			t.Fatalf("本机地址 %s 应拒绝", n.IP)
		}
	}
}

func TestSendSiteRealTest_sendsRequestAndBuildsCurl(t *testing.T) {
	var got http.Header
	var gotHost, gotMethod string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost, gotMethod = r.Header.Clone(), r.Host, r.Method
		w.Header().Set("X-Upstream", "1")
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(site.Close)
	_, port, _ := net.SplitHostPort(site.Listener.Addr().String())
	portNum, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	req := CustomRuleSampleRequest{Method: "get", URI: "x", Headers: []CustomRuleSampleHeader{{Name: "X-A", Value: "1"}, {Name: "Host", Value: "evil.test"}}, Body: "a=1"}
	// 通配 / 多域名取第一个能当 Host 用的
	res, curl, err := SendSiteRealTest("*.site.test, other.test", portNum, false, req, "203.0.113.9")
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if res.StatusCode != 200 || res.BodyPreview != "ok" || res.Error != "" || http.Header(res.Header).Get("X-Upstream") != "1" || res.DurationMs < 0 {
		t.Fatalf("res=%+v", res)
	}
	if gotHost != "test.site.test" || gotMethod != "GET" || got.Get("X-Forwarded-For") != "203.0.113.9" || got.Get("X-A") != "1" {
		t.Fatalf("site got host=%q method=%q headers=%v", gotHost, gotMethod, got)
	}
	for _, want := range []string{fmt.Sprintf("curl -i -X 'GET' 'http://test.site.test:%d/x'", portNum), "-H 'X-Forwarded-For: 203.0.113.9'", "-H 'X-Forwarded-Proto: http'", "-H 'X-A: 1'", "--data-raw 'a=1'"} {
		if !strings.Contains(curl, want) {
			t.Fatalf("curl 应含 %q: %s", want, curl)
		}
	}
	if strings.Contains(curl, "evil.test") {
		t.Fatalf("Host 头不得进 curl: %s", curl)
	}
}

func TestSendSiteRealTest_tlsAndConnectionFailure(t *testing.T) {
	tlsSite := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	t.Cleanup(tlsSite.Close)
	_, port, _ := net.SplitHostPort(tlsSite.Listener.Addr().String())
	portNum, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	res, curl, err := SendSiteRealTest("secure.test", portNum, true, CustomRuleSampleRequest{Method: "GET", URI: "/"}, "203.0.113.9")
	if err != nil || res.StatusCode != http.StatusTeapot || !strings.HasPrefix(curl, fmt.Sprintf("curl -i -X 'GET' 'https://secure.test:%d/'", portNum)) {
		t.Fatalf("tls: res=%+v curl=%s err=%v", res, curl, err)
	}
	// 没人监听的端口：如实报「没拿到响应」，不算调用错误
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	_, deadPort, _ := net.SplitHostPort(dead.Listener.Addr().String())
	dead.Close()
	deadNum, err := strconv.Atoi(deadPort)
	if err != nil {
		t.Fatal(err)
	}
	res, _, err = SendSiteRealTest("site.test", deadNum, false, CustomRuleSampleRequest{Method: "GET", URI: "/"}, "203.0.113.9")
	if err != nil || res.Error == "" || res.StatusCode != 0 {
		t.Fatalf("dead port: res=%+v err=%v", res, err)
	}
	// 入参门
	if _, _, err := SendSiteRealTest("site.test", 0, false, CustomRuleSampleRequest{Method: "GET", URI: "/"}, "203.0.113.9"); err == nil {
		t.Fatal("无效端口应拒绝")
	}
	if _, _, err := SendSiteRealTest("", 80, false, CustomRuleSampleRequest{Method: "GET", URI: "/"}, "203.0.113.9"); err == nil {
		t.Fatal("没有域名应拒绝")
	}
}

func TestLookupSiteTestEvents_returnsOnlyNewerRows(t *testing.T) {
	store := setupIsolatedDB(t)
	if _, err := store.Exec(`CREATE TABLE security_events (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_caddy_id TEXT, policy_id INTEGER, policy_name TEXT, rule_triggered TEXT, rule_msg TEXT, rule_name TEXT, action TEXT, event_type TEXT, client_ip TEXT)`); err != nil {
		t.Fatal(err)
	}
	ins := func(rule string, pid int, msg, typ, ip string) {
		t.Helper()
		if _, err := store.Exec(`INSERT INTO security_events (rule_caddy_id,policy_id,policy_name,rule_triggered,rule_msg,rule_name,action,event_type,client_ip) VALUES (?,?,?, '10001', ?, '', 'deny', ?, ?)`, rule, pid, "p", msg, typ, ip); err != nil {
			t.Fatal(err)
		}
	}
	ins("r1", 1, "old", "waf", "203.0.113.9")
	events, maxID, err := LookupSiteTestEvents(context.Background(), store, "r1", 0)
	if err != nil || len(events) != 1 || maxID == 0 {
		t.Fatalf("first lookup: %+v max=%d err=%v", events, maxID, err)
	}
	ins("r2", 1, "other rule", "waf", "1.1.1.1")
	ins("r1", 2, "new", "human", "203.0.113.9")
	events, next, err := LookupSiteTestEvents(context.Background(), store, "r1", maxID)
	if err != nil || len(events) != 1 || next <= maxID {
		t.Fatalf("second lookup: %+v next=%d err=%v", events, next, err)
	}
	e := events[0]
	if e.PolicyID != 2 || e.RuleID != "10001" || e.RuleMsg != "new" || e.EventType != "human" || e.ClientIP != "203.0.113.9" {
		t.Fatalf("event=%+v", e)
	}
}

// 选了未绑定到本规则的策略时：它引用的 IP 名单照常解析（命中归到该策略的 IP 访问
// 控制阶段），且模拟不得改写在役的名单投影、不得留下新建的投影。
func TestSimulateRuleSecurity_unboundPolicyResolvesRefsAndKeepsProjections(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_ip_lists (id,name,entries) VALUES (7,'办公网',?)`, `[{"value":"198.51.100.5","remark":""}]`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,ip_acl_list_refs) VALUES (4,'名单策略','blocking','waf',1,'[]',1,'deny','["10.0.0.0/8"]','[7]')`)
	// 投影目录用夹具已登记白名单的那个（引擎编译校验名单路径白名单）
	dir := IPListDataDir
	// 在役投影（别的规则在用）：内容与「只剩内联条目」不同
	inService := filepath.Join(dir, "p4-acl.txt")
	if err := os.WriteFile(inService, []byte("10.0.0.0/8\n198.51.100.5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := projectionFiles(t, dir)

	res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{policyByID(t, 1), policyByID(t, 4)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "198.51.100.5"})
	if res.Outcome != "blocked" || res.BlockedBy != "名单策略" {
		t.Fatalf("引用名单里的来源应被未绑定策略拦截: outcome=%s by=%q rules=%+v", res.Outcome, res.BlockedBy, res.Policies)
	}
	var hit *SiteTestRuleHit
	for i := range res.Policies {
		for j := range res.Policies[i].Rules {
			if res.Policies[i].PolicyID == 4 {
				hit = &res.Policies[i].Rules[j]
			}
		}
	}
	if hit == nil || hit.Stage != SiteTestStageIPACL || !hit.Disruptive {
		t.Fatalf("ACL deny 命中应归到名单策略的 IP 访问控制阶段: %+v", hit)
	}
	got, err := os.ReadFile(inService)
	if err != nil || string(got) != "10.0.0.0/8\n198.51.100.5\n" {
		t.Fatalf("在役投影被改写: %q err=%v", got, err)
	}
	after := projectionFiles(t, dir)
	if len(after) != len(before) {
		t.Fatalf("模拟不得留下新建的投影: before=%v after=%v", before, after)
	}
}

func projectionFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// 事件来源与填写地址的比较要做地址规范化：Caddy 回写的 ::ffff:x.x.x.x / 非压缩 IPv6
// 也必须认成同一个地址，否则事件被过滤掉、结果误判成「未拦截」。
func TestSameSiteTestAddr_normalizesAddresses(t *testing.T) {
	for _, pair := range [][2]string{
		{"203.0.113.9", "203.0.113.9"},
		{"::ffff:203.0.113.9", "203.0.113.9"},
		{"2001:0db8:0:0:0:0:0:1", "2001:db8::1"},
		{" 10.0.0.1 ", "10.0.0.1"},
	} {
		if !SameSiteTestAddr(pair[0], pair[1]) {
			t.Fatalf("%q 与 %q 应是同一个地址", pair[0], pair[1])
		}
	}
	for _, pair := range [][2]string{{"203.0.113.9", "203.0.113.10"}, {"", "0.0.0.0"}, {"bad", "0.0.0.0"}, {"2001:db8::1", "2001:db8::2"}} {
		if SameSiteTestAddr(pair[0], pair[1]) {
			t.Fatalf("%q 与 %q 不应判为同一个地址", pair[0], pair[1])
		}
	}
}

// 真实请求里由面板接管的头不得由用户自带（站点若以 X-Real-IP / Forwarded 判来源就能
// 绕过来源门）。
func TestSiteTestHeaderDropped(t *testing.T) {
	for _, name := range []string{"Host", "host", "X-Forwarded-For", " x-real-ip ", "Forwarded", "Content-Length"} {
		if !siteTestHeaderDropped(name) {
			t.Fatalf("%q 应被接管", name)
		}
	}
	for _, name := range []string{"X-Custom", "User-Agent", "Authorization", "Cookie", "X-Forwarded-Proto"} {
		if siteTestHeaderDropped(name) {
			t.Fatalf("%q 应保留", name)
		}
	}
}

// 未绑定策略此前没有任何规则渲染过（投影文件不存在）：模拟必须按它引用的名单求值，
// 不能因为单条加载没解析引用就算成「只剩内联条目」。
func TestSimulateRuleSecurity_unboundPolicyWithoutProjectionResolvesRefs(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_ip_lists (id,name,entries) VALUES (7,'办公网',?)`, `[{"value":"198.51.100.5","remark":""}]`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,ip_acl_list_refs) VALUES (4,'仅引用名单','blocking','waf',1,'[]',1,'deny','[]','[7]')`)
	res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{policyByID(t, 4)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "198.51.100.5"})
	if res.Outcome != "blocked" || res.BlockedBy != "仅引用名单" {
		t.Fatalf("引用名单里的来源应被拦截: outcome=%s by=%q policies=%+v", res.Outcome, res.BlockedBy, res.Policies)
	}
}

// 名单类防护按配置判定：访问控制拒绝名单、黑名单、策略白名单（跳过该策略）、地域。
func TestSimulateRuleSecurity_aclBlacklistWhitelistGeoFromConfig(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list) VALUES (4,'访问控制','blocking','stage1',1,'[]',1,'deny','["10.0.0.0/8"]')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_blacklist,ip_whitelist,ip_whitelist_enabled) VALUES (5,'黑名单','blocking','stage1',1,'[]','["198.51.100.0/24"]','["203.0.113.0/24"]',1)`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,geoip_mode,geoip_countries) VALUES (6,'地域','blocking','stage1',1,'[]','deny','["United States"]')`)
	// 来源的地域匹配键（线上的 X-LB-GeoIP-Loc）：海外是归一后的国名
	old := siteTestLocOf
	siteTestLocOf = func(ip string) string {
		if ip == "8.8.8.8" {
			return "United States"
		}
		return "广东省/深圳市"
	}
	t.Cleanup(func() { siteTestLocOf = old })
	ctx := siteTestCtx(t)

	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 4)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "10.1.2.3"})
	if res.Outcome != "blocked" || res.BlockedBy != "访问控制" || res.Policies[0].Rules[0].Stage != SiteTestStageIPACL || res.Policies[0].Rules[0].Name != "acl_deny" {
		t.Fatalf("访问控制拒绝名单应按配置拦截: %+v", res)
	}
	// 黑名单命中；同时它是策略 5 的白名单成员——白名单优先（跳过该策略）
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 5)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.5"})
	if res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || res.Policies[0].Rules[0].Name != "policy_whitelist" {
		t.Fatalf("策略白名单应放行并跳过该策略: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 5)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "198.51.100.9"})
	if res.Outcome != "blocked" || res.Policies[0].Rules[0].Name != "blacklist" {
		t.Fatalf("黑名单应按配置拦截: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 6)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "8.8.8.8"})
	if res.Outcome != "blocked" || res.Policies[0].Rules[0].Stage != SiteTestStageGeoIP {
		t.Fatalf("地域拒绝应按配置拦截: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 6)}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "1.1.1.1"})
	if res.Outcome != "passed" {
		t.Fatalf("地域名单外的来源应通过: %+v", res)
	}
}

// 计分规则由异常分阈值统一裁决：拦截模式下累计到阈值才拦截，仅记录模式只记事件；
// 内置规则集不参与模拟，要在 not_simulated 里点名。
func TestSimulateRuleSecurity_anomalyThresholdAndNotSimulated(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (id,name,action,score,condition_logic,conditions) VALUES (3,'扫描路径计分','pass',5,'and','[{"target":"uri","operator":"contains","pattern":"/scan"}]')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,anomaly_threshold) VALUES (4,'阈值策略','blocking','stage1',1,'[3]',5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,anomaly_threshold) VALUES (5,'仅记录','detection','stage1',1,'[3]',5)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,anomaly_threshold) VALUES (6,'仅自定义','custom_only','stage1',1,'[3]',5)`); err != nil {
		t.Fatal(err)
	}
	ctx := siteTestCtx(t)
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 4)}, CustomRuleSampleRequest{Method: "GET", URI: "/scan/x"})
	if res.Outcome != "blocked" || len(res.Policies[0].Rules) != 2 || res.Policies[0].Rules[1].Name != "anomaly_threshold" || !res.Policies[0].Rules[0].Disruptive == false {
		t.Fatalf("拦截模式累计到阈值应拦截: %+v", res.Policies[0].Rules)
	}
	// 内置规则集不参与模拟：WAF 拦截 / 仅记录模式点名，仅自定义规则模式不点名
	if !siteTestHasStage(res.NotSimulated, SiteTestStageCRS) {
		t.Fatalf("WAF 模式应在 not_simulated 点名内置规则集: %v", res.NotSimulated)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 5)}, CustomRuleSampleRequest{Method: "GET", URI: "/scan/x"})
	if res.Outcome != "detected" || len(res.Policies[0].Rules) != 1 {
		t.Fatalf("仅记录模式只记事件不拦截: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 6)}, CustomRuleSampleRequest{Method: "GET", URI: "/scan/x"})
	if res.Outcome != "detected" || siteTestHasStage(res.NotSimulated, SiteTestStageCRS) {
		t.Fatalf("仅自定义规则模式没有内置规则集也不按阈值拦截: %+v", res)
	}
}

func siteTestHasStage(stages []string, want string) bool {
	for _, s := range stages {
		if s == want {
			return true
		}
	}
	return false
}

// 文本类条件与引擎同一语义：区分大小写、正则、前缀、全等；多值目标任一命中即命中；
// 集合类条件的属于 / 不属于。
func TestSiteTestConditionHit(t *testing.T) {
	req := CustomRuleSampleRequest{Method: "post", URI: "/items?id=7&name=Widget", Body: "user=admin&pass=x1", Headers: []CustomRuleSampleHeader{{Name: "X-Custom", Value: "abc"}, {Name: "User-Agent", Value: "curl/8"}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}}
	cond := func(target, op, pattern string) models.CustomRuleCondition {
		return models.CustomRuleCondition{Target: target, Operator: op, Pattern: pattern}
	}
	cases := []struct {
		c    models.CustomRuleCondition
		want bool
	}{
		{cond("uri", "contains", "/items"), true},
		{cond("uri", "contains", "/ITEMS"), false}, // 区分大小写
		{cond("uri", "starts_with", "/items"), true},
		{cond("uri", "equals", "/items?id=7"), false},
		{cond("uri", "regex", `^/items\?id=\d+&name=`), true},
		{cond("uri", "regex", "("), false}, // 非法正则=不命中
		{cond("args", "contains", "Widg"), true},
		{cond("args", "equals", "name"), false}, // 查询参数名不进 ARGS
		{cond("args", "equals", "admin"), false},
		{cond("body", "contains", "admin"), true},
		{cond("body", "equals", "pass"), true}, // 表单字段名
		{cond("headers", "contains", "abc"), true},
		{cond("user_agent", "starts_with", "curl/"), true},
		{cond("method", "in", "POST,PUT"), true}, // 方法不区分大小写比对
		{cond("method", "in", "GET"), false},
		{cond("method", "not_in", "GET"), true},
		{cond("client_ip", "in", "10.0.0.0/8, 192.0.2.1"), false},
		{cond("client_ip", "not_in", "10.0.0.0/8"), true},
		{cond("client_ip", "in", "203.0.113.1"), true},
	}
	for i, c := range cases {
		if got := siteTestConditionHit(c.c, req, siteTestReadBody(req), "203.0.113.1", false); got != c.want {
			t.Fatalf("case %d (%s %s %q): got %v want %v", i, c.c.Target, c.c.Operator, c.c.Pattern, got, c.want)
		}
	}
	named := models.CustomRuleCondition{Target: "headers", Operator: "contains", Pattern: "abc", HeaderName: "user-agent"}
	if siteTestConditionHit(named, req, siteTestReadBody(req), "203.0.113.1", false) {
		t.Fatal("限定请求头名时只看该头的值")
	}
	resolved := models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "", ResolvedIPEntries: []string{"10.9.9.9"}}
	if !siteTestConditionHit(resolved, req, siteTestReadBody(req), "10.9.9.9", false) {
		t.Fatal("引用名单解析出的条目应参与判定")
	}
}

// 阶段 0 信任名单：直通并集命中=跳过全部安全阶段（trusted）；保留检测并集命中=
// 同样直通但记一条信任事件（trust_detected）。
func TestSimulateRuleSecurity_trustListPassthrough(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist,ip_whitelist_enabled,trust_detection) VALUES (4,'直通名单','off','stage0',1,'[]','["203.0.113.0/24"]',1,0)`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist,ip_whitelist_enabled,trust_detection) VALUES (5,'保留检测','off','stage0',1,'[]','["198.51.100.0/24"]',1,1)`)
	ctx := siteTestCtx(t)
	policies := []*models.SecurityPolicy{policyByID(t, 4), policyByID(t, 5), policyByID(t, 1)}

	res := mustSimulate(t, ctx, policies, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"})
	if res.Outcome != "trusted" || res.TrustDetected || res.Policies[0].Rules[0].Name != "trusted_passthrough" {
		t.Fatalf("直通名单应跳过全部安全阶段: %+v", res)
	}
	res = mustSimulate(t, ctx, policies, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "198.51.100.9"})
	if res.Outcome != "trusted" || !res.TrustDetected || res.Policies[0].Rules[0].Name != "trust_detected" {
		t.Fatalf("保留检测名单应直通并记信任事件: %+v", res)
	}
	// 不在名单里：照常走后面的策略（POST /admin 被自定义规则拦截）
	res = mustSimulate(t, ctx, policies, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.114.9"})
	if res.Outcome != "blocked" || res.BlockedBy != "站点防护" || res.Policies[2].Status != SiteTestStatusHit {
		t.Fatalf("名单外的来源应正常判定: %+v", res)
	}
}

// 模拟与线上同一 HTTP 解析口径：真实请求的头值经解析层裁掉首尾 SP/HTAB
// （net/textproto trim）后才进引擎，引擎拿到的是裁剪值；模拟若按原样值判定，
// 同一份样例「面板放行、线上拦截」。裁剪只去首尾空白（" \t"），不用
// TrimSpace——HTTP 解析不裁 Unicode 空白，内部空白也不动。
func TestSiteTestHeaderValues_trimLikeHTTPParsing(t *testing.T) {
	req := CustomRuleSampleRequest{
		Method: "GET", URI: "/",
		Headers: []CustomRuleSampleHeader{
			{Name: "X-Probe", Value: " abc "},
			{Name: "X-Tab", Value: "\tabc\t"},
			{Name: "User-Agent", Value: " abc "},
			{Name: "X-Keep", Value: "a b"},
		},
	}
	body := siteTestBody{}
	cases := []struct {
		cond models.CustomRuleCondition
		want bool
	}{
		{models.CustomRuleCondition{Target: "headers", Operator: "equals", Pattern: "abc", HeaderName: "X-Probe"}, true},
		{models.CustomRuleCondition{Target: "headers", Operator: "starts_with", Pattern: "abc", HeaderName: "X-Probe"}, true},
		{models.CustomRuleCondition{Target: "headers", Operator: "equals", Pattern: "abc", HeaderName: "X-Tab"}, true},
		{models.CustomRuleCondition{Target: "user_agent", Operator: "equals", Pattern: "abc"}, true},
		{models.CustomRuleCondition{Target: "user_agent", Operator: "starts_with", Pattern: "abc"}, true},
		{models.CustomRuleCondition{Target: "headers", Operator: "equals", Pattern: "a b", HeaderName: "X-Keep"}, true},
		{models.CustomRuleCondition{Target: "headers", Operator: "equals", Pattern: "abc", HeaderName: "X-Keep"}, false},
		{models.CustomRuleCondition{Target: "headers", Operator: "equals", Pattern: "abc", HeaderName: "X-Missing"}, false},
	}
	for i, c := range cases {
		if got := siteTestConditionHit(c.cond, req, body, "203.0.113.1", false); got != c.want {
			t.Fatalf("case %d %+v: hit=%v, want %v（头值必须按 HTTP 解析口径裁剪首尾空白）", i, c.cond, got, c.want)
		}
	}
}

// 全链路对照：头值带空白的样例在模拟里必须与线上同判（equals 命中并拦截），
// 不再出现「模拟未命中、真实 403」的口径分叉。
func TestSimulateRuleSecurity_headerWhitespaceMatchesEngineParsing(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (4,'探针头拦截','block','and','[{"target":"headers","operator":"equals","pattern":"abc","header_name":"X-Probe"}]')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (9,'头值策略','blocking','stage1',1,'[4]')`)
	ctx := siteTestCtx(t)
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 9)}, CustomRuleSampleRequest{
		Method: "GET", URI: "/", ClientIP: "203.0.113.9",
		Headers: []CustomRuleSampleHeader{{Name: "X-Probe", Value: " abc "}},
	})
	if res.Outcome != "blocked" {
		t.Fatalf("outcome=%s, want blocked（带空白头值经解析口径裁剪后必须命中）", res.Outcome)
	}
}

// 未模拟项与引擎产物同判据：响应体检查只在 blocking/detection（引擎 crsActive）
// 下开启；custom_only 即便保留 waf_check_response=true，引擎也写
// SecResponseBodyAccess Off，模拟不得再点名「响应检查」。
func TestSimulateRuleSecurity_responseStageDisclosedOnlyWhenEngineChecksBody(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,waf_check_response) VALUES (10,'拦截含响应检查','blocking','stage1',1,'[1]',1)`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,waf_check_response) VALUES (11,'仅自定义含响应检查','custom_only','stage1',1,'[1]',1)`)
	ctx := siteTestCtx(t)
	req := CustomRuleSampleRequest{Method: "GET", URI: "/public", ClientIP: "203.0.113.9"}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 10)}, req)
	if !siteTestHasStage(res.NotSimulated, SiteTestStageResponse) {
		t.Fatalf("blocking + 检查响应体应点名响应检查: %v", res.NotSimulated)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 11)}, req)
	if siteTestHasStage(res.NotSimulated, SiteTestStageResponse) {
		t.Fatalf("custom_only 引擎已关响应体检查，不得点名响应检查: %v", res.NotSimulated)
	}
}

// CC 阶段点名与渲染载体同门：lb_human 只在 human_verify_mode 非 off 时发射，
// cc_detect_enabled=true 而 human_verify_mode=off 的组合（API/导入可造）没有
// CC 载体，模拟不得仍宣称「CC 防护模拟不了」。
func TestSimulateRuleSecurity_ccStageRequiresHumanCarrier(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,cc_detect_enabled,human_verify_mode) VALUES (12,'CC无载体','blocking','stage1',1,'[1]',1,'off')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,cc_detect_enabled,human_verify_mode) VALUES (13,'auto含CC','blocking','stage1',1,'[1]',1,'auto')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,cc_detect_enabled,human_verify_mode) VALUES (14,'仅人机验证','blocking','stage1',1,'[1]',0,'force')`)
	ctx := siteTestCtx(t)
	req := CustomRuleSampleRequest{Method: "GET", URI: "/public", ClientIP: "203.0.113.9"}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 12)}, req)
	if siteTestHasStage(res.NotSimulated, SiteTestStageCC) {
		t.Fatalf("human off 无 lb_human 载体，不得点名 CC 防护: %v", res.NotSimulated)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 13)}, req)
	if !siteTestHasStage(res.NotSimulated, SiteTestStageCC) {
		t.Fatalf("auto + CC 检测应点名 CC 防护: %v", res.NotSimulated)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 14)}, req)
	if !siteTestHasStage(res.NotSimulated, SiteTestStageCC) {
		t.Fatalf("force 人机验证应点名 CC 防护: %v", res.NotSimulated)
	}
}
