package handlers

// 安全策略测试接口：模拟请求按所选策略渲染整站安全链求值，结果归属到策略 / 阶段 /
// 规则 / 条件；真实请求只能选已绑定策略，来源地址不得是本机，请求真实发出并返回
// 等价 curl。

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

type siteTestResponse struct {
	Code       int            `json:"code"`
	MessageKey string         `json:"message_key"`
	Message    string         `json:"message"`
	Data       map[string]any `json:"data"`
}

func postSiteTest(t *testing.T, g *gin.Engine, path string, body any) (int, siteTestResponse, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	g.ServeHTTP(rec, req)
	var out siteTestResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

// newSiteTestEnv 规则 r1 绑定策略 1（自定义规则 1：POST 且 /admin 拦截），策略 2
// （自定义规则 2：/login 拦截）存在但未绑定。
func newSiteTestEnv(t *testing.T) *gin.Engine {
	t.Helper()
	setupSecurityPolicyTestDB(t)
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(fakeCaddy.Close)
	gin.SetMode(gin.TestMode)
	h := &Handlers{caddyService: services.NewCaddyService(fakeCaddy.URL)}
	g := gin.New()
	g.GET("/security/test/options", h.GetSecurityTestOptions)
	g.POST("/security/test/simulate", h.TestSecuritySimulate)
	g.POST("/security/test/real", h.TestSecurityReal)

	// 规则库在场（夹具）：CRS 树 + 基线配置 + 地域库文件，线上链才会渲染安全段
	crsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(crsDir, "rules"), 0o755); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	for _, name := range []string{"crs-setup.conf", "rules/REQUEST-901-INITIALIZATION.conf", "rules/REQUEST-949-BLOCKING-EVALUATION.conf", "rules/RESPONSE-959-BLOCKING-EVALUATION.conf"} {
		if err := os.WriteFile(filepath.Join(crsDir, name), []byte("# fixture\n"), 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	xdb := filepath.Join(t.TempDir(), "ip2region.xdb")
	if err := os.WriteFile(xdb, []byte("fixture"), 0o644); err != nil {
		t.Fatalf("seed xdb: %v", err)
	}
	t.Cleanup(services.SetSecurityLibsDirsForTest(crsDir, xdb))
	seedAuditRule(t, "r1", "站点", "site.test", 18080, true, "", false)
	seedAuditUpstream(t, "r1")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed %s: %v", q[:40], err)
		}
	}
	exec(`INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (1,'后台只许 POST','block','and',?)`,
		`[{"target":"method","operator":"in","pattern":"POST"},{"target":"uri","operator":"contains","pattern":"/admin"}]`)
	exec(`INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (2,'登录页拦截','block','and',?)`,
		`[{"target":"uri","operator":"contains","pattern":"/login"}]`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (1,'站点防护','blocking','stage1',1,'[1]')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (2,'未绑定策略','blocking','waf',1,'[2]')`)
	exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES ('r1',1,0)`)
	return g
}

func siteTestPolicies(t *testing.T, out siteTestResponse) []map[string]any {
	t.Helper()
	raw, _ := json.Marshal(out.Data["policies"])
	var ps []map[string]any
	if err := json.Unmarshal(raw, &ps); err != nil {
		t.Fatalf("policies 不是数组: %v / %s", err, raw)
	}
	return ps
}

func TestSecurityTestSimulate_attributesHitToPolicyRuleAndCondition(t *testing.T) {
	g := newSiteTestEnv(t)
	req := map[string]any{"rule_id": "r1", "request": map[string]any{"method": "POST", "uri": "/admin/x", "client_ip": "203.0.113.9"}}
	// 不选策略=规则绑定的全部策略
	code, out, raw := postSiteTest(t, g, "/security/test/simulate", req)
	if code != http.StatusOK || out.Data["outcome"] != "blocked" || out.Data["blocked_by"] != "站点防护" {
		t.Fatalf("模拟请求应被绑定策略拦截: status=%d body=%s", code, raw)
	}
	ps := siteTestPolicies(t, out)
	if len(ps) != 1 || ps[0]["policy_id"] != float64(1) || ps[0]["status"] != "hit" {
		t.Fatalf("策略结果不对: %s", raw)
	}
	rules := ps[0]["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("应命中一条自定义规则: %s", raw)
	}
	r := rules[0].(map[string]any)
	conds := r["conditions"].([]any)
	if r["is_custom"] != true || r["name"] != "后台只许 POST" || r["stage"] != "waf" || len(conds) != 2 ||
		conds[0].(map[string]any)["hit"] != true || conds[1].(map[string]any)["hit"] != true {
		t.Fatalf("自定义规则归属不对: %s", raw)
	}

	// 模拟请求可以选未绑定策略：绑定的未命中，未绑定的命中并中断
	req["policy_ids"] = []int{1, 2}
	req["request"] = map[string]any{"method": "GET", "uri": "/login"}
	_, out, raw = postSiteTest(t, g, "/security/test/simulate", req)
	ps = siteTestPolicies(t, out)
	if out.Data["outcome"] != "blocked" || out.Data["blocked_by"] != "未绑定策略" || len(ps) != 2 ||
		ps[0]["status"] != "miss" || ps[1]["status"] != "hit" {
		t.Fatalf("未绑定策略应可被模拟且排在绑定策略之后: %s", raw)
	}

	// 全部未命中
	code, out, raw = postSiteTest(t, g, "/security/test/simulate", map[string]any{
		"rule_id": "r1", "request": map[string]any{"method": "GET", "uri": "/public"},
	})
	if code != http.StatusOK || out.Data["outcome"] != "passed" {
		t.Fatalf("未命中请求应 passed: status=%d body=%s", code, raw)
	}
}

func TestSecurityTestSimulate_rejectsInvalidInput(t *testing.T) {
	g := newSiteTestEnv(t)
	cases := []struct {
		name string
		body map[string]any
		key  string
	}{
		{"请求 IP 非法", map[string]any{"rule_id": "r1", "request": map[string]any{"method": "GET", "uri": "/", "client_ip": "8.8.8.810.1.2.3"}}, "security.customRuleTestClientIpInvalid"},
		{"没给请求", map[string]any{"rule_id": "r1"}, "security.customRuleTestRequestInvalid"},
		{"策略不存在", map[string]any{"rule_id": "r1", "policy_ids": []int{99}, "request": map[string]any{"method": "GET", "uri": "/"}}, "security.testPolicyNotFound"},
		{"规则不存在", map[string]any{"rule_id": "nope", "request": map[string]any{"method": "GET", "uri": "/"}}, "rule.ruleNotFound"},
	}
	for _, tc := range cases {
		want := http.StatusBadRequest
		if tc.key == "rule.ruleNotFound" {
			want = http.StatusNotFound
		}
		code, out, raw := postSiteTest(t, g, "/security/test/simulate", tc.body)
		if code != want || out.MessageKey != tc.key {
			t.Fatalf("%s: 应 %d %s: status=%d key=%q body=%s", tc.name, want, tc.key, code, out.MessageKey, raw)
		}
	}
}

func TestSecurityTestReal_sendsRequestAndReturnsCurl(t *testing.T) {
	g := newSiteTestEnv(t)
	var seen http.Header
	var seenHost string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, seenHost = r.Header.Clone(), r.Host
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(site.Close)
	_, port, _ := net.SplitHostPort(site.Listener.Addr().String())
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id='r1'`, port); err != nil {
		t.Fatalf("set port: %v", err)
	}
	payload := map[string]any{"rule_id": "r1", "policy_ids": []int{1}, "source_ip": "203.0.113.9",
		"request": map[string]any{"method": "GET", "uri": "/x", "headers": []map[string]string{{"name": "X-A", "value": "1"}}}}
	code, out, raw := postSiteTest(t, g, "/security/test/real", payload)
	if code != http.StatusOK || out.Data["outcome"] != "passed" {
		t.Fatalf("真实请求应 200 且 passed: status=%d body=%s", code, raw)
	}
	if _, leaked := out.Data["http"].(map[string]any)["header"]; leaked {
		t.Fatalf("响应头不得回传: %s", raw)
	}
	if _, judged := out.Data["source_effective"]; judged {
		t.Fatalf("没有事件时不得判定来源是否生效: %s", raw)
	}
	if seen.Get("X-Forwarded-For") != "203.0.113.9" || seen.Get("X-A") != "1" || seenHost != "site.test" {
		t.Fatalf("站点收到的请求不对: %v", seen)
	}
	if ps := siteTestPolicies(t, out); len(ps) != 1 || ps[0]["status"] != "miss" {
		t.Fatalf("无事件时策略应为 miss: %s", raw)
	}
	// 真实请求是对外动作：成功路径必须留操作审计（事件表里的来源是用户填的地址）
	var audits int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&audits); err != nil || audits == 0 {
		t.Fatalf("真实请求应留操作审计: count=%d err=%v", audits, err)
	}
	curl := out.Data["curl"].(string)
	if !strings.HasPrefix(curl, "curl -i -X 'GET' 'http://site.test/x'") || !strings.Contains(curl, "'X-Forwarded-For: 203.0.113.9'") || !strings.Contains(curl, "'X-A: 1'") {
		t.Fatalf("等价 curl 不对: %s", curl)
	}
}

func TestSecurityTestReal_rejectsUnboundPolicyAndLocalSource(t *testing.T) {
	g := newSiteTestEnv(t)
	req := map[string]any{"rule_id": "r1", "policy_ids": []int{2}, "source_ip": "203.0.113.9", "request": map[string]any{"method": "GET", "uri": "/"}}
	// 真实请求不能选未绑定策略
	code, out, raw := postSiteTest(t, g, "/security/test/real", req)
	if code != http.StatusBadRequest || out.MessageKey != "security.testPolicyNotBound" {
		t.Fatalf("未绑定策略应 400: status=%d key=%q body=%s", code, out.MessageKey, raw)
	}
	// 来源地址必填且必须合法：稳定键区分「没填」与「不是 IP」
	for ip, key := range map[string]string{"": "security.testSourceIPRequired", "not-an-ip": "security.testSourceIpInvalid", "10.0.0.0/8": "security.testSourceIpInvalid", "0.0.0.0": "security.testSourceIpReserved"} {
		req["policy_ids"] = []int{1}
		req["source_ip"] = ip
		code, out, raw = postSiteTest(t, g, "/security/test/real", req)
		if code != http.StatusBadRequest || out.MessageKey != key {
			t.Fatalf("来源 %q 应 400 %s: status=%d key=%q body=%s", ip, key, code, out.MessageKey, raw)
		}
	}
	// 本机地址拒绝（回环 / 本机网卡），防误封
	local := "192.0.2.10"
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			local = n.IP.String()
			break
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", local} {
		req["source_ip"] = ip
		code, out, raw := postSiteTest(t, g, "/security/test/real", req)
		if code != http.StatusBadRequest || (out.MessageKey != "security.testSourceIpLocal" && out.MessageKey != "security.testSourceIpReserved") {
			t.Fatalf("本机地址 %s 应 400 稳定键: status=%d key=%q body=%s", ip, code, out.MessageKey, raw)
		}
	}
}

func TestGetSecurityTestOptions_listsRulesAndPolicies(t *testing.T) {
	g := newSiteTestEnv(t)
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/test/options", nil))
	var out siteTestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("options: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rules := out.Data["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("应列出一条 HTTP 规则: %s", rec.Body.String())
	}
	r := rules[0].(map[string]any)
	bound := r["policies"].([]any)
	if r["caddy_id"] != "r1" || r["listen_port"] != float64(18080) || r["enable_tls"] != false || len(bound) != 1 || bound[0].(map[string]any)["policy_id"] != float64(1) {
		t.Fatalf("规则选项不对: %s", rec.Body.String())
	}
	ps := out.Data["policies"].([]any)
	if len(ps) != 2 {
		t.Fatalf("应列出全部策略: %s", rec.Body.String())
	}
	// 阶段与摘要位：分组展示「策略大概包含什么」的数据源
	var first map[string]any
	for _, p := range ps {
		if m := p.(map[string]any); m["policy_id"] == float64(1) {
			first = m
		}
	}
	if first == nil || first["type"] != "stage1" || first["waf"] != true || first["custom_rules"] != float64(1) || first["cc"] != false || first["enabled"] != true {
		t.Fatalf("策略选项应带阶段与摘要位: %s", rec.Body.String())
	}
	// 存量旧类型值（waf）必须归一到四阶段体系——不认识的值会让策略从界面的分组里消失
	known := map[any]bool{"stage0": true, "stage1": true, "stage2": true, "stage3": true, "mixed": true}
	for _, p := range ps {
		if m := p.(map[string]any); m["policy_id"] == float64(2) && (!known[m["type"]] || m["waf"] != true) {
			t.Fatalf("旧类型值应归一且带 WAF 的阶段显示 WAF: %s", rec.Body.String())
		}
	}
}

// 摘要位与策略列表同源：「IP 访问控制」标记按 SecurityPolicyHasIPControl（信任名单配了
// 条目=有；全关且空黑名单=无；引用名单装载失败、策略会被跳过渲染=无），自定义规则
// 条数只数启用且可发射的引用（已禁用、已不存在的引用不计）。
func TestGetSecurityTestOptions_summaryBitsMatchPolicyList(t *testing.T) {
	g := newSiteTestEnv(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.DB.Exec(q, args...); err != nil {
			t.Fatalf("seed %s: %v", q[:40], err)
		}
	}
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist_enabled) VALUES (3,'IP 控制全关','blocking','stage1',1,'[]',0)`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist,ip_whitelist_enabled) VALUES (4,'仅信任名单','blocking','stage1',1,'[]','["203.0.113.0/24"]',1)`)
	exec(`INSERT INTO security_ip_lists (id,name,entries) VALUES (8,'损坏的名单','not-json')`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,ip_acl_list_refs) VALUES (5,'名单装载失败','blocking','stage1',1,'[]',1,'deny','[]','[8]')`)
	exec(`INSERT INTO security_custom_rules (id,name,action,enabled,condition_logic,conditions) VALUES (7,'已禁用规则','block',0,'and',?)`,
		`[{"target":"uri","operator":"contains","pattern":"/off"}]`)
	exec(`INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist_enabled) VALUES (6,'计数策略','blocking','stage1',1,'[1,7,99]',0)`)

	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/test/options", nil))
	var out siteTestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("options: status=%d body=%s", rec.Code, rec.Body.String())
	}
	want := map[int]struct {
		ipControl   bool
		customRules float64
	}{
		3: {false, 0},
		4: {true, 0},
		5: {false, 0},
		6: {false, 1},
	}
	seen := 0
	for _, p := range siteTestPolicies(t, out) {
		id := int(p["policy_id"].(float64))
		w, ok := want[id]
		if !ok {
			continue
		}
		seen++
		if p["ip_control"] != w.ipControl || p["custom_rules"] != w.customRules {
			t.Errorf("策略 %d 的摘要位不对: ip_control=%v custom_rules=%v，应为 %v / %v（%s）", id, p["ip_control"], p["custom_rules"], w.ipControl, w.customRules, rec.Body.String())
		}
	}
	if seen != len(want) {
		t.Fatalf("四种形状的策略都应列出: seen=%d body=%s", seen, rec.Body.String())
	}
}

// 真实请求的结果判定：有事件且被中断=拦截；只可能来自安全链的合成状态码即使没查到
// 事件也算拦截；403 / 429 没有事件不下结论（上游应用也可能回）；没拿到响应=失败。
func TestSiteRealTestOutcome(t *testing.T) {
	one := make([]services.SiteTestEventDesc, 1)
	cases := []struct {
		status    int
		err       string
		events    []services.SiteTestEventDesc
		want      string
		interrupt bool
	}{
		{200, "", nil, "passed", false},
		{200, "", one, "detected", false},
		{403, "", one, "blocked", true},
		{483, "", nil, "blocked", true},
		{403, "", nil, "inconclusive", true},
		{429, "", nil, "inconclusive", true},
		{0, "dial tcp: refused", nil, "error", false},
	}
	for _, c := range cases {
		res := services.SiteRealTestHTTP{StatusCode: c.status, Error: c.err}
		if got := siteRealTestOutcome(res, c.events); got != c.want {
			t.Fatalf("status=%d events=%d: outcome=%s want %s", c.status, len(c.events), got, c.want)
		}
		if got := siteRealTestInterruptedStatus(c.status); got != c.interrupt {
			t.Fatalf("status=%d: interrupted=%v want %v", c.status, got, c.interrupt)
		}
	}
}

// 真实请求的事件要挂到对应策略上：所选策略不止一条时，后面几条不得因为切片扩容而
// 丢失命中（曾出现「请求被拦截但所有策略都未命中」）。
func TestSecurityTestReal_attachesEventsToEachSelectedPolicy(t *testing.T) {
	g := newSiteTestEnv(t)
	// 站点收到请求时同步落一条安全事件（归到策略 2），模拟事件管线已完成落库
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, rule_triggered, rule_msg, action, event_type) VALUES ('r1', 2, '未绑定策略', '127.0.0.1', '10002', 'hit', 'logged', 'waf')`); err != nil {
			t.Errorf("seed event: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(site.Close)
	_, port, _ := net.SplitHostPort(site.Listener.Addr().String())
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id='r1'`, port); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES ('r1',2,1)`); err != nil {
		t.Fatal(err)
	}
	code, out, raw := postSiteTest(t, g, "/security/test/real", map[string]any{"rule_id": "r1", "policy_ids": []int{1, 2}, "source_ip": "203.0.113.9", "request": map[string]any{"method": "GET", "uri": "/"}})
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, raw)
	}
	ps := siteTestPolicies(t, out)
	if len(ps) != 2 {
		t.Fatalf("所选两条策略都应列出: %s", raw)
	}
	if ps[0]["policy_id"] != float64(1) || ps[0]["status"] != "miss" || ps[1]["policy_id"] != float64(2) || ps[1]["status"] != "hit" || len(ps[1]["events"].([]any)) != 1 {
		t.Fatalf("事件应挂到第二条所选策略上: %s", raw)
	}
}
