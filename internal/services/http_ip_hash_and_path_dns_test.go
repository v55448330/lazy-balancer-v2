package services

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// validateRenderedHTTPServerWithRealCaddy 用真实 Caddy 引擎校验单条 HTTP server 渲染结果。
// 宿主机有 caddy 直接跑 `caddy validate`；本机开发环境宿主无二进制时落到运行中的
// lazy-balancer 容器内同一套定制 Caddy（含 layer4/coraza/lb_* 模块）执行。
func validateRenderedHTTPServerWithRealCaddy(t *testing.T, generated map[string]interface{}, serverName string) {
	t.Helper()
	servers := generated["apps"].(map[string]interface{})["http"].(map[string]interface{})["servers"].(map[string]interface{})
	server, ok := servers[serverName].(map[string]interface{})
	if !ok {
		t.Fatalf("HTTP server %s missing in rendered config", serverName)
	}
	rawServer, err := json.Marshal(server)
	if err != nil {
		t.Fatalf("marshal server: %v", err)
	}
	var serverCopy map[string]interface{}
	if err := json.Unmarshal(rawServer, &serverCopy); err != nil {
		t.Fatalf("unmarshal server copy: %v", err)
	}
	// 投影文件路径是宿主机临时目录，容器内校验时改用等价 static ip_sources（语义同为受信 CIDR 列表）。
	if _, hasTP := serverCopy["trusted_proxies"]; hasTP {
		serverCopy["trusted_proxies"] = map[string]interface{}{"source": "static", "ranges": []string{"10.0.0.0/8"}}
	}
	payload, err := json.Marshal(map[string]interface{}{
		"admin": map[string]interface{}{"disabled": true},
		"apps": map[string]interface{}{
			"http": map[string]interface{}{
				"servers": map[string]interface{}{serverName: serverCopy},
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal validation config: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if binary, lookErr := exec.LookPath("caddy"); lookErr == nil {
		path := filepath.Join(t.TempDir(), "server.json")
		if writeErr := os.WriteFile(path, payload, 0o600); writeErr != nil {
			t.Fatalf("write validate file: %v", writeErr)
		}
		out, runErr := exec.CommandContext(ctx, binary, "validate", "--config", path).CombinedOutput()
		if runErr != nil {
			t.Fatalf("real Caddy rejected rendered server %s: %v\n%s", serverName, runErr, out)
		}
		return
	}
	if probeErr := exec.CommandContext(ctx, "docker", "exec", "lazy-balancer", "test", "-x", "/usr/local/bin/caddy").Run(); probeErr != nil {
		t.Skipf("no host caddy binary and lazy-balancer container engine unavailable: %v", probeErr)
	}
	remotePath := fmt.Sprintf("/tmp/caddy-validate-%d-%d.json", os.Getpid(), time.Now().UnixNano())
	script := "cat > '" + remotePath + "' && /usr/local/bin/caddy validate --config '" + remotePath + "'; rc=$?; rm -f '" + remotePath + "'; exit $rc"
	cmd := exec.CommandContext(ctx, "docker", "exec", "-i", "lazy-balancer", "sh", "-c", script)
	cmd.Stdin = bytes.NewReader(payload)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("real Caddy (container) rejected rendered server %s: %v\n%s", serverName, runErr, out)
	}
	t.Logf("real Caddy (container) accepted %s", serverName)
}

func routeByID(t *testing.T, routes []interface{}, id string) map[string]interface{} {
	t.Helper()
	for _, rv := range routes {
		r := mustMap(t, rv, "route")
		if r["@id"] == id {
			return r
		}
	}
	t.Fatalf("route @id=%s not found", id)
	return nil
}

func TestHTTPRuleIPHashSelectionFollowsTrustedProxy(t *testing.T) {
	_, database := newClusterTestService(t)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,health_check_path,health_check_interval,enabled)
		VALUES ('lb_iphash_http','lb_iphash_http','http','iphash.example.test',18088,'ip_hash','',10,1)`); err != nil {
		t.Fatalf("seed HTTP ip_hash rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES
		('lb_iphash_http','127.0.0.1',19101,1,'http',1),
		('lb_iphash_http','127.0.0.1',19102,1,'http',1)`); err != nil {
		t.Fatalf("seed HTTP upstreams: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,strategy,enabled) VALUES ('lb_iphash_tcp','lb_iphash_tcp','tcp',18089,'ip_hash',1)`); err != nil {
		t.Fatalf("seed TCP ip_hash rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES ('lb_iphash_tcp','127.0.0.1',19103,1,'tcp',1)`); err != nil {
		t.Fatalf("seed TCP upstream: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled) VALUES ('lb_wrr_rule','lb_wrr_rule','http','wrr.example.test',18091,'weighted_round_robin',1)`); err != nil {
		t.Fatalf("seed WRR rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES ('lb_wrr_rule','127.0.0.1',19104,1,'http',1),('lb_wrr_rule','127.0.0.1',19105,1,'http',1)`); err != nil {
		t.Fatalf("seed WRR upstreams: %v", err)
	}

	for _, tc := range []struct {
		enabled  int
		wantHTTP string
		wantName string
	}{
		{enabled: 0, wantHTTP: "ip_hash", wantName: "trusted proxy disabled"},
		{enabled: 1, wantHTTP: "client_ip_hash", wantName: "trusted proxy enabled"},
	} {
		t.Run(tc.wantName, func(t *testing.T) {
			// Given：全局受信代理开关为目标态，规则策略保持 ip_hash。
			if _, err := database.Exec(`UPDATE global_config SET trusted_proxy_enabled=?, trusted_proxy_ranges='["10.0.0.0/8"]' WHERE id=1`, tc.enabled); err != nil {
				t.Fatalf("set trusted_proxy_enabled: %v", err)
			}

			// When：全量渲染与单规则预检渲染各取一次。
			generated := generateCaddyConfigFromStore(database)
			if message, failed := generated[caddyConfigGenerationErrorKey].(string); failed {
				t.Fatalf("config generation failed: %s", message)
			}

			// Then：HTTP selection policy 随受信代理切换为真实访客 IP 哈希或直连 IP 哈希。
			routes := httpRoutesFromServer(t, generated, "http_18088")
			proxy := reverseProxyHandler(t, routeByID(t, routes, "lb_iphash_http"))
			selection := mustMap(t, mustMap(t, proxy["load_balancing"], "load balancing")["selection_policy"], "selection policy")
			if selection["policy"] != tc.wantHTTP {
				t.Fatalf("HTTP policy=%v, want %s", selection["policy"], tc.wantHTTP)
			}

			// 非 ip_hash 策略不受开关影响。
			wrrProxy := reverseProxyHandler(t, routeByID(t, httpRoutesFromServer(t, generated, "http_18091"), "lb_wrr_rule"))
			wrrSelection := mustMap(t, mustMap(t, wrrProxy["load_balancing"], "load balancing")["selection_policy"], "wrr selection policy")
			if wrrSelection["policy"] != "weighted_round_robin" {
				t.Fatalf("WRR policy=%v, want weighted_round_robin", wrrSelection["policy"])
			}

			// layer4 无 client_ip_hash 模块，TCP ip_hash 绝不跟改。
			apps := generated["apps"].(map[string]interface{})
			l4Server, ok := apps["layer4"].(map[string]interface{})["servers"].(map[string]interface{})["tcp_18089"]
			if !ok {
				t.Fatal("layer4 server tcp_18089 missing")
			}
			l4Raw, _ := json.Marshal(l4Server)
			if !bytes.Contains(l4Raw, []byte(`"policy":"ip_hash"`)) || bytes.Contains(l4Raw, []byte("client_ip_hash")) {
				t.Fatalf("layer4 ip_hash altered unexpectedly: %s", l4Raw)
			}

			// 单规则只读预检渲染同样读取已提交库受信代理开关。
			single := GenerateSingleRuleCaddyConfig(SingleRuleConfig{
				CaddyID: "lb_iphash_http", Protocol: "http", Domain: "iphash.example.test", ListenPort: 18088,
				Strategy: "ip_hash", RequestBodyMaxSizeMB: 128, GlobalRequestBodyMaxSizeMB: 128,
				HealthCheckInterval: 10, HealthCheckTimeout: 2, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2,
				Upstreams: []UpstreamConfig{
					{Host: "127.0.0.1", Port: 19101, Enabled: true, Protocol: "http", Weight: 1},
					{Host: "127.0.0.1", Port: 19102, Enabled: true, Protocol: "http", Weight: 1},
				},
			})
			if genErr, failed := single["error"].(error); failed {
				t.Fatalf("single rule render failed: %v", genErr)
			}
			singleProxy := reverseProxyHandler(t, routeByID(t, httpRoutesFromServer(t, single, "http_18088"), "lb_iphash_http"))
			singleSel := mustMap(t, mustMap(t, singleProxy["load_balancing"], "load balancing")["selection_policy"], "single selection policy")
			if singleSel["policy"] != tc.wantHTTP {
				t.Fatalf("single rule HTTP policy=%v, want %s", singleSel["policy"], tc.wantHTTP)
			}

			// R-10：真实 Caddy 引擎必须接受两种形态的选择策略配置。
			validateRenderedHTTPServerWithRealCaddy(t, generated, "http_18088")
		})
	}
}

func TestDynamicDNSRuleCustomPathPoolRendersStaticUpstreams(t *testing.T) {
	_, database := newClusterTestService(t)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,health_check_path,health_check_interval,enabled,dynamic_dns,custom_routes_enabled)
		VALUES ('lb_ddns_path','lb_ddns_path','http','ddns-path.example.test',18090,'weighted_round_robin','',10,1,1,1)`); err != nil {
		t.Fatalf("seed dynamic DNS rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES ('lb_ddns_path','dyn-pool.internal',9300,1,'http',1)`); err != nil {
		t.Fatalf("seed main upstream: %v", err)
	}
	rows := []struct {
		order int
		path  string
		json  string
	}{
		{10, "/static-two", `[{"address":"static-a.internal","port":9301,"weight":3,"enabled":true},{"address":"static-b.internal","port":9302,"weight":1,"enabled":true}]`},
		{20, "/static-one", `[{"address":"single-static.internal","port":9305,"weight":1,"enabled":true}]`},
		{30, "/fallback", `[]`},
	}
	for _, r := range rows {
		if _, err := database.Exec(`INSERT INTO path_rules (rule_id,sort_order,match_type,path,upstreams_json,response_mode) VALUES ('lb_ddns_path',?, 'prefix', ?, ?, '')`, r.order, r.path, r.json); err != nil {
			t.Fatalf("seed path rule %s: %v", r.path, err)
		}
	}

	// Given：dynamic_dns=true 的规则同时携带 2 上游路径静态池、1 上游路径静态池与回退主池路径。
	generated := generateCaddyConfigFromStore(database)
	if message, failed := generated[caddyConfigGenerationErrorKey].(string); failed {
		t.Fatalf("config generation failed (path custom pools must not inherit rule DynamicDNS): %s", message)
	}
	routes := httpRoutesFromServer(t, generated, "http_18090")

	// Then 1：两上游路径自定义池渲染为静态 upstreams 且保留 WRR（不发射 dynamic_upstreams / 不改 random）。
	p0 := reverseProxyHandler(t, routeByID(t, routes, "lb_ddns_path_path_0"))
	if _, hasDyn := p0["dynamic_upstreams"]; hasDyn {
		t.Fatalf("custom path pool must not emit dynamic_upstreams: %#v", p0["dynamic_upstreams"])
	}
	ups0, ok := p0["upstreams"].([]interface{})
	if !ok || len(ups0) != 2 {
		t.Fatalf("path_0 static upstreams=%#v, want 2 entries", p0["upstreams"])
	}
	if mustMap(t, ups0[0], "u0")["dial"] != "static-a.internal:9301" || mustMap(t, ups0[1], "u1")["dial"] != "static-b.internal:9302" {
		t.Fatalf("path_0 dials=%#v, want static-a:9301 / static-b:9302", ups0)
	}
	sel0 := mustMap(t, mustMap(t, p0["load_balancing"], "lb")["selection_policy"], "sp")
	if sel0["policy"] != "weighted_round_robin" {
		t.Fatalf("path_0 selection policy=%v, want weighted_round_robin", sel0["policy"])
	}

	// Then 2：单上游路径自定义池不被改写成 DNS 动态解析池或 random。
	p1 := reverseProxyHandler(t, routeByID(t, routes, "lb_ddns_path_path_1"))
	if _, hasDyn := p1["dynamic_upstreams"]; hasDyn {
		t.Fatalf("single custom path upstream must stay static, got dynamic_upstreams=%#v", p1["dynamic_upstreams"])
	}
	ups1, ok := p1["upstreams"].([]interface{})
	if !ok || len(ups1) != 1 || mustMap(t, ups1[0], "u0")["dial"] != "single-static.internal:9305" {
		t.Fatalf("path_1 static upstreams=%#v, want single-static.internal:9305", p1["upstreams"])
	}
	sel1 := mustMap(t, mustMap(t, p1["load_balancing"], "lb")["selection_policy"], "sp")
	if sel1["policy"] != "weighted_round_robin" {
		t.Fatalf("path_1 selection policy=%v, want weighted_round_robin", sel1["policy"])
	}

	// Then 3：路径 upstreams 为空回退主池时继承主规则 DynamicDNS 形态（dynamic_upstreams + random）。
	p2 := reverseProxyHandler(t, routeByID(t, routes, "lb_ddns_path_path_2"))
	if _, hasDyn := p2["dynamic_upstreams"]; !hasDyn {
		t.Fatalf("empty path pool falling back to main pool must keep dynamic_upstreams: %#v", p2)
	}
	sel2 := mustMap(t, mustMap(t, p2["load_balancing"], "lb")["selection_policy"], "sp")
	if sel2["policy"] != "random" {
		t.Fatalf("path_2 fallback selection policy=%v, want random (DynamicDNS WRR rewrite)", sel2["policy"])
	}

	// 单规则预检渲染（UpdateRule / 保存前预检走 GenerateSingleRuleCaddyConfig）同样口径。
	single := GenerateSingleRuleCaddyConfig(SingleRuleConfig{
		CaddyID: "lb_ddns_path", Protocol: "http", Domain: "ddns-path.example.test", ListenPort: 18090,
		Strategy: "weighted_round_robin", DynamicDNS: true, DnsFamily: "ipv4", CustomRoutesEnabled: true,
		RequestBodyMaxSizeMB: 128, GlobalRequestBodyMaxSizeMB: 128,
		HealthCheckInterval: 10, HealthCheckTimeout: 2, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2,
		Upstreams: []UpstreamConfig{{Host: "dyn-pool.internal", Port: 9300, Enabled: true, Protocol: "http", Weight: 1}},
		PathRules: []PathRuleConfig{
			{SortOrder: 10, MatchType: "prefix", Path: "/static-two", Upstreams: []UpstreamConfig{
				{Host: "static-a.internal", Port: 9301, Weight: 3, Enabled: true, Protocol: "http"},
				{Host: "static-b.internal", Port: 9302, Weight: 1, Enabled: true, Protocol: "http"},
			}},
			{SortOrder: 20, MatchType: "prefix", Path: "/static-one", Upstreams: []UpstreamConfig{
				{Host: "single-static.internal", Port: 9305, Weight: 1, Enabled: true, Protocol: "http"},
			}},
			{SortOrder: 30, MatchType: "prefix", Path: "/fallback", Upstreams: nil},
		},
	})
	if genErr, failed := single["error"].(error); failed {
		t.Fatalf("single-rule precheck render must accept custom path pools under DynamicDNS, got: %v", genErr)
	}
	singleP1 := reverseProxyHandler(t, routeByID(t, httpRoutesFromServer(t, single, "http_18090"), "lb_ddns_path_path_1"))
	if _, hasDyn := singleP1["dynamic_upstreams"]; hasDyn {
		t.Fatalf("single-rule preview path custom pool rendered dynamic_upstreams")
	}

	// R-10：真实 Caddy 引擎接受混合形态（主池动态解析 + 路径静态池）。
	validateRenderedHTTPServerWithRealCaddy(t, generated, "http_18090")
}
