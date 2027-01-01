package services

import (
	"encoding/json"
	"fmt"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func ccForceAllOffIntent() models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled = map[string]bool{}
	for _, k := range SecurityScenarioCatalogKeys() {
		in.Enabled[k] = false
	}
	return in
}

func ccForceLBHumanHandlers(v any) []map[string]any {
	var out []map[string]any
	switch node := v.(type) {
	case map[string]any:
		if node["handler"] == "lb_human" {
			out = append(out, node)
		}
		for _, key := range []string{"handle", "routes"} {
			if child, ok := node[key]; ok {
				out = append(out, ccForceLBHumanHandlers(child)...)
			}
		}
		for k, child := range node {
			if k == "handle" || k == "routes" {
				continue
			}
			out = append(out, ccForceLBHumanHandlers(child)...)
		}
	case []any:
		for _, child := range node {
			out = append(out, ccForceLBHumanHandlers(child)...)
		}
	case []map[string]any:
		for _, child := range node {
			out = append(out, ccForceLBHumanHandlers(child)...)
		}
	}
	return out
}

// ccForceHandlerDetectsForHost 判断 lb_human 配置是否会对指定 Host 执行 CC 频率/异常阈值检测。
func ccForceHandlerDetectsForHost(h map[string]any, domain string) bool {
	if h == nil {
		return false
	}
	enabled, _ := h["cc_enabled"].(bool)
	if !enabled {
		return false
	}
	for _, key := range []string{"cc_hosts", "cc_enabled_hosts", "cc_scope_hosts"} {
		raw, ok := h[key]
		if !ok || raw == nil {
			continue
		}
		var hosts []string
		switch list := raw.(type) {
		case []string:
			hosts = append(hosts, list...)
		case []any:
			for _, item := range list {
				if s, ok := item.(string); ok {
					hosts = append(hosts, s)
				}
			}
		}
		if len(hosts) == 0 {
			return true
		}
		for _, host := range hosts {
			if host == domain {
				return true
			}
		}
		return false
	}
	return true
}

func ccForcePositiveThreshold(v any) bool {
	switch n := v.(type) {
	case int:
		return n > 0
	case int64:
		return n > 0
	case float64:
		return n > 0
	case json.Number:
		f, err := n.Float64()
		return err == nil && f > 0
	}
	return false
}

func ccForceServerHumanHandlers(t *testing.T, cfg map[string]any, listenPort int) []map[string]any {
	t.Helper()
	if msg, ok := cfg[caddyConfigGenerationErrorKey].(string); ok {
		t.Fatalf("Caddy 配置渲染失败: %s", msg)
	}
	apps, ok := cfg["apps"].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少 apps: %T", cfg["apps"])
	}
	httpApp, ok := apps["http"].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少 apps.http")
	}
	servers, ok := httpApp["servers"].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少 apps.http.servers")
	}
	srvName := fmt.Sprintf("http_%d", listenPort)
	srv, ok := servers[srvName].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少站点服务器 %s（现有键数 %d）", srvName, len(servers))
	}
	return ccForceLBHumanHandlers(srv)
}

func TestSecurityScenarioApply_SiteForceCCOnWhenGlobalOff(t *testing.T) {
	// Given：全局统一 CC 防护关闭，站点 A 单独强制开启 CC，站点 B 仅开分路径限流（共享 CC 家族策略行但不开 CC 主开关）。
	stubSecurityLibsAvailable(t)
	useTemporaryCertDir(t)
	scenarioTestEnv(t)
	seedScenarioSite(t, 41, "lb_cc_force_on", "http", "cc-force-on.test")
	seedScenarioSite(t, 42, "lb_cc_keep_off", "http", "cc-keep-off.test")
	for _, id := range []string{"lb_cc_force_on", "lb_cc_keep_off"} {
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES (?,'127.0.0.1',9000,1,'http',1)`, id); err != nil {
			t.Fatal(err)
		}
	}

	intent := ccForceAllOffIntent()
	intent.Enabled[models.SecurityScenarioCC] = false
	intent.Sites["lb_cc_force_on"] = json.RawMessage(`{"enabled":{"cc":true}}`)
	intent.Sites["lb_cc_keep_off"] = json.RawMessage(`{"enabled":{"cc":false,"pathRateLimit":true}}`)

	// When：应用场景意图。
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("ApplySecurityScenarios: %v", err)
	}

	// Then 1：页面/视图推导与站点强制开启意图一致（显示该站 CC 已生效）。
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	siteAViewBound := false
	for _, s := range view.Sites {
		if s.CaddyID == "lb_cc_force_on" {
			siteAViewBound = s.Bound[models.SecurityScenarioCC]
		}
	}
	if !siteAViewBound {
		t.Errorf("四点对账不一致：站点 A 意图强制开启 CC，但视图 site.Bound[cc]=false")
	}

	// Then 2：落库保存的绑定 CC 策略行真实开启 CC 检测（cc_detect_enabled=1）。
	boundA := scenarioBoundPolicyIDs(t, "lb_cc_force_on")
	ccRowIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioCC)
	dbCCDetectOn := false
	boundCCCount := 0
	for _, id := range ccRowIDs {
		if !boundA[id] {
			continue
		}
		boundCCCount++
		var ccDetect int
		if err := db.DB.QueryRow(`SELECT COALESCE(cc_detect_enabled,0) FROM security_policies WHERE id=?`, id).Scan(&ccDetect); err != nil {
			t.Fatal(err)
		}
		if ccDetect == 1 {
			dbCCDetectOn = true
		}
	}
	if boundCCCount == 0 {
		t.Errorf("站点 A 绑定 CC 策略行数为 0，强制开启未落到绑定")
	}
	if !dbCCDetectOn {
		t.Errorf("四点对账不一致：站点 A 视图显示 CC 已生效，但绑定 CC 策略行的 cc_detect_enabled 均为 0")
	}

	// Then 3：策略装载与引擎 lb_human 配置对站点 A 的域名真实开启 CC 阈值检测，且阈值非零。
	hOn := buildHumanHandler("lb_cc_force_on", GetSecurityPoliciesForRule("lb_cc_force_on"))
	if !ccForceHandlerDetectsForHost(hOn, "cc-force-on.test") {
		t.Errorf("引擎配置不一致：站点 A 强制开启 CC 后 lb_human 仍不对 cc-force-on.test 开启 CC 检测（cc_enabled=%v）", func() any {
			if hOn == nil {
				return nil
			}
			return hOn["cc_enabled"]
		}())
	} else if !ccForcePositiveThreshold(hOn["cc_rps_limit"]) {
		t.Errorf("引擎配置不一致：站点 A CC 检测已开启但 cc_rps_limit=%v（应非零）", hOn["cc_rps_limit"])
	}

	rendered := generateCaddyConfigFromStore(db.DB)
	humansA := ccForceServerHumanHandlers(t, rendered, 8041)
	engineAHasCC := false
	for _, h := range humansA {
		if ccForceHandlerDetectsForHost(h, "cc-force-on.test") {
			engineAHasCC = true
		}
	}
	if len(humansA) == 0 || !engineAHasCC {
		t.Errorf("四点对账不一致：站点 A 在面板显示 CC 已生效，但全量渲染 Caddy 配置 server=http_8041 的 lb_human 未对 cc-force-on.test 启用 CC（handlers=%d）", len(humansA))
	}

	// Then 4：共享 CC 行的站点 B（cc 关闭、仅开 pathRateLimit）不得被连带开启 CC 速率检测。
	hOff := buildHumanHandler("lb_cc_keep_off", GetSecurityPoliciesForRule("lb_cc_keep_off"))
	if ccForceHandlerDetectsForHost(hOff, "cc-keep-off.test") {
		t.Errorf("站点 B 已关闭 CC，但共享 CC 行使其 lb_human 对 cc-keep-off.test 误开 CC 检测")
	}
	for _, h := range ccForceServerHumanHandlers(t, rendered, 8042) {
		if ccForceHandlerDetectsForHost(h, "cc-keep-off.test") {
			t.Errorf("站点 B 已关闭 CC，但渲染 Caddy 配置 server=http_8042 的 lb_human 对 cc-keep-off.test 误开 CC 检测")
		}
	}
}
