package services

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func hideTokOnlyDataLeakIntent() models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled = map[string]bool{}
	for _, k := range SecurityScenarioCatalogKeys() {
		in.Enabled[k] = false
	}
	return in
}

func hideTokHasHeaderDelete(v any, header string) bool {
	switch node := v.(type) {
	case map[string]any:
		if node["handler"] == "headers" {
			if resp, ok := node["response"].(map[string]any); ok {
				switch del := resp["delete"].(type) {
				case []string:
					for _, d := range del {
						if strings.EqualFold(d, header) {
							return true
						}
					}
				case []any:
					for _, d := range del {
						if s, ok := d.(string); ok && strings.EqualFold(s, header) {
							return true
						}
					}
				}
			}
		}
		for _, child := range node {
			if hideTokHasHeaderDelete(child, header) {
				return true
			}
		}
	case []any:
		for _, child := range node {
			if hideTokHasHeaderDelete(child, header) {
				return true
			}
		}
	case []map[string]any:
		for _, child := range node {
			if hideTokHasHeaderDelete(child, header) {
				return true
			}
		}
	}
	return false
}

func hideTokServerNode(t *testing.T, cfg map[string]any, port int) map[string]any {
	t.Helper()
	if msg, ok := cfg[caddyConfigGenerationErrorKey].(string); ok {
		t.Fatalf("Caddy 配置渲染失败: %s", msg)
	}
	apps, ok := cfg["apps"].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少 apps")
	}
	httpApp, ok := apps["http"].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少 apps.http")
	}
	servers, ok := httpApp["servers"].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少 apps.http.servers")
	}
	name := fmt.Sprintf("http_%d", port)
	srv, ok := servers[name].(map[string]any)
	if !ok {
		t.Fatalf("渲染结果缺少服务器 %s", name)
	}
	return srv
}

func TestScenarioDataLeak_HideServerTokensRendersHeaderDeletion(t *testing.T) {
	// Given：全局 server_tokens_hidden=0；站点 A 绑定开启隐藏标识的 dataLeak 场景，站点 B 单独关闭 dataLeak。
	scenarioTestEnv(t)
	useTemporaryCertDir(t)
	stubSecurityLibsAvailable(t)
	seedScenarioSite(t, 61, "lb_ht_on", "http", "hide-tok-on.test")
	seedScenarioSite(t, 62, "lb_ht_off", "http", "hide-tok-off.test")
	for _, id := range []string{"lb_ht_on", "lb_ht_off"} {
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,enabled,protocol,weight) VALUES (?,'127.0.0.1',9000,1,'http',1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	baselineCfg := generateCaddyConfigFromStore(db.DB)
	if hideTokHasHeaderDelete(hideTokServerNode(t, baselineCfg, 8061), "Server") {
		t.Fatalf("前置基线不成立：未开启隐藏标识时站点 A 已存在 Server 删除处理器")
	}

	intent := hideTokOnlyDataLeakIntent()
	intent.Enabled[models.SecurityScenarioDataLeak] = true
	intent.LevelOverrides[models.SecurityScenarioDataLeak] = models.SecurityScenarioStrengthStandard
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":true}`)
	intent.Sites["lb_ht_off"] = json.RawMessage(`{"enabled":{"dataLeak":false}}`)

	// When：开启隐藏标识并应用。
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("ApplySecurityScenarios: %v", err)
	}

	// Then 1：保存值与绑定事实——站点 A 绑定的 dataLeak 行带 hide_server_tokens=true，站点 B 未绑定该行。
	var aux string
	var polID int64
	if err := db.DB.QueryRow(`SELECT p.id, COALESCE(p.policy_aux_config,'') FROM security_policies p JOIN security_policy_bindings b ON b.policy_id=p.id WHERE b.rule_caddy_id='lb_ht_on' AND p.scenario_key='dataLeak' AND p.enabled=1 LIMIT 1`).Scan(&polID, &aux); err != nil {
		t.Fatalf("站点 A 未查到已启用的 dataLeak 绑定策略行: %v", err)
	}
	var auxParsed struct {
		HideServerTokens *bool `json:"hide_server_tokens"`
	}
	if err := json.Unmarshal([]byte(aux), &auxParsed); err != nil || auxParsed.HideServerTokens == nil || !*auxParsed.HideServerTokens {
		t.Errorf("保存值不一致：策略行 #%d policy_aux_config=%s，期望 hide_server_tokens=true", polID, aux)
	}
	var siteBDataLeakBound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies p JOIN security_policy_bindings b ON b.policy_id=p.id WHERE b.rule_caddy_id='lb_ht_off' AND p.scenario_key='dataLeak'`).Scan(&siteBDataLeakBound); err != nil {
		t.Fatal(err)
	}
	if siteBDataLeakBound != 0 {
		t.Errorf("站点 B 已单独关闭 dataLeak，但仍绑定 %d 条 dataLeak 策略", siteBDataLeakBound)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range view.Sites {
		if s.CaddyID == "lb_ht_on" && !s.Bound[models.SecurityScenarioDataLeak] {
			t.Errorf("视图不一致：站点 A 已绑定 dataLeak 策略，但 view.Bound[dataLeak]=false")
		}
		if s.CaddyID == "lb_ht_off" && s.Bound[models.SecurityScenarioDataLeak] {
			t.Errorf("视图不一致：站点 B 已关闭 dataLeak，但 view.Bound[dataLeak]=true")
		}
	}

	// Then 2：全量渲染 Caddy 配置——站点 A 链尾真实删除 Server 与 X-Powered-By，未开启的站点 B 不删除。
	rendered := generateCaddyConfigFromStore(db.DB)
	srvA := hideTokServerNode(t, rendered, 8061)
	if !hideTokHasHeaderDelete(srvA, "Server") || !hideTokHasHeaderDelete(srvA, "X-Powered-By") {
		t.Errorf("四点对账不一致：站点 A 隐藏标识已开启且策略已绑定保存，但渲染 Caddy 配置 server=http_8061 未同时删除 Server 与 X-Powered-By（Server=%v X-Powered-By=%v）",
			hideTokHasHeaderDelete(srvA, "Server"), hideTokHasHeaderDelete(srvA, "X-Powered-By"))
	}
	srvB := hideTokServerNode(t, rendered, 8062)
	if hideTokHasHeaderDelete(srvB, "Server") || hideTokHasHeaderDelete(srvB, "X-Powered-By") {
		t.Errorf("范围串扰：未绑定 dataLeak 的站点 B 渲染配置 server=http_8062 也删除了 Server/X-Powered-By")
	}

	// Then 3：关闭开关再应用后，站点 A 渲染配置同步不再删除标识头（证明渲染随开关而非恒真/恒假）。
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":false}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("re-apply with hide_server_tokens=false: %v", err)
	}
	afterOff := generateCaddyConfigFromStore(db.DB)
	srvAOff := hideTokServerNode(t, afterOff, 8061)
	if hideTokHasHeaderDelete(srvAOff, "Server") || hideTokHasHeaderDelete(srvAOff, "X-Powered-By") {
		t.Errorf("关闭隐藏标识并应用后，站点 A 渲染配置 server=http_8061 仍删除 Server/X-Powered-By")
	}
}
