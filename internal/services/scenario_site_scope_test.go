package services

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 按站作用域真实生效（2026-12-31 裁定）：CC 家族子场景与误报排除统一由现成「生效站点」弹框三态控制。
// CC 子场景写入 CC 策略行自身的 cc_path_rules[].hosts 与 queue_config.hosts（渲染只读策略行字段）；
// 误报排除写入 webAttack 策略行 crs_excluded_rules 的 scope=host 条目；绑定与 site_count 按同一口径计算。

type pathRuleScopeItem struct {
	ID    string   `json:"id"`
	Hosts []string `json:"hosts"`
}

type queueScopeItem struct {
	MaxActive int      `json:"max_active"`
	Hosts     []string `json:"hosts"`
}

func seedCCScopeSites(t *testing.T) {
	t.Helper()
	seedScenarioSite(t, 9501, "lb_scope_a", "http", "a-scope.example.test")
	seedScenarioSite(t, 9502, "lb_scope_b", "http", "b-scope.example.test")
	seedScenarioSite(t, 9503, "lb_scope_c", "http", "c-scope.example.test")
}

func scenarioSiteBoundMap(t *testing.T, caddyID string) map[string]bool {
	t.Helper()
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range view.Sites {
		if s.CaddyID == caddyID {
			return s.Bound
		}
	}
	t.Fatalf("site %s missing in view", caddyID)
	return nil
}

func TestCCSubScenario_HostsScopePerSiteEffectiveSwitch(t *testing.T) {
	scenarioTestEnv(t)
	seedCCScopeSites(t)

	// Given：全局 CC 主卡关、分路径限流全局开；站点覆盖：A 开路径限流+登录保护（关等待室），
	// B 单独关掉路径限流（其它子项也关），C 只开等待室。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioCC] = false
	intent.Enabled[models.SecurityScenarioPathRateLimit] = true
	intent.Enabled[models.SecurityScenarioLoginProtect] = false
	intent.Enabled[models.SecurityScenarioWaitingRoom] = false
	intent.Params[models.SecurityScenarioPathRateLimit] = json.RawMessage(`{"entries":[{"path_prefixes":["/api/"],"window_sec":60,"max_requests":30,"action":"reject"}]}`)
	intent.Sites["lb_scope_a"] = json.RawMessage(`{"enabled":{"cc":false,"pathRateLimit":true,"loginProtect":true,"waitingRoom":false}}`)
	intent.Sites["lb_scope_b"] = json.RawMessage(`{"enabled":{"cc":false,"pathRateLimit":false,"loginProtect":false,"waitingRoom":false}}`)
	intent.Sites["lb_scope_c"] = json.RawMessage(`{"enabled":{"cc":false,"pathRateLimit":false,"loginProtect":false,"waitingRoom":true}}`)

	// When：应用
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply CC family with site overrides: %v", err)
	}

	// Then 1：绑定了 CC 行的合并行里，各子场景规则携带真实生效站点的 hosts 作用域
	rows := []*models.SecurityPolicy{}
	for _, p := range scenarioPolicyRowsForKey(t, models.SecurityScenarioCC) {
		if p.Enabled {
			rows = append(rows, p)
		}
	}
	if len(rows) == 0 {
		t.Fatalf("expected at least one enabled CC policy row to carry enabled sub-scenarios")
	}
	foundPathForA := false
	foundLoginForA := false
	foundQueueForC := false
	for _, p := range rows {
		var prs []pathRuleScopeItem
		if len(p.CCPathRules) > 0 {
			_ = json.Unmarshal(p.CCPathRules, &prs)
		}
		for _, r := range prs {
			if strings.HasPrefix(r.ID, "pathratelimit-") {
				if hasScopeHost(r.Hosts, "a-scope.example.test") {
					foundPathForA = true
				}
				if hasScopeHost(r.Hosts, "b-scope.example.test") || hasScopeHost(r.Hosts, "c-scope.example.test") {
					t.Fatalf("pathRateLimit rule %s hosts must only contain sites with pathRateLimit on, got %v", r.ID, r.Hosts)
				}
			}
			if strings.HasPrefix(r.ID, "loginprotect-") {
				if hasScopeHost(r.Hosts, "a-scope.example.test") {
					foundLoginForA = true
				}
				if hasScopeHost(r.Hosts, "b-scope.example.test") || hasScopeHost(r.Hosts, "c-scope.example.test") {
					t.Fatalf("loginProtect rule %s hosts must not leak to disabled sites, got %v", r.ID, r.Hosts)
				}
			}
		}
		var qc queueScopeItem
		if len(p.QueueConfig) > 0 {
			_ = json.Unmarshal(p.QueueConfig, &qc)
		}
		if qc.MaxActive > 0 {
			if hasScopeHost(qc.Hosts, "c-scope.example.test") {
				foundQueueForC = true
			}
			if hasScopeHost(qc.Hosts, "a-scope.example.test") || hasScopeHost(qc.Hosts, "b-scope.example.test") {
				t.Fatalf("waitingRoom queue_config hosts must only contain C site, got %v", qc.Hosts)
			}
		}
	}
	if !foundPathForA || !foundLoginForA || !foundQueueForC {
		t.Fatalf("expected enabled sub-scenario hosts present: path=%v login=%v queue=%v", foundPathForA, foundLoginForA, foundQueueForC)
	}

	// Then 2：B 站全部子场景与 CC 主卡均关 → 不绑定任何 CC 策略行
	if bBound := scenarioSiteBoundMap(t, "lb_scope_b"); bBound["cc"] || bBound["pathRateLimit"] || bBound["loginProtect"] || bBound["waitingRoom"] {
		t.Fatalf("site B has all CC family members off, bound map must be false: %v", bBound)
	}
	if countSiteBoundCCRows(t, "lb_scope_b") != 0 {
		t.Fatalf("site B must have zero security_policy_bindings to CC policy rows")
	}

	// Then 3：视图 bound 与 site_count 反映各站真实作用域（而非只看共享行里有没有规则前缀）
	boundA := scenarioSiteBoundMap(t, "lb_scope_a")
	if !boundA["pathRateLimit"] || !boundA["loginProtect"] || boundA["waitingRoom"] {
		t.Fatalf("site A bound map mismatch: %v", boundA)
	}
	boundC := scenarioSiteBoundMap(t, "lb_scope_c")
	if boundC["pathRateLimit"] || boundC["loginProtect"] || !boundC["waitingRoom"] {
		t.Fatalf("site C bound map mismatch: %v", boundC)
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, s := range view.Scenarios {
		counts[s.Key] = s.SiteCount
	}
	if counts[models.SecurityScenarioPathRateLimit] != 1 || counts[models.SecurityScenarioWaitingRoom] != 1 {
		t.Fatalf("site_count must reflect real effective sites (pathRateLimit=1, waitingRoom=1), got %v", counts)
	}
}

func hasScopeHost(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func scenarioPolicyRowsForKey(t *testing.T, key string) []*models.SecurityPolicy {
	t.Helper()
	rows, err := db.DB.Query(`SELECT id FROM security_policies WHERE COALESCE(scenario_key,'')=? ORDER BY id`, key)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []*models.SecurityPolicy
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err == nil {
			out = append(out, scenarioPolicyRowByID(t, int64(id)))
		}
	}
	return out
}

func countSiteBoundCCRows(t *testing.T, caddyID string) int {
	t.Helper()
	var cnt int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id=? AND COALESCE(p.scenario_key,'')='cc'`, caddyID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	return cnt
}

// 误报排除：仅对有效开启站点 Host 下发作用域排除（scope=host），关闭站点照常拦截，用真实 Coraza 验证。
func TestFalsePositive_HostScopedExclusionsOnlyOnEnabledSites(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 9511, "lb_fp_a", "http", "a-fp.example.test")
	seedScenarioSite(t, 9512, "lb_fp_b", "http", "b-fp.example.test")

	// Given：自建最小 CRS 规则库夹具含规则 942100（对应误报可排除的非基础设施规则 ID）
	root := t.TempDir()
	rulesDir := filepath.Join(root, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixtureFiles := map[string]string{
		"rules/REQUEST-901-INITIALIZATION.conf":      "SecAction \"id:901001,phase:1,pass,nolog\"\n",
		"rules/REQUEST-949-BLOCKING-EVALUATION.conf": "SecAction \"id:949110,phase:2,pass,log\"\n",
		"rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf": "SecRule ARGS \"@rx union select\" \"id:942100,phase:2,deny,status:403,log,msg:'SQLi'\"\n" +
			"SecRule ARGS \"@rx drop table\" \"id:942200,phase:2,deny,status:403,log,msg:'SQLi2'\"\n",
	}
	for rel, content := range fixtureFiles {
		p := filepath.Join(root, rel)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(rulesDir, ".keep"), []byte(""), 0o644)
	oldCRSDir := crsDirectivesDir
	crsDirectivesDir = root
	t.Cleanup(func() { crsDirectivesDir = oldCRSDir })
	// 索引目录指向 fixture 所在根目录（索引读取 CRSRuleIndexDir）
	oldIdxDir := CRSRuleIndexDir
	CRSRuleIndexDir = filepath.Join(root, "rules")
	t.Cleanup(func() { CRSRuleIndexDir = oldIdxDir })

	// 误报优化参数：显式选择包含 942100 的目标列表——用 categories 或 excluded_categories？读 fp 模板消费字段。
	// scenarioFalsePositiveTargets 读取 params.falsePositive.categories（类别键），测试直接读目标列表
	// 并把其中一个真实 6 位规则加入桩规则文件。
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled = redlineAllScenariosOff()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Enabled[models.SecurityScenarioFalsePositive] = true
	targets := scenarioFalsePositiveTargets(intent)
	ruleID := ""
	for _, id := range targets {
		if len(id) == 6 {
			ruleID = id
			break
		}
	}
	if ruleID == "" {
		t.Fatalf("scenarioFalsePositiveTargets must include concrete 6-digit rule IDs by default, got %v", targets)
	}
	// 重写桩规则文件包含该目标规则 ID，保证索引与发射都能找到它。
	stubPath := filepath.Join(root, "rules", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf")
	stubContent := "SecRule ARGS \"@rx union select\" \"id:" + ruleID + ",phase:2,deny,status:403,log,msg:'FP stub'\"\n"
	if err := os.WriteFile(stubPath, []byte(stubContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 全局误报排除开启，B 站单站关 falsePositive，A 站跟随全局（开）。
	intent.Sites["lb_fp_b"] = json.RawMessage(`{"enabled":{"falsePositive":false}}`)

	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply falsePositive with site override: %v", err)
	}

	// Then 1：webAttack 策略行 crs_excluded_rules 中该误报规则为 scope=host 且 hosts 只含 A 站域名
	wafRows := scenarioPolicyRowsForKey(t, models.SecurityScenarioWebAttack)
	if len(wafRows) == 0 {
		t.Fatalf("webAttack policy row missing")
	}
	var wafRow *models.SecurityPolicy
	for _, r := range wafRows {
		if r.Enabled {
			wafRow = r
			break
		}
	}
	if wafRow == nil {
		wafRow = wafRows[0]
	}
	var exclRaw []map[string]any
	if err := json.Unmarshal(wafRow.CRSExcludedRules, &exclRaw); err != nil {
		t.Fatalf("parse crs_excluded_rules JSON: %v", err)
	}
	foundHostEntry := false
	for _, e := range exclRaw {
		target, _ := e["target"].(string)
		scope, _ := e["scope"].(string)
		if target == ruleID {
			if scope == "all" || scope == "" {
				t.Fatalf("scenario false-positive target %s must NOT be excluded with global scope=all (would exempt disabled site B): %v", ruleID, e)
			}
			if scope == "host" {
				foundHostEntry = true
				var hosts []string
				switch hv := e["hosts"].(type) {
				case string:
					hosts = splitCommaHosts(hv)
				case []any:
					for _, item := range hv {
						if s, ok := item.(string); ok {
							hosts = append(hosts, s)
						}
					}
				}
				if !hasScopeHost(hosts, "a-fp.example.test") {
					t.Fatalf("scope=host hosts must include a-fp.example.test, got %v", e["hosts"])
				}
				if hasScopeHost(hosts, "b-fp.example.test") {
					t.Fatalf("scope=host hosts must NOT include disabled site b-fp.example.test, got %v", e["hosts"])
				}
			}
		}
	}
	if !foundHostEntry {
		t.Fatalf("expected a scope=host exclusion entry for target %s in crs_excluded_rules, got %s", ruleID, string(wafRow.CRSExcludedRules))
	}

	// Then 2：真实 Coraza 编译渲染后的 webAttack 策略指令——A 站 Host 放行，B 站 Host 拦截
	directives := mustDirectives(BuildCorazaDirectives(wafRow, nil, "", false, 0, "lb_fp_test"))
	rewritten := strings.ReplaceAll(directives, "/app/waf/crs", root)
	var kept []string
	for _, line := range strings.Split(rewritten, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SecRule") || strings.HasPrefix(trimmed, "SecAction") || strings.HasPrefix(trimmed, "Include") {
			kept = append(kept, trimmed)
		}
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + strings.Join(kept, "\n")))
	if err != nil {
		t.Fatalf("coraza engine must compile directives with host-scoped exclusions: %v\n%s", err, strings.Join(kept, "\n"))
	}
	blockedForHost := func(waf coraza.WAF, host string) bool {
		tx := waf.NewTransaction()
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("203.0.113.10", 5555, "127.0.0.1", 80)
		tx.ProcessURI("/submit?x=union+select", "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", host)
		if tx.ProcessRequestHeaders() != nil {
			return true
		}
		it, _ := tx.ProcessRequestBody()
		return it != nil
	}
	// 基线前置证明：无排除时同一桩规则对两个 Host 都真实拦截（杜绝假放行）。
	baselineWAF := func() coraza.WAF {
		p := *wafRow
		p.CRSExcludedRules = json.RawMessage("[]")
		d := mustDirectives(BuildCorazaDirectives(&p, nil, "", false, 0, "lb_fp_base"))
		var lines []string
		for _, line := range strings.Split(strings.ReplaceAll(d, "/app/waf/crs", root), "\n") {
			tm := strings.TrimSpace(line)
			if strings.HasPrefix(tm, "SecRule") || strings.HasPrefix(tm, "SecAction") || strings.HasPrefix(tm, "Include") {
				lines = append(lines, tm)
			}
		}
		bw, bErr := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + strings.Join(lines, "\n")))
		if bErr != nil {
			t.Fatalf("baseline coraza compile: %v", bErr)
		}
		return bw
	}()
	if !blockedForHost(baselineWAF, "a-fp.example.test") || !blockedForHost(baselineWAF, "b-fp.example.test") {
		t.Fatalf("baseline without exclusions must block rule %s for both hosts (prove stub rule fires)", ruleID)
	}
	if blockedForHost(waf, "a-fp.example.test") {
		t.Fatalf("site A (falsePositive ON) Host a-fp.example.test must be exempted from rule %s", ruleID)
	}
	if !blockedForHost(waf, "b-fp.example.test") {
		t.Fatalf("site B (falsePositive OFF) Host b-fp.example.test must STILL be blocked by rule %s", ruleID)
	}

	// Then 3：视图站点 bound 与 site_count 反映误报排除的真实作用域
	if !scenarioSiteBoundMap(t, "lb_fp_a")["falsePositive"] {
		t.Fatalf("view site A bound[falsePositive] must be true")
	}
	if scenarioSiteBoundMap(t, "lb_fp_b")["falsePositive"] {
		t.Fatalf("view site B bound[falsePositive] must be false")
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range view.Scenarios {
		if s.Key == models.SecurityScenarioFalsePositive && s.SiteCount != 1 {
			t.Fatalf("falsePositive site_count must be 1, got %d", s.SiteCount)
		}
	}
}

func splitCommaHosts(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}
