package services

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/wafiplist"
)

func setupAutobanRulePrecheckEnv(t *testing.T, siteID int, caddyID, domain string) {
	t.Helper()
	stubSecurityLibsAvailable(t)
	oldDir := IPListDataDir
	oldPrefix := wafiplist.AllowedPathPrefix
	IPListDataDir = t.TempDir()
	wafiplist.AllowedPathPrefix = IPListDataDir + string(filepath.Separator)
	t.Cleanup(func() {
		IPListDataDir = oldDir
		wafiplist.AllowedPathPrefix = oldPrefix
	})
	ResetIPListProjectionStateForTest()
	t.Cleanup(ResetIPListProjectionStateForTest)
	scenarioTestEnv(t)
	seedScenarioSite(t, siteID, caddyID, "http", domain)
}

func seedAutobanRuleListIP(t *testing.T, ip string) {
	t.Helper()
	var sysListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=1`, AutobanPresetListName).Scan(&sysListID); err != nil {
		t.Fatalf("find system autoban list: %v", err)
	}
	entries, _ := json.Marshal([]map[string]string{{"value": ip, "remark": "regression-ban"}})
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`, string(entries), sysListID); err != nil {
		t.Fatal(err)
	}
	ResetIPListProjectionStateForTest()
}

func autobanPolicyACLEnabledCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')=? AND COALESCE(ip_acl_enabled,0)=1`,
		models.SecurityScenarioAutoban).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// 观察模式（dry_run=true）与「开始执法」（dry_run=false）单独翻转时：
// 显示、保存值、托管策略 ACL、场景意图处置档与真实 Coraza 预检行为必须一致，且引擎收到重载。
func TestAutobanDryRunSwitchFourPointConvergence(t *testing.T) {
	const caddyID, domain, bannedIP = "lb_ab_dry_four", "ab-dry-four.test", "203.0.113.66"
	setupAutobanRulePrecheckEnv(t, 72, caddyID, domain)

	base := autobanObsAllOffIntent()
	base.Mode = models.SecurityScenarioModeBlocking
	base.ModeOverrides = map[string]string{}
	base.Enabled[models.SecurityScenarioAutoban] = true
	if _, err := ApplySecurityScenarios(base, false, 1); err != nil {
		t.Fatalf("apply blocking autoban: %v", err)
	}
	seedAutobanRuleListIP(t, bannedIP)

	if blocked, _ := autobanObsPrecheckDecision(t, GetSecurityPoliciesForRule(caddyID), caddyID, bannedIP, domain); !blocked {
		t.Fatal("precondition: 初始拦截档未拦截名单内既有封禁 IP")
	}

	reloads := 0
	SetSecurityScenarioReloader(func() error { reloads++; return nil })
	t.Cleanup(func() { SetSecurityScenarioReloader(nil) })

	// 切观察模式：Enabled 保持 true，只翻转 DryRun。
	before := reloads
	cfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DryRun = true
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("SetAutobanConfig dry_run=true: %v", err)
	}
	got, _ := GetAutobanConfig()
	intent, err := loadSecurityScenarioIntentValue()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || !got.DryRun {
		t.Errorf("观察模式 global_config 显示不符: enabled=%v dryRun=%v", got.Enabled, got.DryRun)
	}
	if n := autobanPolicyACLEnabledCount(t); n != 0 {
		t.Errorf("观察模式下托管策略 ip_acl_enabled=1 的行数=%d，期望 0（观察档不应硬拦既有封禁）", n)
	}
	if !scenarioObservationModeFor(intent, models.SecurityScenarioAutoban) {
		t.Errorf("观察模式下场景意图处置档非观察档: Mode=%s ModeOverrides=%v", intent.Mode, intent.ModeOverrides)
	}
	if blocked, st := autobanObsPrecheckDecision(t, GetSecurityPoliciesForRule(caddyID), caddyID, bannedIP, domain); blocked {
		t.Errorf("观察模式下真实 Coraza 阶段 1 预检仍硬拦名单内 IP（status=%d）", st)
	}
	if reloads <= before {
		t.Errorf("观察模式切换未触发引擎配置下发: reloads=%d before=%d", reloads, before)
	}

	// 开始执法：DryRun 切回 false。
	before = reloads
	cfg.DryRun = false
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("SetAutobanConfig dry_run=false: %v", err)
	}
	got, _ = GetAutobanConfig()
	intent, _ = loadSecurityScenarioIntentValue()
	if !got.Enabled || got.DryRun {
		t.Errorf("开始执法 global_config 显示不符: enabled=%v dryRun=%v", got.Enabled, got.DryRun)
	}
	if n := autobanPolicyACLEnabledCount(t); n == 0 {
		t.Errorf("开始执法后托管策略 ip_acl_enabled 仍为 0，期望恢复开启")
	}
	if scenarioObservationModeFor(intent, models.SecurityScenarioAutoban) {
		t.Errorf("开始执法后场景意图处置档仍为观察档: Mode=%s ModeOverrides=%v", intent.Mode, intent.ModeOverrides)
	}
	if blocked, _ := autobanObsPrecheckDecision(t, GetSecurityPoliciesForRule(caddyID), caddyID, bannedIP, domain); !blocked {
		t.Errorf("开始执法后真实 Coraza 阶段 1 预检未恢复拦截名单内 IP")
	}
	if reloads <= before {
		t.Errorf("开始执法切换未触发引擎配置下发: reloads=%d before=%d", reloads, before)
	}

	// 全局 Mode=detection 形态下点「开始执法」：仅覆盖 autoban 单场景回拦截档。
	globalObs := base
	globalObs.Mode = scenarioModeDetection
	globalObs.ModeOverrides = map[string]string{}
	if _, err := ApplySecurityScenarios(globalObs, false, 1); err != nil {
		t.Fatalf("apply global detection autoban: %v", err)
	}
	cfg, _ = GetAutobanConfig()
	cfg.Enabled = true
	cfg.DryRun = false
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("global detection 下开始执法: %v", err)
	}
	intent, _ = loadSecurityScenarioIntentValue()
	if scenarioObservationModeFor(intent, models.SecurityScenarioAutoban) || autobanPolicyACLEnabledCount(t) == 0 {
		t.Errorf("全局观察档下点开始执法未对 autoban 覆盖回拦截档: Mode=%s overrides=%v acl=%d",
			intent.Mode, intent.ModeOverrides, autobanPolicyACLEnabledCount(t))
	}
}

func loadSecurityScenarioIntentValue() (models.SecurityScenarioIntent, error) {
	return LoadSecurityScenarioIntent()
}

// 场景意图残留单站 enabled.autoban=false 覆盖时，事件页关→开不得漏绑该站（GlobalOnly 忽略单站覆盖）。
func TestAutobanEventToggleIgnoresStaleSiteOverrideBinding(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 81, "lb_ab_ov_site", "http", "ab-ov.example.test")
	seedScenarioSite(t, 82, "lb_ab_plain_site", "http", "ab-plain.example.test")

	intent := autobanObsAllOffIntent()
	intent.Enabled[models.SecurityScenarioAutoban] = true
	intent.Sites = map[string]json.RawMessage{
		"lb_ab_ov_site": json.RawMessage(`{"enabled":{"autoban":false}}`),
	}
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply autoban with site override: %v", err)
	}

	boundCount := func(caddyID string) int {
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b
			JOIN security_policies p ON p.id=b.policy_id
			WHERE b.rule_caddy_id=? AND COALESCE(p.scenario_key,'')=?`, caddyID, models.SecurityScenarioAutoban).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if boundCount("lb_ab_ov_site") == 0 {
		t.Fatal("前置夹具失败：场景 apply 主链未绑定带单站覆盖的 global_only 站点")
	}

	cfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enabled = false
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("SetAutobanConfig disable: %v", err)
	}
	cfg.Enabled = true
	if err := SetAutobanConfig(cfg); err != nil {
		t.Fatalf("SetAutobanConfig re-enable: %v", err)
	}
	if got := boundCount("lb_ab_ov_site"); got == 0 {
		t.Errorf("残留单站覆盖站点在事件页关→开后被漏绑 autoban 托管行（绑定数=%d）", got)
	}
	if got := boundCount("lb_ab_plain_site"); got == 0 {
		t.Errorf("普通站点在事件页关→开后未绑定 autoban 托管行（绑定数=%d）", got)
	}
}

// 第二阶段写场景意图失败时，global_config、托管策略行、意图与绑定必须整体回滚，无半提交。
func TestSetAutobanConfigRollsBackWholeSaveOnScenarioIntentFailure(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 83, "lb_ab_atomic_site", "http", "ab-atomic.example.test")
	intent := autobanObsAllOffIntent()
	intent.Enabled[models.SecurityScenarioAutoban] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply autoban: %v", err)
	}
	beforeCfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	var beforePolicyEnabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,0) FROM security_policies WHERE COALESCE(scenario_key,'')=? LIMIT 1`,
		models.SecurityScenarioAutoban).Scan(&beforePolicyEnabled); err != nil {
		t.Fatal(err)
	}
	var beforeIntentRaw string
	if err := db.DB.QueryRow(`SELECT COALESCE(state,'') FROM security_scenario_state WHERE id=1`).Scan(&beforeIntentRaw); err != nil {
		t.Fatal(err)
	}
	bindCount := func() int {
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id
			WHERE COALESCE(p.scenario_key,'')=?`, models.SecurityScenarioAutoban).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	beforeBindings := bindCount()

	for _, sql := range []string{
		`CREATE TRIGGER ab_fail_intent_upd BEFORE UPDATE ON security_scenario_state BEGIN SELECT RAISE(FAIL, 'injected intent write failure'); END`,
		`CREATE TRIGGER ab_fail_intent_ins BEFORE INSERT ON security_scenario_state BEGIN SELECT RAISE(FAIL, 'injected intent write failure'); END`,
	} {
		if _, err := db.DB.Exec(sql); err != nil {
			t.Fatalf("install fault trigger: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS ab_fail_intent_upd`)
		_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS ab_fail_intent_ins`)
	})

	next := beforeCfg
	next.Enabled = !beforeCfg.Enabled
	next.Threshold = beforeCfg.Threshold + 5
	err = SetAutobanConfig(next)
	if err == nil {
		t.Fatal("注入场景意图写库失败时 SetAutobanConfig 必须返回错误")
	}

	afterCfg, _ := GetAutobanConfig()
	if afterCfg != beforeCfg {
		t.Errorf("场景意图写失败但 global_config 已被部分提交: before=%+v after=%+v", beforeCfg, afterCfg)
	}
	var afterPolicyEnabled int
	_ = db.DB.QueryRow(`SELECT COALESCE(enabled,0) FROM security_policies WHERE COALESCE(scenario_key,'')=? LIMIT 1`,
		models.SecurityScenarioAutoban).Scan(&afterPolicyEnabled)
	if afterPolicyEnabled != beforePolicyEnabled {
		t.Errorf("托管策略 enabled 被部分修改: before=%d after=%d", beforePolicyEnabled, afterPolicyEnabled)
	}
	var afterIntentRaw string
	_ = db.DB.QueryRow(`SELECT COALESCE(state,'') FROM security_scenario_state WHERE id=1`).Scan(&afterIntentRaw)
	if afterIntentRaw != beforeIntentRaw {
		t.Errorf("场景意图落库内容与失败前不一致")
	}
	if got := bindCount(); got != beforeBindings {
		t.Errorf("站点绑定数被部分修改: before=%d after=%d", beforeBindings, got)
	}
}

// webAttack「响应检查」开 → CRSDirection=both 且 Coraza 引擎真实加载响应规则拦截响应体；
// 关 → CRSDirection=request 且只加载请求方向，响应规则不加载。
func TestWebAttackResponseCheckDirectionCorazaEngine(t *testing.T) {
	root := t.TempDir()
	rulesDir := filepath.Join(root, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"REQUEST-901-INITIALIZATION.conf":          "SecAction \"id:901001,phase:1,pass,nolog\"\n",
		"REQUEST-949-BLOCKING-EVALUATION.conf":     "SecAction \"id:949110,phase:2,pass,nolog\"\n",
		"RESPONSE-959-BLOCKING-EVALUATION.conf":    "SecAction \"id:959100,phase:4,pass,nolog\"\n",
		"REQUEST-942-APPLICATION-ATTACK-SQLI.conf": "SecRule ARGS \"@contains req_sqli_probe\" \"id:942100,phase:2,deny,status:403,nolog\"\n",
		"RESPONSE-950-DATA-LEAKAGES.conf":          "SecRule RESPONSE_BODY \"@contains response_secret_leak\" \"id:950130,phase:4,deny,status:403,nolog\"\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(rulesDir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldDir := crsDirectivesDir
	crsDirectivesDir = root
	t.Cleanup(func() { crsDirectivesDir = oldDir })
	stubSecurityLibsAvailable(t)

	scenarioTestEnv(t)
	seedScenarioSite(t, 90, "lb_web_resp_site", "http", "web-resp.example.test")

	applyWithResp := func(enabled bool) {
		intent := autobanObsAllOffIntent()
		intent.Enabled[models.SecurityScenarioWebAttack] = true
		intent.Mode = models.SecurityScenarioModeBlocking
		intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(fmt.Sprintf(`{"waf_check_response":%v}`, enabled))
		if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
			t.Fatalf("apply webAttack waf_check_response=%v: %v", enabled, err)
		}
	}
	findWebPolicy := func() *models.SecurityPolicy {
		for _, p := range GetSecurityPoliciesForRule("lb_web_resp_site") {
			if p != nil && p.ScenarioKey == models.SecurityScenarioWebAttack {
				return p
			}
		}
		t.Fatal("未找到 webAttack 托管策略行")
		return nil
	}
	compileAndRunResponse := func(p *models.SecurityPolicy) (string, bool) {
		directives := mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "lb_web_resp_site"))
		compiled := withoutAuditDirectives(strings.ReplaceAll(directives, "/app/waf/crs", root))
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(compiled))
		if err != nil {
			t.Fatalf("Coraza NewWAF 编译失败: %v\n%s", err, compiled)
		}
		tx := waf.NewTransaction()
		defer func() { _ = tx.Close() }()
		tx.ProcessConnection("203.0.113.60", 5555, "127.0.0.1", 80)
		tx.ProcessURI("/", "GET", "HTTP/1.1")
		tx.AddRequestHeader("Host", "web-resp.example.test")
		if it := tx.ProcessRequestHeaders(); it != nil {
			return compiled, true
		}
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatalf("ProcessRequestBody: %v", err)
		}
		tx.AddResponseHeader("Content-Type", "text/html")
		if it := tx.ProcessResponseHeaders(200, "HTTP/1.1"); it != nil {
			return compiled, true
		}
		if it, _, err := tx.WriteResponseBody([]byte("prefix response_secret_leak suffix")); err != nil || it != nil {
			return compiled, it != nil || err != nil
		}
		it, err := tx.ProcessResponseBody()
		if err != nil {
			t.Fatalf("ProcessResponseBody: %v", err)
		}
		return compiled, it != nil
	}

	applyWithResp(true)
	pOn := findWebPolicy()
	if !pOn.WAFCheckResponse || pOn.CRSDirection != models.CRSDirectionBoth {
		t.Errorf("waf_check_response=true 时策略 WAFCheckResponse=%v CRSDirection=%q，期望 true/both", pOn.WAFCheckResponse, pOn.CRSDirection)
	}
	onDirectives, blockedOn := compileAndRunResponse(pOn)
	if !blockedOn {
		t.Errorf("开启响应检查后真实 Coraza 未拦截匹配响应侧规则的正文")
	}
	if !strings.Contains(onDirectives, "RESPONSE-") && !strings.Contains(onDirectives, "/rules/*.conf") {
		t.Errorf("开启响应检查的配置未 Include 响应方向规则")
	}

	applyWithResp(false)
	pOff := findWebPolicy()
	if pOff.WAFCheckResponse || pOff.CRSDirection != models.CRSDirectionRequest {
		t.Errorf("waf_check_response=false 时策略 WAFCheckResponse=%v CRSDirection=%q，期望 false/request", pOff.WAFCheckResponse, pOff.CRSDirection)
	}
	offDirectives, blockedOff := compileAndRunResponse(pOff)
	if blockedOff {
		t.Errorf("关闭响应检查后响应体仍被拦截（响应检查开关未生效）")
	}
	if strings.Contains(offDirectives, "RESPONSE-*.conf") || strings.Contains(offDirectives, "/rules/*.conf") {
		t.Errorf("关闭响应检查后仍包含响应规则 Include")
	}
}

// 模拟器字段引用取值必须与 Coraza 引擎预提取 TX 变量 + 主规则逐字节一致。
func TestSiteTestRefConditionMultiHeaderEngineParity(t *testing.T) {
	cases := []struct {
		name    string
		cond    models.CustomRuleCondition
		extra   []CustomRuleSampleHeader
		wantHit bool
	}{
		{
			name: "右值 Origin 多头时预提取取拼接串而非首值",
			cond: models.CustomRuleCondition{Target: "headers", HeaderName: "X-Left", RefTarget: "origin", Operator: "starts_with"},
			extra: []CustomRuleSampleHeader{
				{Name: "X-Left", Value: "https://two.test/path"},
				{Name: "Origin", Value: "https://two.test"},
				{Name: "Origin", Value: "https://other.test"},
			},
			wantHit: false,
		},
		{
			name: "右值拼接串与左值字面串精确相等时引擎拦截",
			cond: models.CustomRuleCondition{Target: "headers", HeaderName: "X-Left", RefTarget: "origin", Operator: "equals"},
			extra: []CustomRuleSampleHeader{
				{Name: "X-Left", Value: "https://two.test, https://other.test"},
				{Name: "Origin", Value: "https://two.test"},
				{Name: "Origin", Value: "https://other.test"},
			},
			wantHit: true,
		},
		{
			name: "左值 Referer 多头 hostOnly 单值 TX 语义",
			cond: models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", RefTarget: "origin", Operator: "equals", RefHostOnly: true},
			extra: []CustomRuleSampleHeader{
				{Name: "Referer", Value: "https://evil.test/page"},
				{Name: "Referer", Value: "https://site.test/page"},
				{Name: "Origin", Value: "https://site.test"},
			},
			wantHit: false,
		},
		{
			name: "左值裸主机多头拼接进正则捕获",
			cond: models.CustomRuleCondition{Target: "headers", HeaderName: "Referer", RefTarget: "origin", Operator: "equals", RefHostOnly: true},
			extra: []CustomRuleSampleHeader{
				{Name: "Referer", Value: "evil.test"},
				{Name: "Referer", Value: "site.test"},
				{Name: "Origin", Value: "site.test"},
			},
			wantHit: false,
		},
		{
			name: "TMAE 左值多头经预提取最后一次捕获覆盖预置空串",
			cond: models.CustomRuleCondition{Target: "headers", HeaderName: "X-Left", RefTarget: "origin", Operator: "equals", TreatMissingAsEmpty: true},
			extra: []CustomRuleSampleHeader{
				{Name: "X-Left", Value: "a.test"},
				{Name: "X-Left", Value: "b.test"},
				{Name: "Origin", Value: "a.test, b.test"},
			},
			wantHit: true,
		},
		{
			name: "RefHostOnly 左头缺失且非 TMAE 时 TX 键未写入主规则零取值",
			cond: models.CustomRuleCondition{Target: "headers", HeaderName: "X-Left", RefTarget: "origin", Operator: "equals", RefHostOnly: true, Negate: true},
			extra: []CustomRuleSampleHeader{
				{Name: "Origin", Value: "https://site.test"},
			},
			wantHit: false,
		},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateCustomRuleConditions([]models.CustomRuleCondition{tc.cond}); err != nil {
				t.Fatalf("测试条件本身未通过后端校验: %v", err)
			}
			rule := models.CustomRule{ID: 910 + i, Name: "ref-multi-parity", Enabled: true, Conditions: []models.CustomRuleCondition{tc.cond}, ConditionLogic: "and", Action: "block", Score: 5}
			var sb strings.Builder
			emitCustomRules(&sb, []models.CustomRule{rule}, 0, 91)
			directives := "SecRuleEngine On\n" + sb.String()
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
			if err != nil {
				t.Fatalf("Coraza 编译自定义规则失败: %v\n%s", err, directives)
			}

			req := CustomRuleSampleRequest{Method: "GET", URI: "/check", ClientIP: "203.0.113.9"}
			req.Headers = append(req.Headers, CustomRuleSampleHeader{Name: "Host", Value: "site.test"})
			req.Headers = append(req.Headers, tc.extra...)

			tx := waf.NewTransaction()
			defer func() { _ = tx.Close() }()
			tx.ProcessConnection("203.0.113.9", 4444, "127.0.0.1", 80)
			tx.ProcessURI(req.URI, req.Method, "HTTP/1.1")
			for _, h := range req.Headers {
				tx.AddRequestHeader(h.Name, h.Value)
			}
			engineHit := tx.ProcessRequestHeaders() != nil
			simHit := siteTestConditionHit(tc.cond, req, siteTestBody{}, req.ClientIP, false)
			if engineHit != simHit || engineHit != tc.wantHit {
				t.Errorf("模拟与引擎判定分叉: engineHit=%v simHit=%v wantHit=%v", engineHit, simHit, tc.wantHit)
			}
		})
	}
}

// 空分支正则后端预检拒绝；合法 RE2（含字符类/转义/引用块内类 lookahead 字符）放行并经 Coraza 编译。
func TestValidateCustomRulePatternEmptyBranchesAndValidRE2(t *testing.T) {
	invalid := []string{
		`^/admin$|`,
		`|^/admin`,
		`^/a$||^/b$`,
		`(?:/a|)`,
		`(|/a)`,
	}
	for _, pat := range invalid {
		if err := validateCustomRulePattern("regex", pat); err == nil {
			t.Errorf("空分支正则 %q 被后端预检放行", pat)
		}
		cond := models.CustomRuleCondition{Target: "uri", Operator: "regex", Pattern: pat}
		if err := ValidateCustomRuleConditions([]models.CustomRuleCondition{cond}); err == nil {
			t.Errorf("ValidateCustomRuleConditions 放行了空分支正则 %q", pat)
		}
	}

	valid := []string{
		`[(?=]`,
		`\\1`,
		`\(?=`,
		`\Q(?=\E`,
		`\Q\1\E`,
		`\\k<`,
		`\Q||\E`,
		`[\|]`,
		`(?:)`,
		`^/admin$|/login$`,
		`\|`,
	}
	for _, pat := range valid {
		if err := validateCustomRulePattern("regex", pat); err != nil {
			t.Errorf("合法 RE2 %q 被 validateCustomRulePattern 误拒: %v", pat, err)
		}
		cond := models.CustomRuleCondition{Target: "uri", Operator: "regex", Pattern: pat}
		if err := ValidateCustomRuleConditions([]models.CustomRuleCondition{cond}); err != nil {
			t.Errorf("合法 RE2 %q 被 ValidateCustomRuleConditions 误拒: %v", pat, err)
		}
		directives := fmt.Sprintf("SecRuleEngine On\nSecRule REQUEST_URI \"@rx %s\" \"id:990001,phase:1,pass,nolog\"\n", escapeCorazaPattern(pat))
		if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives)); err != nil {
			t.Errorf("样例 %q 未被真实 Coraza NewWAF 接受（测试样例本身需核对）: %v", pat, err)
		}
	}
}
