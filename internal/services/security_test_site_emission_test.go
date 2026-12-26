package services

// 策略测试（模拟）与引擎同判据：模拟只求值引擎真实会发射、会中断的东西。每个用例的
// 期望值都先用真实引擎（coraza 事务）或渲染产物对照过——模拟一旦偏离引擎，这里先红。

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func siteTestSeed(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := db.DB.Exec(q, args...); err != nil {
		t.Fatalf("seed %s: %v", clipForLog(q, 60), err)
	}
}

// runEngineDirectives 把一段渲染产物交给真实引擎跑一个事务：返回（是否中断, 命中的规则
// id）。只去掉审计输出（写插件不在测试进程里）。
func runEngineDirectives(t *testing.T, directives string, req sampleRequest, contentType string) (bool, []int) {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(withoutAuditDirectives(directives)))
	if err != nil {
		t.Fatalf("coraza 引擎拒绝渲染指令: %v\n%s", err, directives)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(req.ClientIP, 8080, "127.0.0.1", 80)
	tx.ProcessURI(req.URI, req.Method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "site.test")
	for k, v := range req.Headers {
		tx.AddRequestHeader(k, v)
	}
	if req.Body != "" {
		tx.AddRequestHeader("Content-Type", contentType)
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(req.Body)))
	}
	it := tx.ProcessRequestHeaders()
	if it == nil && req.Body != "" {
		if _, _, err := tx.WriteRequestBody([]byte(req.Body)); err != nil {
			t.Fatal(err)
		}
		it, err = tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
	}
	var ids []int
	for _, m := range tx.MatchedRules() {
		ids = append(ids, m.Rule().ID())
	}
	return it != nil, ids
}

// withoutAuditDirectives 去掉审计输出行（写插件不在测试进程里）。
func withoutAuditDirectives(directives string) string {
	var kept []string
	for _, line := range strings.Split(directives, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SecAuditLog ") || strings.HasPrefix(trimmed, "SecAuditLogType ") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// policyEngineDirectives 渲染一条策略并去掉内置规则集相关的行：这里只验策略自己的规则。
func policyEngineDirectives(t *testing.T, p *models.SecurityPolicy, multiPolicy bool) string {
	t.Helper()
	d := mustDirectives(BuildCorazaDirectives(p, nil, "", multiPolicy, 0, "r1"))
	var kept []string
	for _, line := range strings.Split(d, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Include ") || strings.HasPrefix(trimmed, "SecRuleRemoveById ") || strings.HasPrefix(trimmed, "SecRuleUpdateActionById ") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// runPolicyEngine 渲染一条策略并跑真实事务（不带内置规则集）。
func runPolicyEngine(t *testing.T, p *models.SecurityPolicy, multiPolicy bool, req sampleRequest, contentType string) (bool, []int) {
	t.Helper()
	return runEngineDirectives(t, policyEngineDirectives(t, p, multiPolicy), req, contentType)
}

func matchedRule(ids []int, want int) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// 「全关」模式：引擎不发射自定义规则（只有 IP 控制照常），模拟不得报出拦截。
func TestSimulateRuleSecurity_offPolicyDoesNotEvaluateCustomRules(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `UPDATE security_policies SET mode='off', ip_blacklist='["198.51.100.0/24"]' WHERE id=1`)
	p := policyByID(t, 1)
	// 引擎侧对照：同一策略的渲染产物里没有这条自定义规则（发射 id = 规则 id + 10000）
	if d := mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "r1")); strings.Contains(d, "id:10001,") {
		t.Fatalf("全关模式不应发射自定义规则:\n%s", d)
	}

	res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"})
	if res.Outcome != "passed" || res.Policies[0].Status != SiteTestStatusMiss || len(res.Policies[0].Rules) != 0 {
		t.Fatalf("全关模式的策略不应求值自定义规则: %+v", res)
	}
	// IP 控制不受模式影响：黑名单照常拦截
	res = mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "198.51.100.9"})
	if res.Outcome != "blocked" || len(res.Policies[0].Rules) != 1 || res.Policies[0].Rules[0].Name != "blacklist" {
		t.Fatalf("全关模式的黑名单应照常拦截: %+v", res)
	}
}

// 「检测」模式：读请求体的拦截规则只能在第 2 阶段求值，而检测切换持续到第 2 阶段——
// 引擎只记录不中断。不读请求体的拦截规则在第 1 阶段执行，先于检测切换，照常中断。
func TestSimulateRuleSecurity_detectionModeBodyBlockRuleOnlyRecords(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体含 evil','block','and',?)`,
		`[{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (4,'路径或请求体','block','or',?)`,
		`[{"target":"uri","operator":"contains","pattern":"/x"},{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'检测模式','detection','waf',1,'[3]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (5,'拦截模式','blocking','waf',1,'[3]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (6,'检测模式或','detection','waf',1,'[4]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (7,'检测模式第一阶段','detection','waf',1,'[1]')`)
	ctx := siteTestCtx(t)
	detect, blocking, detectOR, detectPhase1 := policyByID(t, 4), policyByID(t, 5), policyByID(t, 6), policyByID(t, 7)

	// 引擎只解析带处理器的请求体（表单 / multipart / JSON / XML）。没有处理器的类型（text/plain，
	// 以及不带 Content-Type 的请求）请求体条件不求值，检测与拦截模式都不中断——模拟与引擎
	// 同判据，并在结果里说明请求体条件为什么没求值。
	for _, b := range []struct {
		contentType, body string
		engineParses      bool
	}{
		{"application/x-www-form-urlencoded", "x=evil", true},
		{"application/json", `{"k":"evil"}`, true},
		{"text/plain", "evil", false},
	} {
		req := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: b.body, Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: b.contentType}}}
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{detect}, req)
		if b.engineParses {
			if res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || len(res.Policies[0].Rules) != 1 {
				t.Fatalf("检测模式（%s）：请求体拦截规则应只记录不中断: %+v", b.contentType, res)
			}
			if r := res.Policies[0].Rules[0]; !r.IsCustom || r.Name != "请求体含 evil" || r.Disruptive || r.Status != 0 {
				t.Fatalf("检测模式（%s）：命中行应是「未中断」: %+v", b.contentType, r)
			}
		} else if res.Outcome != "passed" || res.Policies[0].Status != SiteTestStatusMiss || len(res.Policies[0].Rules) != 0 || res.RequestBodySkipped != SiteTestRequestBodySkipNoProcessor {
			t.Fatalf("检测模式（%s）：引擎不读这种请求体，请求体规则应不求值并说明原因: %+v", b.contentType, res)
		}
		// 引擎侧对照（真实事务）：检测模式下一律不中断；引擎解析这种请求体时规则被求值
		engineReq := sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: b.body}
		if interrupted, ids := runPolicyEngine(t, detect, false, engineReq, b.contentType); interrupted || matchedRule(ids, 10003) != b.engineParses {
			t.Fatalf("引擎对照（%s）：检测模式下请求体拦截规则不中断: interrupted=%v ids=%v", b.contentType, interrupted, ids)
		}
		// 拦截模式：引擎解析这种请求体时才中断——模拟同判据
		if interrupted, _ := runPolicyEngine(t, blocking, false, engineReq, b.contentType); interrupted != b.engineParses {
			t.Fatalf("引擎对照（%s，拦截模式）：中断=%v，引擎解析请求体=%v", b.contentType, interrupted, b.engineParses)
		}
		if blocked := mustSimulate(t, ctx, []*models.SecurityPolicy{blocking}, req).Outcome == "blocked"; blocked != b.engineParses {
			t.Fatalf("拦截模式（%s）：模拟拦截=%v，引擎中断=%v", b.contentType, blocked, b.engineParses)
		}
	}

	// OR：命中的分支不读请求体（第 1 阶段的拒绝先于检测切换执行）→ 仍中断
	req := CustomRuleSampleRequest{Method: "GET", URI: "/x", ClientIP: "203.0.113.9"}
	if res := mustSimulate(t, ctx, []*models.SecurityPolicy{detectOR}, req); res.Outcome != "blocked" || res.BlockedBy != "检测模式或" {
		t.Fatalf("检测模式 + 或逻辑：命中第 1 阶段分支应中断: %+v", res)
	}
	if interrupted, _ := runPolicyEngine(t, detectOR, false, sampleRequest{Method: "GET", URI: "/x", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatal("引擎对照：检测模式 + 或逻辑，第 1 阶段分支命中应中断")
	}
	// 只命中请求体分支 → 只记录
	req = CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil", Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}}
	if res := mustSimulate(t, ctx, []*models.SecurityPolicy{detectOR}, req); res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || res.Policies[0].Rules[0].Disruptive {
		t.Fatalf("检测模式 + 或逻辑：只命中请求体分支应只记录: %+v", res)
	}
	if interrupted, _ := runPolicyEngine(t, detectOR, false, sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil"}, "application/x-www-form-urlencoded"); interrupted {
		t.Fatal("引擎对照：检测模式 + 或逻辑，只命中请求体分支不应中断")
	}

	// 不读请求体的拦截规则：检测模式下照常中断
	req = CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"}
	if res := mustSimulate(t, ctx, []*models.SecurityPolicy{detectPhase1}, req); res.Outcome != "blocked" || res.BlockedBy != "检测模式第一阶段" {
		t.Fatalf("检测模式下第 1 阶段的拦截规则应中断: %+v", res)
	}
	if interrupted, _ := runPolicyEngine(t, detectPhase1, false, sampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatal("引擎对照：检测模式下第 1 阶段的拦截规则应中断")
	}
}

// 规则引用的名单没解析成功（威胁库文件缺失等降级态）：引擎整条跳过（不按「只剩直接
// 填写」发射，否则「不属于」会命中全部来源），模拟也不得求值它。OR 逻辑同样整条跳过。
func TestSimulateRuleSecurity_skipsRulesWhoseListRefsDidNotResolve(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (5,'名单外拦截','block','and',?)`,
		`[{"target":"client_ip","operator":"not_in","pattern":"","ip_list_ids":[424242]}]`)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (6,'名单外或 POST','block','or',?)`,
		`[{"target":"client_ip","operator":"not_in","pattern":"","ip_list_ids":[424242]},{"target":"method","operator":"in","pattern":"POST"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'引用未解析','blocking','waf',1,'[5,6]')`)
	p := policyByID(t, 4)
	// 夹具自检：名单引用确实没解析成功（否则下面「跳过」的断言没有牙）
	for _, cr := range policyCustomRulesCached(p, db.GetDB()) {
		if cr.Conditions[0].IPRefsResolved {
			t.Fatalf("夹具里名单引用不该解析成功: %+v", cr.Conditions[0])
		}
	}
	// 引擎侧对照：两条规则整条跳过
	if d := mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "r1")); strings.Contains(d, "名单外拦截") || strings.Contains(d, "名单外或 POST") {
		t.Fatalf("引用未解析的规则应整条跳过发射:\n%s", d)
	}

	for _, req := range []CustomRuleSampleRequest{{Method: "GET", URI: "/public", ClientIP: "203.0.113.9"}, {Method: "POST", URI: "/public", ClientIP: "203.0.113.9"}} {
		res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, req)
		if res.Outcome != "passed" || res.Policies[0].Status != SiteTestStatusMiss || len(res.Policies[0].Rules) != 0 {
			t.Fatalf("引用未解析的规则不应被求值（%s）: %+v", req.Method, res)
		}
	}

	// 对照：引用解析成功时照常求值——「不属于」名单的来源被拦截，名单内的放行
	siteTestSeed(t, `INSERT INTO security_ip_lists (id,name,entries) VALUES (7,'办公网',?)`, `[{"value":"192.0.2.5","remark":""}]`)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (8,'名单外拦截','block','and',?)`,
		`[{"target":"client_ip","operator":"not_in","pattern":"","ip_list_ids":[7]}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (9,'引用已解析','blocking','waf',1,'[8]')`)
	res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{policyByID(t, 9)}, CustomRuleSampleRequest{Method: "GET", URI: "/public", ClientIP: "203.0.113.9"})
	if res.Outcome != "blocked" || res.BlockedBy != "引用已解析" || len(res.Policies[0].Rules) != 1 {
		t.Fatalf("引用解析成功时「不属于」应拦截名单外的来源: %+v", res)
	}
	res = mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{policyByID(t, 9)}, CustomRuleSampleRequest{Method: "GET", URI: "/public", ClientIP: "192.0.2.5"})
	if res.Outcome != "passed" || len(res.Policies[0].Rules) != 0 {
		t.Fatalf("名单内的来源不应命中「不属于」: %+v", res)
	}
}

// 模拟的「这条规则会不会被求值」与发射侧逐形状一致：规则级（启用、id 不撞预检段、
// 无发射缺陷）与条件级（名单引用已解析、直接填写的地址合法、请求方法集合非空）。
func TestSiteTestCustomRuleEmitted_matchesEngineEmission(t *testing.T) {
	withIPListDataDir(t)
	withCustomRuleIPListLoader(t, map[int64][]string{7: {"192.0.2.0/24"}}, nil)
	uriCond := models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/a"}
	textRule := func(mutate func(cr *models.CustomRule)) models.CustomRule {
		cr := customRuleFor(301, "and", uriCond)
		mutate(&cr)
		return cr
	}
	cases := []struct {
		name string
		cr   models.CustomRule
	}{
		{"启用且条件合法", textRule(func(*models.CustomRule) {})},
		{"已禁用", textRule(func(cr *models.CustomRule) { cr.Enabled = false })},
		{"id 撞预检段", customRuleFor(790000, "and", uriCond)},
		{"条件关系非法", textRule(func(cr *models.CustomRule) { cr.ConditionLogic = "xor" })},
		{"来源 IP 引用的名单缺失", customRuleFor(301, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", IPListIDs: []int64{99}})},
		{"来源 IP 引用的名单在位", customRuleFor(301, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", IPListIDs: []int64{7}})},
		{"来源 IP 直接填写的地址非法", customRuleFor(301, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "not-an-ip"})},
		{"请求方法集合为空", customRuleFor(301, "and", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: ""})},
		{"请求方法合法", customRuleFor(301, "and", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET, POST"})},
		{"来源 IP 直接填写的地址合法", customRuleFor(301, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "192.0.2.1, 10.0.0.0/8"})},
		{"OR 分支里名单引用缺失", customRuleFor(301, "or", uriCond, models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", IPListIDs: []int64{99}})},
	}
	emitted, skipped := 0, 0
	for _, c := range cases {
		want := emitSingleRule(c.cr) != ""
		if want {
			emitted++
		} else {
			skipped++
		}
		if got := siteTestCustomRuleEmitted(c.cr); got != want {
			t.Errorf("%s：模拟判定=%v，引擎发射=%v", c.name, got, want)
		}
	}
	// 夹具自检：两侧形状都要有，否则上面的逐形状对照没有牙
	if emitted < 4 || skipped < 5 {
		t.Fatalf("夹具形状不足（发射 %d / 跳过 %d）", emitted, skipped)
	}
}

// IP 访问控制「绕过」模式：命中的来源在本策略的引擎里不再被任何规则中断（引擎不执行本
// 策略规则的中断动作），模拟不得报拦截。与引擎逐相位一致：第 1 阶段的规则照样求值、只
// 记录；引擎到不了第 2 阶段，读请求体的条件不求值。绕过关不掉的是预检——黑名单先于策略
// 引擎求值，照常拦截；链上其它策略的引擎是独立事务，照常求值。
func TestSimulateRuleSecurity_bypassHitNeverInterruptsOwnPolicy(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体含 evil','block','and',?)`,
		`[{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list) VALUES (4,'绕过名单','blocking','mixed',1,'[1,3]',1,'绕过','["203.0.113.9"]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (5,'后面的策略','blocking','waf',1,'[1]')`)
	ctx := siteTestCtx(t)
	bypass, later := policyByID(t, 4), policyByID(t, 5)
	req := CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"}
	bodyReq := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil", Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}}

	// 绕过命中：coraza v3.8.2 起 ctl:ruleEngine=Off 是事务终态（internal/actions/ctl.go 的
	// ruleEngine 文档），本策略里其后任何规则不求值——只剩绕过行。
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{bypass}, req)
	if res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || len(res.Policies[0].Rules) != 1 {
		t.Fatalf("绕过命中：Off 之后的规则不求值，只剩绕过行: %+v", res)
	}
	if r := res.Policies[0].Rules; r[0].Name != "acl_bypass" {
		t.Fatalf("绕过命中：只剩绕过行: %+v", r)
	}
	// 读请求体的规则：引擎到不了第 2 阶段，不求值
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{bypass}, bodyReq)
	if res.Outcome != "detected" || len(res.Policies[0].Rules) != 1 || res.Policies[0].Rules[0].Name != "acl_bypass" {
		t.Fatalf("绕过命中：读请求体的规则不应被求值: %+v", res)
	}
	// 名单外的来源：照常被本策略的自定义规则中断
	other := bodyReq
	other.ClientIP = "203.0.113.10"
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{bypass}, other)
	if res.Outcome != "blocked" || res.BlockedBy != "绕过名单" || len(res.Policies[0].Rules) != 1 || !res.Policies[0].Rules[0].IsCustom {
		t.Fatalf("绕过名单外的来源应被本策略的自定义规则中断: %+v", res)
	}
	// 多策略链：只影响命中的那个策略，后面的策略照常求值
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{bypass, later}, req)
	if res.Outcome != "blocked" || res.BlockedBy != "后面的策略" || res.Policies[0].Status != SiteTestStatusDetected || res.Policies[1].Status != SiteTestStatusHit {
		t.Fatalf("绕过只影响本策略，后面的策略照常求值: %+v", res)
	}

	// 引擎侧对照（真实事务）：绕过命中时 Off 之后的规则不求值（coraza v3.8.2）
	engineReq := sampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"}
	if interrupted, ids := runPolicyEngine(t, bypass, true, engineReq, ""); interrupted || matchedRule(ids, 10001) {
		t.Fatalf("引擎对照：绕过命中时第 1 阶段的自定义规则不应被求值（ctl:ruleEngine=Off 即终态）: interrupted=%v ids=%v", interrupted, ids)
	}
	engineBody := sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil"}
	if interrupted, ids := runPolicyEngine(t, bypass, true, engineBody, "application/x-www-form-urlencoded"); interrupted || matchedRule(ids, 10003) {
		t.Fatalf("引擎对照：绕过命中时读请求体的规则不应被求值: interrupted=%v ids=%v", interrupted, ids)
	}
	engineReq.ClientIP = "203.0.113.10"
	if interrupted, _ := runPolicyEngine(t, bypass, true, engineReq, ""); !interrupted {
		t.Fatal("引擎对照：绕过名单外的来源应被本策略的自定义规则中断")
	}
	// 链上后一个策略是独立事务：同一来源照常被它的规则中断
	if interrupted, _ := runPolicyEngine(t, later, true, sampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatal("引擎对照：绕过不应影响链上其它策略的引擎")
	}

	// 绕过关不掉预检：同在本策略黑名单里的来源，先被预检里的黑名单拦截
	siteTestSeed(t, `UPDATE security_policies SET ip_blacklist='["203.0.113.9"]' WHERE id=4`)
	blacklisted := policyByID(t, 4)
	precheck := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{blacklisted}, "r1"))
	if interrupted, _ := runEngineDirectives(t, precheck, sampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatalf("引擎对照：预检里的黑名单应先于策略引擎拦截绕过名单里的来源:\n%s", precheck)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{blacklisted}, req)
	if res.Outcome != "blocked" || res.BlockedBy != "绕过名单" || len(res.Policies[0].Rules) != 1 || res.Policies[0].Rules[0].Name != "blacklist" {
		t.Fatalf("绕过名单里的来源在本策略黑名单里应被黑名单拦截: %+v", res)
	}
}

// 策略白名单命中的来源：引擎的信任名单是「全评估、仅记录」，自定义规则照常求值但本策略
// 不再中断（含异常分阈值）。与检测模式下请求体规则同一类终态。
func TestSimulateRuleSecurity_policyWhitelistHitEvaluatesRulesInDetectionOnly(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,score,condition_logic,conditions) VALUES (3,'后台路径计分','pass',5,'and',?)`,
		`[{"target":"uri","operator":"contains","pattern":"/admin"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist,ip_whitelist_enabled,anomaly_threshold) VALUES (4,'白名单策略','blocking','waf',1,'[1,3]','["203.0.113.0/24"]',1,5)`)
	ctx := siteTestCtx(t)
	p := policyByID(t, 4)

	req := CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.5"}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, req)
	if res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || len(res.Policies[0].Rules) != 3 {
		t.Fatalf("白名单命中的来源：规则照常求值但不中断: %+v", res)
	}
	rows := res.Policies[0].Rules
	if rows[0].Name != "policy_whitelist" || !rows[1].IsCustom || rows[1].Disruptive || !rows[2].IsCustom || rows[2].Disruptive {
		t.Fatalf("白名单命中：白名单行在前，两条自定义规则都只是记录: %+v", rows)
	}
	// 名单外的来源：照常被自定义规则中断
	req.ClientIP = "198.51.100.9"
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, req)
	if res.Outcome != "blocked" || res.BlockedBy != "白名单策略" || !res.Policies[0].Rules[0].Disruptive {
		t.Fatalf("白名单外的来源应被自定义规则中断: %+v", res)
	}

	// 引擎侧对照（真实事务）：信任命中的事务里第 1 阶段的自定义拦截规则被求值、不中断
	if interrupted, ids := runPolicyEngine(t, p, false, sampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.5"}, ""); interrupted || !matchedRule(ids, 10001) {
		t.Fatalf("引擎对照：信任命中的事务里自定义拦截规则应被求值且不中断: interrupted=%v ids=%v", interrupted, ids)
	}
	if interrupted, _ := runPolicyEngine(t, p, false, sampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "198.51.100.9"}, ""); !interrupted {
		t.Fatal("引擎对照：白名单外的来源应被自定义规则中断")
	}
}

// 「允许模式 + 空名单」的访问控制：否定算子配空集恒命中，线上恒拒全部来源（IP 预检与
// 策略引擎都这么发射，不看名单是否为空）。模拟不得按「名单为空 = 不拦」报通过。
func TestSimulateRuleSecurity_allowModeWithEmptyListDeniesEverything(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list) VALUES (4,'空允许名单','off','stage1',1,'[]',1,'allow','[]')`)
	ctx := siteTestCtx(t)
	p := policyByID(t, 4)
	engineReq := sampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"}

	// 引擎侧对照（真实事务）：IP 预检与策略引擎都中断
	if interrupted, ids := runEngineDirectives(t, mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p}, "r1", ctx)), engineReq, ""); !interrupted || !matchedRule(ids, ipPrecheckAllowRuleID) {
		t.Fatalf("引擎对照：空允许名单应在 IP 预检里恒拒: interrupted=%v ids=%v", interrupted, ids)
	}
	if interrupted, _ := runPolicyEngine(t, p, false, engineReq, ""); !interrupted {
		t.Fatal("引擎对照：空允许名单应在策略引擎里恒拒")
	}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"})
	if res.Outcome != "blocked" || res.BlockedBy != "空允许名单" || len(res.Policies[0].Rules) != 1 ||
		res.Policies[0].Rules[0].Name != "acl_allow_only" || !res.Policies[0].Rules[0].Disruptive {
		t.Fatalf("空允许名单应恒拒: %+v", res)
	}
}

// 同一来源既在本策略白名单、又在「绕过」名单：引擎先发信任（仅记录）、后发绕过（关闭规则
// 引擎），后写覆盖前写——绕过是事务终态，第 2 阶段到不了。模拟不得在白名单处早退后把读
// 请求体的拦截规则报成命中。
func TestSimulateRuleSecurity_bypassIsFinalWhenSameIpAlsoWhitelisted(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体含 evil','block','and',?)`,
		`[{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list,ip_whitelist,ip_whitelist_enabled) VALUES (4,'信任且绕过','blocking','mixed',1,'[1,3]',1,'绕过','["203.0.113.9"]','["203.0.113.0/24"]',1)`)
	ctx := siteTestCtx(t)
	p := policyByID(t, 4)
	engineBody := sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil"}

	// 引擎侧对照（真实事务）：信任与绕过都命中、不中断，读请求体的规则到不了第 2 阶段
	if interrupted, ids := runPolicyEngine(t, p, true, engineBody, "application/x-www-form-urlencoded"); interrupted || !matchedRule(ids, 5) || !matchedRule(ids, 3) || matchedRule(ids, 10003) {
		t.Fatalf("引擎对照：绕过为终态，读请求体的规则不应被求值: interrupted=%v ids=%v", interrupted, ids)
	}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil", Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}})
	if res.Outcome != "detected" || len(res.Policies[0].Rules) != 2 || res.Policies[0].Rules[0].Name != "policy_whitelist" || res.Policies[0].Rules[1].Name != "acl_bypass" {
		t.Fatalf("绕过是终态：读请求体的规则不得报成命中: %+v", res)
	}
	// 绕过命中：Off 之后的规则不求值（coraza v3.8.2），只剩信任行与绕过行
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"})
	rows := res.Policies[0].Rules
	if res.Outcome != "detected" || len(rows) != 2 || rows[0].Name != "policy_whitelist" || rows[1].Name != "acl_bypass" {
		t.Fatalf("绕过命中：Off 之后的规则不求值，只剩信任与绕过两行: %+v", res)
	}

	// 对照：同在白名单、不在绕过名单——只走信任（仅记录），读请求体的规则照常求值
	engineBody.ClientIP = "203.0.113.10"
	if interrupted, ids := runPolicyEngine(t, p, true, engineBody, "application/x-www-form-urlencoded"); interrupted || !matchedRule(ids, 5) || !matchedRule(ids, 10003) {
		t.Fatalf("引擎对照：仅信任命中时读请求体的规则应被求值且不中断: interrupted=%v ids=%v", interrupted, ids)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.10", Body: "x=evil", Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}})
	if res.Outcome != "detected" || len(res.Policies[0].Rules) != 2 || res.Policies[0].Rules[1].Name != "请求体含 evil" || res.Policies[0].Rules[1].Disruptive {
		t.Fatalf("仅信任命中：读请求体的规则应被求值且只记录: %+v", res)
	}
}

// 地域拦截只在 IP 预检里求值，而预检对「链上任一策略的启用信任名单成员」整单只记录
// （信任并集 = 仅检测）。来源被别的策略信任时，本策略的地域拦截线上不生效；访问控制与
// 黑名单在各策略自己的引擎里另有一份，照常生效。模拟不得照报地域拦截。
func TestSimulateRuleSecurity_geoipYieldsToTrustFromAnyPolicy(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_whitelist,ip_whitelist_enabled) VALUES (4,'信任名单','off','stage1',1,'[]','["203.0.113.0/24"]',1)`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,geoip_mode,geoip_countries) VALUES (5,'地域拦截','off','stage1',1,'[]','deny','["美国"]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list) VALUES (6,'拒绝名单','off','stage1',1,'[]',1,'deny','["203.0.113.9"]')`)
	old := siteTestLocOf
	siteTestLocOf = func(string) string { return "美国" }
	t.Cleanup(func() { siteTestLocOf = old })
	ctx := siteTestCtx(t)
	trust, geo, deny := policyByID(t, 4), policyByID(t, 5), policyByID(t, 6)

	// 引擎侧对照（真实事务）：来源在链上别的策略的信任名单里 → 预检里的地域拦截只记录
	precheck := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{trust, geo}, "r1", ctx))
	engineReq := sampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9", Headers: map[string]string{"X-LB-GeoIP-Loc": "美国"}}
	if interrupted, ids := runEngineDirectives(t, precheck, engineReq, ""); interrupted || !matchedRule(ids, 3) || !matchedRule(ids, geoipPrecheckRuleBase+geo.ID) {
		t.Fatalf("引擎对照：受信任的来源不应被预检里的地域拦截: interrupted=%v ids=%v", interrupted, ids)
	}
	engineReq.ClientIP = "198.51.100.9"
	if interrupted, _ := runEngineDirectives(t, precheck, engineReq, ""); !interrupted {
		t.Fatal("引擎对照：不受信任的来源应被预检里的地域拦截")
	}
	// 访问控制在策略自己的引擎里另有一份：不受别的策略的信任影响
	if interrupted, _ := runPolicyEngine(t, deny, true, sampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatal("引擎对照：别的策略的信任不应让本策略的拒绝名单失效")
	}

	req := CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{trust, geo}, req)
	// 地域规则照引擎只记录：命中行在、不中断
	if res.Outcome != "detected" || res.Policies[1].Status != SiteTestStatusDetected || len(res.Policies[1].Rules) != 1 ||
		res.Policies[1].Rules[0].Name != "geoip_deny" || res.Policies[1].Rules[0].Disruptive {
		t.Fatalf("受信任的来源：地域命中应只记录、不得报成拦截: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{trust, deny}, req)
	if res.Outcome != "blocked" || res.BlockedBy != "拒绝名单" || res.Policies[1].Rules[0].Name != "acl_deny" {
		t.Fatalf("别的策略的信任不应让本策略的拒绝名单失效: %+v", res)
	}
	// 对照：来源不在任何信任名单里 → 地域拦截照常
	req.ClientIP = "198.51.100.9"
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{trust, geo}, req)
	if res.Outcome != "blocked" || res.BlockedBy != "地域拦截" || !res.Policies[1].Rules[0].Disruptive {
		t.Fatalf("不受信任的来源应被地域拦截: %+v", res)
	}
}

// 自定义规则的「请求体」条件读的是引擎解析请求体后填进集合的取值，引擎按 Content-Type 选
// 请求体处理器：表单编码读原文与字段，JSON / XML / multipart 解析出取值，其余类型根本不读
// 请求体；请求体为空或解析不出任何取值时同样没有可查的内容。面板照此求值，并在结果里
// 如实说明请求体条件为什么没求值。每个形态都与真实引擎事务对照。
func TestSimulateRuleSecurity_bodyConditionFollowsEngineBodyInspection(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体含 evil','block','and',?)`,
		`[{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'请求体规则','blocking','stage3',1,'[3]')`)
	ctx := siteTestCtx(t)
	p := policyByID(t, 4)
	multipartValid := "--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nevil\r\n--xyz--\r\n"
	// 文件部分用的是扩展参数 filename*（字符集不是 us-ascii / utf-8）：引擎仍按文件处理，
	// 但 coraza v3.8.2（multipart.go 的 readAsFieldByGo）同时把内容读进字段集合——Go 标准库
	// 只认 utf-8 / us-ascii 的 filename*，会把这部分当普通字段读
	multipartFileStar := "--xyz\r\nContent-Disposition: form-data; name=\"f\"; filename*=gb2312''x.bin\r\n\r\nevil\r\n--xyz--\r\n"
	cases := []struct {
		name        string
		contentType string
		body        string
		inspected   bool
		skip        string // 引擎不读请求体的原因（会读=空串）
	}{
		{"表单编码", "application/x-www-form-urlencoded", "x=evil", true, ""},
		{"表单编码带参数", "application/x-www-form-urlencoded; charset=utf-8", "x=evil", true, ""},
		{"表单编码大小写与空白", " APPLICATION/X-WWW-FORM-URLENCODED ", "x=evil", true, ""},
		{"合法 JSON", "application/json", `{"a":"evil"}`, true, ""},
		{"合法 JSON 带参数", "application/json; charset=utf-8", `{"a":"evil"}`, true, ""},
		{"JSON 复合类型", "application/vnd.api+json; charset=utf-8", `{"data":{"a":"evil"}}`, true, ""},
		{"值带前导空白", " application/json", `{"a":"evil"}`, true, ""},
		{"非法 JSON", "application/json", "x=evil", false, SiteTestRequestBodySkipNoValues},
		{"XML", "text/xml", "x=evil", true, ""},
		{"XML 带参数", "application/xml; charset=utf-8", "<a>evil</a>", true, ""},
		{"合法 multipart", "multipart/form-data; boundary=xyz", multipartValid, true, ""},
		{"文件部分（filename* 未知字符集）内容同时进字段集合", "multipart/form-data; boundary=xyz", multipartFileStar, true, ""},
		{"缺边界的 multipart", "multipart/form-data; boundary=xyz", "x=evil", false, SiteTestRequestBodySkipNoValues},
		{"纯文本", "text/plain", "x=evil", false, SiteTestRequestBodySkipNoProcessor},
		{"不带 Content-Type", "", "x=evil", false, SiteTestRequestBodySkipNoProcessor},
		{"空请求体", "application/x-www-form-urlencoded", "", false, SiteTestRequestBodySkipEmptyBody},
	}
	for _, c := range cases {
		// 真实请求的头值在 HTTP 解析时已去掉首尾空白：引擎侧按去空白后的值喂，面板侧拿示例请求的原值
		interrupted, ids := runPolicyEngine(t, p, true, sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: c.body}, strings.TrimSpace(c.contentType))
		engineHit := interrupted && matchedRule(ids, 10003)
		sample := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: c.body}
		if c.contentType != "" {
			sample.Headers = []CustomRuleSampleHeader{{Name: "Content-Type", Value: c.contentType}}
		}
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, sample)
		if panelHit := res.Outcome == "blocked"; panelHit != engineHit || panelHit != c.inspected {
			t.Errorf("%s：面板拦截=%v，引擎命中=%v，应为 %v（面板=%+v）", c.name, panelHit, engineHit, c.inspected, res)
		}
		if res.RequestBodySkipped != c.skip {
			t.Errorf("%s：结果应如实说明请求体条件为什么没求值：request_body_skipped=%q，应为 %q", c.name, res.RequestBodySkipped, c.skip)
		}
	}
	// 只看第一个 Content-Type（与引擎同口径）：第一个不是表单编码时，第二个说了也不算
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil",
		Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "text/plain"}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}})
	if res.Outcome == "blocked" {
		t.Errorf("只看第一个 Content-Type：面板不应报拦截: %+v", res)
	}
	// 第一个 Content-Type 的值是空串：后面的值不算第一个
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil",
		Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: ""}, {Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}})
	if res.Outcome == "blocked" || res.RequestBodySkipped != SiteTestRequestBodySkipNoProcessor {
		t.Errorf("第一个 Content-Type 值为空：后面的值不算第一个，引擎不读请求体: %+v", res)
	}
}

// 引擎的请求体处理器带三道上限：嵌套深度、参数个数、展开后的体积（JSON 的路径键按深度
// 重复拼接，不设上限时体积会按请求体的平方放大）。上限之外的取值不进集合，规则条件读
// 不到——面板与引擎同口径。每个形态都与真实引擎事务对照。
func TestSimulateRuleSecurity_bodyLimitsFollowEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体等于 evil','block','and',?)`,
		`[{"target":"body","operator":"equals","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'请求体上限','blocking','stage3',1,'[3]')`)
	ctx := siteTestCtx(t)
	p := policyByID(t, 4)
	// nested：depth 层数组包着 leaves 个叶子，最后一个叶子是 evil；form：pairs 对参数，最后一对的值是 evil
	nested := func(depth, leaves int) string {
		return strings.Repeat("[", depth) + strings.Repeat(`"x",`, leaves-1) + `"evil"` + strings.Repeat("]", depth)
	}
	form := func(pairs int) string { return strings.Repeat("a=1&", pairs-1) + "x=evil" }
	cases := []struct {
		name, contentType, body string
		hit                     bool
	}{
		{"JSON 深度与个数都在上限内", "application/json", nested(8, 50), true},
		{"JSON 嵌套超过深度上限", "application/json", nested(1100, 1), false},
		{"JSON 叶子超过参数个数上限", "application/json", nested(4, 1500), false},
		{"JSON 展开体积超过预算", "application/json", nested(40, 900), false},
		{"表单参数超过个数上限", "application/x-www-form-urlencoded", form(1500), false},
	}
	for _, c := range cases {
		interrupted, ids := runPolicyEngine(t, p, true, sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: c.body}, c.contentType)
		engineHit := interrupted && matchedRule(ids, 10003)
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: c.body,
			Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: c.contentType}}})
		if panelHit := res.Outcome == "blocked"; panelHit != engineHit || panelHit != c.hit {
			t.Errorf("%s：面板拦截=%v，引擎命中=%v，应为 %v", c.name, panelHit, engineHit, c.hit)
		}
	}
}

// 旧版单目标内嵌规则（没有 conditions、靠 target / operator / pattern 发射）：引擎为它合成
// 一条条件照常求值，面板不得跳过它（此前对这类规则恒报未命中）。
func TestSimulateRuleSecurity_evaluatesLegacySingleTargetRule(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'旧版规则策略','blocking','stage3',1,?)`,
		`[{"name":"旧版后台路径","target":"uri","operator":"contains","pattern":"/legacy","action":"block","enabled":true},{"name":"旧版请求体","target":"body","operator":"contains","pattern":"evil","action":"block","enabled":true}]`)
	ctx := siteTestCtx(t)
	p := policyByID(t, 4)

	// 引擎对照（真实事务）：旧版单目标规则被发射并在第 1 阶段中断
	if interrupted, ids := runPolicyEngine(t, p, true, sampleRequest{Method: "GET", URI: "/legacy/x", ClientIP: "203.0.113.9"}, ""); !interrupted || !matchedRule(ids, 1000001) {
		t.Fatalf("引擎对照：旧版单目标规则应被发射并中断: interrupted=%v ids=%v", interrupted, ids)
	}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/legacy/x", ClientIP: "203.0.113.9"})
	if res.Outcome != "blocked" || res.BlockedBy != "旧版规则策略" || len(res.Policies[0].Rules) != 1 || res.Policies[0].Rules[0].Name != "旧版后台路径" {
		t.Fatalf("面板应求值旧版单目标规则: %+v", res)
	}
	// 合成条件的逐条件结果：只有下标 0 这一条
	if conds := res.Policies[0].Rules[0].Conditions; len(conds) != 1 || conds[0].Index != 0 || conds[0].Target != "uri" || !conds[0].Hit {
		t.Fatalf("旧版规则的合成条件应按下标 0 报告命中: %+v", conds)
	}
	// 未命中：路径不符
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/other", ClientIP: "203.0.113.9"})
	if res.Outcome != "passed" || len(res.Policies[0].Rules) != 0 {
		t.Fatalf("路径不符时旧版规则不应命中: %+v", res)
	}
	// 旧版请求体规则与条件版同口径：表单编码下命中
	form := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil", Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}}
	if interrupted, ids := runPolicyEngine(t, p, true, sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil"}, "application/x-www-form-urlencoded"); !interrupted || !matchedRule(ids, 1000002) {
		t.Fatalf("引擎对照：旧版请求体规则在表单编码下应中断: interrupted=%v ids=%v", interrupted, ids)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, form)
	if res.Outcome != "blocked" || len(res.Policies[0].Rules) != 1 || res.Policies[0].Rules[0].Name != "旧版请求体" {
		t.Fatalf("旧版请求体规则在表单编码下应命中: %+v", res)
	}
}

// siteTestGeoXDB 装载一份测试用地理库并指向它：五段分别覆盖省市、国名、保留地址、只有省、
// 国内无省，地域树的国名集里只有 United States。
func siteTestGeoXDB(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	live := filepath.Join(dir, "ip2region.xdb")
	writeTestXDB(t, live, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|浙江省|杭州市|电信|CN"},
		{startIP: 0x01020400, endIP: 0x010204FF, region: "United States|California|0|Google LLC|US"},
		{startIP: 0x01020500, endIP: 0x010205FF, region: "Reserved|Reserved|Reserved|0|0"},
		{startIP: 0x01020700, endIP: 0x010207FF, region: "中国|浙江省|0|阿里云|CN"},
		{startIP: 0x01020800, endIP: 0x010208FF, region: "中国|0|0|0|CN"},
	})
	withIP2RegionPaths(t, live, filepath.Join(dir, "missing-dist.xdb"))
	resetRegionTreeMemoForTest(t)
	InitIP2Region()
}

// 来源的地域匹配键（线上的 X-LB-GeoIP-Loc）与发射侧同一套规则：国内为省或省/市、海外为
// 归一后的国名、解析不了为「海外」哨兵，国内无省为空串。查库路径也走真实测试库。
func TestSiteTestLoc_followsEmissionRules(t *testing.T) {
	for region, want := range map[string]string{
		"":                 "海外",
		"中国|0":             "海外",
		"0|0|0|内网IP|内网IP":  "海外",
		"Reserved|0|0|0|0": "海外",
		"中国|浙江省|杭州市|电信|CN": "浙江省/杭州市",
		"中国|浙江省|0|阿里云|CN":  "浙江省",
		"中国|台湾省|0|中华电信|CN": "台湾省",
		"中国|0|0|0|CN":      "",
		"United States|California|0|Google LLC|US": "United States",
		"美国|California|0|0|US":                     "United States",
		"Singapore|0|0|0|0":                        "Singapore",
	} {
		if got := siteTestLocFromRegion(region); got != want {
			t.Errorf("region %q 的匹配键=%q，应为 %q", region, got, want)
		}
	}
	setupIsolatedDB(t)
	siteTestGeoXDB(t)
	for ip, want := range map[string]string{
		"1.2.3.5": "浙江省/杭州市",
		"1.2.4.5": "United States",
		"1.2.5.5": "海外",
		"1.2.7.5": "浙江省",
		"1.2.8.5": "",
		"9.9.9.9": "海外",
	} {
		if got := siteTestLocOf(ip); got != want {
			t.Errorf("来源 %s 的匹配键=%q，应为 %q", ip, got, want)
		}
	}
}

// 地域条目按来源的匹配键比对，与发射侧同一语义：条目带「/」或在国名集里按全值匹配，其余
// 条目兼容「省/市」形态；「海外」条目覆盖哨兵与国名集里的国名；允许模式取反，解析不了的
// 来源（空键）在拒绝模式下不误伤、在允许模式下拦截；内网来源不走地域规则。每个形态都与
// 真实引擎事务对照。
func TestSimulateRuleSecurity_geoipEntriesMatchLikeEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestGeoXDB(t)
	old := siteTestLocOf
	t.Cleanup(func() { siteTestLocOf = old })
	ctx := siteTestCtx(t)
	cases := []struct {
		name, mode, entry, loc, source string
		blocked                        bool
	}{
		{"省条目命中省", "deny", "浙江省", "浙江省", "", true},
		{"省条目命中省市", "deny", "浙江省", "浙江省/杭州市", "", true},
		{"省条目不命中别省", "deny", "浙江省", "江苏省/南京市", "", false},
		{"省市条目精确命中", "deny", "浙江省/杭州市", "浙江省/杭州市", "", true},
		{"省市条目不命中只有省的键", "deny", "浙江省/杭州市", "浙江省", "", false},
		{"省市条目不命中同省别市", "deny", "浙江省/杭州市", "浙江省/宁波市", "", false},
		{"国名条目精确命中", "deny", "United States", "United States", "", true},
		{"国名条目不命中别的国名", "deny", "United States", "Japan", "", false},
		{"国名的中文异体条目不命中国名", "deny", "美国", "United States", "", false},
		{"海外条目命中哨兵", "deny", "海外", "海外", "", true},
		{"海外条目命中国名", "deny", "海外", "United States", "", true},
		{"海外条目不命中国内", "deny", "海外", "浙江省/杭州市", "", false},
		{"允许模式：名单内放行", "allow", "浙江省", "浙江省/杭州市", "", false},
		{"允许模式：名单外拦截", "allow", "浙江省", "江苏省/南京市", "", true},
		{"允许模式：解析不了的来源也拦截", "allow", "浙江省", "", "", true},
		{"拒绝模式：解析不了的来源不误伤", "deny", "浙江省", "", "", false},
		{"内网来源不走地域规则（拒绝）", "deny", "海外", "海外", "192.168.1.9", false},
		{"内网来源不走地域规则（允许）", "allow", "浙江省", "江苏省/南京市", "10.1.2.3", false},
	}
	for i, c := range cases {
		id := 10 + i
		source := c.source
		if source == "" {
			source = "198.51.100.9"
		}
		entries, _ := json.Marshal([]string{c.entry})
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,geoip_mode,geoip_countries) VALUES (?,?,'off','stage1',1,'[]',?,?)`,
			id, c.name, c.mode, string(entries))
		p := policyByID(t, id)
		precheck := mustDirectives(buildIPPrecheckDirectives([]*models.SecurityPolicy{p}, "r1", ctx))
		interrupted, _ := runEngineDirectives(t, precheck, sampleRequest{Method: "GET", URI: "/", ClientIP: source, Headers: map[string]string{"X-LB-GeoIP-Loc": c.loc}}, "")
		siteTestLocOf = func(string) string { return c.loc }
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: "/", ClientIP: source})
		if panel := res.Outcome == "blocked"; panel != interrupted || panel != c.blocked {
			t.Errorf("%s：面板拦截=%v，引擎中断=%v，应为 %v", c.name, panel, interrupted, c.blocked)
		}
	}
}

// 「请求参数」目标（ARGS）只取参数值、不取参数名，解析口径与引擎一致（去锚点、按 & 切段、
// 不因畸形转义或分号整段丢弃、受参数个数上限约束）。单条件或 OR 分支在第 1 阶段执行，
// 只含查询参数值；与请求体条件同在 AND 链里时整链在第 2 阶段执行，额外包含表单 / JSON /
// multipart 请求体处理器写入 ARGS_POST 的值（不含字段名、原文与 XML）。每个形态都与
// 真实引擎事务对照。
func TestSimulateRuleSecurity_argsTargetMatchesEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)

	overLimitQuery := func() string {
		var sb strings.Builder
		sb.WriteString("/?")
		for i := range siteTestArgumentLimit {
			if i > 0 {
				sb.WriteByte('&')
			}
			sb.WriteString("k")
			sb.WriteString(strconv.Itoa(i))
			sb.WriteString("=v")
		}
		sb.WriteString("&extra=pass")
		return sb.String()
	}()
	mpBody := "--b\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\npass\r\n--b\r\nContent-Disposition: form-data; name=\"mark\"\r\n\r\ntrigger\r\n--b--\r\n"
	mpNameOnly := "--b\r\nContent-Disposition: form-data; name=\"pass\"\r\n\r\ntrigger\r\n--b--\r\n"

	cases := []struct {
		name        string
		logic       string
		conds       []models.CustomRuleCondition
		uri         string
		body        string
		contentType string
		want        bool
	}{
		{
			name:  "查询参数名不参与取值",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/?pass=x1",
			want:  false,
		},
		{
			name:  "查询参数值命中",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/?k=pass",
			want:  true,
		},
		{
			name:  "同名多值命中后者",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/?k=ok&k=pass",
			want:  true,
		},
		{
			name:  "无值参数名不命中",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/?pass",
			want:  false,
		},
		{
			name:  "无值参数值为空串",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "regex", Pattern: "^$"}},
			uri:   "/?pass",
			want:  true,
		},
		{
			name:  "表单转义与加号还原",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "a b!"}},
			uri:   "/?k=a+b%21",
			want:  true,
		},
		{
			name:  "畸形百分号转义不丢弃后续参数",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/?a=%ZZ&b=pass",
			want:  true,
		},
		{
			name:  "分号不作为分隔符也不报错",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "1;pass"}},
			uri:   "/?a=1;pass",
			want:  true,
		},
		{
			// coraza v3.8.2 transaction.go ProcessURI：# 只从路径截掉，问号之后的查询串
			// 整体保留——锚点成了参数值的一部分
			name:  "锚点跟在查询串后算参数值的一部分",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/?k=pass#frag",
			want:  false,
		},
		{
			name:  "锚点在问号之前时查询串从问号起",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   "/p#frag?k=pass",
			want:  true,
		},
		{
			name:        "第1阶段单条件不读表单请求体参数",
			logic:       "and",
			conds:       []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:         "/",
			body:        "k=pass",
			contentType: "application/x-www-form-urlencoded",
			want:        false,
		},
		{
			name:  "OR逻辑参数分支仍在第1阶段不读请求体",
			logic: "or",
			conds: []models.CustomRuleCondition{
				{Target: "args", Operator: "equals", Pattern: "pass"},
				{Target: "body", Operator: "contains", Pattern: "never"},
			},
			uri:         "/",
			body:        "k=pass",
			contentType: "application/x-www-form-urlencoded",
			want:        false,
		},
		{
			name:  "超出参数个数上限的查询参数不进集合",
			logic: "and",
			conds: []models.CustomRuleCondition{{Target: "args", Operator: "equals", Pattern: "pass"}},
			uri:   overLimitQuery,
			want:  false,
		},
		{
			name:  "第2阶段AND链含表单请求体字段值",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/",
			body:        "a=trigger&b=pass",
			contentType: "application/x-www-form-urlencoded",
			want:        true,
		},
		{
			name:  "第2阶段AND链同时有查询与表单参数：命中查询参数值",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/?q=pass",
			body:        "a=trigger&b=other",
			contentType: "application/x-www-form-urlencoded",
			want:        true,
		},
		{
			name:  "第2阶段AND链同时有查询与表单参数：命中请求体参数值",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/?q=other",
			body:        "a=trigger&b=pass",
			contentType: "application/x-www-form-urlencoded",
			want:        true,
		},
		{
			name:  "第2阶段AND链不含表单请求体字段名",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/",
			body:        "pass=trigger",
			contentType: "application/x-www-form-urlencoded",
			want:        false,
		},
		{
			name:  "第2阶段AND链含JSON叶子值",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/",
			body:        `{"a":"trigger","b":"pass"}`,
			contentType: "application/json",
			want:        true,
		},
		{
			name:  "第2阶段AND链不含JSON路径键",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "contains", Pattern: "pass"},
			},
			uri:         "/",
			body:        `{"pass":"trigger"}`,
			contentType: "application/json",
			want:        false,
		},
		{
			name:  "第2阶段AND链含multipart普通字段值",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/",
			body:        mpBody,
			contentType: "multipart/form-data; boundary=b",
			want:        true,
		},
		{
			name:  "第2阶段AND链不含multipart字段名",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "trigger"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/",
			body:        mpNameOnly,
			contentType: "multipart/form-data; boundary=b",
			want:        false,
		},
		{
			name:  "第2阶段AND链XML不填入ARGS",
			logic: "and",
			conds: []models.CustomRuleCondition{
				{Target: "body", Operator: "contains", Pattern: "pass"},
				{Target: "args", Operator: "equals", Pattern: "pass"},
			},
			uri:         "/",
			body:        "<r>pass</r>",
			contentType: "application/xml",
			want:        false,
		},
	}

	for i, c := range cases {
		ruleID := 500 + i
		polID := 500 + i
		rawConds, _ := json.Marshal(c.conds)
		siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (?,?,'block',?,?)`,
			ruleID, c.name, c.logic, string(rawConds))
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (?,?,'blocking','stage3',1,?)`,
			polID, c.name, "["+strconv.Itoa(ruleID)+"]")
		p := policyByID(t, polID)

		method := "GET"
		if c.body != "" {
			method = "POST"
		}
		var headers []CustomRuleSampleHeader
		if c.contentType != "" {
			headers = []CustomRuleSampleHeader{{Name: "Content-Type", Value: c.contentType}}
		}
		engineHit, _ := runPolicyEngine(t, p, false, sampleRequest{Method: method, URI: c.uri, Body: c.body, ClientIP: "203.0.113.9"}, c.contentType)
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: method, URI: c.uri, Body: c.body, Headers: headers, ClientIP: "203.0.113.9"})
		panelHit := res.Outcome == "blocked"
		if panelHit != engineHit || panelHit != c.want {
			t.Errorf("%s：面板拦截=%v，引擎中断=%v，期望=%v", c.name, panelHit, engineHit, c.want)
		}
	}
}

// 自定义规则正则运算符按引擎 @rx 同口径默认前置 (?sm)（多行锚定 + 点匹配换行），二进制
// 正则分支同样带该前缀（coraza v3.8.2 rx.go：newBinaryRX 收到的是加了旗标的表达式），用户
// 在表达式里显式覆写标志（(?-m) / (?-s) / (?i)）照样生效，跨全部文本目标成立。每个
// 形态都与真实引擎事务对照。
func TestSimulateRuleSecurity_regexMatchesEngineFlags(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)

	cases := []struct {
		name        string
		target      string
		pattern     string
		uri         string
		body        string
		contentType string
		want        bool
	}{
		{"JSON多行值^$锚定命中", "body", `^evil$`, "/", `{"k":"head\nevil\ntail"}`, "application/json", true},
		{"JSON多行值点匹配换行命中", "body", `a.b`, "/", `{"k":"a\nb"}`, "application/json", true},
		{"用户显式关闭多行标志生效", "body", `(?-m)^evil$`, "/", `{"k":"head\nevil\ntail"}`, "application/json", false},
		{"用户显式关闭点匹配换行生效", "body", `(?-s)a.b`, "/", `{"k":"a\nb"}`, "application/json", false},
		{"叠加忽略大小写标志命中", "body", `(?i)^EVIL$`, "/", `{"k":"x\nevil\ny"}`, "application/json", true},
		{"交替分支均继承多行标志", "body", `^foo$|^evil$`, "/", `{"k":"x\nevil\ny"}`, "application/json", true},
		{"XML多行文本^$锚定命中", "body", `^evil$`, "/", "<r>head\nevil\ntail</r>", "application/xml", true},
		{"XML多行文本点匹配换行命中", "body", `head.*tail`, "/", "<r>head\nmid\ntail</r>", "application/xml", true},
		{"查询参数解码含换行^$锚定命中", "args", `^evil$`, "/?q=head%0Aevil%0Atail", "", "", true},
		{"查询参数解码含换行点匹配命中", "args", `a.b`, "/?q=a%0Ab", "", "", true},
		{"单行URI不因多行标志误伤", "uri", `^/admin$`, "/admin/other", "", "", false},
		// 非 UTF-8 字节转义触发引擎二进制正则分支：v3.8.2 起 (?sm) 前缀在分支判定之前，
		// 二进制分支同样默认多行 + 点匹配换行，按原始字节匹配
		{"二进制正则分支默认同样开启多行", "body", `^evil$|\x80`, "/", `{"k":"head\nevil\ntail"}`, "application/json", true},
		{"二进制正则分支默认点匹配换行", "body", `a.b|\xff`, "/", `{"k":"a\nb"}`, "application/json", true},
		{"二进制正则分支花括号十六进制形态", "body", `^evil$|\x{ff}`, "/", `{"k":"head\nevil\ntail"}`, "application/json", true},
		{"二进制正则分支双反斜杠触发与引擎同口径", "body", `^evil$|\\x80`, "/", `{"k":"head\nevil\ntail"}`, "application/json", true},
		{"二进制正则分支显式写(?sm)照常生效", "body", `(?sm)^evil$|\x80`, "/", `{"k":"head\nevil\ntail"}`, "application/json", true},
		{"二进制正则分支匹配原始非UTF8字节", "args", `\x80`, "/?q=%80", "", "", true},
	}

	for i, c := range cases {
		ruleID := 600 + i
		polID := 600 + i
		rawConds, _ := json.Marshal([]models.CustomRuleCondition{{Target: c.target, Operator: "regex", Pattern: c.pattern}})
		siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (?,?,'block','and',?)`,
			ruleID, c.name, string(rawConds))
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (?,?,'blocking','stage3',1,?)`,
			polID, c.name, "["+strconv.Itoa(ruleID)+"]")
		p := policyByID(t, polID)

		method := "GET"
		if c.body != "" {
			method = "POST"
		}
		var headers []CustomRuleSampleHeader
		if c.contentType != "" {
			headers = []CustomRuleSampleHeader{{Name: "Content-Type", Value: c.contentType}}
		}
		engineHit, _ := runPolicyEngine(t, p, false, sampleRequest{Method: method, URI: c.uri, Body: c.body, ClientIP: "203.0.113.9"}, c.contentType)
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: method, URI: c.uri, Body: c.body, Headers: headers, ClientIP: "203.0.113.9"})
		panelHit := res.Outcome == "blocked"
		if panelHit != engineHit || panelHit != c.want {
			t.Errorf("%s：面板拦截=%v，引擎中断=%v，期望=%v", c.name, panelHit, engineHit, c.want)
		}
	}
}

// TestSimulateRuleSecurity_regexTransformsMatchEngine 核对引擎 @rx 的两处 PCRE 口径模式
// 预变换（coraza v3.8.2 rx_space.go / rx_fold.go）：\s、\S 按改写后的字符范围匹配（含
// 垂直制表符 \x0B）；(?i) 只做 ASCII 折叠（凯尔文 K、长音 s、非 ASCII 字母不折叠，字符
// 类补反向 ASCII 区间，[[:upper:]]/[[:lower:]] 升格为 [[:alpha:]]），\p/\P/八进制转义与
// [:^ 形态保留 Go 原生折叠。每个形态都与真实引擎事务对照。
func TestSimulateRuleSecurity_regexTransformsMatchEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)

	cases := []struct {
		name    string
		pattern string
		uri     string
		want    bool
	}{
		// \s / \S：PCRE 口径含垂直制表符（Go 原生 \s 不含、\S 含——改写后两边相反）
		{"\\s匹配垂直制表符", `a\sb`, "/?q=a%0Bb", true},
		{"\\S不匹配垂直制表符", `a\Sb`, "/?q=a%0Bb", false},
		{"字符类内\\s含垂直制表符", `[\s]`, "/?q=%0B", true},
		{"字符类内\\S排除垂直制表符", `[\S]`, "/?q=%0B", false},
		{"否定字符类排除垂直制表符", `[^\s]`, "/?q=%0B", false},
		// 回归：常规空白语义不动
		{"\\s仍匹配空格", `a\sb`, "/?q=a+b", true},
		{"\\s不匹配普通字母", `\s`, "/?q=abc", false},
		{"\\Q内不改写", `\Q\s\E`, "/?q=%5Cs", true},
		{"转义反斜杠后的s不改写", `\\s`, "/?q=%5Cs", true},
		{"POSIX类原样保留", `[[:digit:]]`, "/?q=7", true},
		// (?i)：只做 ASCII 折叠（凯尔文 K = %E2%84%AA，长音 s = %C5%BF）
		{"(?i)不折叠凯尔文K", `(?i)k`, "/?q=%E2%84%AA", false},
		{"(?i)不折叠长音s", `(?i)s`, "/?q=%C5%BF", false},
		{"(?i)非ASCII字面量不折叠", `(?i)é`, "/?q=%C3%89", false},
		{"(?i)字符类不收凯尔文K", `(?i)[k]`, "/?q=%E2%84%AA", false},
		{"(?i)字符类ASCII范围补反向区间", `(?i)[a-c]x`, "/?q=Bx", true},
		{"(?i)POSIX大小写类升格为字母类", `(?i)[[:upper:]]z`, "/?q=az", true},
		// 回归：ASCII 字母折叠照常
		{"(?i)ASCII字母照常折叠", `(?i)^evil$`, "/?q=EVIL", true},
		{"(?i)与\\Q并存按字面折叠", `(?i)\QaB\Ec`, "/?q=%41%62%43", true},
		// 畸形/边界：\p 与八进制转义保留 Go 原生折叠
		{"\\p类保留Go折叠", `(?i)\p{Lu}`, "/?q=%E2%84%AA", true},
		{"八进制转义保留Go折叠", `(?i)\101k`, "/?q=%41%4B", true},
	}

	for i, c := range cases {
		ruleID := 800 + i
		polID := 800 + i
		rawConds, _ := json.Marshal([]models.CustomRuleCondition{{Target: "args", Operator: "regex", Pattern: c.pattern}})
		siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (?,?,'block','and',?)`,
			ruleID, c.name, string(rawConds))
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (?,?,'blocking','stage3',1,?)`,
			polID, c.name, "["+strconv.Itoa(ruleID)+"]")
		p := policyByID(t, polID)

		engineHit, _ := runPolicyEngine(t, p, false, sampleRequest{Method: "GET", URI: c.uri, ClientIP: "203.0.113.9"}, "")
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "GET", URI: c.uri, ClientIP: "203.0.113.9"})
		panelHit := res.Outcome == "blocked"
		if panelHit != engineHit || panelHit != c.want {
			t.Errorf("%s：面板拦截=%v，引擎中断=%v，期望=%v", c.name, panelHit, engineHit, c.want)
		}
	}
}

// TestSimulateRuleSecurity_textOperatorBlankHandlingMatchesEngine 核对四个文本运算符
// （contains / starts_with / equals / regex）对匹配模式首尾空白的处理与引擎
// RuleParser.ParseOperator（coraza v3.8.2 internal/seclang/rule_parser.go）一致：只去操作数
// 开头的空白（unicode.IsSpace），四个运算符都在 keepsTrailingBlank 名单里——结尾空白是
// 模式的一部分，保留；模式内部空白不动。去空白后再进入正则/二进制正则编译。
func TestSimulateRuleSecurity_textOperatorBlankHandlingMatchesEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	ctx := siteTestCtx(t)
	cases := []struct {
		name        string
		target      string
		operator    string
		pattern     string
		uri         string
		body        string
		contentType string
		want        bool
	}{
		{"contains前导空格按引擎去空白后命中", "uri", "contains", " evil", "/evil", "", "", true},
		{"contains尾随空格保留不命中", "uri", "contains", "evil ", "/evil", "", "", false},
		{"contains首尾多空格仅去前导不命中", "uri", "contains", "  evil  ", "/evil", "", "", false},
		{"starts_with前导空格匹配前缀", "uri", "starts_with", " /admin", "/admin/x", "", "", true},
		{"starts_with尾随空格保留不命中", "uri", "starts_with", "/admin ", "/admin/x", "", "", false},
		{"equals尾随空格保留不命中", "uri", "equals", " /exact ", "/exact", "", "", false},
		{"equals去前导空白后不匹配带空格的实参值", "args", "equals", " pass", "/?q=+pass", "", "", false},
		{"regex尾随空格保留不命中", "uri", "regex", " ^/evil$ ", "/evil", "", "", false},
		{"regex尾随空格保留不命中（二进制分支）", "args", "regex", ` \x80 `, "/?q=%80", "", "", false},
		{"regex尾随空格保留仍命中（二进制分支前置(?sm)）", "body", "regex", ` ^evil$|\x80 `, "/", `{"k":"head\nevil\ntail"}`, "application/json", true},
		{"Unicode空白只去前导（结尾保留）", "uri", "equals", "\u00a0/evil\u3000", "/evil", "", "", false},
		{"内部空格与结尾空白保留不命中", "args", "equals", " foo bar ", "/?q=foo+bar", "", "", false},
		{"内部空格保留不误伤无空格值", "args", "equals", " foo bar ", "/?q=foobar", "", "", false},
		{"首尾空格与引号并存：引号随空白保留不命中", "args", "contains", ` "evil" `, "/?q=%22evil%22", "", "", false},
	}

	for i, c := range cases {
		ruleID := 700 + i
		polID := 700 + i
		rawConds, _ := json.Marshal([]models.CustomRuleCondition{{Target: c.target, Operator: c.operator, Pattern: c.pattern}})
		siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (?,?,'block','and',?)`,
			ruleID, c.name, string(rawConds))
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (?,?,'blocking','stage3',1,?)`,
			polID, c.name, "["+strconv.Itoa(ruleID)+"]")
		p := policyByID(t, polID)

		method := "GET"
		if c.body != "" {
			method = "POST"
		}
		var headers []CustomRuleSampleHeader
		if c.contentType != "" {
			headers = []CustomRuleSampleHeader{{Name: "Content-Type", Value: c.contentType}}
		}
		engineHit, _ := runPolicyEngine(t, p, false, sampleRequest{Method: method, URI: c.uri, Body: c.body, ClientIP: "203.0.113.9"}, c.contentType)
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: method, URI: c.uri, Body: c.body, Headers: headers, ClientIP: "203.0.113.9"})
		panelHit := res.Outcome == "blocked"
		if panelHit != engineHit || panelHit != c.want {
			t.Errorf("%s：面板拦截=%v，引擎中断=%v，期望=%v", c.name, panelHit, engineHit, c.want)
		}
	}
}

// 模拟面板「将下发」与线上一致：CSP 值里的主机占位符按示例请求 Host 展开
// （{http.request.hostport}=Host 原值含非默认端口，与引擎 headers 处理器同语义），
// 不把占位符原文展示给用户。
func TestSiteTestManagedResponseHeaders_expandsLiveHostPlaceholders(t *testing.T) {
	p := &models.SecurityPolicy{PolicyType: models.PolicyTypeResponseHeaders, Enabled: true,
		ResponseHeadersXContentTypeOptions: "nosniff",
		ResponseHeadersCSPMode:             "enforce",
		ResponseHeadersCSPValue:            "connect-src https://{http.request.hostport} http://{http.request.hostport}"}
	out := siteTestManagedResponseHeaders(p, "example.test:8443")
	for _, header := range out {
		if header.Name == "Content-Security-Policy" {
			if strings.Contains(header.Value, "{") {
				t.Fatalf("模拟面板不得展示占位符原文: %q", header.Value)
			}
			if header.Value != "connect-src https://example.test:8443 http://example.test:8443" {
				t.Fatalf("CSP=%q, want 按示例 Host 展开后的值", header.Value)
			}
			if header.Status != SiteTestStatusWillSet {
				t.Fatalf("status=%q, want will_set", header.Status)
			}
		}
	}
}
