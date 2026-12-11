package services

// 策略测试（模拟）与引擎同判据：模拟只求值引擎真实会发射、会中断的东西。每个用例的
// 期望值都先用真实引擎（coraza 事务）或渲染产物对照过——模拟一旦偏离引擎，这里先红。

import (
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
	var kept []string
	for _, line := range strings.Split(directives, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SecAuditLog ") || strings.HasPrefix(trimmed, "SecAuditLogType ") {
			continue
		}
		kept = append(kept, line)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(strings.Join(kept, "\n")))
	if err != nil {
		t.Fatalf("coraza 引擎拒绝渲染指令: %v\n%s", err, strings.Join(kept, "\n"))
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

// runPolicyEngine 渲染一条策略并跑真实事务。规则集引用与规则集相关的改写一并去掉：
// 这里只验策略自己的规则，不带内置规则集。
func runPolicyEngine(t *testing.T, p *models.SecurityPolicy, multiPolicy bool, req sampleRequest, contentType string) (bool, []int) {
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
	return runEngineDirectives(t, strings.Join(kept, "\n"), req, contentType)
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
	// 以及不带 Content-Type 的请求）请求体条件不求值，拦截模式也不中断。模拟侧对这类请求仍按
	// 原文求值（与引擎的这一处差异已另行呈报，不在本用例的修复范围），这里只钉「不中断」。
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
		if res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || len(res.Policies[0].Rules) != 1 {
			t.Fatalf("检测模式（%s）：请求体拦截规则应只记录不中断: %+v", b.contentType, res)
		}
		if r := res.Policies[0].Rules[0]; !r.IsCustom || r.Name != "请求体含 evil" || r.Disruptive || r.Status != 0 {
			t.Fatalf("检测模式（%s）：命中行应是「未中断」: %+v", b.contentType, r)
		}
		// 引擎侧对照（真实事务）：检测模式下一律不中断；引擎解析这种请求体时规则被求值
		engineReq := sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: b.body}
		if interrupted, ids := runPolicyEngine(t, detect, false, engineReq, b.contentType); interrupted || matchedRule(ids, 10003) != b.engineParses {
			t.Fatalf("引擎对照（%s）：检测模式下请求体拦截规则不中断: interrupted=%v ids=%v", b.contentType, interrupted, ids)
		}
		// 拦截模式：引擎解析这种请求体时才中断
		if interrupted, _ := runPolicyEngine(t, blocking, false, engineReq, b.contentType); interrupted != b.engineParses {
			t.Fatalf("引擎对照（%s，拦截模式）：中断=%v，引擎解析请求体=%v", b.contentType, interrupted, b.engineParses)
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

	// 第 1 阶段的规则：照样求值，但只记录
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{bypass}, req)
	if res.Outcome != "detected" || res.Policies[0].Status != SiteTestStatusDetected || len(res.Policies[0].Rules) != 2 {
		t.Fatalf("绕过命中：本策略的规则不得中断: %+v", res)
	}
	if r := res.Policies[0].Rules; r[0].Name != "acl_bypass" || !r[1].IsCustom || r[1].Disruptive {
		t.Fatalf("绕过命中：绕过行在前，第 1 阶段的自定义规则只是记录: %+v", r)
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

	// 引擎侧对照（真实事务）：第 1 阶段的规则照样求值、不中断；第 2 阶段到不了
	engineReq := sampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"}
	if interrupted, ids := runPolicyEngine(t, bypass, true, engineReq, ""); interrupted || !matchedRule(ids, 10001) {
		t.Fatalf("引擎对照：绕过命中时第 1 阶段的自定义规则应被求值且不中断: interrupted=%v ids=%v", interrupted, ids)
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
	// 第 1 阶段的规则：照样求值、只记录
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/admin/x", ClientIP: "203.0.113.9"})
	rows := res.Policies[0].Rules
	if res.Outcome != "detected" || len(rows) != 3 || rows[1].Name != "acl_bypass" || !rows[2].IsCustom || rows[2].Disruptive {
		t.Fatalf("绕过命中：第 1 阶段的规则应被求值且不中断: %+v", res)
	}

	// 对照：同在白名单、不在绕过名单——只走信任（仅记录），读请求体的规则照常求值
	engineBody.ClientIP = "203.0.113.10"
	if interrupted, ids := runPolicyEngine(t, p, true, engineBody, "application/x-www-form-urlencoded"); interrupted || !matchedRule(ids, 5) || !matchedRule(ids, 10003) {
		t.Fatalf("引擎对照：仅信任命中时读请求体的规则应被求值且不中断: interrupted=%v ids=%v", interrupted, ids)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{p}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.10", Body: "x=evil"})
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
	old := siteTestCountryOf
	siteTestCountryOf = func(string) string { return "美国" }
	t.Cleanup(func() { siteTestCountryOf = old })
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
