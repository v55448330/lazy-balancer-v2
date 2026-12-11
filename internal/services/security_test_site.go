package services

// 安全策略测试（模拟请求）：不编译规则引擎，直接按策略配置对示例请求做判定——覆盖
// 信任名单、IP 访问控制 / 黑名单、地域、自定义规则（含异常分阈值）；内置规则集（CRS）、
// CC 防护 / 人机验证、响应检查没法脱离引擎或有状态，模拟不了，结果里逐项点名。
// 判定用的条目集与线上一致（批量预载时已把引用的 IP 名单解析并聚合）；求值范围与
// 中断判定跟引擎同判据——只求值引擎会发射的规则，引擎不中断的命中只记录。

import (
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"lazy-balancer-v2/geoipnames"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 站点安全链上的阶段（结果分组键）。
const (
	SiteTestStageTrust    = "trust"    // 阶段 0：信任名单（直通 / 保留检测 / 策略白名单）
	SiteTestStageIPACL    = "ip_acl"   // IP 访问控制 / 黑名单
	SiteTestStageGeoIP    = "geoip"    // 地域拦截
	SiteTestStageWAF      = "waf"      // 自定义规则
	SiteTestStageCRS      = "crs"      // 内置规则集（模拟不了）
	SiteTestStageCC       = "cc_human" // CC 防护 / 人机验证（有状态，模拟不了）
	SiteTestStageResponse = "response" // 响应阶段检查（模拟不了）
)

// 阶段结果取值。
const (
	SiteTestStatusHit         = "hit"          // 命中并中断请求
	SiteTestStatusDetected    = "detected"     // 命中但未中断（仅记录 / 计分未到阈值）
	SiteTestStatusAllowed     = "allowed"      // 命中放行项（信任 / 白名单）
	SiteTestStatusMiss        = "miss"         // 未命中
	SiteTestStatusNotExecuted = "not_executed" // 前面已中断，未执行到
)

// CustomRuleSampleRequest 示例请求（策略测试的手填字段）。
type CustomRuleSampleRequest struct {
	Method   string                   `json:"method"`
	URI      string                   `json:"uri"`
	ClientIP string                   `json:"client_ip"`
	Body     string                   `json:"body"`
	Headers  []CustomRuleSampleHeader `json:"headers"`
}

type CustomRuleSampleHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CustomRuleConditionResult 一条自定义规则条件的逐条件命中结果。
type CustomRuleConditionResult struct {
	Index  int    `json:"index"`
	Target string `json:"target"`
	Hit    bool   `json:"hit"`
}

// SiteTestRuleHit 一条命中规则。
type SiteTestRuleHit struct {
	Stage      string `json:"stage"`
	RuleID     int    `json:"rule_id"`
	Name       string `json:"name"`
	Message    string `json:"message"`
	Disruptive bool   `json:"disruptive"`
	Status     int    `json:"status"`
	IsCustom   bool   `json:"is_custom"`
	// Conditions 仅自定义规则：逐条件命中。
	Conditions []CustomRuleConditionResult `json:"conditions,omitempty"`
}

// SiteTestPolicyResult 一条策略的结果。
type SiteTestPolicyResult struct {
	PolicyID   int               `json:"policy_id"`
	PolicyName string            `json:"policy_name"`
	Mode       string            `json:"mode"`
	Status     string            `json:"status"`
	Rules      []SiteTestRuleHit `json:"rules"`
}

// SiteTestResult 站点安全测试（模拟）结果。
type SiteTestResult struct {
	// Outcome: blocked=被某条策略中断；detected=有命中但未中断；trusted=信任直通；
	// passed=全部未命中；not_tested=没有可求值的安全链。
	Outcome string `json:"outcome"`
	// BlockedBy 中断请求的策略名（空=未中断）。
	BlockedBy string                 `json:"blocked_by,omitempty"`
	Policies  []SiteTestPolicyResult `json:"policies"`
	// TrustDetected 保留检测信任名单命中（信任 IP 仅记录事件、不拦截）。
	TrustDetected bool `json:"trust_detected"`
	// NotSimulated 站点存在但模拟不了的阶段。
	NotSimulated []string                `json:"not_simulated"`
	Request      CustomRuleSampleRequest `json:"request"`
}

// SecurityPolicyContext 是渲染上下文对 handlers 的不透明句柄（安全测试用）。
type SecurityPolicyContext = securityPolicyContext

// NewSiteTestContext 装载渲染上下文（引用的 IP 名单在装载时解析聚合）。
func NewSiteTestContext(store caddyConfigStore) (*SecurityPolicyContext, error) {
	return loadSecurityPolicyContext(store)
}

// PoliciesForSiteTest 规则当前绑定的启用策略（绑定执行序）。
func PoliciesForSiteTest(ctx *SecurityPolicyContext, ruleCaddyID string) []*models.SecurityPolicy {
	return policiesForRule(ctx, ruleCaddyID)
}

// PolicyForSiteTest 按 id 取一条启用策略（模拟请求允许选未绑定的策略）；nil=不存在或已停用。
func PolicyForSiteTest(policyID int) *models.SecurityPolicy {
	if policyID <= 0 {
		return nil
	}
	p := scanSecurityPolicyByID(policyID)
	if p == nil {
		return nil
	}
	// 单条加载不走批量预载，引用的 IP 名单要在这里解析——否则合并集会退化成
	//「只剩内联条目」。
	resolvePolicyIPListRefs([]*models.SecurityPolicy{p}, db.GetDB())
	return p
}

// SimulateRuleSecurity 对规则站点的安全策略做模拟求值。policies=本次参与求值的策略
// （已按执行序排好，由调用方按模拟 / 真实口径筛过，引用名单已解析）。
func SimulateRuleSecurity(rule SingleRuleConfig, _ []UpstreamConfig, ctx *SecurityPolicyContext, policies []*models.SecurityPolicy, req CustomRuleSampleRequest) (SiteTestResult, error) {
	res := SiteTestResult{Outcome: "not_tested", Request: req, Policies: []SiteTestPolicyResult{}, NotSimulated: []string{}}
	for _, p := range policies {
		res.Policies = append(res.Policies, SiteTestPolicyResult{PolicyID: p.ID, PolicyName: p.Name, Mode: p.Mode, Status: SiteTestStatusMiss, Rules: []SiteTestRuleHit{}})
	}
	if rule.Protocol != "http" || len(policies) == 0 {
		return res, errors.New("只有 HTTP/HTTPS 规则且至少选择一条策略才能测试")
	}
	clientIP := strings.TrimSpace(req.ClientIP)
	if clientIP == "" {
		clientIP = "203.0.113.1"
	}
	res.NotSimulated = siteTestNotSimulated(policies)

	// 阶段 0 信任名单。
	//   直通并集：命中即跳过全部安全阶段，不产生任何事件。
	//   保留检测并集（不在直通并集里）：线上同样绕开全部安全阶段直达上游，只记一条信任事件。
	detectTrust, passthrough := stage0TrustSets(policies)
	trusted := false
	switch {
	case ipInEntryRanges(clientIP, passthrough):
		trusted = true
	case ipInEntryRanges(clientIP, detectTrust):
		trusted = true
		res.TrustDetected = true
	}
	if trusted {
		res.Outcome = "trusted"
		for i := range res.Policies {
			res.Policies[i].Status = SiteTestStatusAllowed
			name := "trusted_passthrough"
			if res.TrustDetected {
				name = "trust_detected"
			}
			res.Policies[i].Rules = []SiteTestRuleHit{{Stage: SiteTestStageTrust, Name: name}}
		}
		return res, nil
	}

	country := siteTestCountryOf(clientIP)
	// 信任并集：来源在链上任一非阶段 0 策略的启用信任名单里时，IP 预检整单只记录（预检里的
	// 地域拦截因此对它失效；访问控制与黑名单在各策略自己的引擎里另有一份，照常生效）。
	trustedByChain := false
	for _, p := range policies {
		if p.PolicyType != models.PolicyTypeStage0 && p.IPWhitelistEnabled && ipInEntryRanges(clientIP, mergedWhitelist(p)) {
			trustedByChain = true
			break
		}
	}
	for i := range policies {
		p := policies[i]
		out := &res.Policies[i]
		d := siteTestPolicyHit(p, clientIP, country, trustedByChain)
		out.Rules = append(out.Rules, d.hits...)
		blocked := d.blocked
		if !d.blocked {
			customRules, interrupt, score := siteTestCustomRules(p, req, clientIP, d)
			out.Rules = append(out.Rules, customRules...)
			// 异常分阈值只在 WAF 拦截模式下裁决（与线上一致：仅自定义规则 / 仅记录模式没有
			// 阈值拦截）；本策略的规则不会中断（白名单 / 绕过命中）时同样不裁决
			if interrupt == nil && p.Mode == "blocking" && d.rulesInterrupt() && score > 0 && score >= p.AnomalyThreshold {
				interrupt = &SiteTestRuleHit{Stage: SiteTestStageWAF, Name: "anomaly_threshold", Disruptive: true, Status: 403}
				out.Rules = append(out.Rules, *interrupt)
			}
			blocked = interrupt != nil
		}
		if blocked {
			out.Status = SiteTestStatusHit
			res.Outcome = "blocked"
			res.BlockedBy = p.Name
			// 后面的策略都没执行到：标「未执行」
			for j := i + 1; j < len(res.Policies); j++ {
				res.Policies[j].Status = SiteTestStatusNotExecuted
			}
			return res, nil
		}
		if out.Status == SiteTestStatusMiss && len(out.Rules) > 0 {
			out.Status = SiteTestStatusDetected
		}
	}
	if res.Outcome == "not_tested" {
		res.Outcome = "passed"
		for i := range res.Policies {
			if res.Policies[i].Status == SiteTestStatusDetected {
				res.Outcome = "detected"
			}
		}
	}
	return res, nil
}

// siteTestNotSimulated 所选策略里模拟不了的部分。
func siteTestNotSimulated(policies []*models.SecurityPolicy) []string {
	// 恒为非 nil：界面直接读长度，null 会让结果区渲染失败
	out := []string{}
	add := func(stage string) {
		for _, s := range out {
			if s == stage {
				return
			}
		}
		out = append(out, stage)
	}
	for _, p := range policies {
		if p.PolicyType == models.PolicyTypeStage0 {
			continue
		}
		// WAF 模式：blocking / detection 恒有 CRS；custom_only 只有自定义规则
		if (p.Mode == "blocking" || p.Mode == "detection") && p.PolicyType != models.PolicyTypeStage2 {
			add(SiteTestStageCRS)
		}
		if p.CCDetectEnabled || (p.HumanVerifyMode != "" && p.HumanVerifyMode != "off") {
			add(SiteTestStageCC)
		}
		if p.WAFCheckResponse && p.Mode != "off" {
			add(SiteTestStageResponse)
		}
	}
	return out
}

// siteTestPolicyDecision 一条策略的名单类判定。
type siteTestPolicyDecision struct {
	hits       []SiteTestRuleHit // 命中的名单类行（按引擎发射序；空=没命中）
	blocked    bool              // 其中有中断请求的命中
	bypassed   bool              // 命中「绕过」名单：本策略的规则只记录不中断，读请求体的条件不求值
	detectOnly bool              // 本策略的规则只记录不中断（策略白名单命中）
}

// rulesInterrupt 本策略的自定义规则与异常分阈值会不会中断请求：白名单或绕过命中时不会——
// 引擎不执行本策略规则的中断动作，命中只记录。
func (d siteTestPolicyDecision) rulesInterrupt() bool {
	return !d.detectOnly && !d.bypassed
}

// siteTestBlockedHit 一条中断请求的名单类命中（预检或策略引擎已中断，本策略后面的规则不执行）。
func siteTestBlockedHit(stage, name string) siteTestPolicyDecision {
	return siteTestPolicyDecision{hits: []SiteTestRuleHit{{Stage: stage, Name: name, Disruptive: true, Status: 403}}, blocked: true}
}

// siteTestPolicyHit 按一条策略的配置判定示例请求的名单类防护：白名单（本策略转为仅
// 检测）/ IP 访问控制 / 黑名单 / 地域。trustedByChain=来源在链上任一非阶段 0 策略的启用
// 信任名单里。
//
// 与引擎的求值序一致：黑名单与地域只在 IP 预检里求值，先于各策略自己的引擎；预检对信任
// 并集（本策略或链上别的策略的信任名单）整单只记录，所以受信任的来源不会被地域拦截。
// 访问控制与黑名单在策略自己的引擎里另有一份，只豁免本策略信任的来源——别的策略的信任
// 管不到它。
func siteTestPolicyHit(p *models.SecurityPolicy, clientIP, country string, trustedByChain bool) siteTestPolicyDecision {
	if p.PolicyType == models.PolicyTypeStage0 {
		return siteTestPolicyDecision{}
	}
	// 策略白名单：命中的来源在本策略里全评估、仅记录（引擎的信任名单 = 仅检测），
	// 不会被本策略的任何规则中断。
	trustedHere := p.IPWhitelistEnabled && ipInEntryRanges(clientIP, mergedWhitelist(p))
	d := siteTestPolicyDecision{}
	if trustedHere {
		d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageTrust, Name: "policy_whitelist"})
		d.detectOnly = true
	}
	if p.IPACLEnabled {
		in := ipInEntryRanges(clientIP, mergedACLList(p))
		switch {
		case !trustedHere && p.IPACLMode == "deny" && in:
			return siteTestBlockedHit(SiteTestStageIPACL, "acl_deny")
		case !trustedHere && p.IPACLMode == "allow" && !in:
			// 允许模式是否定算子：名单为空 = 谁都不在名单里 = 恒拒（与发射面同口径，不看名单长度）。
			return siteTestBlockedHit(SiteTestStageIPACL, "acl_allow_only")
		case p.IPACLMode == "绕过" && in:
			// 绕过名单命中：引擎在本策略里不再执行规则的中断动作，且到不了第 2 阶段（链上其它
			// 策略是独立事务，照常）。同一来源同时在本策略白名单里时，引擎先发信任（仅记录）、
			// 后发绕过（关闭规则引擎），后写覆盖前写——绕过是终态，两条命中都记录。
			d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "acl_bypass"})
			d.bypassed = true
		}
	}
	// 下面两项在 IP 预检里、先于策略引擎求值：绕过关不掉它们。
	var blacklist []string
	_ = json.Unmarshal(p.IPBlacklist, &blacklist)
	if !trustedHere && ipInEntryRanges(clientIP, aggregateIPEntries(blacklist)) {
		return siteTestBlockedHit(SiteTestStageIPACL, "blacklist")
	}
	if countries := geoipCountries(p); (p.GeoIPMode == "deny" || p.GeoIPMode == "allow") && len(countries) > 0 {
		in := false
		for _, c := range countries {
			if strings.EqualFold(strings.TrimSpace(c), country) {
				in = true
			}
		}
		if (p.GeoIPMode == "deny" && in) || (p.GeoIPMode == "allow" && !in) {
			if trustedHere || trustedByChain {
				// 受信任的来源：地域规则照引擎只记录
				d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageGeoIP, Name: "geoip_" + p.GeoIPMode})
			} else {
				return siteTestBlockedHit(SiteTestStageGeoIP, "geoip_"+p.GeoIPMode)
			}
		}
	}
	return d
}

// siteTestCountryOf 请求 IP → 国家（测试可替换：单测环境没有地域库）。
var siteTestCountryOf = siteTestCountry

// siteTestCountry 请求 IP 所属国家（中文规范名，与线上 X-LB-GeoIP-Country 同一张表）。
func siteTestCountry(ip string) string {
	region := LookupRegion(ip)
	if region == "" {
		return ""
	}
	fields := strings.SplitN(region, "|", 3)
	if len(fields) == 0 {
		return ""
	}
	country := strings.TrimSpace(fields[0])
	if country == "中国" {
		return country
	}
	return geoipnames.NormalizeCountry(country)
}

// ipInEntryRanges 来源 IP 是否落在名单条目（IP 或网段）里。
func ipInEntryRanges(ip string, entries []string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			if p, err := netip.ParsePrefix(e); err == nil && p.Contains(addr) {
				return true
			}
			continue
		}
		if a, err := netip.ParseAddr(e); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}

// siteTestCustomRules 按执行序对一条策略会被引擎发射的自定义规则逐条求值，返回命中行与
// 是否中断。block=中断；log=仅记录；pass=计分（是否拦截由异常分阈值统一裁决，分数不在
// 这里算——阈值裁决见 SimulateRuleSecurity）。
//
// 命中只记录不中断的三种情形，与引擎一致：策略白名单命中（信任名单 = 全评估、仅记录）；
// 绕过命中（本策略规则的中断动作不执行，且引擎到不了第 2 阶段——读请求体的条件不求值）；
// 「检测」模式下读请求体的拦截规则（见 siteTestBodyDetectOnly）。
func siteTestCustomRules(p *models.SecurityPolicy, req CustomRuleSampleRequest, clientIP string, d siteTestPolicyDecision) (rules []SiteTestRuleHit, interrupt *SiteTestRuleHit, score int) {
	// 「全关」模式：引擎不发射自定义规则（只有 IP 控制照常）。
	if p.Mode == "off" {
		return nil, nil, 0
	}
	for _, cr := range policyCustomRulesCached(p, db.GetDB()) {
		// 旧版单目标内嵌形状（没有 conditions，靠 target / operator / pattern 发射）这里不求值：
		// 引擎会为它合成一条条件并发射，面板因此对这类规则报未命中（已知差距，另行呈报）。
		if len(cr.Conditions) == 0 || !siteTestCustomRuleEmitted(cr) {
			continue
		}
		orLogic := cr.ConditionLogic == "or"
		conds := make([]CustomRuleConditionResult, 0, len(cr.Conditions))
		allHit := true
		for i, cond := range cr.Conditions {
			hit := false
			if !(d.bypassed && siteTestConditionAtBodyPhase(cr, orLogic, cond.Target)) {
				hit = siteTestConditionHit(cond, req, clientIP)
			}
			conds = append(conds, CustomRuleConditionResult{Index: i, Target: cond.Target, Hit: hit})
			if !hit {
				allHit = false
			}
		}
		if (orLogic && !anyHit(conds)) || (!orLogic && !allHit) {
			continue
		}
		// 名称即稳定键（自定义规则=规则名），说明文案由界面按语言渲染
		row := SiteTestRuleHit{Stage: SiteTestStageWAF, RuleID: cr.ID + 10000, Name: cr.Name, IsCustom: true, Conditions: conds}
		switch cr.Action {
		case "block":
			row.Disruptive, row.Status = true, 403
			if !d.rulesInterrupt() || siteTestBodyDetectOnly(p, cr, orLogic, conds) {
				row.Disruptive, row.Status = false, 0
			} else {
				interrupt = &row
			}
		case "log":
		default:
			score += cr.Score
		}
		rules = append(rules, row)
	}
	return rules, interrupt, score
}

// siteTestConditionAtBodyPhase 这条条件是否只能在第 2 阶段求值（读请求体）：AND 链的全部
// 条件共用链的相位（任一条件读请求体即整链第 2 阶段）；OR 的分支各自成规则，读请求体的
// 分支在第 2 阶段。
func siteTestConditionAtBodyPhase(cr models.CustomRule, orLogic bool, target string) bool {
	if orLogic {
		return target == "body"
	}
	return customRulePhase(cr) == 2
}

// siteTestBodyDetectOnly 「检测」模式下这条拦截规则的命中是否只能记录：第 2 阶段的拒绝
// 排在引擎的检测切换之后（切换在第 1 阶段发出、持续到第 2 阶段）。OR 逻辑下命中的分支里
// 有第 1 阶段的（拒绝先于检测切换执行）就仍会中断。
func siteTestBodyDetectOnly(p *models.SecurityPolicy, cr models.CustomRule, orLogic bool, conds []CustomRuleConditionResult) bool {
	if p.Mode != "detection" {
		return false
	}
	if !orLogic {
		return customRulePhase(cr) == 2
	}
	for i, c := range conds {
		if c.Hit && !siteTestConditionAtBodyPhase(cr, true, cr.Conditions[i].Target) {
			return false
		}
	}
	return true
}

func anyHit(conds []CustomRuleConditionResult) bool {
	for _, c := range conds {
		if c.Hit {
			return true
		}
	}
	return false
}

// siteTestConditionHit 一条自定义规则条件对示例请求是否命中（与引擎同一语义：
// contains / starts_with / equals 区分大小写；regex 为正则；集合类条件为属于 / 不属于）。
func siteTestConditionHit(cond models.CustomRuleCondition, req CustomRuleSampleRequest, clientIP string) bool {
	switch cond.Target {
	case "method":
		return setMember(strings.Split(cond.Pattern, ","), strings.ToUpper(strings.TrimSpace(req.Method))) == (cond.Operator == "in")
	case "client_ip":
		entries := append([]string{}, cond.ResolvedIPEntries...)
		entries = append(entries, splitSiteTestIPs(cond.Pattern)...)
		return ipInEntryRanges(clientIP, entries) == (cond.Operator == "in")
	}
	values := siteTestTextValues(cond.Target, cond.HeaderName, req)
	for _, v := range values {
		if siteTestTextMatch(cond.Operator, cond.Pattern, v) {
			return true
		}
	}
	return false
}

func setMember(items []string, want string) bool {
	for _, raw := range items {
		if strings.EqualFold(strings.TrimSpace(raw), want) {
			return true
		}
	}
	return false
}

func splitSiteTestIPs(pattern string) []string {
	return strings.FieldsFunc(pattern, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' })
}

func siteTestTextMatch(operator, pattern, value string) bool {
	switch operator {
	case "contains":
		return strings.Contains(value, pattern)
	case "starts_with":
		return strings.HasPrefix(value, pattern)
	case "equals":
		return value == pattern
	case "regex":
		re, err := regexp.Compile(pattern)
		return err == nil && re.MatchString(value)
	}
	return false
}

// siteTestTextValues 一条文本类目标在示例请求里的取值集合（任一命中即命中）。
func siteTestTextValues(target, headerName string, req CustomRuleSampleRequest) []string {
	uri := strings.TrimSpace(req.URI)
	if uri == "" || !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	switch target {
	case "uri":
		return []string{uri}
	case "user_agent":
		return siteTestHeaderValues(req, "User-Agent")
	case "headers":
		return siteTestHeaderValues(req, headerName)
	case "args":
		// 查询参数的名与值（任一命中即命中）
		return siteTestFormValues(siteTestQuery(uri), true)
	case "body":
		// 请求体原文 + 表单字段的名与值
		values := []string{req.Body}
		return append(values, siteTestFormValues(req.Body, true)...)
	}
	return nil
}

// siteTestFormValues 解析表单编码文本：字段的值，withNames 时也含字段名。
func siteTestFormValues(form string, withNames bool) []string {
	parsed, err := url.ParseQuery(form)
	if err != nil {
		return nil
	}
	var values []string
	for k, vs := range parsed {
		if withNames {
			values = append(values, k)
		}
		values = append(values, vs...)
	}
	return values
}

func siteTestQuery(uri string) string {
	if i := strings.Index(uri, "?"); i >= 0 {
		return uri[i+1:]
	}
	return ""
}

// siteTestHeaderValues 请求头的取值：headerName 为空=全部头的值。
func siteTestHeaderValues(req CustomRuleSampleRequest, headerName string) []string {
	var values []string
	for _, h := range req.Headers {
		if headerName == "" || strings.EqualFold(strings.TrimSpace(h.Name), headerName) {
			values = append(values, h.Value)
		}
	}
	return values
}
