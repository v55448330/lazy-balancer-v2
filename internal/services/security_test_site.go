package services

// 安全策略测试（模拟请求）：不编译规则引擎，直接按策略配置对示例请求做判定——覆盖
// 信任名单、IP 访问控制 / 黑名单、地域、自定义规则（含异常分阈值）；内置规则集（CRS）、
// CC 防护 / 人机验证、响应检查没法脱离引擎或有状态，模拟不了，结果里逐项点名。
// 判定用的条目集与线上一致（批量预载时已把引用的 IP 名单解析并聚合）。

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
	for i := range policies {
		p := policies[i]
		out := &res.Policies[i]
		hit, blocked := siteTestPolicyHit(p, req, clientIP, country)
		if hit.Name != "" {
			out.Rules = append(out.Rules, hit)
		}
		if !blocked {
			customRules, interrupt, score := siteTestCustomRules(p, req, clientIP)
			out.Rules = append(out.Rules, customRules...)
			// 异常分阈值只在 WAF 拦截模式下裁决（与线上一致：仅自定义规则 / 仅记录模式没有阈值拦截）
			if interrupt == nil && p.Mode == "blocking" && score > 0 && score >= p.AnomalyThreshold {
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

// siteTestPolicyHit 按一条策略的配置判定示例请求的名单类防护：白名单（放行、跳过该
// 策略）/ IP 访问控制 / 黑名单 / 地域。blocked=该结果会中断请求。
func siteTestPolicyHit(p *models.SecurityPolicy, req CustomRuleSampleRequest, clientIP, country string) (SiteTestRuleHit, bool) {
	if p.PolicyType == models.PolicyTypeStage0 {
		return SiteTestRuleHit{}, false
	}
	// 策略白名单：命中的来源跳过该策略的全部防护
	if p.IPWhitelistEnabled && ipInEntryRanges(clientIP, mergedWhitelist(p)) {
		return SiteTestRuleHit{Stage: SiteTestStageTrust, Name: "policy_whitelist"}, false
	}
	if p.IPACLEnabled {
		acl := mergedACLList(p)
		in := ipInEntryRanges(clientIP, acl)
		switch {
		case p.IPACLMode == "deny" && in:
			return SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "acl_deny", Disruptive: true, Status: 403}, true
		case p.IPACLMode == "allow" && len(acl) > 0 && !in:
			return SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "acl_allow_only", Disruptive: true, Status: 403}, true
		}
	}
	var blacklist []string
	_ = json.Unmarshal(p.IPBlacklist, &blacklist)
	if ipInEntryRanges(clientIP, aggregateIPEntries(blacklist)) {
		return SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "blacklist", Disruptive: true, Status: 403}, true
	}
	if countries := geoipCountries(p); (p.GeoIPMode == "deny" || p.GeoIPMode == "allow") && len(countries) > 0 {
		in := false
		for _, c := range countries {
			if strings.EqualFold(strings.TrimSpace(c), country) {
				in = true
			}
		}
		if (p.GeoIPMode == "deny" && in) || (p.GeoIPMode == "allow" && !in) {
			return SiteTestRuleHit{Stage: SiteTestStageGeoIP, Name: "geoip_" + p.GeoIPMode, Disruptive: true, Status: 403}, true
		}
	}
	return SiteTestRuleHit{}, false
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

// siteTestCustomRules 按执行序对一条策略的启用自定义规则逐条求值，返回命中行与
// 是否中断。block=中断；log=仅记录；pass=计分（是否拦截由异常分阈值统一裁决，分数
// 不在这里算——阈值裁决见 SimulateRuleSecurity）。
func siteTestCustomRules(p *models.SecurityPolicy, req CustomRuleSampleRequest, clientIP string) (rules []SiteTestRuleHit, interrupt *SiteTestRuleHit, score int) {
	for _, cr := range policyCustomRulesCached(p, db.GetDB()) {
		if !cr.Enabled || len(cr.Conditions) == 0 {
			continue
		}
		conds := make([]CustomRuleConditionResult, 0, len(cr.Conditions))
		allHit := true
		for i, cond := range cr.Conditions {
			hit := siteTestConditionHit(cond, req, clientIP)
			conds = append(conds, CustomRuleConditionResult{Index: i, Target: cond.Target, Hit: hit})
			if !hit {
				allHit = false
			}
		}
		logic := cr.ConditionLogic
		if logic != "or" {
			logic = "and"
		}
		if (logic == "and" && !allHit) || (logic == "or" && !anyHit(conds)) {
			continue
		}
		// 名称即稳定键（自定义规则=规则名），说明文案由界面按语言渲染
		row := SiteTestRuleHit{Stage: SiteTestStageWAF, RuleID: cr.ID + 10000, Name: cr.Name, IsCustom: true, Conditions: conds}
		switch cr.Action {
		case "block":
			row.Disruptive, row.Status = true, 403
			interrupt = &row
		case "log":
		default:
			score += cr.Score
		}
		rules = append(rules, row)
	}
	return rules, interrupt, score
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
