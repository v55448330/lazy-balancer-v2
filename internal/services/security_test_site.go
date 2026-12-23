package services

// 安全策略测试（模拟请求）：不编译规则引擎，直接按策略配置对示例请求做判定——覆盖
// 信任名单、IP 访问控制 / 黑名单、地域、自定义规则（含异常分阈值）；内置规则集（CRS）、
// CC 防护 / 人机验证、响应检查没法脱离引擎或有状态，模拟不了，结果里逐项点名。
// 判定用的条目集与线上一致（批量预载时已把引用的 IP 名单解析并聚合）；求值范围与
// 中断判定跟引擎同判据——只求值引擎会发射的规则，引擎不中断的命中只记录。

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tidwall/gjson"
	"rsc.io/binaryregexp"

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
	SiteTestStatusWillSet     = "will_set"     // 响应策略将设置该头
	SiteTestStatusUnmanaged   = "unmanaged"    // 响应策略不管理该头
	SiteTestStatusObserved    = "observed"     // 真实响应实际观察到该头
	SiteTestStatusNotObserved = "not_observed" // 真实响应未观察到任何受管头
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
// SiteTestResponseHeader 是响应安全头策略的独立结果，不是请求命中/WAF 事件。
type SiteTestResponseHeader struct {
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"`
	Status string `json:"status"`
}

type SiteTestPolicyResult struct {
	PolicyID        int                      `json:"policy_id"`
	PolicyName      string                   `json:"policy_name"`
	Mode            string                   `json:"mode"`
	Status          string                   `json:"status"`
	Rules           []SiteTestRuleHit        `json:"rules"`
	ResponseHeaders []SiteTestResponseHeader `json:"response_headers,omitempty"`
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
	// RequestBodySkipped 请求体没有被引擎检查的原因（稳定值，文案由界面按语言渲染；空=没有
	// 因此没被检查的条件）。取值见 SiteTestRequestBodySkip*。
	RequestBodySkipped string `json:"request_body_skipped,omitempty"`
	// RequestBodyParseFailed 示例请求的请求体解析失败（声明的类型与内容不符、内容截断、嵌套或
	// 体积超出处理器的上限）。线上的解析失败守卫会为此计分，面板不模拟那条守卫，只报出事实。
	RequestBodyParseFailed bool `json:"request_body_parse_failed,omitempty"`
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
	responsePolicy := make(map[int]bool, len(policies))
	for _, p := range policies {
		result := SiteTestPolicyResult{PolicyID: p.ID, PolicyName: p.Name, Mode: p.Mode, Status: SiteTestStatusMiss, Rules: []SiteTestRuleHit{}}
		if p.PolicyType == models.PolicyTypeResponseHeaders {
			responsePolicy[p.ID] = true
			result.ResponseHeaders = siteTestManagedResponseHeaders(p, sampleRequestHost(req))
			result.Status = SiteTestStatusUnmanaged
			for _, header := range result.ResponseHeaders {
				if header.Status == SiteTestStatusWillSet {
					result.Status = SiteTestStatusWillSet
					break
				}
			}
		}
		res.Policies = append(res.Policies, result)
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
			if responsePolicy[res.Policies[i].PolicyID] {
				continue
			}
			res.Policies[i].Status = SiteTestStatusAllowed
			name := "trusted_passthrough"
			if res.TrustDetected {
				name = "trust_detected"
			}
			res.Policies[i].Rules = []SiteTestRuleHit{{Stage: SiteTestStageTrust, Name: name}}
		}
		return res, nil
	}

	loc := siteTestLocOf(clientIP)
	// 信任并集：来源在链上任一非阶段 0 策略的启用信任名单里时，IP 预检整单只记录（预检里的
	// 地域拦截因此对它失效；访问控制与黑名单在各策略自己的引擎里另有一份，照常生效）。
	trustedByChain := false
	for _, p := range policies {
		if p.PolicyType != models.PolicyTypeStage0 && p.IPWhitelistEnabled && ipInEntryRanges(clientIP, mergedWhitelist(p)) {
			trustedByChain = true
			break
		}
	}
	// 示例请求的请求体在引擎眼里的样子（只读一次，各策略的条件求值共用）
	body := siteTestReadBody(req)
	for i := range policies {
		p := policies[i]
		if responsePolicy[p.ID] {
			continue
		}
		out := &res.Policies[i]
		d := siteTestPolicyHit(p, clientIP, loc, trustedByChain)
		out.Rules = append(out.Rules, d.hits...)
		blocked := d.blocked
		if !d.blocked {
			customRules, interrupt, score, readsBody := siteTestCustomRules(p, req, body, clientIP, d)
			out.Rules = append(out.Rules, customRules...)
			// 引擎不检查这个请求的请求体时（请求体条件只对空串求值），在结果里说明原因
			if readsBody && body.skip != "" {
				res.RequestBodySkipped = body.skip
			}
			// 请求体解析失败：引擎为它计分（解析失败守卫），面板不模拟那条守卫，只说明。
			// 守卫在第 2 阶段，命中绕过名单时引擎到不了——不报
			if !d.bypassed && body.parseFailed && siteTestBodyGuardEmitted(p) {
				res.RequestBodyParseFailed = true
			}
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
				if !responsePolicy[res.Policies[j].PolicyID] {
					res.Policies[j].Status = SiteTestStatusNotExecuted
				}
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

var siteTestResponseHeaderNames = []string{
	"X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options", "Strict-Transport-Security",
	"Content-Security-Policy", "Content-Security-Policy-Report-Only",
}

// sampleRequestHost 取示例请求的 Host 头原值（含非默认端口）——与引擎
// {http.request.hostport} 占位符同语义（r.Host）。
func sampleRequestHost(req CustomRuleSampleRequest) string {
	for _, header := range req.Headers {
		if strings.EqualFold(header.Name, "Host") {
			return strings.TrimSpace(header.Value)
		}
	}
	return ""
}

// expandSiteTestHostPlaceholders 把受管头值里的主机占位符按示例请求 Host 展开
// （与引擎 headers 处理器/包装器同一对占位符语义），模拟面板「将下发」与线上
// 头值一致，不展示占位符原文。
func expandSiteTestHostPlaceholders(value, requestHost string) string {
	value = strings.ReplaceAll(value, "{http.request.hostport}", requestHost)
	hostOnly := requestHost
	if h, _, err := net.SplitHostPort(requestHost); err == nil {
		hostOnly = h
	}
	return strings.ReplaceAll(value, "{http.request.host}", hostOnly)
}

func siteTestManagedResponseHeaders(policy *models.SecurityPolicy, requestHost string) []SiteTestResponseHeader {
	managed := policy.ResponseHeaderPolicyValues().Normalized().Headers.ManagedHeaders()
	for name, value := range managed {
		managed[name] = expandSiteTestHostPlaceholders(value, requestHost)
	}
	out := make([]SiteTestResponseHeader, 0, len(siteTestResponseHeaderNames))
	for _, name := range siteTestResponseHeaderNames {
		header := SiteTestResponseHeader{Name: name, Status: SiteTestStatusUnmanaged}
		if value, ok := managed[name]; ok {
			header.Value, header.Status = value, SiteTestStatusWillSet
		}
		out = append(out, header)
	}
	return out
}

// SiteTestObservedResponseHeaders 只挑选六个受管响应头的实际观察值；其余上游
// 响应头（Set-Cookie、自定义头等）从不进入测试面板回执。
func SiteTestObservedResponseHeaders(header map[string][]string) []SiteTestResponseHeader {
	out := []SiteTestResponseHeader{}
	for _, name := range siteTestResponseHeaderNames {
		values := header[name]
		if len(values) == 0 {
			// net/http canonical MIME 键通常与常量一致；兼容手造小写 map。
			for actual, candidates := range header {
				if strings.EqualFold(actual, name) {
					values = candidates
					break
				}
			}
		}
		if len(values) > 0 {
			out = append(out, SiteTestResponseHeader{Name: name, Value: strings.Join(values, ", "), Status: SiteTestStatusObserved})
		}
	}
	return out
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
		// CC 阶段点名与渲染载体同门：lb_human 只在 human_verify_mode 非 off 时
		// 发射（buildHumanHandler mode=off 返 nil），cc_detect_enabled=true 而
		// human_verify_mode=off 的组合没有 CC 载体，不得宣称「模拟不了」。
		if (p.CCDetectEnabled && p.HumanVerifyMode != "off") || (p.HumanVerifyMode != "" && p.HumanVerifyMode != "off") {
			add(SiteTestStageCC)
		}
		// 响应体检查只在 blocking/detection（引擎 crsActive）下开启：
		// custom_only 即便保留 waf_check_response=true，引擎也写 SecResponseBodyAccess Off。
		if p.WAFCheckResponse && (p.Mode == "blocking" || p.Mode == "detection") {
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
func siteTestPolicyHit(p *models.SecurityPolicy, clientIP, loc string, trustedByChain bool) siteTestPolicyDecision {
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
	// aclSkipAfter：ACL 命中规则（deny 正命中 / allow 否定算子命中）携带
	// skipAfter:SECURITY_RULES_END——命中后本段其后规则（黑名单）不再求值，
	// 黑名单不出现在命中明细（引擎同一事务内单一 SECURITY_RULES_END 标记，
	// 单策略引擎形状与 IP 预检形状同判据，引擎对照钉测锁定）。
	aclSkipAfter := false
	if p.IPACLEnabled {
		in := ipInEntryRanges(clientIP, mergedACLList(p))
		switch {
		case !trustedHere && p.IPACLMode == "deny" && in:
			return siteTestBlockedHit(SiteTestStageIPACL, "acl_deny")
		case !trustedHere && p.IPACLMode == "allow" && !in:
			// 允许模式是否定算子：名单为空 = 谁都不在名单里 = 恒拒（与发射面同口径，不看名单长度）。
			return siteTestBlockedHit(SiteTestStageIPACL, "acl_allow_only")
		case trustedHere && p.IPACLMode == "deny" && in:
			// 白名单命中（DetectionOnly）时 deny 规则仍被求值——命中只记录不中断。
			d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "acl_deny"})
			aclSkipAfter = true
		case trustedHere && p.IPACLMode == "allow" && !in:
			// 白名单命中时 allow 的否定算子照样命中（不在 allow 名单=拒绝），只记录。
			d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "acl_allow_only"})
			aclSkipAfter = true
		case p.IPACLMode == "绕过" && in:
			// 绕过名单命中：引擎在本策略里不再执行规则的中断动作，且到不了第 2 阶段（链上其它
			// 策略是独立事务，照常）。同一来源同时在本策略白名单里时，引擎先发信任（仅记录）、
			// 后发绕过（关闭规则引擎），后写覆盖前写——绕过是终态，两条命中都记录。
			d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "acl_bypass"})
			d.bypassed = true
		}
	}
	// 黑名单：多策略时在 IP 预检里、先于策略引擎求值（绕过关不掉它）；
	// 白名单命中（DetectionOnly）时同样照常求值——命中只记录不中断，且
	// ACL 命中的 skipAfter 已把本段其后规则（含黑名单）跳过。
	var blacklist []string
	_ = json.Unmarshal(p.IPBlacklist, &blacklist)
	inBlacklist := ipInEntryRanges(clientIP, aggregateIPEntries(blacklist))
	if !trustedHere && inBlacklist {
		return siteTestBlockedHit(SiteTestStageIPACL, "blacklist")
	}
	if trustedHere && inBlacklist && !aclSkipAfter {
		d.hits = append(d.hits, SiteTestRuleHit{Stage: SiteTestStageIPACL, Name: "blacklist"})
	}
	// 内网 / 回环 / 链路本地来源不走地域规则（引擎的链首放行，deny / allow 一律不拦）。
	if countries := geoipCountries(p); (p.GeoIPMode == "deny" || p.GeoIPMode == "allow") && len(countries) > 0 && !ipInEntryRanges(clientIP, geoipPrivateRanges) {
		in := siteTestGeoipIn(loc, countries)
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

// siteTestLocOf 请求 IP → 地域匹配键（测试可替换：单测环境没有地域库）。
var siteTestLocOf = siteTestLoc

// siteTestLoc 请求 IP 的地域规则匹配键，与线上的 X-LB-GeoIP-Loc 同一套规则（解析与归一
// 单源 geoipnames.ParseRegion）：国内为省或省/市，海外为归一后的国名，解析不了（查不到
// 库、地址非法、国家列不是国名）为「海外」哨兵。
func siteTestLoc(ip string) string {
	return siteTestLocFromRegion(LookupRegion(ip))
}

// siteTestLocFromRegion 一行 xdb 地域信息的匹配键；查不到（空行）或行被截断时同样按
// 「海外」哨兵——与发射侧 fail-closed 同口径。
func siteTestLocFromRegion(region string) string {
	emitted, ok := geoipnames.ParseRegion(region)
	if !ok {
		return geoipLocOverseas
	}
	return emitted.Loc
}

// siteTestGeoipIn 来源的地域匹配键是否落在地域条目里，与引擎的 X-LB-GeoIP-Loc 规则同一
// 语义（geoipLocOperator）：条目全值匹配，不忽略大小写、不去空白；带「/」的省市条目与
// 国名集里的国名条目精确匹配，其余条目是省，省内的城市段（省/市）同样算；「海外」条目
// 覆盖哨兵与国名集里的全部国名。匹配键为空（国内段省份不可解析）时任何条目都不命中。
func siteTestGeoipIn(loc string, countries []string) bool {
	if loc == "" {
		return false
	}
	exact := geoipCountryExactSet()
	for _, entry := range countries {
		switch {
		case entry == geoipLocOverseas:
			if loc == geoipLocOverseas || exact[loc] {
				return true
			}
		case strings.Contains(entry, "/") || exact[entry]:
			if loc == entry {
				return true
			}
		default:
			if loc == entry || strings.HasPrefix(loc, entry+"/") {
				return true
			}
		}
	}
	return false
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

// siteTestCustomRules 按执行序对一条策略会被引擎发射的自定义规则逐条求值，返回命中行、
// 是否中断，以及有没有求值到读请求体的条件（readsBody）。block=中断；log=仅记录；
// pass=计分（是否拦截由异常分阈值统一裁决，分数不在这里算——阈值裁决见
// SimulateRuleSecurity）。
//
// 命中只记录不中断的三种情形，与引擎一致：策略白名单命中（信任名单 = 全评估、仅记录）；
// 绕过命中（本策略规则的中断动作不执行，且引擎到不了第 2 阶段——读请求体的条件不求值）；
// 「检测」模式下读请求体的拦截规则（见 siteTestBodyDetectOnly）。
func siteTestCustomRules(p *models.SecurityPolicy, req CustomRuleSampleRequest, body siteTestBody, clientIP string, d siteTestPolicyDecision) (rules []SiteTestRuleHit, interrupt *SiteTestRuleHit, score int, readsBody bool) {
	// 「全关」模式：引擎不发射自定义规则（只有 IP 控制照常）。
	if p.Mode == "off" {
		return nil, nil, 0, false
	}
	for _, cr := range policyCustomRulesCached(p, db.GetDB()) {
		if !siteTestCustomRuleEmitted(cr) {
			continue
		}
		// 求值的是引擎发射的那份条件：旧版单目标内嵌形状（没有 conditions、靠 target /
		// operator / pattern 发射）按发射侧合成的同一条条件求值。
		conditions := customRuleEffectiveConditions(cr)
		orLogic := cr.ConditionLogic == "or"
		conds := make([]CustomRuleConditionResult, 0, len(conditions))
		allHit := true
		for i, cond := range conditions {
			hit := false
			bodyPhase := siteTestConditionAtBodyPhase(cr, orLogic, cond.Target)
			if !(d.bypassed && bodyPhase) {
				// 只有真的求值了才算读到请求体：命中绕过名单时引擎到不了第 2 阶段，
				// 读请求体的条件不求值，结果里不解释它为什么没命中
				readsBody = readsBody || cond.Target == "body"
				hit = siteTestConditionHit(cond, req, body, clientIP, bodyPhase)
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
	return rules, interrupt, score, readsBody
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
	for _, c := range conds {
		if c.Hit && !siteTestConditionAtBodyPhase(cr, true, c.Target) {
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
// bodyPhase 表示该条件是否在第 2 阶段求值（此时 ARGS 同时含查询参数与请求体参数的值）。
func siteTestConditionHit(cond models.CustomRuleCondition, req CustomRuleSampleRequest, body siteTestBody, clientIP string, bodyPhase bool) bool {
	switch cond.Target {
	case "method":
		return setMember(strings.Split(cond.Pattern, ","), strings.ToUpper(strings.TrimSpace(req.Method))) == (cond.Operator == "in")
	case "client_ip":
		entries := append([]string{}, cond.ResolvedIPEntries...)
		entries = append(entries, splitSiteTestIPs(cond.Pattern)...)
		return ipInEntryRanges(clientIP, entries) == (cond.Operator == "in")
	}
	return siteTestTextHit(cond.Operator, cond.Pattern, siteTestTextValues(cond.Target, cond.HeaderName, req, body, bodyPhase))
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

// siteTestTextHit 文本运算符对取值集合是否命中（任一取值命中即命中；与引擎同一语义：
// 先对模式执行 strings.TrimSpace 与引擎 RuleParser.ParseOperator 对齐，contains /
// starts_with / equals 区分大小写，regex 走 siteTestCompileRegex 与引擎 @rx 同口径，
// 非法正则 = 不命中）。正则只编译一次——请求体的取值可能有上千个。
func siteTestTextHit(operator, pattern string, values []string) bool {
	pattern = strings.TrimSpace(pattern)
	var matchRegex func(string) bool
	if operator == "regex" {
		var ok bool
		if matchRegex, ok = siteTestCompileRegex(pattern); !ok {
			return false
		}
	}
	for _, v := range values {
		switch operator {
		case "contains":
			if strings.Contains(v, pattern) {
				return true
			}
		case "starts_with":
			if strings.HasPrefix(v, pattern) {
				return true
			}
		case "equals":
			if v == pattern {
				return true
			}
		case "regex":
			if matchRegex(v) {
				return true
			}
		}
	}
	return false
}

// siteTestCompileRegex 按引擎 @rx（coraza newRX）的同一逻辑编译自定义规则正则：普通 UTF-8
// 表达式默认前置 (?sm)（多行锚定 + 点匹配换行）；含非 UTF-8 字节转义时走引擎同款二进制
// 正则分支（rsc.io/binaryregexp，不前置 (?sm) 并按原始字节匹配）。非法正则返回 ok=false。
func siteTestCompileRegex(pattern string) (func(string) bool, bool) {
	if siteTestRegexMatchesArbitraryBytes(pattern) {
		re, err := binaryregexp.Compile(pattern)
		if err != nil {
			return nil, false
		}
		return re.MatchString, true
	}
	re, err := regexp.Compile("(?sm)" + pattern)
	if err != nil {
		return nil, false
	}
	return re.MatchString, true
}

// siteTestRegexMatchesArbitraryBytes 检测正则里是否含解码后非合法 UTF-8 的十六进制
// 字节转义（\xNN / \x{NN}），与 coraza @rx 的 matchesArbitraryBytes 判定同口径。
func siteTestRegexMatchesArbitraryBytes(expr string) bool {
	if !strings.Contains(expr, `\x`) {
		return !utf8.ValidString(expr)
	}
	decoded := make([]byte, 0, len(expr))
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if c != '\\' {
			decoded = append(decoded, c)
			continue
		}
		if i+3 >= len(expr) {
			decoded = append(decoded, expr[i:]...)
			break
		}
		if expr[i+1] != 'x' {
			decoded = append(decoded, expr[i])
			continue
		}
		sub := expr[i:]
		advance := 3
		if len(sub) >= 6 && sub[2] == '{' {
			if end := strings.IndexByte(sub, '}'); end != -1 {
				sub = `\x` + sub[3:end]
				advance = end
			}
		}
		v, mb, _, err := strconv.UnquoteChar(sub, 0)
		if err != nil || mb {
			decoded = append(decoded, expr[i])
			continue
		}
		decoded = append(decoded, byte(v))
		i += advance
	}
	return !utf8.Valid(decoded)
}

// siteTestTextValues 一条文本类目标在示例请求里的取值集合（任一命中即命中）。「请求体」
// 的取值是引擎解析请求体后填进集合的内容（见 siteTestReadBody），不是请求体原文；
// 「请求参数」（ARGS）只含参数值、不含参数名，第 1 阶段只取查询参数值，与请求体条件
// 同在 AND 链（第 2 阶段）时另含请求体处理器写入 ARGS_POST 的值。
func siteTestTextValues(target, headerName string, req CustomRuleSampleRequest, body siteTestBody, bodyPhase bool) []string {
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
		_, values := siteTestFormPairs(siteTestQuery(uri))
		if bodyPhase && len(body.postValues) > 0 {
			if len(values) == 0 {
				return body.postValues
			}
			values = append(values, body.postValues...)
		}
		return values
	case "body":
		return body.values
	}
	return nil
}

// siteTestQuery 从 URI 取出查询串，与引擎 ProcessURI 同口径：先截断 # 锚点，再取第一个 ? 之后。
func siteTestQuery(uri string) string {
	if i := strings.IndexByte(uri, '#'); i >= 0 {
		uri = uri[:i]
	}
	if i := strings.IndexByte(uri, '?'); i >= 0 {
		return uri[i+1:]
	}
	return ""
}

// siteTestHeaderValues 请求头的取值：headerName 为空=全部头的值。
// 值按真实 HTTP 解析口径裁掉首尾 SP/HTAB（net/textproto trim，线上请求进
// 引擎前已被解析层裁剪）：模拟按原样值判定会出现「面板放行、线上拦截」。
// 只去 " \t"，不用 TrimSpace——解析层不裁 Unicode 空白，内部空白不动。
func siteTestHeaderValues(req CustomRuleSampleRequest, headerName string) []string {
	var values []string
	for _, h := range req.Headers {
		if headerName == "" || strings.EqualFold(strings.TrimSpace(h.Name), headerName) {
			values = append(values, strings.Trim(h.Value, " \t"))
		}
	}
	return values
}

// siteTestBody 示例请求的请求体在引擎眼里的样子。
type siteTestBody struct {
	values      []string // 「请求体」条件读到的取值（首项是 REQUEST_BODY 的值，没被处理器写入时是空串）
	postValues  []string // 请求体处理器写入 ARGS_POST 的参数值（不含字段名、原文与 XML），第 2 阶段 ARGS 用
	skip        string   // 请求体没有被引擎检查的原因（SiteTestRequestBodySkip*）；空=被检查
	parseFailed bool     // 请求体处理器报错（引擎的解析失败守卫为此计分）
}

// 示例请求的请求体没有被引擎检查的原因（稳定值，文案由界面按语言渲染）。这时请求体条件
// 仍对空串（以及解析失败前已解析出的取值）求值，面板与引擎一致。
const (
	SiteTestRequestBodySkipEmptyBody   = "empty_body"        // 请求体为空
	SiteTestRequestBodySkipNoProcessor = "no_body_processor" // 没有 Content-Type，或类型不选请求体处理器
	SiteTestRequestBodySkipNoValues    = "no_values"         // 请求体处理器解析不出任何取值
)

var (
	// 判定 JSON / XML 的正则与引擎的 @rx 同口径：默认带多行、点匹配换行两个标志。
	bodyProcessorJSON = regexp.MustCompile("(?sm)" + bodyProcessorJSONPattern)
	bodyProcessorXML  = regexp.MustCompile("(?sm)" + bodyProcessorXMLPattern)
)

// siteTestReadBody 按引擎的请求体处理规则读示例请求的请求体。引擎按 Content-Type 选请求体
// 处理器，没有处理器的类型根本不读请求体：
//   - 表单编码（application/x-www-form-urlencoded）：原文进 REQUEST_BODY，字段进 ARGS_POST；
//   - JSON（含 +json 复合类型）：按路径展开的键与值进 ARGS_POST；
//   - XML（application/xml、text/xml，含 +xml 复合类型）：文本内容与属性值进 XML 集合；
//   - multipart/form-data：普通字段的名与值进 ARGS_POST（文件部分不在这些集合里）。
//
// 「请求体」条件读的是这几个集合的并集（customRuleTargets 的 body 目标）。REQUEST_BODY 在
// 引擎里恒有一个值：只有表单处理器会写入原文，其余情形是空串——请求体为空、没有处理器、
// 解析不出取值时规则条件照样拿空串求值（能匹配空串的正则因此命中），skip 说明请求体为什么
// 没被检查。处理器的三道上限（嵌套深度、参数个数、展开体积）同样照搬：上限之外的取值
// 两边都不进集合。处理器报错时已解析出的取值照常保留，parseFailed 记下报错——引擎为它
// 计分（解析失败守卫），面板不模拟那条守卫。
func siteTestReadBody(req CustomRuleSampleRequest) siteTestBody {
	if req.Body == "" {
		return siteTestBody{values: []string{""}, skip: SiteTestRequestBodySkipEmptyBody}
	}
	processor, contentType := siteTestBodyProcessor(req)
	if processor == "" {
		return siteTestBody{values: []string{""}, skip: SiteTestRequestBodySkipNoProcessor}
	}
	values := []string{""}
	var parsed, postValues []string
	failed := false
	switch processor {
	case "URLENCODED":
		// 表单处理器把原文写进 REQUEST_BODY，解析不报错
		values[0] = req.Body
		names, fields := siteTestFormPairs(req.Body)
		parsed = append(names, fields...)
		postValues = fields
	case "JSON":
		parsed, postValues, failed = siteTestJSONItems(req.Body)
	case "XML":
		parsed, failed = siteTestXMLValues(req.Body)
	case "MULTIPART":
		parsed, postValues, failed = siteTestMultipartValues(req.Body, contentType)
	}
	values = append(values, parsed...)
	if len(values) == 1 && values[0] == "" {
		return siteTestBody{values: values, postValues: postValues, skip: SiteTestRequestBodySkipNoValues, parseFailed: failed}
	}
	return siteTestBody{values: values, postValues: postValues, parseFailed: failed}
}

// siteTestBodyGuardEmitted 引擎会不会为这条策略发射请求体处理规则与解析失败守卫：拦截 /
// 检测模式恒发射；仅自定义模式要有可发射的自定义规则；全关不发射。
func siteTestBodyGuardEmitted(p *models.SecurityPolicy) bool {
	switch p.Mode {
	case "blocking", "detection":
		return true
	case "custom_only":
		for _, cr := range policyCustomRulesCached(p, db.GetDB()) {
			if customRuleEmittable(cr) {
				return true
			}
		}
	}
	return false
}

// siteTestBodyProcessor 引擎为示例请求选的请求体处理器（空=不读请求体），以及第一个
// Content-Type 的值。JSON / XML 由阶段 1 的两条 ctl 规则按 Content-Type 选（对每个
// Content-Type 值求值，两条都中时后一条 XML 生效）；其余类型只看第一个 Content-Type 的
// 前缀。头值先去掉首尾的空格与制表符（真实请求的头值在 HTTP 解析时就去掉这两样，其余
// 空白原样进引擎）。
func siteTestBodyProcessor(req CustomRuleSampleRequest) (processor, contentType string) {
	json, xml, seen := false, false, false
	for _, h := range req.Headers {
		if !strings.EqualFold(h.Name, "content-type") {
			continue
		}
		value := strings.Trim(h.Value, " \t")
		if !seen {
			contentType, seen = value, true
		}
		json = json || bodyProcessorJSON.MatchString(value)
		xml = xml || bodyProcessorXML.MatchString(value)
	}
	switch {
	case xml:
		return "XML", contentType
	case json:
		return "JSON", contentType
	}
	// 表单 / multipart 的前缀判定是引擎加请求头时做的：整串去空白、转小写后看前缀。
	switch prefix := strings.ToLower(strings.TrimSpace(contentType)); {
	case strings.HasPrefix(prefix, "application/x-www-form-urlencoded"):
		return "URLENCODED", contentType
	case strings.HasPrefix(prefix, "multipart/form-data"):
		return "MULTIPART", contentType
	}
	return "", contentType
}

// siteTestFormPairs 表单编码请求体的字段名与字段值，与引擎的解析同口径（不报错：按 &
// 分段、第一个 = 分名值、+ 与 %XX 还原；最多读 siteTestArgumentLimit 对，之后的字段不进
// 集合——原文本身仍整段在 REQUEST_BODY 里）。
func siteTestFormPairs(form string) (names, values []string) {
	for form != "" {
		pair := form
		if i := strings.IndexByte(form, '&'); i >= 0 {
			pair, form = form[:i], form[i+1:]
		} else {
			form = ""
		}
		if pair == "" {
			continue
		}
		if len(names) >= siteTestArgumentLimit {
			break
		}
		name, value := pair, ""
		if i := strings.IndexByte(pair, '='); i >= 0 {
			name, value = pair[:i], pair[i+1:]
		}
		names = append(names, siteTestUnescape(name))
		values = append(values, siteTestUnescape(value))
	}
	return names, values
}

// siteTestUnescape 表单编码里的 + 与 %XX 还原；写得不完整的转义原样保留（不报错）。
func siteTestUnescape(s string) string {
	if !strings.ContainsAny(s, "+%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s) && siteTestHexValue(s[i+1]) >= 0 && siteTestHexValue(s[i+2]) >= 0:
			b.WriteByte(byte(siteTestHexValue(s[i+1])<<4 | siteTestHexValue(s[i+2])))
			i += 2
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// siteTestHexValue 十六进制数字的值，不是十六进制数字返回 -1。
func siteTestHexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// 引擎 JSON 处理器的三道上限（coraza 默认值，项目配置未改）：嵌套深度、参数个数、展开
// 后的体积——路径键按嵌套深度重复拼接，不设上限时体积会按请求体的平方放大。
const (
	siteTestJSONMaxDepth      = 1024
	siteTestArgumentLimit     = 1000
	siteTestJSONFlattenFactor = 8
	siteTestJSONFlattenFloor  = 4096
)

// siteTestJSONItems JSON 请求体按路径展开后的键与叶子值：对象键拼成 json.a.b，数组元素
// json.items.0，数组自身另有一条长度值（键=json.items）。与引擎填进 ARGS_POST /
// ARGS_POST_NAMES 的内容同口径：不合法的 JSON 能读出多少算多少，字符串取去引号后的
// 内容，null 为空串，其余取原文；请求体原文本身不进集合。参数个数到上限时停止；嵌套
// 过深或展开体积超出预算时整篇停止——已收集的部分保留（引擎同口径）。返回全部键值、
// 仅字段值（供第 2 阶段 ARGS_POST）与处理器是否报错（引擎的解析失败守卫为此计分：
// 嵌套过深、超出体积预算、嵌套层数超过上限、JSON 不合法，四种之一）。
func siteTestJSONItems(body string) (items, postValues []string, failed bool) {
	w := &siteTestJSONWalk{}
	w.budget = len(body) * siteTestJSONFlattenFactor
	if w.budget < siteTestJSONFlattenFloor {
		w.budget = siteTestJSONFlattenFloor
	}
	_, stopped := w.walk(gjson.Parse(body), "json", siteTestJSONMaxDepth)
	// 合法性检查排在嵌套层数检查之后：它对超深输入会栈溢出，引擎也是先数层数再查合法性。
	failed = stopped || siteTestJSONNestingExceeds(body, siteTestJSONMaxDepth) || !gjson.Valid(body)
	return w.items, w.values, failed
}

// siteTestJSONNestingExceeds JSON 文本的对象 / 数组嵌套是否超过 depth 层：逐字节数、不递归。
func siteTestJSONNestingExceeds(s string, depth int) bool {
	seen, inString, escaped := 0, false, false
	for i := range len(s) {
		c := s[i]
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			seen++
			if seen > depth {
				return true
			}
		case '}', ']':
			seen--
		}
	}
	return false
}

// siteTestJSONWalk 按引擎 readItems 的走法展开 JSON。
type siteTestJSONWalk struct {
	items     []string // 键与值交替（供 REQUEST_BODY|ARGS_POST|ARGS_POST_NAMES）
	values    []string // 仅值（供 ARGS_POST）
	args      int      // 已收集的叶子数
	lengths   int      // 已收集的数组长度项数
	usedBytes int      // 已收集的键与值的字节数
	budget    int      // 展开体积预算
}

// walk 返回 truncated（参数个数到上限而停止）与 stopped（超过嵌套深度或超出体积预算而
// 报错停止，引擎此时不再收集任何取值）。
func (w *siteTestJSONWalk) walk(node gjson.Result, key string, depth int) (truncated, stopped bool) {
	if siteTestArgumentLimit > 0 && w.args >= siteTestArgumentLimit {
		return true, false
	}
	if depth <= 0 {
		return false, true
	}
	size := 0
	node.ForEach(func(k, v gjson.Result) bool {
		if siteTestArgumentLimit > 0 && w.args >= siteTestArgumentLimit {
			truncated = true
			return false
		}
		name := key + "."
		if k.Type == gjson.String {
			name += k.Str
		} else {
			name += strconv.FormatInt(int64(k.Num), 10)
			size++
		}
		if v.Type == gjson.JSON {
			nestedTruncated, nestedStopped := w.walk(v, name, depth-1)
			truncated, stopped = truncated || nestedTruncated, stopped || nestedStopped
			return !stopped
		}
		if stopped = !w.add(name, siteTestJSONLeaf(v)); stopped {
			return false
		}
		w.args++
		return true
	})
	if size > 0 && !truncated && !stopped {
		if siteTestArgumentLimit > 0 && w.lengths >= siteTestArgumentLimit {
			truncated = true
		} else if w.add(key, strconv.Itoa(size)) {
			w.lengths++
		} else {
			stopped = true
		}
	}
	return truncated, stopped
}

// add 收集一条键值；展开体积超出预算时不收集并返回 false。
func (w *siteTestJSONWalk) add(key, value string) bool {
	if w.usedBytes+len(key)+len(value) > w.budget {
		return false
	}
	w.items = append(w.items, key, value)
	w.values = append(w.values, value)
	w.usedBytes += len(key) + len(value)
	return true
}

// siteTestJSONLeaf JSON 叶子的取值（与引擎同口径）。
func siteTestJSONLeaf(v gjson.Result) string {
	switch v.Type {
	case gjson.String:
		return v.Str
	case gjson.Null:
		return ""
	}
	return v.Raw
}

// siteTestXMLValues XML 请求体的文本内容与属性值，与引擎的 XML 处理器同口径：宽松解析
// （未闭合标签自动闭合、HTML 实体可识别、结尾截断容忍）；其余语法错误=处理器报错、整篇
// 不产出。返回取值与处理器是否报错。
func siteTestXMLValues(body string) ([]string, bool) {
	dec := xml.NewDecoder(strings.NewReader(body))
	dec.Strict = false
	dec.AutoClose = xml.HTMLAutoClose
	dec.Entity = xml.HTMLEntity
	var values []string
	for {
		token, err := dec.Token()
		if err != nil && err != io.EOF && !siteTestXMLTruncated(err) {
			return nil, true
		}
		if token == nil {
			return values, false
		}
		switch tok := token.(type) {
		case xml.StartElement:
			for _, attr := range tok.Attr {
				values = append(values, attr.Value)
			}
		case xml.CharData:
			if c := strings.TrimSpace(string(tok)); c != "" {
				values = append(values, c)
			}
		}
	}
}

// siteTestXMLTruncated 报错是不是「结尾被截断」——宽松解析只容忍这一种。
func siteTestXMLTruncated(err error) bool {
	var serr *xml.SyntaxError
	return errors.As(err, &serr) && serr.Msg == "unexpected EOF"
}

// siteTestMultipartValues multipart 请求体里普通字段的名与值（引擎填进 ARGS_POST /
// ARGS_POST_NAMES 的内容；带文件名的部分是文件，不在这几个集合里）。内容类型不合法、
// 或读到坏部分时停在它之前并报错——引擎同样只保留已读到的字段。返回全部键值、字段值
// 与处理器是否报错。
func siteTestMultipartValues(body, contentType string) (items, postValues []string, failed bool) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
		return nil, nil, true
	}
	parts := multipart.NewReader(strings.NewReader(body), params["boundary"])
	for {
		part, err := parts.NextPart()
		if err != nil {
			// 只有「读完了」这一种 EOF 不算错：标准库在收尾边界返回的是裸 io.EOF，
			// 缺边界 / 被截断时返回的是包了一层的 EOF——引擎同样把后者当解析失败
			return items, postValues, err != io.EOF
		}
		if siteTestMultipartIsFile(part.Header.Get("Content-Disposition")) {
			continue
		}
		// 字段内容被截断是这里唯一可能的读错误（底层数据在内存里）：引擎同样容忍这一种，
		// 保留已读到的内容并停止，不算解析失败
		data, err := io.ReadAll(part)
		val := string(data)
		items = append(items, part.FormName(), val)
		postValues = append(postValues, val)
		if err != nil {
			return items, postValues, false
		}
	}
}

// siteTestMultipartIsFile 这个 multipart 部分是不是文件，按引擎解析文件名的口径（coraza 的
// originFileName）：解析出文件名就是文件。参数按分号切段，引号内的分号与转义字符不算边界，
// 参数名不分大小写；filename* 的值去掉成对引号后按「字符集'语言'百分号编码」取文件名，
// 拆不出三段时退回标准库解析出的 filename；带编号的续段（filename*0=）引擎不重新拼接，
// 文件名取标准库的解析结果。
func siteTestMultipartIsFile(disposition string) bool {
	_, params, err := mime.ParseMediaType(disposition)
	if err != nil {
		// 没有 Content-Disposition，或它畸形：拿不到文件名
		return false
	}
	plain := params["filename"]
	raw, ok := siteTestMultipartParam(disposition, "filename*")
	if !ok {
		if !siteTestMultipartHasContinuation(disposition) {
			return plain != ""
		}
		if rawPlain, found := siteTestMultipartParam(disposition, "filename"); found {
			plain = siteTestMultipartUnquote(rawPlain)
		}
		return plain != "" || params["filename"] != ""
	}
	parts := strings.SplitN(siteTestMultipartUnquote(raw), "'", 3)
	if len(parts) != 3 {
		return plain != ""
	}
	if siteTestPercentDecode(parts[2]) != "" {
		return true
	}
	if rawPlain, found := siteTestMultipartParam(disposition, "filename"); found {
		return siteTestMultipartUnquote(rawPlain) != ""
	}
	return false
}

// siteTestMultipartParam 取 Content-Disposition 里某个参数的原始值（第一个同名的）。
func siteTestMultipartParam(disposition, key string) (string, bool) {
	var value string
	found := false
	siteTestMultipartParams(disposition, func(seg string) bool {
		name, raw, ok := strings.Cut(seg, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), key) {
			return true
		}
		value, found = strings.TrimSpace(raw), true
		return false
	})
	return value, found
}

// siteTestMultipartHasContinuation Content-Disposition 里有没有带编号的续段参数
// （filename*0=、filename*0*=）。
func siteTestMultipartHasContinuation(disposition string) bool {
	found := false
	siteTestMultipartParams(disposition, func(seg string) bool {
		key, _, ok := strings.Cut(seg, "=")
		if !ok {
			return true
		}
		key = strings.TrimSuffix(strings.TrimSpace(key), "*")
		digits, ok := strings.CutPrefix(strings.ToLower(key), "filename*")
		if !ok || digits == "" {
			return true
		}
		for _, c := range digits {
			if c < '0' || c > '9' {
				return true
			}
		}
		found = true
		return false
	})
	return found
}

// siteTestMultipartParams 按分号把 Content-Disposition 的参数逐段交给 visit；引号内的分号与
// 转义字符不算边界。visit 返回 false 时停止。
func siteTestMultipartParams(disposition string, visit func(seg string) bool) {
	inQuotes, start := false, 0
	for i := 0; i < len(disposition); i++ {
		switch {
		case disposition[i] == '\\' && inQuotes:
			i++
		case disposition[i] == '"':
			inQuotes = !inQuotes
		case disposition[i] == ';' && !inQuotes:
			if !visit(disposition[start:i]) {
				return
			}
			start = i + 1
		}
	}
	visit(disposition[start:])
}

// siteTestMultipartUnquote 参数值是成对双引号包起来时去掉引号并还原转义。
func siteTestMultipartUnquote(s string) string {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\\' && i+1 < len(s)-1 {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// siteTestPercentDecode 百分号解码；写得不完整的转义原样保留。
func siteTestPercentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && siteTestHexValue(s[i+1]) >= 0 && siteTestHexValue(s[i+2]) >= 0 {
			b.WriteByte(byte(siteTestHexValue(s[i+1])<<4 | siteTestHexValue(s[i+2])))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
