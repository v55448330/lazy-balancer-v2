package services

// 安全策略测试（模拟请求）：不编译规则引擎，直接按策略配置对示例请求做判定——覆盖
// 信任名单、IP 访问控制 / 黑名单、地域、自定义规则（含异常分阈值）；内置规则集（CRS）、
// CC 防护 / 人机验证、响应检查没法脱离引擎或有状态，模拟不了，结果里逐项点名。
// 判定用的条目集与线上一致（批量预载时已把引用的 IP 名单解析并聚合）；求值范围与
// 中断判定跟引擎同判据——只求值引擎会发射的规则，引擎不中断的命中只记录。

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode"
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
	// 场景防护（批次 A）：CC 路径规则 / 等待室有状态且依赖引擎内计数，
	// 模拟不了；标识语言无关，展示文案归前端词条。
	SiteTestStageCCPathRules = "cc_path_rules"
	SiteTestStageCCQueue     = "cc_queue"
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
	// Negated 条件带「不匹配」开关：界面摘要据此标示取反（缺省 false 不序列化）。
	Negated bool `json:"negated,omitempty"`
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
	// allow 白名单交集豁免（与预检 ipPrecheckAllowExemptRuleID 同口径）：来源在全部
	// allow 名单的交集内时，预检跳过其后 GeoIP 链（skipAfter:SECURITY_RULES_END）。
	allowExempt := false
	var allowLists [][]string
	for _, p := range policies {
		if p != nil && p.IPACLEnabled && p.IPACLMode == "allow" {
			allowLists = append(allowLists, mergedACLList(p))
		}
	}
	if len(allowLists) > 0 {
		intersection := aggregateIPEntries(intersectIPLists(allowLists))
		if len(intersection) > 0 && ipInEntryRanges(clientIP, intersection) {
			allowExempt = true
		}
	}
	// 示例请求的请求体在引擎眼里的样子（只读一次，各策略的条件求值共用）
	body := siteTestReadBody(req)
	// 预检（访问控制 / 黑名单 / 地域）在线上先于所有策略的自定义规则执行：
	// 先对全部策略跑预检判定，任一预检中断即归因该策略并终止，不再跑任何自定义规则。
	decisions := make([]siteTestPolicyDecision, len(policies))
	for i, p := range policies {
		if responsePolicy[p.ID] {
			continue
		}
		d := siteTestPolicyHitMode(p, clientIP, loc, trustedByChain, allowExempt)
		decisions[i] = d
		out := &res.Policies[i]
		out.Rules = append(out.Rules, d.hits...)
		if !d.blocked {
			continue
		}
		for k := range i {
			if !responsePolicy[res.Policies[k].PolicyID] && res.Policies[k].Status == SiteTestStatusMiss && len(res.Policies[k].Rules) > 0 {
				res.Policies[k].Status = SiteTestStatusDetected
			}
		}
		out.Status = SiteTestStatusHit
		res.Outcome = "blocked"
		res.BlockedBy = p.Name
		for j := i + 1; j < len(res.Policies); j++ {
			if !responsePolicy[res.Policies[j].PolicyID] {
				res.Policies[j].Status = SiteTestStatusNotExecuted
			}
		}
		return res, nil
	}
	// 预检全部未中断，再按绑定执行序逐策略求值自定义规则与异常分阈值。
	for i, p := range policies {
		if responsePolicy[p.ID] {
			continue
		}
		d := decisions[i]
		out := &res.Policies[i]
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
		if interrupt != nil {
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
			// 场景防护两件套随 lb_human 载体生效（human off=无载体，不点名）：
			// 路径规则按载荷非空、等待室按 max_active>0 判定。
			var pathRuleEntries []json.RawMessage
			if json.Unmarshal(p.CCPathRules, &pathRuleEntries) == nil && len(pathRuleEntries) > 0 {
				add(SiteTestStageCCPathRules)
			}
			if models.QueueConfigWaitingRoomOn(p.QueueConfig) {
				add(SiteTestStageCCQueue)
			}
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
	bypassed   bool              // 命中「绕过」名单：coraza v3.8.2 的 ctl:ruleEngine=Off 是事务终态，本策略其后规则不求值
	detectOnly bool              // 本策略的规则只记录不中断（策略白名单命中）
}

// rulesInterrupt 本策略的自定义规则与异常分阈值会不会中断请求：白名单命中时不会——
// 引擎不执行本策略规则的中断动作，命中只记录（绕过命中时规则根本不求值，不走这里）。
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
	return siteTestPolicyHitMode(p, clientIP, loc, trustedByChain, false)
}

// siteTestPolicyHitMode 同 siteTestPolicyHit；allowExempt=来源命中预检 allow 交集豁免，
// GeoIP 链在预检里已被 skipAfter 跳过，模拟同样不求值。
func siteTestPolicyHitMode(p *models.SecurityPolicy, clientIP, loc string, trustedByChain, allowExempt bool) siteTestPolicyDecision {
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
			// 绕过名单命中：coraza v3.8.2 起 ctl:ruleEngine=Off 是事务终态（internal/actions/
			// ctl.go），本策略里其后任何规则、任何阶段都不再求值（链上其它策略是独立事务，
			// 照常）。同一来源同时在本策略白名单里时，引擎先发信任（仅记录）、后发绕过（关闭
			// 规则引擎），后写覆盖前写——绕过是终态，两条命中都记录。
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
	if countries := geoipCountries(p); !allowExempt && (p.GeoIPMode == "deny" || p.GeoIPMode == "allow") && len(countries) > 0 && !ipInEntryRanges(clientIP, geoipPrivateRanges) {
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
// 命中只记录不中断的两种情形，与引擎一致：策略白名单命中（信任名单 = 全评估、仅记录，
// 见 siteTestBodyDetectOnly 的检测模式细分）；「检测」模式下读请求体的拦截规则。绕过命中
// 时不求值任何自定义规则：coraza v3.8.2 起 ctl:ruleEngine=Off 是事务终态（internal/actions/
// ctl.go 的 ruleEngine 文档），绕过规则之后的本策略规则一概不求值、不记录。
func siteTestCustomRules(p *models.SecurityPolicy, req CustomRuleSampleRequest, body siteTestBody, clientIP string, d siteTestPolicyDecision) (rules []SiteTestRuleHit, interrupt *SiteTestRuleHit, score int, readsBody bool) {
	// 「全关」模式：引擎不发射自定义规则（只有 IP 控制照常）；绕过命中：引擎到 Off 即停。
	if p.Mode == "off" || d.bypassed {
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
			bodyPhase := siteTestConditionAtBodyPhase(cr, orLogic, cond.Target)
			// 只有真的求值了才算读到请求体：检测模式下读请求体的拦截规则只记录，
			// 结果里不解释它为什么没中断
			readsBody = readsBody || cond.Target == "body"
			hit := siteTestConditionHit(cond, req, body, clientIP, bodyPhase)
			conds = append(conds, CustomRuleConditionResult{Index: i, Target: cond.Target, Hit: hit, Negated: cond.Negate})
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
		if interrupt != nil {
			// 中断型动作命中后本策略引擎停止后续规则求值，不再追加命中与分数
			return rules, interrupt, score, readsBody
		}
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
// contains / starts_with / equals 区分大小写；regex 为正则；集合类条件为属于 / 不属于；
// negate=true = 判定取非，与「不属于」叠加即双重否定）。bodyPhase 表示该条件是否在
// 第 2 阶段求值（此时 ARGS 同时含查询参数与请求体参数的值）。
func siteTestConditionHit(cond models.CustomRuleCondition, req CustomRuleSampleRequest, body siteTestBody, clientIP string, bodyPhase bool) bool {
	if cond.RefTarget != "" {
		return siteTestRefConditionHit(cond, req, body, clientIP, bodyPhase)
	}
	switch cond.Target {
	case "method":
		return setMember(strings.Split(cond.Pattern, ","), strings.ToUpper(strings.TrimSpace(req.Method))) == ((cond.Operator == "in") != cond.Negate)
	case "client_ip":
		entries := append([]string{}, cond.ResolvedIPEntries...)
		entries = append(entries, splitSiteTestIPs(cond.Pattern)...)
		return ipInEntryRanges(clientIP, entries) == ((cond.Operator == "in") != cond.Negate)
	}
	vals := siteTestTextValues(cond.Target, cond.HeaderName, req, body, bodyPhase)
	if cond.TreatMissingAsEmpty {
		// 与引擎 customRuleMissingInitIDBase 预置一致：先置空串，再由各取值最后一次
		// 捕获覆盖；源字段缺失时以单元素空串参与算子求值（含取反）。
		last := ""
		if len(vals) > 0 {
			last = vals[len(vals)-1]
		}
		vals = []string{last}
	}
	return siteTestTextHit(cond.Operator, cond.Pattern, vals, cond.Negate)
}

var (
	siteTestRefRawRe  = regexp.MustCompile("(?sm)" + customRuleRefRawRegex)
	siteTestRefHostRe = regexp.MustCompile("(?sm)" + customRuleRefHostRegex)
)

// siteTestRefFieldArgs 复刻 Coraza tx.GetField 对预提取 SecRule 变量的取值序列：
// REQUEST_HEADERS:<名> 依次给出各独立头值，并在重复头（≥2 个值）后追加 ", " 拼接值
// （transaction.go 的 requestHeadersJoined）；其余单值字段按单元素返回。
func siteTestRefFieldArgs(target, headerName string, req CustomRuleSampleRequest, body siteTestBody, bodyPhase bool) []string {
	switch target {
	case "headers", "user_agent":
		vals := siteTestTextValues(target, headerName, req, body, bodyPhase)
		if len(vals) >= 2 {
			out := make([]string, 0, len(vals)+1)
			out = append(out, vals...)
			return append(out, strings.Join(vals, ", "))
		}
		return vals
	case "method":
		return []string{strings.ToUpper(strings.TrimSpace(req.Method))}
	case "client_ip":
		if clientIP := req.ClientIP; clientIP != "" {
			return []string{clientIP}
		}
		return nil
	default:
		return siteTestTextValues(target, headerName, req, body, bodyPhase)
	}
}

func siteTestRefRightFieldArgs(cond models.CustomRuleCondition, req CustomRuleSampleRequest, body siteTestBody, bodyPhase bool) []string {
	switch cond.RefTarget {
	case "request_host":
		return siteTestRefFieldArgs("headers", "Host", req, body, bodyPhase)
	case "referer":
		return siteTestRefFieldArgs("headers", "Referer", req, body, bodyPhase)
	case "origin":
		return siteTestRefFieldArgs("headers", "Origin", req, body, bodyPhase)
	case "user_agent":
		return siteTestRefFieldArgs("user_agent", "", req, body, bodyPhase)
	case "header":
		return siteTestRefFieldArgs("headers", cond.RefHeaderName, req, body, bodyPhase)
	case "method":
		return siteTestRefFieldArgs("method", "", req, body, bodyPhase)
	case "client_ip":
		return siteTestRefFieldArgs("client_ip", "", req, body, bodyPhase)
	case "uri":
		return siteTestRefFieldArgs("uri", "", req, body, bodyPhase)
	}
	return nil
}

// siteTestRefLastCapture 复刻 customRuleRefPreExtractDirectives 的 SecRule 逐值匹配 +
// capture + setvar:tx.key=%{TX.1} 语义：规则对每个命中的变量取值依次执行非阻断 setvar，
// 后写覆盖先写，因此最后一个匹配项的捕获组 1 生效；无匹配时保持预置值（或键不存在）。
func siteTestRefLastCapture(args []string, hostOnly bool, preset string) (string, bool) {
	re := siteTestRefRawRe
	if hostOnly {
		re = siteTestRefHostRe
	}
	val, found := preset, false
	for _, arg := range args {
		if hostOnly {
			arg = strings.ToLower(arg) // t:lowercase 在算子求值前执行
		}
		m := re.FindStringSubmatch(arg)
		if len(m) >= 2 {
			val, found = m[1], true
		}
	}
	return val, found
}

// siteTestRefConditionHit 字段引用条件的模拟判定：左右 TX 值均按引擎预提取规则的
// 最后捕获覆盖语义求值，再按主规则读取目标（TX 键或原变量）交给 siteTestTextHit。
func siteTestRefConditionHit(cond models.CustomRuleCondition, req CustomRuleSampleRequest, body siteTestBody, clientIP string, bodyPhase bool) bool {
	reqForClient := req
	reqForClient.ClientIP = clientIP
	rightArgs := siteTestRefRightFieldArgs(cond, reqForClient, body, bodyPhase)
	rightVal, _ := siteTestRefLastCapture(rightArgs, cond.RefHostOnly, "")

	var leftVals []string
	switch {
	case cond.TreatMissingAsEmpty:
		// 预置 SecAction 恒先写空串键，再由捕获规则最后一次命中覆盖；键恒存在（1 个值）。
		txVal, _ := siteTestRefLastCapture(siteTestRefFieldArgs(cond.Target, cond.HeaderName, reqForClient, body, bodyPhase), cond.RefHostOnly, "")
		leftVals = []string{txVal}
	case cond.RefHostOnly:
		// 预提取左值 TX 键仅在正则捕获命中时写入；未写入时 TX:<key> 零取值，
		// 主规则连否定算子也不求值（siteTestTextHit 空切片返回 false）。
		if txVal, ok := siteTestRefLastCapture(siteTestRefFieldArgs(cond.Target, cond.HeaderName, reqForClient, body, bodyPhase), true, ""); ok {
			leftVals = []string{txVal}
		}
	default:
		leftVals = siteTestRefFieldArgs(cond.Target, cond.HeaderName, reqForClient, body, bodyPhase)
	}
	return siteTestTextHit(cond.Operator, rightVal, leftVals, cond.Negate)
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

// siteTestTextHit 文本运算符对取值集合是否命中（任一取值命中即命中；negated=true =
// 引擎按值翻转算子结果（coraza rule.go executeOperator）：任一取值不匹配即命中、全部
// 取值命中才不命中；与引擎同一语义：先对模式执行 strings.TrimSpace 与引擎
// RuleParser.ParseOperator 对齐，contains / starts_with / equals 区分大小写，regex 走
// siteTestCompileRegex 与引擎 @rx 同口径，非法正则 = 不命中）。正则只编译一次——
// 请求体的取值可能有上千个。
func siteTestTextHit(operator, pattern string, values []string, negated bool) bool {
	// 引擎 RuleParser.ParseOperator（coraza v3.8.2 internal/seclang/rule_parser.go）只去操作数
	// 开头的空白；contains / regex / equals / starts_with（@contains/@rx/@streq/@beginsWith，
	// keepsTrailingBlank 名单）连结尾空白也保留为模式的一部分。
	pattern = strings.TrimLeftFunc(pattern, unicode.IsSpace)
	var matchRegex func(string) bool
	if operator == "regex" {
		var ok bool
		if matchRegex, ok = siteTestCompileRegex(pattern, negated); !ok {
			return false
		}
	}
	for _, v := range values {
		var hit bool
		switch operator {
		case "contains":
			hit = strings.Contains(v, pattern)
		case "starts_with":
			hit = strings.HasPrefix(v, pattern)
		case "equals":
			hit = v == pattern
		case "regex":
			hit = matchRegex(v)
		}
		if hit != negated {
			return true
		}
	}
	return false
}

// siteTestCompileRegex 按引擎 @rx（coraza newStaticRX）的同一逻辑编译自定义规则正则：
// 先做两处 PCRE 口径的模式预变换（\s/\S 含垂直制表符、(?i) 仅 ASCII 折叠，见
// siteTestPCRESpaceClasses / siteTestASCIIFold），再默认前置 (?sm)（多行锚定 + 点匹配
// 换行）；negated=true 与引擎 !@rx 同口径——解析期先给模式加 (?-m)（整值锚定，
// rule_parser.go），rx 再统一前置 (?sm)，最终形态 (?sm)(?-m)；含字节转义（\xNN /
// \x{NN} / 八进制，且转义出 ≥0x80 的字节或解码后不是合法 UTF-8）时走引擎同款二进制
// 正则分支（rsc.io/binaryregexp）——v3.8.2 起旗标前缀在分支判定之前，二进制分支同样带
// 旗标前缀，按原始字节匹配。非法正则返回 ok=false。
func siteTestCompileRegex(pattern string, negated bool) (func(string) bool, bool) {
	prefix := "(?sm)"
	if negated {
		prefix = "(?sm)(?-m)"
	}
	pattern = siteTestPCRESpaceClasses(pattern)
	pattern = siteTestASCIIFold(pattern)
	if siteTestRegexMatchesArbitraryBytes(prefix + pattern) {
		re, err := binaryregexp.Compile(prefix + pattern)
		if err != nil {
			return nil, false
		}
		return re.MatchString, true
	}
	re, err := regexp.Compile(prefix + pattern)
	if err != nil {
		return nil, false
	}
	return re.MatchString, true
}

// ===== 引擎 @rx 的两处 PCRE 口径模式预变换（coraza v3.8.2 rx_space.go / rx_fold.go 移植）=====

const (
	// Go 的 \s 缺 PCRE \s 里有的垂直制表符：改写后的范围 0x09-0x0D 含 \v。
	siteTestPCRESpaceRanges    = `\x20\t-\r`
	siteTestPCRENonSpaceRanges = `\x00-\x08\x0e-\x1f!-\x{10ffff}`
)

var siteTestPCRESpaceReplacer = func(expr string, inClass bool, upper bool) string {
	if !inClass {
		if upper {
			return `[^` + siteTestPCRESpaceRanges + `]`
		}
		return `[` + siteTestPCRESpaceRanges + `]`
	}
	if upper {
		return siteTestPCRENonSpaceRanges
	}
	return siteTestPCRESpaceRanges
}

// siteTestPCRESpaceClasses 改写 \s 与 \S 使其包含垂直制表符。转义反斜杠、\Q...\E 与
// [:name:] 原样拷贝；改写结果在原文可解析时不可解析则退回原文。
func siteTestPCRESpaceClasses(expr string) string {
	if !strings.Contains(expr, `\s`) && !strings.Contains(expr, `\S`) {
		return expr
	}
	var b strings.Builder
	inClass := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '\\' && i+1 < len(expr):
			n := expr[i+1]
			i++
			switch {
			case n == 'Q':
				end := strings.Index(expr[i:], `\E`)
				if end == -1 {
					b.WriteString(`\` + expr[i:])
					i = len(expr)
				} else {
					b.WriteString(`\` + expr[i:i+end+2])
					i += end + 1
				}
			case n == 's' || n == 'S':
				b.WriteString(siteTestPCRESpaceReplacer(expr, inClass, n == 'S'))
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
		case c == '[' && !inClass:
			inClass = true
			b.WriteByte(c)
			if i+1 < len(expr) && expr[i+1] == '^' {
				b.WriteByte('^')
				i++
			}
			if i+1 < len(expr) && expr[i+1] == ']' {
				b.WriteByte(']')
				i++
			}
		case c == '[' && inClass && i+1 < len(expr) && expr[i+1] == ':':
			if end := strings.Index(expr[i:], ":]"); end != -1 {
				b.WriteString(expr[i : i+end+2])
				i += end + 1
			} else {
				b.WriteByte(c)
			}
		case c == ']' && inClass:
			inClass = false
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	out := b.String()
	if _, err := syntax.Parse(expr, syntax.Perl); err == nil {
		if _, err := syntax.Parse(out, syntax.Perl); err != nil {
			return expr
		}
	}
	return out
}

// siteTestHasUnicodeOrOctalEscape 报告 \p、\P 或 \0-\7 转义；反斜杠转义的字母不算。
func siteTestHasUnicodeOrOctalEscape(expr string) bool {
	for i := 0; i+1 < len(expr); i++ {
		if expr[i] != '\\' {
			continue
		}
		i++
		if c := expr[i]; c == 'p' || c == 'P' || (c >= '0' && c <= '7') {
			return true
		}
	}
	return false
}

// siteTestIsASCIILetter ASCII 字母判定。
func siteTestIsASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// siteTestASCIIFold 把 (?i) 表达式改写成只折叠 ASCII 字母（不再使用 i 旗标）：Go 的 (?i)
// 按 Unicode 折叠（U+212A、U+017F 也算 k、s），PCRE 无 UTF 模式只折叠 A-Z。含 [:^ 形态
// 或 \p、\P、八进制转义时不改写（保留 Go 折叠）；改写结果在原文可解析时不可解析则退回原文。
func siteTestASCIIFold(expr string) string {
	if !strings.Contains(expr, "(?") {
		return expr
	}
	if strings.Contains(expr, "[:^") || siteTestHasUnicodeOrOctalEscape(expr) {
		return expr
	}
	f := &siteTestFolder{expr: expr}
	for f.i < len(expr) {
		switch c := expr[f.i]; c {
		case '\\':
			f.escape()
		case '[':
			f.class()
		case '(':
			f.group()
		case ')':
			f.pop()
			f.b.WriteByte(c)
			f.i++
		default:
			f.letter(c)
			f.i++
		}
	}
	if !f.changed {
		return expr
	}
	out := f.b.String()
	if _, err := syntax.Parse(expr, syntax.Perl); err == nil {
		if _, err := syntax.Parse(out, syntax.Perl); err != nil {
			return expr
		}
	}
	return out
}

type siteTestFolder struct {
	expr    string
	i       int
	b       strings.Builder
	fold    bool
	stack   []bool
	changed bool
}

func (f *siteTestFolder) pop() {
	if n := len(f.stack); n > 0 {
		f.fold = f.stack[n-1]
		f.stack = f.stack[:n-1]
	}
}

// letter 写入一个字面字节；折叠时写成两字母集合（小写在前）。
func (f *siteTestFolder) letter(c byte) {
	if f.fold && siteTestIsASCIILetter(c) {
		f.b.WriteString("[" + string(c|0x20) + string(c&^0x20) + "]")
		return
	}
	f.b.WriteByte(c)
}

func (f *siteTestFolder) group() {
	e := f.expr
	f.stack = append(f.stack, f.fold)
	if f.i+1 >= len(e) || e[f.i+1] != '?' {
		f.b.WriteByte('(')
		f.i++
		return
	}
	k := f.i + 2
	if strings.HasPrefix(e[k:], "P<") || strings.HasPrefix(e[k:], "<") {
		end := strings.IndexByte(e[k:], '>')
		if end == -1 {
			end = len(e) - k - 1
		}
		f.b.WriteString(e[f.i : k+end+1])
		f.i = k + end + 1
		return
	}
	for k < len(e) && (e[k] == '-' || siteTestIsASCIILetter(e[k])) {
		k++
	}
	if k >= len(e) || (e[k] != ':' && e[k] != ')') {
		f.b.WriteString(e[f.i:k])
		f.i = k
		return
	}
	on, off, _ := strings.Cut(e[f.i+2:k], "-")
	next := f.fold
	if strings.Contains(on, "i") {
		next = true
	}
	if strings.Contains(off, "i") {
		next = false
	}
	if next != f.fold || strings.ContainsAny(e[f.i+2:k], "i") {
		f.changed = true
	}
	flags := strings.ReplaceAll(on, "i", "")
	if off = strings.ReplaceAll(off, "i", ""); off != "" {
		flags += "-" + off
	}
	if e[k] == ')' {
		f.stack = f.stack[:len(f.stack)-1]
		f.fold = next
		if flags != "" {
			f.b.WriteString("(?" + flags + ")")
		}
	} else {
		f.fold = next
		f.b.WriteString("(?" + flags + ":")
	}
	f.i = k + 1
}

// siteTestEscapeValue 读 \xHH 或 \x{H...} 的码点（i 在反斜杠上）。
func siteTestEscapeValue(e string, i int) (v rune, end int, ok bool) {
	if i+2 >= len(e) {
		return 0, i, false
	}
	if e[i+2] == '{' {
		c := strings.IndexByte(e[i:], '}')
		if c == -1 {
			return 0, i, false
		}
		n, err := strconv.ParseUint(e[i+3:i+c], 16, 32)
		return rune(n), i + c + 1, err == nil
	}
	if i+4 > len(e) {
		return 0, i, false
	}
	n, err := strconv.ParseUint(e[i+2:i+4], 16, 8)
	return rune(n), i + 4, err == nil
}

func (f *siteTestFolder) escape() {
	e := f.expr
	if f.i+1 >= len(e) {
		f.b.WriteByte('\\')
		f.i++
		return
	}
	switch n := e[f.i+1]; n {
	case 'Q':
		body := e[f.i+2:]
		end := strings.Index(body, `\E`)
		next := len(e)
		if end != -1 {
			body = body[:end]
			next = f.i + 2 + end + 2
		}
		if !f.fold {
			f.b.WriteString(e[f.i:next])
		} else {
			f.changed = true
			for _, r := range body {
				if r < utf8.RuneSelf && siteTestIsASCIILetter(byte(r)) {
					f.letter(byte(r))
				} else {
					f.b.WriteString(regexp.QuoteMeta(string(r)))
				}
			}
		}
		f.i = next
	case 'x':
		v, end, ok := siteTestEscapeValue(e, f.i)
		if !ok {
			f.b.WriteString(e[f.i : f.i+2])
			f.i += 2
			return
		}
		if f.fold && v < utf8.RuneSelf && siteTestIsASCIILetter(byte(v)) {
			f.changed = true
			f.letter(byte(v))
		} else {
			f.b.WriteString(e[f.i:end])
		}
		f.i = end
	case 'p', 'P':
		end := f.i + 3
		if f.i+2 < len(e) && e[f.i+2] == '{' {
			if c := strings.IndexByte(e[f.i:], '}'); c != -1 {
				end = f.i + c + 1
			}
		}
		if end > len(e) {
			end = len(e)
		}
		f.b.WriteString(e[f.i:end])
		f.i = end
	default:
		f.b.WriteString(e[f.i : f.i+2])
		f.i += 2
	}
}

// siteTestClassItem 读方括号表达式的一个成员（j 在成员起点）。isSet 表示 \d、\pL 这类
// 集合转义（无单一码点）。
func siteTestClassItem(e string, j int) (v rune, end int, isSet bool) {
	if e[j] != '\\' || j+1 >= len(e) {
		r, size := utf8.DecodeRuneInString(e[j:])
		return r, j + size, false
	}
	switch n := e[j+1]; n {
	case 'x':
		if v, end, ok := siteTestEscapeValue(e, j); ok {
			return v, end, false
		}
		return 0, j + 2, true
	case 'p', 'P':
		end := j + 3
		if j+2 < len(e) && e[j+2] == '{' {
			if c := strings.IndexByte(e[j:], '}'); c != -1 {
				end = j + c + 1
			}
		}
		return 0, min(end, len(e)), true
	case 'd', 'D', 's', 'S', 'w', 'W':
		return 0, j + 2, true
	case 'a':
		return 7, j + 2, false
	case 'f':
		return 12, j + 2, false
	case 'n':
		return 10, j + 2, false
	case 'r':
		return 13, j + 2, false
	case 't':
		return 9, j + 2, false
	case 'v':
		return 11, j + 2, false
	default:
		if siteTestIsASCIILetter(n) {
			return 0, j + 2, true
		}
		return rune(n), j + 2, false
	}
}

func (f *siteTestFolder) class() {
	e := f.expr
	j := f.i + 1
	f.b.WriteByte('[')
	if j < len(e) && e[j] == '^' {
		f.b.WriteByte('^')
		j++
	}
	var extra strings.Builder
	for first := true; ; first = false {
		if j >= len(e) {
			f.i = j
			return
		}
		if e[j] == ']' && !first {
			break
		}
		if strings.HasPrefix(e[j:], "[:") {
			if end := strings.Index(e[j:], ":]"); end != -1 {
				name := e[j : j+end+2]
				if f.fold && (name == "[:upper:]" || name == "[:lower:]") {
					name = "[:alpha:]"
					f.changed = true
				}
				f.b.WriteString(name)
				j += end + 2
				continue
			}
		}
		lo, end, isSet := siteTestClassItem(e, j)
		f.b.WriteString(e[j:end])
		j = end
		hi := lo
		if !isSet && j+1 < len(e) && e[j] == '-' && e[j+1] != ']' {
			var hiSet bool
			hi, end, hiSet = siteTestClassItem(e, j+1)
			if hiSet {
				hi = lo
			}
			f.b.WriteString(e[j:end])
			j = end
		}
		if f.fold && !isSet {
			for _, p := range [...]struct{ from, to, shift rune }{{'a', 'z', -32}, {'A', 'Z', 32}} {
				if a, z := max(lo, p.from), min(hi, p.to); a <= z {
					extra.WriteString(string(a+p.shift) + "-" + string(z+p.shift))
					f.changed = true
				}
			}
		}
	}
	f.b.WriteString(extra.String())
	f.b.WriteByte(']')
	f.i = j + 1
}

// siteTestRegexMatchesArbitraryBytes 检测正则是否含指到 ≥0x80 字节的转义、或解码后不是
// 合法 UTF-8，与 coraza @rx 的 matchesArbitraryBytes（v3.8.2）同口径：字节转义是
// \xNN、\x{NN}（超过两位是码点不算）与八进制 \ooo。
func siteTestRegexMatchesArbitraryBytes(expr string) bool {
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
		if expr[i+1] != 'x' && (expr[i+1] < '0' || expr[i+1] > '7') {
			decoded = append(decoded, expr[i])
			continue
		}
		sub := expr[i:]
		advance := 3
		if expr[i+1] == 'x' && len(sub) >= 6 && sub[2] == '{' {
			if end := strings.IndexByte(sub, '}'); end != -1 {
				if end-3 > 2 {
					// 超过两位十六进制是码点，不是字节
					decoded = append(decoded, 'x')
					i += end
					continue
				}
				sub = `\x` + sub[3:end]
				advance = end
			}
		}
		v, mb, _, err := strconv.UnquoteChar(sub, 0)
		if err != nil || mb {
			decoded = append(decoded, expr[i])
			continue
		}
		if v >= 0x80 {
			return true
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
	uri = siteTestRequestTarget(uri)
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

// siteTestRequestTarget 引擎 ProcessURI 的 # 处理（coraza v3.8.2 transaction.go）：
// 请求目标里的裸 # 不合法且各服务端读法不一——引擎把它从路径截掉（问号起的查询串原样
// 拼回）；问号之后的 # 不动，留在查询串里（参数值可以含 #）。
func siteTestRequestTarget(uri string) string {
	in := strings.IndexByte(uri, '#')
	if in < 0 {
		return uri
	}
	if q := strings.IndexByte(uri, '?'); q < 0 {
		return uri[:in]
	} else if in < q {
		return uri[:in] + uri[q:]
	}
	return uri
}

// siteTestQuery 从 URI 取出查询串，与引擎 ProcessURI 同口径：先按引擎规则处理 # 锚点，
// 再取第一个 ? 之后（# 不再截断查询串）。
func siteTestQuery(uri string) string {
	uri = siteTestRequestTarget(uri)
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
		decoded := siteTestUnescape(name)
		names = append(names, decoded)
		if alias := siteTestPHPName(decoded); alias != "" && alias != decoded {
			names = append(names, alias)
		}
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

// errSiteTestNotXMLDocument 与引擎 errNotXMLDocument 同判据：整篇没有根元素，或根元素
// 外有文本（处理器的「不是 XML 文档」错误——已读到的取值保留，处理器照样报错）。
var errSiteTestNotXMLDocument = errors.New("body is not an XML document")

// siteTestXMLValues XML 请求体的文本内容与属性值，与引擎的 XML 处理器（coraza v3.8.2
// bodyprocessors/xml.go readXMLCut → decodeXML）同口径：宽松解析（HTML 实体、自动闭合），
// 属性值按文档序、文本节点去首尾空白逐条收集；同一元素内被标记切开、且切开处两侧都没有
// 空白（拼回了一个词）的文本再补一条拼回后的整段（去首尾空白）；节点被注释 / CDATA /
// 处理指令切开、或以换行开头时，再补一条保留前导空白、去尾空白的原文；属性值里有制表符 /
// 换行时，按 XML 1.0 3.3.3 的读法（这些空白归一成空格）再收一遍，两种读法并存；深度上限
// 与 JSON 共用引擎的 SecRequestBodyJsonDepthLimit。整篇没有根元素或根元素外有文本 =
// 「不是 XML 文档」错误（取值保留）；结尾截断、未闭合标签、未声明实体、非 UTF-8 编码声明
// 等其余错误 = 处理器报错、整篇不产出。返回取值与处理器是否报错。
func siteTestXMLValues(body string) ([]string, bool) {
	attrs, contents, err := siteTestXMLDecode(body)
	if err == nil {
		err = siteTestXMLRefsError(body)
	}
	if err != nil && !errors.Is(err, errSiteTestNotXMLDocument) {
		return nil, true
	}
	if err == nil && slices.ContainsFunc(attrs, func(v string) bool { return strings.ContainsAny(v, "\t\r\n") }) {
		normalized, _, nerr := siteTestXMLDecode(siteTestXMLNormalizeSpace(body))
		if nerr != nil {
			return nil, true
		}
		for i, v := range normalized {
			if i >= len(attrs) || v != attrs[i] {
				attrs = append(attrs, v)
			}
		}
	}
	return append(attrs, contents...), err != nil
}

// siteTestXMLDecode 引擎 decodeXML 的镜像。cut 恒为假（面板不模拟 SecRequestBodyLimit
// 截断）：unexpected EOF 一律报错。
func siteTestXMLDecode(body string) (attrs, contents []string, err error) {
	type ownText struct {
		sb      strings.Builder
		pieces  int
		tight   bool // 有的切开处两侧都没有空白
		endsSp  bool
		hasPrev bool
	}
	var open []*ownText
	dec := xml.NewDecoder(strings.NewReader(body))
	dec.Strict = false
	dec.AutoClose = xml.HTMLAutoClose
	dec.Entity = xml.HTMLEntity
	var subsetErr error
	var sawRoot, textOutside bool
	// text 与 tokens 记录正在读的文本节点：解码器在注释、CDATA 与处理指令处把它切开。
	var text strings.Builder
	var tokens int
	flushText := func() {
		j := strings.TrimRightFunc(text.String(), unicode.IsSpace)
		lead := j[:len(j)-len(strings.TrimLeftFunc(j, unicode.IsSpace))]
		if j != "" && strings.TrimSpace(j) != "" &&
			(tokens > 1 || strings.ContainsAny(lead, "\r\n")) &&
			(len(contents) == 0 || contents[len(contents)-1] != j) {
			contents = append(contents, j)
		}
		text.Reset()
		tokens = 0
	}
	for {
		token, err := dec.Token()
		if err != nil && err != io.EOF {
			return nil, nil, err
		}
		if token == nil {
			break
		}
		switch tok := token.(type) {
		case xml.ProcInst:
			if tok.Target == "xml" {
				if err := siteTestCheckXMLDecl(string(tok.Inst)); err != nil {
					return nil, nil, err
				}
			}
		case xml.StartElement:
			flushText()
			sawRoot = true
			open = append(open, &ownText{})
			if len(open) > siteTestJSONMaxDepth {
				return nil, nil, errors.New("max recursion reached while reading xml object")
			}
			for _, attr := range tok.Attr {
				attrs = append(attrs, attr.Value)
			}
		case xml.EndElement:
			flushText()
			if n := len(open); n > 0 {
				if o := open[n-1]; o.pieces > 1 && o.tight {
					if s := strings.TrimSpace(o.sb.String()); contents[len(contents)-1] != s {
						contents = append(contents, s)
					}
				}
				open = open[:n-1]
			}
		case xml.CharData:
			text.Write(tok)
			tokens++
			c := strings.TrimSpace(string(tok))
			if c != "" {
				contents = append(contents, c)
				if len(open) == 0 && c != "\ufeff" {
					textOutside = true
				}
			}
			if n := len(open); n > 0 {
				o := open[n-1]
				if len(tok) > 0 {
					first, _ := utf8.DecodeRune(tok)
					last, _ := utf8.DecodeLastRune(tok)
					if o.hasPrev && !o.endsSp && !unicode.IsSpace(first) {
						o.tight = true
					}
					o.endsSp, o.hasPrev = unicode.IsSpace(last), true
				}
				o.sb.Write(tok)
				if c != "" {
					o.pieces++
				}
			}
		case xml.Directive:
			// 解码器圈不出内部子集的边界，正文无法按后端 XML 解析器读——引擎拒绝
			if subsetErr == nil && bytes.IndexByte(tok, '[') != -1 {
				subsetErr = errors.New("xml: DOCTYPE with an internal subset is not supported")
			}
		}
	}
	flushText()
	if subsetErr != nil {
		return attrs, contents, subsetErr
	}
	if !sawRoot || textOutside {
		return attrs, contents, errSiteTestNotXMLDocument
	}
	return attrs, contents, nil
}

// siteTestCheckXMLDecl 与引擎 checkXMLDecl 同口径：声明只允许编码名 UTF-8（等号两侧允许空白）。
func siteTestCheckXMLDecl(decl string) error {
	const blanks = " \t\r\n"
	for {
		decl = strings.TrimLeft(decl, blanks)
		if decl == "" {
			return nil
		}
		name, rest, ok := strings.Cut(decl, "=")
		if !ok {
			return errors.New("xml: malformed XML declaration")
		}
		name = strings.TrimRight(name, blanks)
		rest = strings.TrimLeft(rest, blanks)
		if strings.ContainsAny(name, blanks) || rest == "" || (rest[0] != '"' && rest[0] != '\'') {
			return errors.New("xml: malformed XML declaration")
		}
		value, after, ok := strings.Cut(rest[1:], rest[:1])
		if !ok {
			return errors.New("xml: malformed XML declaration")
		}
		if name == "encoding" && !strings.EqualFold(value, "utf-8") {
			return fmt.Errorf("xml: unsupported XML encoding %q, only UTF-8 is supported", value)
		}
		decl = after
	}
}

// siteTestXMLRefsError 与引擎 checkXMLRefs 同口径：XML 1.0 没有预声明的实体引用（五个
// 具名实体与字符引用之外）按错误处理；注释、CDATA、处理指令与声明里 & 是普通文本，跳过。
func siteTestXMLRefsError(b string) error {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '<':
			var end string
			switch rest := b[i:]; {
			case strings.HasPrefix(rest, "<!--"):
				end = "-->"
			case strings.HasPrefix(rest, "<![CDATA["):
				end = "]]>"
			case strings.HasPrefix(rest, "<?"):
				end = "?>"
			case strings.HasPrefix(rest, "<!"):
				end = ">"
			default:
				continue
			}
			j := strings.Index(b[i+1:], end)
			if j == -1 {
				return nil
			}
			i += j + len(end)
		case '&':
			j := strings.IndexByte(b[i:], ';')
			if j == -1 {
				return errors.New("xml: unterminated entity reference")
			}
			if !siteTestDeclaredXMLRef(b[i+1 : i+j]) {
				return errors.New("xml: undeclared entity reference")
			}
			i += j
		}
	}
	return nil
}

// siteTestDeclaredXMLRef 与引擎 declaredXMLRef 同口径：五个预声明具名实体或合法字符引用。
func siteTestDeclaredXMLRef(name string) bool {
	switch name {
	case "lt", "gt", "amp", "apos", "quot":
		return true
	}
	digits, ok := strings.CutPrefix(name, "#x")
	isHex := func(r rune) bool {
		return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
	}
	if !ok {
		if digits, ok = strings.CutPrefix(name, "#"); !ok {
			return false
		}
		isHex = func(r rune) bool { return r >= '0' && r <= '9' }
	}
	return digits != "" && strings.IndexFunc(digits, func(r rune) bool { return !isHex(r) }) == -1
}

// siteTestXMLNormalizeSpace 引擎 normalizeSpaceReader 的镜像：把 \t \r \n（含 CRLF）归一成
// 一个空格，其余字节原样。
func siteTestXMLNormalizeSpace(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	lastCR := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' && lastCR {
			lastCR = false
			continue
		}
		lastCR = c == '\r'
		if c == '\t' || c == '\r' || c == '\n' {
			c = ' '
		}
		b.WriteByte(c)
	}
	return b.String()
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
		isFile, readAsField := siteTestMultipartPartClass(part.Header.Get("Content-Disposition"))
		if isFile && !readAsField {
			continue
		}
		// 字段内容被截断是这里唯一可能的读错误（底层数据在内存里）：引擎同样容忍这一种，
		// 保留已读到的内容并停止，不算解析失败
		data, err := io.ReadAll(part)
		val := string(data)
		name := part.FormName()
		items = append(items, name)
		if alias := siteTestPHPName(name); alias != "" && alias != name {
			// 引擎对每个参数另收一份 PHP 读法的别名（ARGS_POST 与 ARGS_POST_NAMES 都有）
			items = append(items, alias)
		}
		items = append(items, val)
		postValues = append(postValues, val)
		if err != nil {
			return items, postValues, false
		}
	}
}

// siteTestMultipartPartClass 这个 multipart 部分是不是文件、以及引擎会不会把内容同时读成
// 字段值，按引擎解析文件名的口径（coraza v3.8.2 bodyprocessors/multipart.go originFileName
// + readAsFieldByGo）：解析出文件名就是文件（plain filename 或 filename* 的解码值，后者
// 优先，解码为空时退回前者）。filename* 按「字符集'语言'百分号编码」拆解；带编号的续段
// （filename*0=）引擎不重新拼接，文件名取标准库的解析结果。Go 标准库只认 utf-8 / us-ascii
// 的 filename*：字符集不认、解码出的文件名是空串但有 plain filename、或百分号转义解不开
// 时，标准库读者会把部分内容读成字段值——引擎两边都收（文件进 FILES，内容同时进
// ARGS_POST），面板同样把内容并进字段集合。
func siteTestMultipartPartClass(disposition string) (isFile, readAsField bool) {
	_, params, err := mime.ParseMediaType(disposition)
	if err != nil {
		// 没有 Content-Disposition，或它畸形：拿不到文件名
		return false, false
	}
	plain := params["filename"]
	raw, ok := siteTestMultipartParam(disposition, "filename*")
	if !ok {
		if !siteTestMultipartHasContinuation(disposition) {
			return plain != "", false
		}
		if rawPlain, found := siteTestMultipartParam(disposition, "filename"); found {
			plain, _ = siteTestMultipartUnquoteParam(rawPlain)
		}
		return plain != "" || params["filename"] != "", false
	}
	if unquoted, wasQuoted := siteTestMultipartUnquoteParam(raw); wasQuoted {
		raw = unquoted
	}
	parts := strings.SplitN(raw, "'", 3)
	if len(parts) != 3 {
		return plain != "", false
	}
	filename, invalidEscape := siteTestPercentDecodeLenient(parts[2])
	altFilename := ""
	if rawPlain, found := siteTestMultipartParam(disposition, "filename"); found {
		if unquoted, wasQuoted := siteTestMultipartUnquoteParam(rawPlain); wasQuoted {
			rawPlain = unquoted
		}
		if rawPlain != "" && rawPlain != filename {
			altFilename = rawPlain
		}
	}
	effective := filename
	if effective == "" {
		effective = altFilename
	}
	isFile = effective != ""
	goCharset := strings.EqualFold(parts[0], "utf-8") || strings.EqualFold(parts[0], "us-ascii")
	hasPlain := siteTestMultipartHasPlainFilename(disposition)
	readAsField = (goCharset && filename == "" && altFilename != "") ||
		(!goCharset && filename != "" && !hasPlain) ||
		(goCharset && invalidEscape && !hasPlain)
	return isFile, readAsField
}

// siteTestMultipartHasPlainFilename 与引擎 hasPlainFilename 同口径：有没有非空的 plain
// filename 参数（引号先按成对引号拆掉）。
func siteTestMultipartHasPlainFilename(disposition string) bool {
	raw, ok := siteTestMultipartParam(disposition, "filename")
	if !ok {
		return false
	}
	if unquoted, wasQuoted := siteTestMultipartUnquoteParam(raw); wasQuoted {
		raw = unquoted
	}
	return raw != ""
}

// siteTestPHPName 与引擎 urlutil.PHPName 同口径（v3.8.2 起 GET / POST 参数都会另收一份
// PHP 后端读法的别名）：NUL 截断、去前导空格，首个 [ 之前的段把空格 / 点 / [ 换成 _（[ 打头
// 返回空串——PHP 直接丢弃）；[ 之后到 ] 保持原样。
var siteTestPHPNameReplacer = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

func siteTestPHPName(name string) string {
	if i := strings.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	name = strings.TrimLeft(name, " ")
	index := strings.IndexByte(name, '[')
	if index == 0 {
		return ""
	}
	if index < 0 || strings.IndexByte(name[index:], ']') < 0 {
		return siteTestPHPNameReplacer.Replace(name)
	}
	return siteTestPHPNameReplacer.Replace(name[:index]) + name[index:]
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

// siteTestMultipartUnquoteParam 参数值是成对双引号包起来时去掉引号；与引擎 unquoteIfQuoted
// 同口径，只还原 \" 与 \\（其余反斜杠是文件名的一部分，各读取方都保留），第二返回值报告
// 是否真的带引号。
func siteTestMultipartUnquoteParam(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s, false
	}
	var b strings.Builder
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\\' && i+1 < len(s)-1 && (s[i+1] == '"' || s[i+1] == '\\') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String(), true
}

// siteTestPercentDecodeLenient 百分号解码；写得不完整的转义原样保留并报出（引擎的
// percentDecodeLenient 同口径）。
func siteTestPercentDecodeLenient(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var b strings.Builder
	invalidEscape := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && siteTestHexValue(s[i+1]) >= 0 && siteTestHexValue(s[i+2]) >= 0 {
			b.WriteByte(byte(siteTestHexValue(s[i+1])<<4 | siteTestHexValue(s[i+2])))
			i += 2
			continue
		}
		if s[i] == '%' {
			invalidEscape = true
		}
		b.WriteByte(s[i])
	}
	return b.String(), invalidEscape
}
