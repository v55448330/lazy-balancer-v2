package handlers

// 安全策略测试：入口在安全策略页，规则必选。先选请求方式——真实请求只能选该规则
// 已绑定的策略（请求走线上完整链路，策略集合无法临时改变），模拟请求可以任选策略
//（按所选策略的配置对示例请求做判定，不编译规则引擎）。

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// securityTestOptionsRule 可测规则（HTTP/HTTPS）及其绑定的启用策略。
type securityTestOptionsRule struct {
	CaddyID    string                    `json:"caddy_id"`
	Name       string                    `json:"name"`
	Domain     string                    `json:"domain"`
	ListenPort int                       `json:"listen_port"`
	EnableTLS  bool                      `json:"enable_tls"`
	Policies   []securityTestPolicyBrief `json:"policies"`
}

type securityTestPolicyBrief struct {
	PolicyID int    `json:"policy_id"`
	Name     string `json:"name"`
	Mode     string `json:"mode"`
}

type securityTestOptionsPolicy struct {
	PolicyID int    `json:"policy_id"`
	Name     string `json:"name"`
	// Type 阶段（stage0 信任名单 / stage1 / stage2 CC / stage3 内容防护 / mixed）。
	Type    string `json:"type"`
	Mode    string `json:"mode"`
	Enabled bool   `json:"enabled"`
	// 摘要位：供界面按阶段分组后展示策略大概包含什么。
	WAF         bool `json:"waf"`
	IPControl   bool `json:"ip_control"`
	GeoIP       bool `json:"geoip"`
	CustomRules int  `json:"custom_rules"`
	CC          bool `json:"cc"`
}

// GetSecurityTestOptions 测试面板的下拉数据：全部 HTTP/HTTPS 规则（含绑定的启用策略）
// 与全部策略。
func (h *Handlers) GetSecurityTestOptions(c *gin.Context) {
	if db.DB == nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.serverInternalError"))
		return
	}
	ctx, err := services.NewSiteTestContext(db.DB)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	rows, err := db.DB.Query(`SELECT ` + lbRuleColumns + ` FROM lb_rules WHERE protocol='http' ORDER BY name`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "rule.loadFailed"))
		return
	}
	rules, scanErr := scanLbRules(rows)
	closeErr := rows.Close()
	if scanErr != nil || closeErr != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "rule.loadFailed"))
		return
	}
	out := struct {
		Rules    []securityTestOptionsRule   `json:"rules"`
		Policies []securityTestOptionsPolicy `json:"policies"`
	}{Rules: []securityTestOptionsRule{}, Policies: []securityTestOptionsPolicy{}}
	for i := range rules {
		r := rules[i]
		item := securityTestOptionsRule{CaddyID: r.CaddyID, Name: r.Name, Domain: r.Domain, ListenPort: r.ListenPort, EnableTLS: r.EnableTLS, Policies: []securityTestPolicyBrief{}}
		for _, p := range services.PoliciesForSiteTest(ctx, r.CaddyID) {
			item.Policies = append(item.Policies, securityTestPolicyBrief{PolicyID: p.ID, Name: p.Name, Mode: p.Mode})
		}
		out.Rules = append(out.Rules, item)
	}
	prow, err := db.DB.Query(`SELECT id FROM security_policies ORDER BY name`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	var policyIDs []int
	for prow.Next() {
		var id int
		if err := prow.Scan(&id); err != nil {
			prow.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		policyIDs = append(policyIDs, id)
	}
	prow.Close()
	for _, id := range policyIDs {
		if p := policyForSiteTestOptions(id); p != nil {
			out.Policies = append(out.Policies, *p)
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: out})
}

// securityTestRequest 测试请求体（两种方式共用）。
type securityTestRequest struct {
	RuleID    string                            `json:"rule_id"`
	PolicyIDs []int                             `json:"policy_ids"`
	SourceIP  string                            `json:"source_ip"`
	Request   *services.CustomRuleSampleRequest `json:"request"`
}

// securityTestInput 解析后的测试请求。
type securityTestInput struct {
	rule      models.LbRule
	policyIDs []int // 已按「绑定序优先」去重排序
	sample    services.CustomRuleSampleRequest
	sourceIP  string
}

// parseSecurityTestRequest 解析并校验测试请求；real=true 时策略必须在规则的绑定集合内。
// 响应已写好时返回 ok=false。
func (h *Handlers) parseSecurityTestRequest(c *gin.Context, real bool) (securityTestInput, bool) {
	var in securityTestInput
	if !guardConfiguredJSONBody(c) {
		return in, false
	}
	var req securityTestRequest
	if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.RuleID) == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return in, false
	}
	rule, ok := loadRuleForSecurityTest(c, req.RuleID)
	if !ok {
		return in, false
	}
	ctx, ok := siteTestContext(c)
	if !ok {
		return in, false
	}
	bound := services.PoliciesForSiteTest(ctx, rule.CaddyID)
	boundIDs := map[int]bool{}
	for _, p := range bound {
		boundIDs[p.ID] = true
	}
	// 未指定策略：真实请求 / 模拟请求都取规则绑定的全部启用策略
	if len(req.PolicyIDs) == 0 {
		for _, p := range bound {
			req.PolicyIDs = append(req.PolicyIDs, p.ID)
		}
	}
	seen := map[int]bool{}
	for _, id := range req.PolicyIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		if real && !boundIDs[id] {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testPolicyNotBound", id))
			return in, false
		}
		if services.PolicyForSiteTest(id) == nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testPolicyNotFound", id))
			return in, false
		}
		in.policyIDs = append(in.policyIDs, id)
	}
	if len(in.policyIDs) == 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testPolicyRequired"))
		return in, false
	}
	sample, ok := parseSecurityTestSample(c, &req)
	if !ok {
		return in, false
	}
	if real && strings.TrimSpace(req.SourceIP) == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testSourceIPRequired"))
		return in, false
	}
	in.rule, in.sample, in.sourceIP = rule, sample, strings.TrimSpace(req.SourceIP)
	return in, true
}

// loadRuleForSecurityTest 按 caddy_id 取规则（含上游）。
func loadRuleForSecurityTest(c *gin.Context, caddyID string) (models.LbRule, bool) {
	var rule models.LbRule
	rows, err := db.DB.Query(`SELECT `+lbRuleColumns+` FROM lb_rules WHERE caddy_id = ?`, caddyID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "rule.loadFailed"))
		return rule, false
	}
	rules, scanErr := scanLbRules(rows)
	closeErr := rows.Close()
	if scanErr != nil || closeErr != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "rule.loadFailed"))
		return rule, false
	}
	if len(rules) == 0 {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "rule.ruleNotFound"))
		return rule, false
	}
	if err := hydrateRuleRelations(c.Request.Context(), rules); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "rule.relatedDataLoadFailed"))
		return rule, false
	}
	if rules[0].Protocol != "http" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testRuleNotHTTP"))
		return rule, false
	}
	return rules[0], true
}

func siteTestContext(c *gin.Context) (*services.SecurityPolicyContext, bool) {
	ctx, err := services.NewSiteTestContext(db.DB)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return nil, false
	}
	return ctx, true
}

// parseSecurityTestSample 解析手填的示例请求（curl 只作为真实请求结果的输出，供
// 用户复制到自己机器上手动执行，不作为输入）。
func parseSecurityTestSample(c *gin.Context, req *securityTestRequest) (services.CustomRuleSampleRequest, bool) {
	if req.Request == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.customRuleTestRequestInvalid"))
		return services.CustomRuleSampleRequest{}, false
	}
	sample := *req.Request
	if strings.TrimSpace(sample.Method) == "" || strings.TrimSpace(sample.URI) == "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.customRuleTestRequestInvalid"))
		return services.CustomRuleSampleRequest{}, false
	}
	// 模拟求值的请求 IP 必须是合法地址：非法串进引擎会按未知来源求值，结果没有意义
	//（真实请求的来源另由 source_ip 承载并单独校验）。
	if ip := strings.TrimSpace(sample.ClientIP); ip != "" && net.ParseIP(ip) == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.customRuleTestClientIpInvalid"))
		return services.CustomRuleSampleRequest{}, false
	}
	return sample, true
}

// TestSecuritySimulate 模拟请求：按所选策略的配置对示例请求做判定（不编译规则引擎，
// 求值范围与中断判定跟引擎同判据）；不碰运行配置、不产生安全事件。未绑定的策略排在
// 绑定策略之后（绑定执行序优先）。
// securityTestPolicyGapForTest 仅测试注入的并发窗口钩子：在请求解析的存在性
// 检查与模拟装配的二次装载之间执行，钉「两读之间策略被删除」的竞态窗口
// （生产恒为 nil）。
var securityTestPolicyGapForTest func()

func (h *Handlers) TestSecuritySimulate(c *gin.Context) {
	in, ok := h.parseSecurityTestRequest(c, false)
	if !ok {
		return
	}
	if hook := securityTestPolicyGapForTest; hook != nil {
		hook()
	}
	ctx, ok := siteTestContext(c)
	if !ok {
		return
	}
	bound := map[int]bool{}
	var policies []*models.SecurityPolicy
	for _, p := range services.PoliciesForSiteTest(ctx, in.rule.CaddyID) {
		bound[p.ID] = true
		if containsInt(in.policyIDs, p.ID) {
			policies = append(policies, p)
		}
	}
	for _, id := range in.policyIDs {
		if !bound[id] {
			p := services.PolicyForSiteTest(id)
			if p == nil {
				// 两读之间策略被删（存在性检查通过后落库行消失）：按不存在
				// 显性 400，nil 不得流入求值（解引用会 500）。
				c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.testPolicyNotFound", id))
				return
			}
			policies = append(policies, p)
		}
	}
	// 名单引用装载失败（IPRefMissing）的策略生产渲染整条跳过（渲染侧
	// policyByRule 过滤）：模拟不得按内联条目求值并给出与线上相反的结论，
	// 显性拒绝并点名策略。策略本身存在，只是当前不可渲染——不复用
	// testPolicyNotFound。
	for _, p := range policies {
		if p.IPRefMissing {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.testPolicyRefMissing", p.Name, p.ID))
			return
		}
	}
	cfg := precheckRuleConfig(in.rule, globalRequestBodyMaxSizeMBForPrecheck())
	result, err := services.SimulateRuleSecurity(cfg, cfg.Upstreams, ctx, policies, in.sample)
	if err != nil {
		siteTestWriteError(c, err)
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: result})
}

// siteTestWriteError 策略测试的服务层错误回执：可行动的输入类问题给稳定键，内部
// 问题只给通用键（细节进日志，不把引擎原文、文件路径回给界面）。
func siteTestWriteError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, services.ErrSiteTestSourceInvalid):
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testSourceIpInvalid"))
	case errors.Is(err, services.ErrSiteTestSourceReserved):
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testSourceIpReserved"))
	case errors.Is(err, services.ErrSiteTestSourceLocal):
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testSourceIpLocal"))
	case errors.Is(err, services.ErrSiteTestEndpointInvalid):
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.testSiteEndpointInvalid"))
	default:
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
	}
}

// securityTestRealPolicy 真实请求里一条策略的结果。线上执行的是规则绑定的全部
// 策略：有所选之外策略的事件也一并列出（否则被未勾选的策略拦截时界面无从解释）。
type securityTestRealPolicy struct {
	PolicyID        int                               `json:"policy_id"`
	PolicyName      string                            `json:"policy_name"`
	Status          string                            `json:"status"` // 请求策略 hit/miss；响应策略 observed/not_observed
	Events          []services.SiteTestEventDesc      `json:"events"`
	ResponseHeaders []services.SiteTestResponseHeader `json:"response_headers,omitempty"`
}

type securityTestRealResult struct {
	HTTP securityTestRealHTTP `json:"http"`
	Curl string               `json:"curl"`
	// SourceEffective 来源地址是否生效。三态——true=事件里的来源就是它；
	// false=有事件但来源都不是它（头被忽略，站点看到的是节点自身）；缺省=没有事件，无从判断。
	SourceIP        string                       `json:"source_ip"`
	SourceEffective *bool                        `json:"source_effective,omitempty"`
	Outcome         string                       `json:"outcome"` // blocked / detected / passed / inconclusive / error
	Events          []services.SiteTestEventDesc `json:"events"`
	Policies        []securityTestRealPolicy     `json:"policies"`
}

// securityTestRealHTTP 真实请求的 HTTP 结果（响应头不回传：含上游 Set-Cookie 等，
// 界面也不消费）。
type securityTestRealHTTP struct {
	StatusCode    int    `json:"status_code"`
	BodyPreview   string `json:"body_preview"`
	BodyTruncated bool   `json:"body_truncated"`
	DurationMs    int64  `json:"duration_ms"`
	Error         string `json:"error,omitempty"`
}

// TestSecurityReal 真实请求：从本节点发到站点监听端口，完整走线上链路（安全链 + 转发
// 上游），正常计入安全事件（拦截会计入自动封禁）。事件按发送前后的 id 窗口回查。
func (h *Handlers) TestSecurityReal(c *gin.Context) {
	in, ok := h.parseSecurityTestRequest(c, true)
	if !ok {
		return
	}
	if err := services.ValidateSiteTestSourceIP(in.sourceIP); err != nil {
		recordAudit(c, "测试", "安全策略", services.FormatAuditDetail(services.AuditRawPart("真实请求被拒绝（规则 "+registerAuditField(in.rule.Name)+"）"), services.AuditResultPart("blocked")))
		siteTestWriteError(c, err)
		return
	}
	var lastID int64
	if db.MetricsDB != nil {
		_ = db.MetricsDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_events`).Scan(&lastID)
	}
	httpRes, curl, err := services.SendSiteRealTest(in.rule.Domain, in.rule.ListenPort, in.rule.EnableTLS, in.sample, in.sourceIP)
	if err != nil {
		recordAudit(c, "测试", "安全策略", services.AuditRawDetail("真实请求未发出（规则 "+registerAuditField(in.rule.Name)+"）"))
		siteTestWriteError(c, err)
		return
	}
	events := pollSiteTestEventsMatching(in.rule.CaddyID, lastID, in.sourceIP, httpRes, in.sample.Method, in.sample.URI)
	selectedPolicies := make(map[int]*models.SecurityPolicy, len(in.policyIDs))
	responsePolicyIDs := make(map[int]bool)
	for _, id := range in.policyIDs {
		p := services.PolicyForSiteTest(id)
		selectedPolicies[id] = p
		if p != nil && p.PolicyType == models.PolicyTypeResponseHeaders {
			responsePolicyIDs[id] = true
		}
	}
	filteredEvents := make([]services.SiteTestEventDesc, 0, len(events))
	for _, event := range events {
		if !responsePolicyIDs[event.PolicyID] {
			filteredEvents = append(filteredEvents, event)
		}
	}
	events = filteredEvents
	var out securityTestRealResult
	out.Curl, out.SourceIP, out.Events, out.Policies = curl, in.sourceIP, events, []securityTestRealPolicy{}
	out.Outcome = siteRealTestOutcome(httpRes, events)
	out.HTTP = securityTestRealHTTP{StatusCode: httpRes.StatusCode, BodyPreview: httpRes.BodyPreview, BodyTruncated: httpRes.BodyTruncated, DurationMs: httpRes.DurationMs, Error: httpRes.Error}
	// 先把所选策略排好，再用下标引用：边 append 边存指针，扩容后前面的指针会悬空
	byPolicy := map[int]int{}
	for _, id := range in.policyIDs {
		name := ""
		status := "miss"
		responseHeaders := []services.SiteTestResponseHeader(nil)
		if p := selectedPolicies[id]; p != nil {
			name = p.Name
			if p.PolicyType == models.PolicyTypeResponseHeaders {
				managed := p.ResponseHeaderPolicyValues().Normalized().Headers.ManagedHeaders()
				for _, header := range services.SiteTestObservedResponseHeaders(httpRes.Header) {
					if _, ok := managed[header.Name]; ok {
						responseHeaders = append(responseHeaders, header)
					}
				}
				status = services.SiteTestStatusNotObserved
				if len(responseHeaders) > 0 {
					status = services.SiteTestStatusObserved
				}
			}
		}
		byPolicy[id] = len(out.Policies)
		out.Policies = append(out.Policies, securityTestRealPolicy{PolicyID: id, PolicyName: name, Status: status, Events: []services.SiteTestEventDesc{}, ResponseHeaders: responseHeaders})
	}
	effective := false
	// 事件动作→策略状态：blocked=命中并中断（hit）；logged 等仅记录类=命中
	// 未中断（detected）。同策略多事件时任一中断类事件即 hit（先按事件聚合，
	// 再回写状态——逐事件赋值会让后到的仅记录事件覆盖掉先前的中断标记）。
	policyBlocked := make(map[int]bool, len(events))
	for _, e := range events {
		if responsePolicyIDs[e.PolicyID] {
			continue
		}
		if e.Action == services.SecurityEventActionBlocked {
			policyBlocked[e.PolicyID] = true
		}
		if services.SameSiteTestAddr(e.ClientIP, in.sourceIP) {
			effective = true
		}
		idx, ok := byPolicy[e.PolicyID]
		if !ok {
			idx = len(out.Policies)
			byPolicy[e.PolicyID] = idx
			out.Policies = append(out.Policies, securityTestRealPolicy{PolicyID: e.PolicyID, PolicyName: e.PolicyName, Status: "miss", Events: []services.SiteTestEventDesc{}})
		}
		out.Policies[idx].Status = "detected"
		out.Policies[idx].Events = append(out.Policies[idx].Events, e)
	}
	for i := range out.Policies {
		if policyBlocked[out.Policies[i].PolicyID] {
			out.Policies[i].Status = "hit"
		}
	}
	if len(events) > 0 {
		out.SourceEffective = &effective
	}
	// 真实请求是一次对外动作（事件表里的来源是用户填写的地址，事后只能靠这条审计
	// 回查是谁触发的）：成功路径在本 handler 留痕，审计中间件对 explicit 路由早退。
	recordAudit(c, "测试", "安全策略", services.AuditRawDetail(fmt.Sprintf("真实请求（规则 %s，来源 %s）：%s", registerAuditField(in.rule.Name), in.sourceIP, out.Outcome)))
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: out})
}

// pollSiteTestEvents 回查真实请求的安全事件：只认来源为填写地址或本机地址
// （X-Forwarded-For 被忽略时来源是节点自身）的事件，避免把窗口内其他流量记进来。
func pollSiteTestEvents(ruleCaddyID string, lastID int64, sourceIP string, res services.SiteRealTestHTTP) []services.SiteTestEventDesc {
	return pollSiteTestEventsMatching(ruleCaddyID, lastID, sourceIP, res, "", "")
}

type siteTestEventRow struct {
	desc        services.SiteTestEventDesc
	uri, method string
}

// pollSiteTestEventsMatching 回查本次真实请求的安全事件。
//   - 归属：来源须为填写地址或本机地址；method/uri 非空时（handler 路径）还要求与本次
//     请求的方法与路径匹配（事件未记录 uri 时回退来源归属），排除同窗口其它本机请求事件。
//   - 收敛：首批非中断事件不立即定终态——中断/改判常分批晚落库。一旦出现 blocked 立即
//     返回；非中断事件须连续静默 250ms 无变化才返回；上限仍为被拦截/异常 5s、其余 1.5s。
//     每轮从 lastID 重查以覆盖同一事务原地改判 action 的形态。
func pollSiteTestEventsMatching(ruleCaddyID string, lastID int64, sourceIP string, res services.SiteRealTestHTTP, method, uri string) []services.SiteTestEventDesc {
	if db.MetricsDB == nil {
		return nil
	}
	self := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				self[n.IP.String()] = true
				if v4 := n.IP.To4(); v4 != nil {
					self[v4.String()] = true
				}
			}
		}
	}
	own := func(e services.SiteTestEventDesc) bool {
		if services.SameSiteTestAddr(e.ClientIP, sourceIP) {
			return true
		}
		for ip := range self {
			if services.SameSiteTestAddr(e.ClientIP, ip) {
				return true
			}
		}
		return false
	}
	wantURI := strings.TrimSpace(uri)
	if wantURI != "" && !strings.HasPrefix(wantURI, "/") {
		wantURI = "/" + wantURI
	}
	wantMethod := strings.ToUpper(strings.TrimSpace(method))
	matches := func(row siteTestEventRow) bool {
		if !own(row.desc) {
			return false
		}
		if wantURI != "" && row.uri != "" {
			ePath, _, _ := strings.Cut(row.uri, "?")
			wPath, _, _ := strings.Cut(wantURI, "?")
			if row.uri != wantURI && ePath != wPath {
				return false
			}
		}
		if wantMethod != "" && row.method != "" && !strings.EqualFold(row.method, wantMethod) {
			return false
		}
		return true
	}
	lookup := func() []services.SiteTestEventDesc {
		rows, err := db.MetricsDB.Query(`SELECT COALESCE(policy_id,0), COALESCE(policy_name,''), COALESCE(rule_triggered,''), COALESCE(rule_msg,''), COALESCE(rule_name,''), COALESCE(action,''), COALESCE(event_type,''), COALESCE(client_ip,''), COALESCE(uri,''), COALESCE(method,'') FROM security_events WHERE id>? AND rule_caddy_id=? ORDER BY id`, lastID, ruleCaddyID)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var found []services.SiteTestEventDesc
		for rows.Next() {
			var r siteTestEventRow
			if err := rows.Scan(&r.desc.PolicyID, &r.desc.PolicyName, &r.desc.RuleID, &r.desc.RuleMsg, &r.desc.RuleName, &r.desc.Action, &r.desc.EventType, &r.desc.ClientIP, &r.uri, &r.method); err != nil {
				return found
			}
			if matches(r) {
				found = append(found, r.desc)
			}
		}
		return found
	}
	sameBatch := func(a, b []services.SiteTestEventDesc) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i].PolicyID != b[i].PolicyID || a[i].Action != b[i].Action || a[i].RuleID != b[i].RuleID {
				return false
			}
		}
		return true
	}
	hasBlocked := func(list []services.SiteTestEventDesc) bool {
		for _, e := range list {
			if e.Action == services.SecurityEventActionBlocked {
				return true
			}
		}
		return false
	}
	wait := 1500 * time.Millisecond
	if siteRealTestInterruptedStatus(res.StatusCode) || (res.Error != "" && res.StatusCode == 0) {
		wait = 5 * time.Second
	}
	const quietWindow = 250 * time.Millisecond
	deadline := time.Now().Add(wait)
	var found []services.SiteTestEventDesc
	lastChange := time.Now()
	for {
		next := lookup()
		now := time.Now()
		if !sameBatch(found, next) {
			found = next
			lastChange = now
		}
		if hasBlocked(found) || (len(found) > 0 && now.Sub(lastChange) >= quietWindow) || now.After(deadline) {
			return found
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// siteRealTestInterruptedStatus 安全链会发、而上游应用通常不会发的拦截类状态码。
func siteRealTestInterruptedStatus(status int) bool {
	return status == 403 || status == 429 || (status >= 481 && status <= 483)
}

// siteRealTestOutcome 按响应状态与事件动作判定结果。
//
//	error=没拿到响应；blocked=存在中断类事件（action=blocked），或只可能来自
//	安全链的合成状态码；detected=有事件未被中断（仅记录/挑战类命中——上游应用
//	自己回 403/429 不得把仅记录命中升级成拦截）；inconclusive=拦截类状态码但
//	没查到事件（上游也可能回 403 / 429，不下结论）；passed=其余且无事件。
func siteRealTestOutcome(res services.SiteRealTestHTTP, events []services.SiteTestEventDesc) string {
	interrupted := siteRealTestInterruptedStatus(res.StatusCode)
	eventBlocked := false
	for _, e := range events {
		if e.Action == services.SecurityEventActionBlocked {
			eventBlocked = true
			break
		}
	}
	switch {
	case res.Error != "" && res.StatusCode == 0:
		return "error"
	case eventBlocked:
		return "blocked"
	case res.StatusCode >= 481 && res.StatusCode <= 483:
		return "blocked"
	case len(events) > 0:
		return "detected"
	case interrupted:
		return "inconclusive"
	}
	return "passed"
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// policyForSiteTestOptions 按主键取策略及摘要位；读失败或不存在返回 nil。
func policyForSiteTestOptions(policyID int) *securityTestOptionsPolicy {
	// 只列启用策略（引用的名单已解析）；停用策略不可参与测试，不列出
	full := services.PolicyForSiteTest(policyID)
	if full == nil {
		return nil
	}
	p := &securityTestOptionsPolicy{PolicyID: full.ID, Name: full.Name, Mode: full.Mode, Enabled: true}
	// 阶段归一到四阶段体系：旧值（waf / stage4 等）与空值按内容特征推断，
	// 界面按阶段分组时不认识的值会让策略从列表里消失
	switch full.PolicyType {
	case models.PolicyTypeStage0, models.PolicyTypeStage1, models.PolicyTypeStage2, models.PolicyTypeStage3, models.PolicyTypeResponseHeaders, models.PolicyTypeMixed:
		p.Type = full.PolicyType
	default:
		p.Type = models.InferPolicyType(full)
	}
	// WAF（CRS）只属于带 WAF 的阶段：阶段 1 / 阶段 3 / 混合；信任名单、CC 防护策略
	// 即使模式为拦截也不显示 WAF。自定义规则条数单列。
	switch p.Type {
	case models.PolicyTypeStage1, models.PolicyTypeStage3, models.PolicyTypeMixed:
		p.WAF = full.Mode != "off"
	}
	// 摘要位与策略列表同源：「IP 访问控制」按 SecurityPolicyHasIPControl（信任名单配了条目
	// 也算；引用名单装载失败、策略会被跳过渲染则不算），自定义规则条数只数启用且可发射
	// 的引用（已禁用、已不存在的引用不计）。
	p.IPControl = services.SecurityPolicyHasIPControl(full)
	var countries []json.RawMessage
	_ = json.Unmarshal(full.GeoIPCountries, &countries)
	p.GeoIP = full.GeoIPMode != "off" && len(countries) > 0
	p.CustomRules = services.CountEnabledCustomRules(full.CustomRules)
	// 摘要位与渲染载体同门：无 lb_human 载体的 cc 位不宣称「CC 防护」。
	p.CC = models.CCDetectCarrierOn(full)
	return p
}
