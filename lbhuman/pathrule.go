package lbhuman

// 路径规则（cc_path_rules）：每条规则独立滑窗计数（复用 CC 分片计数器），
// 键 = 站点 | 规则 id | IP。判定在现有 CC 之后：status_codes 为空 → 统计
// 前缀+方法命中的全部请求，窗口内请求数超过 max_requests 触发；非空 → 只
// 统计响应状态码命中的请求，窗口内次数达到 max_requests 触发（计数需要响应
// 码，判定用请求前快照）。触发后复用 CC 三态动作，等待/重试基准取规则自身
// 窗口。

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// maxPathRules 单站点路径规则条数上限（配置膨胀守卫；上限内每请求为线性
// 前缀扫描，50 条与既有豁免路径同量级）。
const maxPathRules = 50

// HumanPathRule 单条路径规则（JSON 键为面板发射契约，不得改名）。
type HumanPathRule struct {
	ID           string   `json:"id"`
	PathPrefixes []string `json:"path_prefixes"`
	Methods      []string `json:"methods"` // 空=全部方法
	WindowSec    int      `json:"window_sec"`
	MaxRequests  int      `json:"max_requests"`
	StatusCodes  []int    `json:"status_codes"` // 空=统计全部请求
	Action       string   `json:"action"`       // challenge | queue | reject
	// 规则级拒绝页（仅 reject 消费；空或含 {{human_ 占位符时回退共享拒绝逻辑）。
	BlockPageHTML     string `json:"block_page_html,omitempty"`
	BlockResponseMode string `json:"block_response_mode,omitempty"` // "" | auto | html | json
	// Hosts 作用域站点域名集合：空 = 不限定（存量兼容）；非空 = 仅对这些站点域名生效。
	// 由场景 Apply 按各站有效开关写入 CC 策略行字段，lb_human 原生按请求 Host 过滤执行。
	Hosts []string `json:"hosts,omitempty"`
}

// normalizeHostScopeName 规范化域名/Host 头为去端口、去尾点的小写形式。
func normalizeHostScopeName(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if hostPart, _, err := net.SplitHostPort(h); err == nil {
		h = hostPart
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.TrimSuffix(h, ".")
}

// hostScopeSet 预编译的主机作用域匹配集合（构建后只读，配合 handlerScopeCache 按实例缓存，
// 精确域名 O(1) map 查找 + 少量通配后缀匹配，消除每请求循环归一化字符串开销）。
type hostScopeSet struct {
	exact    map[string]struct{}
	suffixes []string
}

func buildHostScopeSet(hosts []string) *hostScopeSet {
	if len(hosts) == 0 {
		return nil
	}
	s := &hostScopeSet{exact: map[string]struct{}{}}
	for _, item := range hosts {
		it := normalizeHostScopeName(item)
		if it == "" {
			continue
		}
		if strings.HasPrefix(it, "*.") {
			suffix := strings.TrimPrefix(it, "*.")
			if suffix != "" {
				s.suffixes = append(s.suffixes, suffix)
			}
			continue
		}
		s.exact[it] = struct{}{}
	}
	if len(s.exact) == 0 && len(s.suffixes) == 0 {
		return nil
	}
	return s
}

func (s *hostScopeSet) allows(reqHost string) bool {
	if s == nil {
		return true
	}
	h := normalizeHostScopeName(reqHost)
	if h == "" {
		return false
	}
	if _, ok := s.exact[h]; ok {
		return true
	}
	for _, suffix := range s.suffixes {
		if strings.HasSuffix(h, "."+suffix) && h != suffix {
			return true
		}
	}
	return false
}

// handlerScopeEntry 与 handlerScopeCache 按实例指针缓存预编译结果：
// 不改 HumanHandler 结构体字段（兼容全部位置初始化构造），实例随配置替换，
// 在 Cleanup 中删除缓存项防泄漏，并发首次访问用 LoadOrStore 保证线程安全。
type handlerScopeEntry struct {
	queue *hostScopeSet
	cc    *hostScopeSet
	paths map[string]*hostScopeSet
}

var handlerScopeCache sync.Map // map[*HumanHandler]*handlerScopeEntry

func (h *HumanHandler) scopeEntry() *handlerScopeEntry {
	if v, ok := handlerScopeCache.Load(h); ok {
		return v.(*handlerScopeEntry)
	}
	entry := &handlerScopeEntry{queue: buildHostScopeSet(h.QueueConfig.Hosts), cc: buildHostScopeSet(h.CCHosts)}
	if len(h.CCPathRules) > 0 {
		entry.paths = make(map[string]*hostScopeSet, len(h.CCPathRules))
		for i := range h.CCPathRules {
			r := &h.CCPathRules[i]
			entry.paths[r.ID] = buildHostScopeSet(r.Hosts)
		}
	}
	actual, _ := handlerScopeCache.LoadOrStore(h, entry)
	return actual.(*handlerScopeEntry)
}

func (h *HumanHandler) allowsQueueHost(host string) bool {
	return h.scopeEntry().queue.allows(host)
}

func (h *HumanHandler) allowsCCHost(host string) bool {
	return h.scopeEntry().cc.allows(host)
}

func (h *HumanHandler) allowsPathHost(ruleID, host string) bool {
	return h.scopeEntry().paths[ruleID].allows(host)
}

// validHostScopeValues 校验 hosts 条目形态：每项非空、≤253 字符、无空白/控制字符/引号/反斜杠/宏。
func validHostScopeValues(hosts []string) bool {
	for _, item := range hosts {
		s := strings.TrimSpace(item)
		if s == "" || len(s) > 253 {
			return false
		}
		if strings.Contains(s, "%{") {
			return false
		}
		for _, r := range s {
			if r <= 0x20 || r == 0x7f || r == '"' || r == '\\' {
				return false
			}
		}
	}
	return true
}

// isHTTPMethodToken RFC 9110 method token（tchar 集合）校验。
func isHTTPMethodToken(m string) bool {
	if m == "" {
		return false
	}
	for i := range m {
		c := m[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' || c == '*' ||
			c == '+' || c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~':
		default:
			return false
		}
	}
	return true
}

// validatePathRules Provision 阶段校验：畸形配置报错整份拒绝（Caddy 装载失败，
// 不静默忽略）；方法名就地归一为大写。
func (h *HumanHandler) validatePathRules() error {
	if len(h.CCPathRules) > maxPathRules {
		return fmt.Errorf("lb_human cc_path_rules: at most %d rules, got %d", maxPathRules, len(h.CCPathRules))
	}
	seen := map[string]bool{}
	for i := range h.CCPathRules {
		r := &h.CCPathRules[i]
		if r.ID == "" {
			return fmt.Errorf("lb_human cc_path_rules[%d]: id required", i)
		}
		if seen[r.ID] {
			return fmt.Errorf("lb_human cc_path_rules[%d]: duplicate id %q", i, r.ID)
		}
		seen[r.ID] = true
		if len(r.PathPrefixes) == 0 {
			return fmt.Errorf("lb_human cc_path_rules[%s]: path_prefixes required", r.ID)
		}
		for _, p := range r.PathPrefixes {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("lb_human cc_path_rules[%s]: path prefix %q must start with /", r.ID, p)
			}
		}
		for j := range r.Methods {
			m := strings.ToUpper(strings.TrimSpace(r.Methods[j]))
			if !isHTTPMethodToken(m) {
				return fmt.Errorf("lb_human cc_path_rules[%s]: invalid method %q", r.ID, r.Methods[j])
			}
			r.Methods[j] = m
		}
		if r.WindowSec <= 0 {
			return fmt.Errorf("lb_human cc_path_rules[%s]: window_sec must be positive", r.ID)
		}
		if r.MaxRequests <= 0 {
			return fmt.Errorf("lb_human cc_path_rules[%s]: max_requests must be positive", r.ID)
		}
		switch r.Action {
		case "challenge", "queue", "reject":
		default:
			return fmt.Errorf("lb_human cc_path_rules[%s]: action must be challenge|queue|reject", r.ID)
		}
		switch r.BlockResponseMode {
		case "", "auto", "html", "json":
		default:
			return fmt.Errorf("lb_human cc_path_rules[%s]: block_response_mode must be auto|html|json or empty, got %q", r.ID, r.BlockResponseMode)
		}
		for _, c := range r.StatusCodes {
			if c < 100 || c > 599 {
				return fmt.Errorf("lb_human cc_path_rules[%s]: invalid status code %d", r.ID, c)
			}
		}
		if !validHostScopeValues(r.Hosts) {
			return fmt.Errorf("lb_human cc_path_rules[%s]: invalid hosts scope entry", r.ID)
		}
	}
	return nil
}

// matches 前缀命中且方法命中（methods 为空=全部方法）。
func (r *HumanPathRule) matches(path, method string) bool {
	prefixHit := false
	for _, p := range r.PathPrefixes {
		if p != "" && strings.HasPrefix(path, p) {
			prefixHit = true
			break
		}
	}
	if !prefixHit {
		return false
	}
	if len(r.Methods) == 0 {
		return true
	}
	for _, m := range r.Methods {
		if m == method {
			return true
		}
	}
	return false
}

// pathRuleCounterKey 路径规则计数键：站点 | 规则 id | IP（path: 前缀命名空间
// 与 CC 键隔离，复用同一分片计数器与 janitor）。
func pathRuleCounterKey(siteRuleID, pathRuleID, ip string) string {
	return "path:" + siteRuleID + "|" + pathRuleID + "|" + normalizeIP(ip)
}

// evalPathRules 触发判定（CC 之后调用；任一规则触发即按该规则动作响应并
// 返回 true）：
//   - status_codes 空：本请求先计数再判定（触发请求必须计入，否则窗口恒钉在
//     阈值之下、放行/触发逐请求震荡），count > max_requests 触发；
//   - status_codes 非空：计数要等响应码，此处 peek 请求前快照，count >=
//     max_requests（已达阈值）触发；触发请求自身不计数（与 CC 触发请求口径一致）。
func (h *HumanHandler) evalPathRules(w http.ResponseWriter, r *http.Request, ip string) bool {
	for i := range h.CCPathRules {
		rule := &h.CCPathRules[i]
		if !h.allowsPathHost(rule.ID, r.Host) || !rule.matches(r.URL.Path, r.Method) {
			continue
		}
		key := pathRuleCounterKey(h.RuleID, rule.ID, ip)
		if len(rule.StatusCodes) == 0 {
			if ccRecord(key, rule.WindowSec, false, "").Count > rule.MaxRequests {
				h.servePathRuleAction(w, r, ip, rule)
				return true
			}
			continue
		}
		if ccPeek(key, rule.WindowSec).Count >= rule.MaxRequests {
			h.servePathRuleAction(w, r, ip, rule)
			return true
		}
	}
	return false
}

// recordPathRuleResponses 响应后计数：只统计响应状态码命中 status_codes 的
// 请求（转发路径统一调用，status_codes 空的规则不在此计数）。
func (h *HumanHandler) recordPathRuleResponses(r *http.Request, ip string, status int) {
	for i := range h.CCPathRules {
		rule := &h.CCPathRules[i]
		if !h.allowsPathHost(rule.ID, r.Host) || len(rule.StatusCodes) == 0 || !rule.matches(r.URL.Path, r.Method) {
			continue
		}
		for _, c := range rule.StatusCodes {
			if c == status {
				ccRecord(pathRuleCounterKey(h.RuleID, rule.ID, ip), rule.WindowSec, false, "")
				break
			}
		}
	}
}

// servePathRuleAction 路径规则触发动作：复用现有 CC 三态（响应形态一致），
// 等待/重试基准取规则自身窗口（对应 CC 的「queue 回落窗口」语义）。
func (h *HumanHandler) servePathRuleAction(w http.ResponseWriter, r *http.Request, ip string, rule *HumanPathRule) {
	recordPathTrigger(rule.ID)
	switch rule.Action {
	case "queue":
		h.serveQueueWait(w, r, ip, rule.WindowSec)
	case "reject":
		if rule.BlockPageHTML != "" && !strings.Contains(rule.BlockPageHTML, "{{human_") {
			h.servePathRuleBlockPage(w, r, ip, rule)
			return
		}
		h.serveRateReject(w, r, ip, rule.WindowSec)
	default: // challenge（Provision 已限定合法值）
		h.serveChallengeForRequest(w, r, ip)
	}
}

// servePathRuleBlockPage 规则自带纯 HTML 拒绝页：显式 json 或 auto 命中 API/
// 非幂等请求时复用 serveRateJSON（同一 JSON schema、Retry-After 与 rate_reject
// 事件口径）；HTML 分支输出规则页而非共享 ChallengePageHTML，状态码仍 429。
func (h *HumanHandler) servePathRuleBlockPage(w http.ResponseWriter, r *http.Request, ip string, rule *HumanPathRule) {
	if rule.BlockResponseMode == "json" || (rule.BlockResponseMode != "html" && (!isIdempotentMethod(r.Method) || wantsJSONRequest(r))) {
		h.serveRateJSON(w, r, ip, rule.WindowSec, "reject")
		return
	}
	reportHumanEvent(h.RuleID, ip, r.Method, r.URL.RequestURI(), "rate_reject")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", strconv.Itoa(rule.WindowSec))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, rule.BlockPageHTML)
}

// —— 触发计数（/lb/human/stats 的 cc_triggers 分布）——

// pathTriggerKeyCap 累计触发计数键硬上限（键集=配置规则 id 集合，单站点 ≤50
// 正常远小于帽；溢出停记新键，有界性优先于计数完整性）。
const pathTriggerKeyCap = 512

var pathTriggers = struct {
	sync.Mutex
	counts map[string]*atomic.Int64
}{counts: map[string]*atomic.Int64{}}

// recordPathTrigger 按规则累计触发次数（stats 键 = "path:"+id；多站点同 id
// 合并同键——stats 面无站点维度，契约如此）。
func recordPathTrigger(pathRuleID string) {
	key := "path:" + pathRuleID
	pathTriggers.Lock()
	c, ok := pathTriggers.counts[key]
	if !ok {
		if len(pathTriggers.counts) >= pathTriggerKeyCap {
			pathTriggers.Unlock()
			return
		}
		c = &atomic.Int64{}
		pathTriggers.counts[key] = c
	}
	pathTriggers.Unlock()
	c.Add(1)
}

// pathTriggerSnapshot 统计快照（进程累计，重启归零，与 CC 原因计数同口径）。
func pathTriggerSnapshot() map[string]int64 {
	pathTriggers.Lock()
	defer pathTriggers.Unlock()
	out := make(map[string]int64, len(pathTriggers.counts))
	for k, c := range pathTriggers.counts {
		out[k] = c.Load()
	}
	return out
}
