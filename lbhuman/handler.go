package lbhuman

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// HumanConfig lb_human 渲染配置（LB 按规则注入；字段与 DB/模型同源）。
type HumanConfig struct {
	Mode              string           `json:"mode"`               // off | auto | force（off 时不渲染）
	Type              string           `json:"type"`               // js（M1）| slider（M2）
	TTLMinutes        int              `json:"ttl"`                // 验证通过有效期（分钟）
	Secret            string           `json:"secret"`             // cookie 签名密钥（hex，LB 注入）
	CCRPSLimit        int              `json:"cc_rps_limit"`       // CC 突刺阈值（RPS，次/秒；窗口内计数 > 值×窗口秒数触发）
	CCWindowSec       int              `json:"cc_window_sec"`      // CC 窗口秒数
	CC4xxRatio        int              `json:"cc_4xx_ratio"`       // 4xx 比例触发阈值（%）
	CCMinRequests     int              `json:"cc_min_requests"`    // 样本下限（4xx 比例/会话异常共用的窗口最小请求数；≤0 缺省 20）
	CC4xxCount        int              `json:"cc_4xx_count"`       // 4xx 次数触发阈值（0=关；独立于比例与下限）
	CCSession         bool             `json:"cc_session"`         // 会话异常检测开关
	CCSessionUA       int              `json:"cc_session_ua"`      // 会话异常 UA 数阈值
	CCEnabled         bool             `json:"cc_enabled"`         // 突刺/4xx/多UA 触发开关（关闭时仅 force 模式挑战）
	CCHosts           []string         `json:"cc_hosts,omitempty"` // CC 阈值检测作用域站点域名（空=不限定）
	CCTriggerAction   string           `json:"cc_trigger_action"`  // CC 触发后动作：challenge（默认）| queue | reject
	CCQueueWaitSec    int              `json:"cc_queue_wait_sec"`  // 排队等待秒数（0=自动取 CC 窗口）
	ChallengePageHTML string           `json:"challenge_page_html,omitempty"`
	RoomPageHTML      string           `json:"room_page_html,omitempty"` // 等待室排队页 HTML（走 security_block_pages 拦截页机制，含 {{queue_widget}}）
	ExemptPaths       []string         `json:"exempt_paths"`             // 豁免路径前缀
	RuleID            string           `json:"rule_id"`                  // 规则 caddy_id（计数器 key 前缀）
	CCPathRules       []HumanPathRule  `json:"cc_path_rules"`            // 路径规则（每条独立滑窗；见 pathrule.go）
	QueueConfig       HumanQueueConfig `json:"queue_config"`             // 等待室（max_active=0=不启用；见 waitroom.go）
}

// HumanQueueConfig 等待室配置（JSON 键为面板发射契约，不得改名）。
// max_active=0 表示不启用等待室。
type HumanQueueConfig struct {
	MaxActive  int      `json:"max_active"`      // 有效通行会话数上限（0=不启用）
	Capacity   int      `json:"capacity"`        // 排队队列容量（队满直接 429）
	TTLMinutes int      `json:"ttl_minutes"`     // 准入通行 cookie 有效期（分钟）
	Hosts      []string `json:"hosts,omitempty"` // 作用域站点域名（空=不限定）
}

// HumanHandler lb_human 主处理器（无实例状态，配置即全部）。
type HumanHandler struct {
	HumanConfig
}

// CaddyModule returns the Caddy module information.
func (HumanHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.lb_human",
		New: func() caddy.Module { return new(HumanHandler) },
	}
}

// Provision implements caddy.Provisioner：路径规则与等待室配置在此校验，
// 畸形配置整份拒绝（装载失败，不静默忽略）。
func (h *HumanHandler) Provision(_ caddy.Context) error {
	if !validHostScopeValues(h.CCHosts) {
		return fmt.Errorf("lb_human cc_hosts: invalid hosts scope entry")
	}
	if err := h.validatePathRules(); err != nil {
		return err
	}
	if err := h.validateQueueConfig(); err != nil {
		return err
	}
	// 注册/刷新等待室房间（启用时；GC 的 lastSeen 基准，配置消失即超时回收）。
	roomFor(h.RuleID, h.QueueConfig)
	return nil
}

// Cleanup implements caddy.CleanerUpper：停机/reload 收尾把队列尾部事件计入
// shutdown_lost 对账源（人机通道无 spool 是约定，但丢失量必须可观测）。
// 进程级队列多实例共享，FlushHumanEvents 幂等（排空后重复调用计 0）。
func (h *HumanHandler) Cleanup() error {
	handlerScopeCache.Delete(h)
	FlushHumanEvents()
	return nil
}

// Validate implements caddy.Validator.
func (h *HumanHandler) Validate() error {
	if h.Mode != "auto" && h.Mode != "force" {
		return fmt.Errorf("lb_human mode must be auto or force")
	}
	if h.Secret == "" {
		return fmt.Errorf("lb_human secret required")
	}
	if h.TTLMinutes <= 0 {
		h.TTLMinutes = 30
	}
	if h.CCWindowSec <= 0 {
		h.CCWindowSec = 10
	}
	// 样本下限/次数阈值归一（与 LB 写侧 ccMinRequestsOrDefault/cc4xxCountOrDefault
	// 同域）：≤0 缺省 20 / <0 归 0（关），[1,4] 抬到下限 5（防单次 404 即挑战），
	// >500 钳 500。带外直写或集群混版本下发畸形值时不放大触发面。
	if h.CCMinRequests <= 0 {
		h.CCMinRequests = 20
	}
	if h.CCMinRequests < ccMinRequestsFloor {
		h.CCMinRequests = ccMinRequestsFloor
	}
	if h.CCMinRequests > ccMinRequestsMax {
		h.CCMinRequests = ccMinRequestsMax
	}
	if h.CC4xxCount < 0 {
		h.CC4xxCount = 0
	}
	if h.CC4xxCount > 0 && h.CC4xxCount < ccMinRequestsFloor {
		h.CC4xxCount = ccMinRequestsFloor
	}
	if h.CC4xxCount > cc4xxCountMax {
		h.CC4xxCount = cc4xxCountMax
	}
	return nil
}

// isExempt 豁免判定：路径前缀（IP 级放行唯一入口=阶段 0 信任名单，
// human_exempt_ips 已退役，此处不再提供第二套放行口径）。
func (h *HumanHandler) isExempt(path string) bool {
	for _, p := range h.ExemptPaths {
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// wantsJSONRequest 判定 API/XHR 客户端（Accept: application/json、
// X-Requested-With，或 Sec-Fetch-Mode=cors）：这类请求不能拿 HTML 挑战页。
func wantsJSONRequest(r *http.Request) bool {
	if v := r.Header.Get("X-Requested-With"); v != "" {
		return true
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Mode"), "cors") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json")
}

// isIdempotentMethod 只对 GET/HEAD 走浏览器挑战页；其余方法返回 403 JSON，
// 避免重定向把请求体静默丢掉（表单提交变 GET 是数据丢失事故）。
func isIdempotentMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// serveChallengeForRequest 按请求类型分流挑战响应：
//   - 文档导航（幂等 + 非 JSON）→ 挑战页（HTML）；
//   - API/XHR 或非幂等请求 → JSON（401/403 + X-Human-Challenge 头）。
func (h *HumanHandler) serveChallengeForRequest(w http.ResponseWriter, r *http.Request, ip string) {
	if isIdempotentMethod(r.Method) && !wantsJSONRequest(r) {
		h.serveChallengeByType(w, r, ip)
		return
	}
	humanStats.Challenges.Add(1)
	reportHumanEvent(h.RuleID, ip, r.Method, r.URL.RequestURI(), "challenge")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Human-Challenge", "1")
	status := http.StatusUnauthorized
	if !isIdempotentMethod(r.Method) {
		status = http.StatusForbidden
	}
	w.WriteHeader(status)
	payload, _ := json.Marshal(map[string]string{
		"code":       "human_challenge",
		"message":    "human verification required; open the URL in a browser to complete the challenge",
		"verify_url": r.URL.RequestURI(),
	})
	_, _ = w.Write(payload)
}

// ServeHTTP 人机验证主流程：
//
//	有效 cookie → 直通
//	豁免 → 直通
//	force / CC 触发 → 挑战页（JS 挑战）
//	否则直通并记录计数
func (h *HumanHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	ip := clientIPFrom(r)
	path := r.URL.Path

	// 挑战校验端点（优先处理，不经过豁免/cookie 判定）
	if path == humanVerifyPath {
		h.serveJSVerify(w, r, ip)
		return nil
	}
	if path == humanSliderVerifyPath {
		h.serveSliderVerify(w, r, ip)
		return nil
	}

	// 等待室轮询端点（与校验端点同口径：先于豁免/cookie 判定）
	if path == humanQueuePath {
		h.serveQueueStatus(w, r, ip)
		return nil
	}

	// 豁免优先
	if h.isExempt(path) {
		return next.ServeHTTP(w, r)
	}

	// 有效 cookie 按用途直通：challenge=人机验证通过（跳过 CC/路径规则/
	// 等待室）；room=等待室准入（只跳过准入门，CC/路径规则照常判定——
	// 等待室准入不得架空检测层）。
	cookiePurpose := ""
	if c, err := r.Cookie(cookieName); err == nil {
		if p, ok := verifyCookiePurpose([]byte(h.Secret), c.Value, ip, r.UserAgent(), timeNow()); ok {
			cookiePurpose = p
		}
	}
	if cookiePurpose == cookiePurposeChallenge {
		return next.ServeHTTP(w, r)
	}

	if h.Mode == "force" {
		// reload 可能保留同 rule|IP 的自动触发待发快照；force 挑战不是
		// 阈值触发，必须先隔离旧证据再发放。
		clearCCTriggerEvidence(h.RuleID, ip)
		h.serveChallengeForRequest(w, r, ip)
		return nil
	}

	// auto 模式：先查当前窗口统计判定是否触发（触发则本次请求即挑战），
	// 再放行并在响应完成后记录（4xx 比例需要响应状态）。
	// cc_enabled=false（策略未启用 CC 检测）时不做阈值触发——避免"关闭开关
	// 仍在按默认阈值挑战"的装饰性开关；始终验证(force)不受此门影响。
	key := h.RuleID + "|" + normalizeIP(ip)
	if h.CCEnabled && h.allowsCCHost(r.Host) {
		current := ccPeek(key, h.CCWindowSec)
		trig := evalCC(current, ccThresholds{RPSLimit: h.CCRPSLimit, Ratio4xx: h.CC4xxRatio, MinRequests: h.CCMinRequests, Count4xx: h.CC4xxCount, SessionUACount: h.CCSessionUA, SessionAnomaly: h.CCSession})
		if trig.Triggered {
			recordCCTrigger(trig.Reason)
			// current 是本次触发请求之前的窗口值；本请求在挑战/排队/拒绝后
			// 直接返回，不经 ccRecord，快照必须保持这一口径。
			stashCCTriggerEvidence(h, ip, current, trig.MatchedReasons)
			h.serveCCTriggerAction(w, r, ip)
			return nil
		}
	}
	// 路径规则在现有 CC 判定之后（豁免/有效 cookie 已在上方先行放行）；
	// 任一规则触发即按该规则动作响应。
	if h.evalPathRules(w, r, ip) {
		return nil
	}
	// 等待室容量准入（max_active=0 不启用；room 用途 cookie 已准入，跳过本门）；
	// admitted 时 cookie 已写响应头，本次请求继续转发。
	if h.QueueConfig.MaxActive > 0 && cookiePurpose != cookiePurposeRoom && h.allowsQueueHost(r.Host) {
		switch h.serveRoomGate(w, r, ip) {
		case roomQueued, roomRejected:
			return nil
		}
	}
	sw := &statusCapture{ResponseWriter: w, status: 0}
	err := next.ServeHTTP(sw, r)
	// 下游返回 error 时 Caddy server 层在本包装器之外写状态（如阶段 3 WAF 的
	// HandlerError 403），sw.status 仍为 0——统一终态：已写状态优先，未写则
	// HandlerError 取 StatusCode、普通错误归 500（与 lbreqmon 同口径）。
	status := sw.status
	if status == 0 && err != nil {
		status = http.StatusInternalServerError
		var handlerErr caddyhttp.HandlerError
		if errors.As(err, &handlerErr) && handlerErr.StatusCode != 0 {
			status = handlerErr.StatusCode
		}
	}
	uaFp := uaHash(r.UserAgent())
	if h.allowsCCHost(r.Host) {
		ccRecord(key, h.CCWindowSec, status >= 400 && status < 500, uaFp)
	}
	h.recordPathRuleResponses(r, ip, status)
	return err
}

// Interface guards（编译期契约）。
var (
	_ caddy.Module                = (*HumanHandler)(nil)
	_ caddy.Provisioner           = (*HumanHandler)(nil)
	_ caddy.Validator             = (*HumanHandler)(nil)
	_ caddyhttp.MiddlewareHandler = (*HumanHandler)(nil)
)

// timeNow 时间源（测试可替换）：cookie 签发/校验、挑战 token、滑块拼图、
// CC 窗口与实时会话的全部判时统一走它——替换后各面时间一致推进。
var timeNow = func() time.Time { return time.Now() }

// statusCapture 最小状态捕获（4xx 比例计数）。
type statusCapture struct {
	http.ResponseWriter
	status int
}

func (w *statusCapture) WriteHeader(code int) {
	if w.status == 0 && !informationalStatus(code) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

// informationalStatus 1xx（信息性）非最终状态，不钉捕获状态（仍照常转发给
// 下游）：上游 1xx（103 Early Hints / 100 Continue）经 reverse_proxy 先转
// 发，最终状态码随后到达——钉住首个 1xx 会漏计 4xx（CC 4xx 比例信号被稀
// 释）。101 例外：协议升级的 101 即最终状态。与 lbreqmon 的观测包装器同
// 口径（两个独立模块各自单源，不得互相依赖）。
func informationalStatus(code int) bool {
	return code >= 100 && code < 200 && code != http.StatusSwitchingProtocols
}

func (w *statusCapture) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap 暴露底层 ResponseWriter：http.ResponseController 依赖 Unwrap 链
// 找到 Hijacker/Flusher（缺此方法则全站 WebSocket 升级报 not supported）。
func (w *statusCapture) Unwrap() http.ResponseWriter { return w.ResponseWriter }
