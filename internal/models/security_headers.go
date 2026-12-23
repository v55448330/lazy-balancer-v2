package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	SecurityHeadersOff               = "off"
	SecurityHeadersNosniff           = "nosniff"
	SecurityHeadersCSPReportOnly     = "report-only"
	SecurityHeadersCSPEnforce        = "enforce"
	SecurityHeadersHSTSMaxAgeLimit   = 63072000
	SecurityHeadersCSPValueMaxBytes  = 4096
	SecurityHeaderValidationEnum     = "enum"
	SecurityHeaderValidationBoolean  = "boolean"
	SecurityHeaderValidationBounds   = "bounds"
	SecurityHeaderValidationRequired = "required"
	SecurityHeaderValidationCSP      = "csp"
	SecurityHeaderValidationTemplate = "template"
	SecurityHeaderValidationJSON     = "json"

	ResponseHeadersCSPTemplateCustom  = "custom"
	ResponseHeadersCSPTemplateGeneral = "general"
	ResponseHeadersCSPTemplateStatic  = "static"
	ResponseHeadersCSPTemplateAPI     = "api"
	ResponseHeadersCSPConfigMaxBytes  = 16384
)

// SecurityHeaderValues 是响应安全头策略八值（可渲染面）的值视图。字段名与
// security_policies 的 response_headers_* 扁平列一一对应；校验与归一在此
// 单源实现，REST、备份/集群传输与 Caddy 渲染不得各自发明值域。
type SecurityHeaderValues struct {
	XContentTypeOptions   string
	ReferrerPolicy        string
	XFrameOptions         string
	HSTSEnabled           int
	HSTSMaxAge            int
	HSTSIncludeSubdomains int
	CSPMode               string
	CSPValue              string
}

// SecurityHeaderValidationError 用稳定字段名与原因码携带校验结论。HTTP 层
// 按原因码映射稳定消息键；渲染层使用 Error 生成失败并保留旧运行配置。
type SecurityHeaderValidationError struct {
	Field   string
	Code    string
	Allowed string
}

func (e *SecurityHeaderValidationError) Error() string {
	switch e.Code {
	case SecurityHeaderValidationEnum:
		return fmt.Sprintf("%s 值无效，允许值：%s", e.Field, e.Allowed)
	case SecurityHeaderValidationBoolean:
		return fmt.Sprintf("%s 必须为 0 或 1", e.Field)
	case SecurityHeaderValidationBounds:
		return fmt.Sprintf("security_headers_hsts_max_age 必须在 0 到 %d 之间", SecurityHeadersHSTSMaxAgeLimit)
	case SecurityHeaderValidationRequired:
		return "security_headers_csp_mode 为 enforce 或 report-only 时，security_headers_csp_value 不能为空"
	case SecurityHeaderValidationCSP:
		return fmt.Sprintf("security_headers_csp_value 长度不能超过 %d 字节，且不得包含控制字符", SecurityHeadersCSPValueMaxBytes)
	default:
		return fmt.Sprintf("%s 配置无效", e.Field)
	}
}

// Normalized 返回规范落库形态：空枚举等同 off；HSTS 关闭时两个派生列归零；
// CSP 关闭时策略正文清空。未知枚举与越界开关不在此静默改写，交由 Validate
// 响亮拒绝。
func (v SecurityHeaderValues) Normalized() SecurityHeaderValues {
	if v.XContentTypeOptions == "" {
		v.XContentTypeOptions = SecurityHeadersOff
	}
	if v.ReferrerPolicy == "" {
		v.ReferrerPolicy = SecurityHeadersOff
	}
	if v.XFrameOptions == "" {
		v.XFrameOptions = SecurityHeadersOff
	}
	if v.CSPMode == "" {
		v.CSPMode = SecurityHeadersOff
	}
	if v.HSTSEnabled == 0 {
		v.HSTSMaxAge = 0
		v.HSTSIncludeSubdomains = 0
	}
	if v.CSPMode == SecurityHeadersOff {
		v.CSPValue = ""
	}
	return v
}

// legacyDisabledWebSocketConnectSrc 是旧「禁用 WebSocket」引导产物的整条指令
// 形态（逐字节精确匹配——放宽匹配会误改用户手写的其它含 'self' 写法）。
const legacyDisabledWebSocketConnectSrc = "connect-src 'self'"

// liveHostConnectSources 是归一后的显式主机源形态：CSP3 的 'self' 按升级语义
// 匹配同宿主 wss/ws，旧形态拦不住同源 WebSocket（界面宣称「禁用」与实际不符
// ——存量不回填，在发射点归一）。{http.request.hostport} 占位符由引擎在响应
// 头发射时按 Host 原值展开（多域名规则、非默认端口与明文 HTTP 站点按实际访问
// 主机覆盖）。允许形态（'self' wss:）不经此门。
const liveHostConnectSources = "connect-src https://{http.request.hostport} http://{http.request.hostport}"

// NormalizeLegacyDisabledWebSocketCSP 把存量 CSP 值里「整条指令恰等于旧禁用
// 形态」的段在发射前替换为显式主机源形态；其余段逐字节保留（分隔符与空白
// 原样，用户手写的任何其它含 'self' 写法不动）。渲染期归一，不写库迁移。
func NormalizeLegacyDisabledWebSocketCSP(value string) string {
	if value == "" || !strings.Contains(value, legacyDisabledWebSocketConnectSrc) {
		return value
	}
	segments := strings.Split(value, ";")
	for i, segment := range segments {
		trimmed := strings.TrimSpace(segment)
		if trimmed != legacyDisabledWebSocketConnectSrc {
			continue
		}
		leading := segment[:len(segment)-len(strings.TrimLeft(segment, " \t"))]
		segments[i] = leading + liveHostConnectSources
	}
	return strings.Join(segments, ";")
}

// ManagedHeaders 返回本策略实际管理的响应头。缺席=off/不管理；另一个 CSP
// 模式的同名上游头永不因此删除。本函数是全部发射通道（主链 deferred/错误
// 链/单规则/跳转 static_response/监听包装器头集）的唯一托管头集来源——存量
// 旧「禁用 WebSocket」CSP 的渲染期归一在此单点生效，各通道零复制。
func (v SecurityHeaderValues) ManagedHeaders() map[string]string {
	v = v.Normalized()
	headers := make(map[string]string, 5)
	if v.XContentTypeOptions != SecurityHeadersOff {
		headers["X-Content-Type-Options"] = v.XContentTypeOptions
	}
	if v.ReferrerPolicy != SecurityHeadersOff {
		headers["Referrer-Policy"] = v.ReferrerPolicy
	}
	if v.XFrameOptions != SecurityHeadersOff {
		headers["X-Frame-Options"] = v.XFrameOptions
	}
	if v.HSTSEnabled == 1 {
		value := fmt.Sprintf("max-age=%d", v.HSTSMaxAge)
		if v.HSTSIncludeSubdomains == 1 {
			value += "; includeSubDomains"
		}
		headers["Strict-Transport-Security"] = value
	}
	switch v.CSPMode {
	case SecurityHeadersCSPEnforce:
		headers["Content-Security-Policy"] = NormalizeLegacyDisabledWebSocketCSP(v.CSPValue)
	case SecurityHeadersCSPReportOnly:
		headers["Content-Security-Policy-Report-Only"] = NormalizeLegacyDisabledWebSocketCSP(v.CSPValue)
	}
	return headers
}

// HasNonDefault 报告原始输入是否携带 TCP 不支持的显式非默认值。关闭开关
// 携带的派生值仍属非默认输入（TCP 写侧应 400）；传输/存量自愈在调用本判定
// 前先按字段是否显式提交分流。
func (v SecurityHeaderValues) HasNonDefault() bool {
	return (v.XContentTypeOptions != "" && v.XContentTypeOptions != SecurityHeadersOff) ||
		(v.ReferrerPolicy != "" && v.ReferrerPolicy != SecurityHeadersOff) ||
		(v.XFrameOptions != "" && v.XFrameOptions != SecurityHeadersOff) ||
		v.HSTSEnabled != 0 || v.HSTSMaxAge != 0 || v.HSTSIncludeSubdomains != 0 ||
		(v.CSPMode != "" && v.CSPMode != SecurityHeadersOff) || v.CSPValue != ""
}

// Validate 校验原始输入的全部值域，包括关闭开关下将被清理的派生值。这样
// 越界输入不会因归一而被静默吞掉；合法的关闭态派生值仍可被 Normalized 清理。
func (v SecurityHeaderValues) Validate() *SecurityHeaderValidationError {
	for _, item := range []struct {
		field   string
		value   string
		allowed []string
	}{
		{"security_headers_x_content_type_options", v.XContentTypeOptions, []string{"off", "nosniff"}},
		{"security_headers_referrer_policy", v.ReferrerPolicy, []string{"off", "strict-origin-when-cross-origin", "no-referrer"}},
		{"security_headers_x_frame_options", v.XFrameOptions, []string{"off", "DENY", "SAMEORIGIN"}},
		{"security_headers_csp_mode", v.CSPMode, []string{"off", "report-only", "enforce"}},
	} {
		if item.value == "" {
			continue
		}
		valid := false
		for _, allowed := range item.allowed {
			valid = valid || item.value == allowed
		}
		if !valid {
			return &SecurityHeaderValidationError{Field: item.field, Code: SecurityHeaderValidationEnum, Allowed: strings.Join(item.allowed, "/")}
		}
	}
	for _, item := range []struct {
		field string
		value int
	}{
		{"security_headers_hsts_enabled", v.HSTSEnabled},
		{"security_headers_hsts_include_subdomains", v.HSTSIncludeSubdomains},
	} {
		if item.value != 0 && item.value != 1 {
			return &SecurityHeaderValidationError{Field: item.field, Code: SecurityHeaderValidationBoolean}
		}
	}
	if v.HSTSMaxAge < 0 || v.HSTSMaxAge > SecurityHeadersHSTSMaxAgeLimit {
		return &SecurityHeaderValidationError{Field: "security_headers_hsts_max_age", Code: SecurityHeaderValidationBounds}
	}
	if len(v.CSPValue) > SecurityHeadersCSPValueMaxBytes {
		return &SecurityHeaderValidationError{Field: "security_headers_csp_value", Code: SecurityHeaderValidationCSP}
	}
	if !utf8.ValidString(v.CSPValue) {
		return &SecurityHeaderValidationError{Field: "security_headers_csp_value", Code: SecurityHeaderValidationCSP}
	}
	for _, control := range v.CSPValue {
		if control < 0x20 || (control >= 0x7f && control <= 0x9f) {
			return &SecurityHeaderValidationError{Field: "security_headers_csp_value", Code: SecurityHeaderValidationCSP}
		}
	}
	if (v.CSPMode == SecurityHeadersCSPReportOnly || v.CSPMode == SecurityHeadersCSPEnforce) && strings.TrimSpace(v.CSPValue) == "" {
		return &SecurityHeaderValidationError{Field: "security_headers_csp_value", Code: SecurityHeaderValidationRequired}
	}
	return nil
}

// ResponseHeaderBindingInvariant 是绑定行及其策略/规则终态的只读视图。
type ResponseHeaderBindingInvariant struct {
	RuleCaddyID string
	PolicyID    int64
	PolicyType  string
	Protocol    string
	HSTSEnabled bool
	EnableTLS   bool
}

// ValidateResponseHeaderBindingInvariants 对所有持久化/恢复入口共用同一判据：
// 响应策略只绑 HTTP、每规则至多一条（与启停无关）、HSTS 必须绑 TLS 规则。
func ValidateResponseHeaderBindingInvariants(rows []ResponseHeaderBindingInvariant) error {
	seen := make(map[string]int64, len(rows))
	for _, row := range rows {
		if row.PolicyType != PolicyTypeResponseHeaders {
			continue
		}
		if row.Protocol != "http" {
			return fmt.Errorf("规则 %s：response_headers 策略 #%d 只能绑定 HTTP 规则", row.RuleCaddyID, row.PolicyID)
		}
		if previous, duplicate := seen[row.RuleCaddyID]; duplicate && previous != row.PolicyID {
			return fmt.Errorf("规则 %s：response_headers 策略 #%d 与 #%d 重复绑定", row.RuleCaddyID, previous, row.PolicyID)
		}
		seen[row.RuleCaddyID] = row.PolicyID
		if row.HSTSEnabled && !row.EnableTLS {
			return fmt.Errorf("规则 %s：response_headers 策略 #%d 启用 HSTS 时必须启用 TLS", row.RuleCaddyID, row.PolicyID)
		}
	}
	return nil
}

// ResponseHeaderPolicyValues 在可渲染的八个值之外保留 CSP 向导状态。
// CSPConfig 永不参与响应头生成，CSPValue 才是唯一渲染文本。
type ResponseHeaderPolicyValues struct {
	Headers     SecurityHeaderValues
	CSPTemplate string
	CSPConfig   string
}

func (v ResponseHeaderPolicyValues) HasNonDefault() bool {
	config := strings.TrimSpace(v.CSPConfig)
	return v.Headers.HasNonDefault() ||
		(v.CSPTemplate != "" && v.CSPTemplate != ResponseHeadersCSPTemplateCustom) ||
		(config != "" && config != "{}")
}

func (v ResponseHeaderPolicyValues) Normalized() ResponseHeaderPolicyValues {
	originalCSPValue := v.Headers.CSPValue
	v.Headers = v.Headers.Normalized()
	// 关闭 CSP 只停止管理响应头，不销毁用户在向导中生成的文本。
	if v.Headers.CSPMode == SecurityHeadersOff {
		v.Headers.CSPValue = originalCSPValue
	}
	if v.CSPTemplate == "" {
		v.CSPTemplate = ResponseHeadersCSPTemplateCustom
	}
	if strings.TrimSpace(v.CSPConfig) == "" {
		v.CSPConfig = "{}"
	}
	return v
}

func (v ResponseHeaderPolicyValues) Validate() *SecurityHeaderValidationError {
	if validation := v.Headers.Validate(); validation != nil {
		copy := *validation
		copy.Field = "response_headers_" + strings.TrimPrefix(copy.Field, "security_headers_")
		return &copy
	}
	switch v.CSPTemplate {
	case "", ResponseHeadersCSPTemplateCustom, ResponseHeadersCSPTemplateGeneral, ResponseHeadersCSPTemplateStatic, ResponseHeadersCSPTemplateAPI:
	default:
		return &SecurityHeaderValidationError{Field: "response_headers_csp_template", Code: SecurityHeaderValidationTemplate}
	}
	if strings.TrimSpace(v.CSPConfig) == "" {
		return nil
	}
	if len(v.CSPConfig) > ResponseHeadersCSPConfigMaxBytes || !utf8.ValidString(v.CSPConfig) {
		return &SecurityHeaderValidationError{Field: "response_headers_csp_config", Code: SecurityHeaderValidationJSON}
	}
	var guided map[string]json.RawMessage
	if err := json.Unmarshal([]byte(v.CSPConfig), &guided); err != nil || guided == nil {
		return &SecurityHeaderValidationError{Field: "response_headers_csp_config", Code: SecurityHeaderValidationJSON}
	}
	return nil
}

func responseHeaderBoolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (p SecurityPolicy) ResponseHeaderPolicyValues() ResponseHeaderPolicyValues {
	return ResponseHeaderPolicyValues{
		Headers: SecurityHeaderValues{
			XContentTypeOptions:   p.ResponseHeadersXContentTypeOptions,
			ReferrerPolicy:        p.ResponseHeadersReferrerPolicy,
			XFrameOptions:         p.ResponseHeadersXFrameOptions,
			HSTSEnabled:           responseHeaderBoolInt(p.ResponseHeadersHSTSEnabled),
			HSTSMaxAge:            p.ResponseHeadersHSTSMaxAge,
			HSTSIncludeSubdomains: responseHeaderBoolInt(p.ResponseHeadersHSTSIncludeSubdomains),
			CSPMode:               p.ResponseHeadersCSPMode,
			CSPValue:              p.ResponseHeadersCSPValue,
		},
		CSPTemplate: p.ResponseHeadersCSPTemplate,
		CSPConfig:   p.ResponseHeadersCSPConfig,
	}
}

// RedirectManagedHeaders 是明文跳转通道（HTTP→HTTPS 301）的托管头口径：剔除
// Strict-Transport-Security（RFC 6797 §7.2 明文响应 MUST NOT 发射 HSTS，浏览器
// 亦忽略）与 CSP/Report-Only（301 无文档消费者，主机占位符头在跳转上无意义）；
// nosniff/XFO/Referrer-Policy 保留（Referrer-Policy 在 301 上决定跳转请求的
// Referer，正是隐私语义所在）。ManagedHeaders 仍是全部响应通道的单源口径；
// 本口径只表达「跳转子集」，两个跳转通道（:80 路由 static_response 与非标端口
// 监听包装器）共用，不另写头集。
func (v SecurityHeaderValues) RedirectManagedHeaders() map[string]string {
	headers := v.ManagedHeaders()
	delete(headers, "Strict-Transport-Security")
	delete(headers, "Content-Security-Policy")
	delete(headers, "Content-Security-Policy-Report-Only")
	return headers
}
