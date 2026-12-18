package models

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	SecurityHeadersOff               = "off"
	SecurityHeadersCSPReportOnly     = "report-only"
	SecurityHeadersCSPEnforce        = "enforce"
	SecurityHeadersHSTSMaxAgeLimit   = 63072000
	SecurityHeadersCSPValueMaxBytes  = 4096
	SecurityHeaderValidationEnum     = "enum"
	SecurityHeaderValidationBoolean  = "boolean"
	SecurityHeaderValidationBounds   = "bounds"
	SecurityHeaderValidationRequired = "required"
	SecurityHeaderValidationCSP      = "csp"
)

// SecurityHeaderValues 是规则级响应安全头八列的值视图。字段名与
// LbRule/CreateRuleRequest/UpdateRuleRequest 的扁平列一一对应；校验与归一
// 在此单源实现，REST、备份/集群传输与 Caddy 渲染不得各自发明值域。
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
		{"security_headers_referrer_policy", v.ReferrerPolicy, []string{"off", "strict-origin-when-cross-origin"}},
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

func (v SecurityHeaderValues) applyToRule(rule *LbRule) {
	rule.SecurityHeadersXContentTypeOptions = v.XContentTypeOptions
	rule.SecurityHeadersReferrerPolicy = v.ReferrerPolicy
	rule.SecurityHeadersXFrameOptions = v.XFrameOptions
	rule.SecurityHeadersHSTSEnabled = v.HSTSEnabled
	rule.SecurityHeadersHSTSMaxAge = v.HSTSMaxAge
	rule.SecurityHeadersHSTSIncludeSubdomains = v.HSTSIncludeSubdomains
	rule.SecurityHeadersCSPMode = v.CSPMode
	rule.SecurityHeadersCSPValue = v.CSPValue
}

// SecurityHeaderValues 返回规则存量的原始八列视图。
func (r LbRule) SecurityHeaderValues() SecurityHeaderValues {
	return SecurityHeaderValues{
		XContentTypeOptions: r.SecurityHeadersXContentTypeOptions, ReferrerPolicy: r.SecurityHeadersReferrerPolicy,
		XFrameOptions: r.SecurityHeadersXFrameOptions, HSTSEnabled: r.SecurityHeadersHSTSEnabled,
		HSTSMaxAge: r.SecurityHeadersHSTSMaxAge, HSTSIncludeSubdomains: r.SecurityHeadersHSTSIncludeSubdomains,
		CSPMode: r.SecurityHeadersCSPMode, CSPValue: r.SecurityHeadersCSPValue,
	}
}

// NormalizeSecurityHeaders 将规则存量八列收敛为规范形态；非法枚举不归一。
func (r *LbRule) NormalizeSecurityHeaders() {
	v := r.SecurityHeaderValues().Normalized()
	v.applyToRule(r)
}

func (r CreateRuleRequest) SecurityHeaderValues() SecurityHeaderValues {
	return SecurityHeaderValues{
		XContentTypeOptions: r.SecurityHeadersXContentTypeOptions, ReferrerPolicy: r.SecurityHeadersReferrerPolicy,
		XFrameOptions: r.SecurityHeadersXFrameOptions, HSTSEnabled: r.SecurityHeadersHSTSEnabled,
		HSTSMaxAge: r.SecurityHeadersHSTSMaxAge, HSTSIncludeSubdomains: r.SecurityHeadersHSTSIncludeSubdomains,
		CSPMode: r.SecurityHeadersCSPMode, CSPValue: r.SecurityHeadersCSPValue,
	}
}

func (r *CreateRuleRequest) NormalizeSecurityHeaders() {
	v := r.SecurityHeaderValues().Normalized()
	r.SecurityHeadersXContentTypeOptions = v.XContentTypeOptions
	r.SecurityHeadersReferrerPolicy = v.ReferrerPolicy
	r.SecurityHeadersXFrameOptions = v.XFrameOptions
	r.SecurityHeadersHSTSEnabled = v.HSTSEnabled
	r.SecurityHeadersHSTSMaxAge = v.HSTSMaxAge
	r.SecurityHeadersHSTSIncludeSubdomains = v.HSTSIncludeSubdomains
	r.SecurityHeadersCSPMode = v.CSPMode
	r.SecurityHeadersCSPValue = v.CSPValue
}

// SecurityHeaderValues 返回部分更新请求已合并字段的原始视图。调用方须先
// 完成 nil=保留存量的合并；本方法对未合并 nil 使用零值，不产生第二套合并语义。
func (r UpdateRuleRequest) SecurityHeaderValues() SecurityHeaderValues {
	v := SecurityHeaderValues{}
	if r.SecurityHeadersXContentTypeOptions != nil {
		v.XContentTypeOptions = *r.SecurityHeadersXContentTypeOptions
	}
	if r.SecurityHeadersReferrerPolicy != nil {
		v.ReferrerPolicy = *r.SecurityHeadersReferrerPolicy
	}
	if r.SecurityHeadersXFrameOptions != nil {
		v.XFrameOptions = *r.SecurityHeadersXFrameOptions
	}
	if r.SecurityHeadersHSTSEnabled != nil {
		v.HSTSEnabled = *r.SecurityHeadersHSTSEnabled
	}
	if r.SecurityHeadersHSTSMaxAge != nil {
		v.HSTSMaxAge = *r.SecurityHeadersHSTSMaxAge
	}
	if r.SecurityHeadersHSTSIncludeSubdomains != nil {
		v.HSTSIncludeSubdomains = *r.SecurityHeadersHSTSIncludeSubdomains
	}
	if r.SecurityHeadersCSPMode != nil {
		v.CSPMode = *r.SecurityHeadersCSPMode
	}
	if r.SecurityHeadersCSPValue != nil {
		v.CSPValue = *r.SecurityHeadersCSPValue
	}
	return v
}

// NormalizeSecurityHeaders 归一已合并的部分更新；nil 仍保持 nil，避免在合并
// 前的其他调用形态中把省略误改成显式写入。
func (r *UpdateRuleRequest) NormalizeSecurityHeaders() {
	v := r.SecurityHeaderValues().Normalized()
	if r.SecurityHeadersXContentTypeOptions != nil {
		*r.SecurityHeadersXContentTypeOptions = v.XContentTypeOptions
	}
	if r.SecurityHeadersReferrerPolicy != nil {
		*r.SecurityHeadersReferrerPolicy = v.ReferrerPolicy
	}
	if r.SecurityHeadersXFrameOptions != nil {
		*r.SecurityHeadersXFrameOptions = v.XFrameOptions
	}
	if r.SecurityHeadersHSTSEnabled != nil {
		*r.SecurityHeadersHSTSEnabled = v.HSTSEnabled
	}
	if r.SecurityHeadersHSTSMaxAge != nil {
		*r.SecurityHeadersHSTSMaxAge = v.HSTSMaxAge
	}
	if r.SecurityHeadersHSTSIncludeSubdomains != nil {
		*r.SecurityHeadersHSTSIncludeSubdomains = v.HSTSIncludeSubdomains
	}
	if r.SecurityHeadersCSPMode != nil {
		*r.SecurityHeadersCSPMode = v.CSPMode
	}
	if r.SecurityHeadersCSPValue != nil {
		*r.SecurityHeadersCSPValue = v.CSPValue
	}
}
