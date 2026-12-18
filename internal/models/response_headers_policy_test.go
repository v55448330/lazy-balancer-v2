package models

import (
	"strings"
	"testing"
)

func TestResponseHeadersPolicyType_inferredOnlyFromResponseFeatures(t *testing.T) {
	// Given a policy with no request-stage features and one response header enabled.
	policy := &SecurityPolicy{ResponseHeadersXContentTypeOptions: SecurityHeadersNosniff}

	// When its features and type are inferred.
	features := PolicyTypeFeatures(policy)
	inferred := InferPolicyType(policy)

	// Then it is a response-header policy, not an empty WAF or mixed request policy.
	if !features.GResponse {
		t.Fatalf("response features = %+v, want GResponse", features)
	}
	if inferred != PolicyTypeResponseHeaders {
		t.Fatalf("inferred type = %q, want %q", inferred, PolicyTypeResponseHeaders)
	}
}

func TestResponseHeadersPolicyType_zeroRequestFeaturesDoNotBecomeMixed(t *testing.T) {
	// Given only response security configuration and an explicitly empty request side.
	policy := &SecurityPolicy{
		Mode:                                 "off",
		ResponseHeadersReferrerPolicy:        "no-referrer",
		ResponseHeadersCSPMode:               SecurityHeadersCSPReportOnly,
		ResponseHeadersCSPValue:              "default-src 'self'",
		ResponseHeadersCSPTemplate:           ResponseHeadersCSPTemplateGeneral,
		ResponseHeadersCSPConfig:             `{"defaultSrc":["self"]}`,
		ResponseHeadersHSTSEnabled:           false,
		ResponseHeadersHSTSMaxAge:            0,
		ResponseHeadersHSTSIncludeSubdomains: false,
	}

	// When inferring the type.
	// Then the response side alone determines the type.
	if got := InferPolicyType(policy); got != PolicyTypeResponseHeaders {
		t.Fatalf("InferPolicyType() = %q, want %q", got, PolicyTypeResponseHeaders)
	}
}

func TestSecurityHeaderValues_responsePolicyValidation(t *testing.T) {
	// Given the extended referrer value and boundary HSTS/CSP values.
	valid := SecurityHeaderValues{
		XContentTypeOptions: SecurityHeadersNosniff,
		ReferrerPolicy:      "no-referrer",
		XFrameOptions:       "SAMEORIGIN",
		HSTSEnabled:         1,
		HSTSMaxAge:          SecurityHeadersHSTSMaxAgeLimit,
		CSPMode:             SecurityHeadersCSPReportOnly,
		CSPValue:            "default-src 'self'",
	}
	if got := valid.Validate(); got != nil {
		t.Fatalf("valid response headers rejected: %v", got)
	}

	// When values exceed their documented domains.
	// Then validation rejects them instead of silently normalizing them away.
	for name, values := range map[string]SecurityHeaderValues{
		"referrer": {ReferrerPolicy: "origin"},
		"hsts max": {HSTSEnabled: 1, HSTSMaxAge: SecurityHeadersHSTSMaxAgeLimit + 1},
		"csp text": {CSPMode: SecurityHeadersCSPEnforce, CSPValue: strings.Repeat("x", SecurityHeadersCSPValueMaxBytes+1)},
	} {
		if got := values.Validate(); got == nil {
			t.Errorf("%s: invalid values accepted", name)
		}
	}
}

func TestResponseHeaderPolicyValues_guidedCSPValidationAndNormalization(t *testing.T) {
	// Given guided CSP state and its separately generated render text.
	values := ResponseHeaderPolicyValues{
		Headers:     SecurityHeaderValues{CSPMode: SecurityHeadersCSPReportOnly, CSPValue: "default-src 'self'"},
		CSPTemplate: ResponseHeadersCSPTemplateStatic,
		CSPConfig:   `{"defaultSrc":["self"],"scriptSrc":["self"]}`,
	}

	// When validated and normalized.
	if got := values.Validate(); got != nil {
		t.Fatalf("valid guided CSP rejected: %v", got)
	}
	normalized := values.Normalized()
	// Then both guided state and generated text survive for later editing/rendering.
	if normalized.CSPConfig != values.CSPConfig || normalized.Headers.CSPValue != values.Headers.CSPValue {
		t.Fatalf("guided CSP state lost: %+v", normalized)
	}

	// Invalid template/non-object JSON are rejected; empty guided config normalizes to an object.
	values.CSPTemplate = "unknown"
	if got := values.Validate(); got == nil {
		t.Fatal("unknown CSP template accepted")
	}
	values.CSPTemplate = ResponseHeadersCSPTemplateCustom
	values.CSPConfig = `[]`
	if got := values.Validate(); got == nil {
		t.Fatal("non-object CSP guided config accepted")
	}
	values.CSPConfig = ""
	if got := values.Normalized().CSPConfig; got != "{}" {
		t.Fatalf("empty CSP config normalized to %q, want {}", got)
	}
}
