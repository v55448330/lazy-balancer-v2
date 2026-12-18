package models

import "testing"

func TestSecurityHeaderValues_rejectsAllControlRunes(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
	}{
		{"C0", "default-src 'self'\x00"},
		{"DEL", "default-src 'self'\x7f"},
		{"C1", "default-src 'self'\u0085"},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := SecurityHeaderValues{CSPMode: SecurityHeadersCSPReportOnly, CSPValue: test.value}
			validation := values.Validate()
			if validation == nil || validation.Field != "security_headers_csp_value" {
				t.Fatalf("control rune must be rejected: %q validation=%+v", test.value, validation)
			}
		})
	}
	values := SecurityHeaderValues{CSPMode: SecurityHeadersCSPReportOnly, CSPValue: "default-src 'self'; object-src 'none'"}
	if validation := values.Validate(); validation != nil {
		t.Fatalf("valid CSP rejected: %+v", validation)
	}
}
