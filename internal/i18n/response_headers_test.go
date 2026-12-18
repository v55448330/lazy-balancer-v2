package i18n

import (
	"strings"
	"testing"
)

func TestResponseHeadersMessageCatalog(t *testing.T) {
	cases := []struct {
		key  string
		args []any
		want string
	}{
		{"security.responseHeadersInvalid", []any{"response_headers_csp_mode", "enum", "off/enforce"}, "response_headers_csp_mode"},
		{"security.responseHeadersPolicyConflict", []any{"lb_a", 7, "baseline"}, "baseline"},
		{"security.responseHeadersHSTSTLSRequired", []any{"lb_a"}, "TLS"},
		{"security.splitResponseHeadersUnsupported", nil, "响应安全头"},
	}
	for _, testCase := range cases {
		message, _ := Text(testCase.key, testCase.args...)
		if message == testCase.key || !strings.Contains(message, testCase.want) {
			t.Errorf("%s message=%q, want catalog text containing %q", testCase.key, message, testCase.want)
		}
	}
}
