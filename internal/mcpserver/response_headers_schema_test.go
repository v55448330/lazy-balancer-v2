package mcpserver

import (
	"strings"
	"testing"
)

func TestSecurityPolicyToolSchemas_responseHeadersFields(t *testing.T) {
	fields := []string{
		"response_headers_x_content_type_options", "response_headers_referrer_policy", "response_headers_x_frame_options",
		"response_headers_hsts_enabled", "response_headers_hsts_max_age", "response_headers_hsts_include_subdomains",
		"response_headers_csp_mode", "response_headers_csp_value", "response_headers_csp_template", "response_headers_csp_config",
	}
	for tool, schema := range map[string]string{"create": createSecurityPolicySchema, "update": updateSecurityPolicySchema} {
		properties := decodeRuleSchema(t, tool, schema)
		for _, field := range fields {
			if _, ok := properties[field]; !ok {
				t.Errorf("%s policy schema missing %s", tool, field)
			}
		}
		if !strings.Contains(schema, `"response_headers"`) {
			t.Errorf("%s policy_type schema does not expose response_headers", tool)
		}
	}
}

func TestRuleToolSchemas_retiredSecurityHeadersAbsent(t *testing.T) {
	for tool, schema := range map[string]string{"create": createRuleSchema, "update": updateRuleSchema} {
		properties := decodeRuleSchema(t, tool, schema)
		for field := range properties {
			if strings.HasPrefix(field, "security_headers_") {
				t.Errorf("%s rule schema still exposes retired %s", tool, field)
			}
		}
	}
}
