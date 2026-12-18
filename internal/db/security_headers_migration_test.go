package db

import "testing"

// 新增响应安全头列必须随新库/迁移默认关闭，存量规则不得被隐式改写。
func TestLbRuleSecurityHeaders_defaultOff(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,strategy,enabled)
		VALUES ('lb_headers_default','headers default','http','headers.example.test',18080,'weighted_round_robin',1)`); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	var contentType, referrer, frame, cspMode, cspValue string
	var hstsEnabled, hstsMaxAge, hstsSubdomains int
	if err := database.QueryRow(`SELECT security_headers_x_content_type_options,
		security_headers_referrer_policy, security_headers_x_frame_options,
		security_headers_hsts_enabled, security_headers_hsts_max_age,
		security_headers_hsts_include_subdomains, security_headers_csp_mode,
		security_headers_csp_value FROM lb_rules WHERE caddy_id='lb_headers_default'`).Scan(
		&contentType, &referrer, &frame, &hstsEnabled, &hstsMaxAge, &hstsSubdomains, &cspMode, &cspValue); err != nil {
		t.Fatalf("read security-header defaults: %v", err)
	}
	if contentType != "off" || referrer != "off" || frame != "off" || cspMode != "off" || cspValue != "" ||
		hstsEnabled != 0 || hstsMaxAge != 0 || hstsSubdomains != 0 {
		t.Fatalf("security headers must default off: %q %q %q %d %d %d %q %q",
			contentType, referrer, frame, hstsEnabled, hstsMaxAge, hstsSubdomains, cspMode, cspValue)
	}
}
