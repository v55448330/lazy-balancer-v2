package handlers

import "testing"

// 禁用规则仍保留 TLS 配置；HSTS 校验不得把 enabled=false 误当成 enable_tls=false。
func TestValidateV2BackupRules_disabledTLSRuleWithHSTSRemainsRestorable(t *testing.T) {
	tables := ruleTablesShared()
	rule := tables["lb_rules"][0]
	rule["enabled"] = 0
	rule["enable_tls"] = 1
	rule["security_headers_hsts_enabled"] = 1
	rule["security_headers_hsts_max_age"] = 31536000
	if err := validateV2BackupRules(tables); err != nil {
		t.Fatalf("valid disabled TLS+HSTS rule must survive backup validation: %v", err)
	}
}
