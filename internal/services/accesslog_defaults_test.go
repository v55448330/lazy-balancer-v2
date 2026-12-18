package services

import "testing"

// NULL 默认关闭时渲染必须忽略残留格式；显式开启后同一格式必须恢复生效。
func TestGenerateCaddyConfig_accessLogJSONNullUsesNativeJSON(t *testing.T) {
	_, database := newClusterTestService(t)
	seedGenerationRule(t, database, "lb_logdefault", false)
	if _, err := database.Exec(`UPDATE lb_rules SET log_enabled=1 WHERE caddy_id='lb_logdefault'`); err != nil {
		t.Fatalf("enable rule log: %v", err)
	}
	if _, err := database.Exec(`UPDATE global_config SET access_log_json=NULL, access_log_format='request>remote_ip -> src' WHERE id=1`); err != nil {
		t.Fatalf("seed NULL toggle with stale format: %v", err)
	}

	cfg := generateCaddyConfigFromStore(database)
	logging := cfg["logging"].(map[string]interface{})
	logs := logging["logs"].(map[string]interface{})
	entry := logs["rule_lb_logdefault"].(map[string]interface{})
	encoder := entry["encoder"].(map[string]interface{})
	if _, ok := encoderFields(t, encoder)["request>remote_ip"]; ok {
		t.Fatal("NULL access_log_json must use native JSON, not a stale custom mapping")
	}

	if _, err := database.Exec(`UPDATE global_config SET access_log_json=1 WHERE id=1`); err != nil {
		t.Fatalf("enable custom JSON explicitly: %v", err)
	}
	cfg = generateCaddyConfigFromStore(database)
	logging = cfg["logging"].(map[string]interface{})
	logs = logging["logs"].(map[string]interface{})
	entry = logs["rule_lb_logdefault"].(map[string]interface{})
	encoder = entry["encoder"].(map[string]interface{})
	if _, ok := encoderFields(t, encoder)["request>remote_ip"]; !ok {
		t.Fatal("explicit access_log_json=true must still apply the custom mapping")
	}
}
