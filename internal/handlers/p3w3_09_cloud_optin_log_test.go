package handlers

import (
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func p3w3_09_latestLicenseDetail(t *testing.T) string {
	t.Helper()
	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='更新' AND resource='授权' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("read latest license log detail: %v", err)
	}
	return detail
}

// 目标：关闭云服务时保留两类 Pro 自动更新开关，操作留痕不得声称已把它们「同时关闭」。
func TestP3W3_09_CloudCloseLogOmitsKeptAutoFlags(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"

	if code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody); code != http.StatusOK {
		t.Fatalf("enable cloud: code=%d data=%v message=%v", code, data, message)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=1, lazysoft_rule_packs_auto_update=1, lazysoft_ip_feed_auto_update=1 WHERE id=1`); err != nil {
		t.Fatalf("seed flags: %v", err)
	}

	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":false}`)
	if code != http.StatusOK {
		t.Fatalf("disable cloud: code=%d data=%v message=%v", code, data, message)
	}

	detail := p3w3_09_latestLicenseDetail(t)
	var ruleAuto, feedAuto, backupEnabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(lazysoft_rule_packs_auto_update,1), COALESCE(lazysoft_ip_feed_auto_update,1), COALESCE(cloud_backup_enabled,0) FROM global_config WHERE id=1`).Scan(&ruleAuto, &feedAuto, &backupEnabled); err != nil {
		t.Fatalf("read flags after close: %v", err)
	}
	if ruleAuto != 1 || feedAuto != 1 {
		t.Errorf("两类自动更新按裁定应保持开启，实际 rule=%d feed=%d", ruleAuto, feedAuto)
	}
	if strings.Contains(detail, "Lazy 规则库自动更新") || strings.Contains(detail, "Lazy 地址库自动更新") {
		t.Errorf("关闭记录谎称已同时关闭仍保持开启的自动更新：detail=%q, DB(rule,feed)=(%d,%d)", detail, ruleAuto, feedAuto)
	}
	if !strings.Contains(detail, "云备份") || backupEnabled != 0 {
		t.Errorf("真实关闭的云备份仍应记录在同时关闭列表并落库为 0：detail=%q backup_enabled=%d", detail, backupEnabled)
	}
}

// 正常对照：仅云备份开启时关闭云服务，记录如实写出「同时关闭：云备份」且云备份落库为 0。
func TestP3W3_09_CloudCloseLogStillListsClosedBackup(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody); code != http.StatusOK {
		t.Fatalf("enable cloud: code=%d message=%v", code, message)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=1, lazysoft_rule_packs_auto_update=0, lazysoft_ip_feed_auto_update=0 WHERE id=1`); err != nil {
		t.Fatalf("seed backup flag: %v", err)
	}
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":false}`); code != http.StatusOK {
		t.Fatalf("disable cloud: code=%d message=%v", code, message)
	}
	detail := p3w3_09_latestLicenseDetail(t)
	if !strings.Contains(detail, "同时关闭") || !strings.Contains(detail, "云备份") {
		t.Fatalf("真实关闭的云备份应出现在关闭详情中，got %q", detail)
	}
}
