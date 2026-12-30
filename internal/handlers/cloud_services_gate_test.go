package handlers

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/services"
)

// Given 在线专业版节点已开启云服务、云备份与 Lazy 自动更新。When 关闭云服务。
// Then 数据外发/云备份类写接口仍以稳定键拒绝（专业版规则库更新不受云服务开关限制），
// 把依赖开关继续关掉仍然允许。
func TestCloudServicesOff_rejectsCloudFeatureWritesWithStableKey(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	router.PUT("/api/v1/license/managed-defense/auto-update", h.LicenseManagedDefenseAutoUpdate)
	router.PUT("/api/v1/settings/cloud-backup", h.UpdateCloudBackupSettings)
	router.POST("/api/v1/settings/cloud-backup/run", h.RunCloudBackupNow)

	// Given 云服务开启，云备份与两类自动更新已开。
	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody)
	if code != http.StatusOK || data["cloud_opt_in"] != true {
		t.Fatalf("enable cloud services: code=%d data=%v message=%v", code, data, message)
	}
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/settings/cloud-backup", `{"enabled":true,"frequency":"daily","time":"03:00","day":1,"keep":14,"sections":["rules"]}`},
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"rule_packs","auto_update":true}`},
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"ip_feed","auto_update":true}`},
	} {
		if code, _, message := licenseCall(t, router, call.method, call.path, call.body); code != http.StatusOK {
			t.Fatalf("cloud on: %s %s = %d %v", call.method, call.path, code, message)
		}
	}
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["cloud_backup_enabled"] != true || data["cloud_services_usable"] != true {
		t.Fatalf("cloud on: snapshot = backup %v usable %v, want true/true", data["cloud_backup_enabled"], data["cloud_services_usable"])
	}

	// When 关闭云服务。
	code, data, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":false}`)
	if code != http.StatusOK || data["cloud_opt_in"] != false {
		t.Fatalf("disable cloud services: code=%d data=%v message=%v", code, data, message)
	}
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["cloud_backup_enabled"] != false || data["cloud_services_usable"] != false {
		t.Fatalf("cloud off: snapshot = backup %v usable %v, want false/false", data["cloud_backup_enabled"], data["cloud_services_usable"])
	}

	// Then 数据外发与云备份类写接口仍 409 + license.cloudServicesOff。
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true,"consent_version":"` + services.CrowdConsentTextVersion + `"}`},
		{http.MethodPut, "/api/v1/settings/cloud-backup", `{"enabled":true,"frequency":"daily","time":"03:00","day":1,"keep":14,"sections":["rules"]}`},
		{http.MethodPost, "/api/v1/settings/cloud-backup/run", ""},
	} {
		code, _, message := licenseCall(t, router, call.method, call.path, call.body)
		if code != http.StatusConflict || message[0] != "license.cloudServicesOff" {
			t.Errorf("cloud off: %s %s = %d %v, want 409 license.cloudServicesOff", call.method, call.path, code, message)
		}
	}
	// And 专业版规则库与威胁地址库的自动更新开关不受云服务开关限制（2026-12-31 裁定）。
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"rule_packs","auto_update":true}`},
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"ip_feed","auto_update":true}`},
	} {
		if code, _, message := licenseCall(t, router, call.method, call.path, call.body); code != http.StatusOK {
			t.Errorf("cloud off: pro library auto-update %s must be allowed: %d %v", call.path, code, message)
		}
	}
	// And 手动立即更新接口也不得以 license.cloudServicesOff 拒绝（在线持凭据走同步执行）。
	if code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", ""); code == http.StatusConflict && len(message) > 0 && message[0] == "license.cloudServicesOff" {
		t.Errorf("cloud off: manual /license/sync must not be rejected with license.cloudServicesOff: %d %v", code, message)
	}

	// And 关闭方向仍然允许（幂等收敛），畸形请求仍是 400。
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"rule_packs","auto_update":false}`},
		{http.MethodPut, "/api/v1/settings/cloud-backup", `{"enabled":false,"frequency":"daily","time":"03:00","day":1,"keep":14,"sections":["rules"]}`},
	} {
		if code, _, message := licenseCall(t, router, call.method, call.path, call.body); code != http.StatusOK {
			t.Errorf("cloud off: turning a dependent off must stay allowed: %s %s = %d %v", call.method, call.path, code, message)
		}
	}
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"nope","auto_update":true}`); code != http.StatusBadRequest || message[0] != "common.invalidRequestParams" {
		t.Fatalf("unknown source must stay a 400: code=%d message=%v", code, message)
	}
}
