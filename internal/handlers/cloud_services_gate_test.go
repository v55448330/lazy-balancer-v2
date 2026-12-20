package handlers

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/services"
)

// Given 在线专业版节点已开启云服务、云备份与 Lazy 自动更新。When 关闭云服务。
// Then 依赖云服务的写接口一律以同一个稳定键拒绝（界面置灰之外的服务层纵深门），
// 把依赖开关继续关掉仍然允许。
func TestCloudServicesOff_rejectsCloudFeatureWritesWithStableKey(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	router.PUT("/api/v1/license/managed-defense/auto-update", h.LicenseManagedDefenseAutoUpdate)
	router.PUT("/api/v1/settings/cloud-backup", h.UpdateCloudBackupSettings)
	router.POST("/api/v1/settings/cloud-backup/run", h.RunCloudBackupNow)

	// Given 云服务开启，云备份与两类自动更新已开。
	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true,"consent_version":"v1"}`)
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

	// Then 依赖云服务的写接口一律 409 + license.cloudServicesOff。
	for _, call := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/license/sync", ""},
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"rule_packs","auto_update":true}`},
		{http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"ip_feed","auto_update":true}`},
		{http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true,"consent_version":"` + services.CrowdConsentTextVersion + `"}`},
		{http.MethodPut, "/api/v1/settings/cloud-backup", `{"enabled":true,"frequency":"daily","time":"03:00","day":1,"keep":14,"sections":["rules"]}`},
		{http.MethodPost, "/api/v1/settings/cloud-backup/run", ""},
	} {
		code, _, message := licenseCall(t, router, call.method, call.path, call.body)
		if code != http.StatusConflict || message[0] != "license.cloudServicesOff" {
			t.Errorf("cloud off: %s %s = %d %v, want 409 license.cloudServicesOff", call.method, call.path, code, message)
		}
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
