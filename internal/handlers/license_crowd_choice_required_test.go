package handlers

// 众包开关请求必须显式携带 opt_in 选择：缺字段或 null 不得被解释成「显式撤回」
// ——那会在调用方只是键名漂移或发了部分更新时静默撤回用户的自愿选择。显式
// true / false 两条路径行为不变。409 原因按「先授权、后离线、后开关」排序：
// 未激活或授权不含该能力的节点说明授权原因；已激活但没有云端凭据的离线授权
// 节点没有「云服务」开关，用专门的离线键；授权含能力、有凭据却没开云服务的
// 节点才是云服务原因。

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

func TestLicenseCrowdTelemetry_missingChoiceIsRejectedNotWithdrawn(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if err := services.ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}

	// When/Then: 缺字段与 null 都是「没有给出选择」，必须 400 稳定键，且不得撤回。
	for name, body := range map[string]string{
		"空对象":  `{}`,
		"null": `{"opt_in":null}`,
	} {
		code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", body)
		if code != http.StatusBadRequest || message[0] != "common.invalidRequestParams" {
			t.Fatalf("%s: 缺失选择应 400 common.invalidRequestParams: %d %v", name, code, message)
		}
	}
	if state := services.CrowdTelemetryStatus(); !state.OptIn || state.Consent.Version != services.CrowdConsentTextVersion {
		t.Fatalf("缺失选择不得撤回众包上报: %+v", state)
	}

	// 显式 false：照常撤回（既有行为不变）。
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":false}`); code != http.StatusOK {
		t.Fatalf("显式撤回应 200: %d %v", code, message)
	}
	if state := services.CrowdTelemetryStatus(); state.OptIn {
		t.Fatalf("显式撤回应落库: %+v", state)
	}

	// 显式 true：照常开启（携带当前文本版本）。
	body := `{"opt_in":true,"consent_version":"` + services.CrowdConsentTextVersion + `","locale":"zh-CN"}`
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", body); code != http.StatusOK {
		t.Fatalf("显式开启应 200: %d %v", code, message)
	}
	if state := services.CrowdTelemetryStatus(); !state.OptIn {
		t.Fatalf("显式开启应落库: %+v", state)
	}
}

func TestLicenseCrowdTelemetry_unavailableReasonNamesLicenseOfflineThenSwitch(t *testing.T) {
	router, _, rec := setupLicenseTest(t)

	// 社区版：授权原因。
	useCommunityEntitlement(t)
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true}`); code != http.StatusConflict || message[0] != "license.crowdTelemetryUnavailable" {
		t.Fatalf("社区版应 409 license.crowdTelemetryUnavailable: %d %v", code, message)
	}

	// 离线授权（已激活、无任何云端凭据）：它没有云服务开关，不得误报「云服务已关闭」。
	entitlement.SetProvider(rec)
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true}`); code != http.StatusConflict || message[0] != "license.offlineLicensedNoSync" {
		t.Fatalf("离线授权节点应 409 license.offlineLicensedNoSync: %d %v", code, message)
	}
	if state := services.CrowdTelemetryStatus(); state.OptIn || state.Consent.Version != "" {
		t.Fatalf("被拒的开启不得改动任何状态: %+v", state)
	}

	// 在线节点（有凭据）但云服务未开启：云服务原因。
	rec.token = "tok-1"
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true}`); code != http.StatusConflict || message[0] != "license.cloudServicesOff" {
		t.Fatalf("云服务关闭应 409 license.cloudServicesOff: %d %v", code, message)
	}

	// 离线授权节点的显式撤回照常可用（停止上报不需要凭据）。
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET opt_in=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":false}`); code != http.StatusOK {
		t.Fatalf("离线节点显式撤回应 200: %d %v", code, message)
	}
	if state := services.CrowdTelemetryStatus(); state.OptIn {
		t.Fatalf("离线节点撤回应落库: %+v", state)
	}
}
