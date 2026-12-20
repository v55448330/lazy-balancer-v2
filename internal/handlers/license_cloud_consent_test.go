package handlers

import (
	"fmt"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// currentCloudConsentBody 开启云服务的请求体，携带当前隐私文本版本——版本随文本递增，测试不写死。
var currentCloudConsentBody = fmt.Sprintf(`{"enabled":true,"consent_version":"%s"}`, services.CloudConsentTextVersion)

func TestLicenseCloudConsent_requiresConfirmationBeforeEnableAndAllowsWithdrawal(t *testing.T) {
	// Given a licensed node and both cloud consent routes.
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	router.GET("/api/v1/license/cloud-consent", h.LicenseCloudConsent)

	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/license/cloud-consent", "")
	if code != http.StatusOK || data["text_version"] != services.CloudConsentTextVersion || data["consented"] != nil {
		t.Fatalf("initial consent view: code=%d data=%v message=%v", code, data, message)
	}

	// Missing, malformed and stale confirmations never enable the service.
	for _, body := range []string{`{"enabled":true}`, `{"enabled":true,"consent_version":"v0"}`, `not-json`} {
		code, _, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", body)
		if code != http.StatusBadRequest {
			t.Fatalf("body %q: code=%d message=%v", body, code, message)
		}
		if body != "not-json" && message[0] != "license.cloudConsentRequired" {
			t.Fatalf("body %q: message=%v", body, message)
		}
		if services.CloudOptIn() {
			t.Fatalf("body %q enabled cloud without current consent", body)
		}
	}

	// When the current text is accepted, the enable response includes its persisted record.
	code, data, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true,"consent_version":"`+services.CloudConsentTextVersion+`","locale":"en"}`)
	if code != http.StatusOK || data["cloud_opt_in"] != true {
		t.Fatalf("enable: code=%d data=%v message=%v", code, data, message)
	}
	consent := nested(t, data, "consent")
	if consent["text_version"] != services.CloudConsentTextVersion || nested(t, consent, "consented")["locale"] != "en" {
		t.Fatalf("enable consent = %#v", consent)
	}
	if services.CrowdTelemetryStatus().OptIn {
		t.Fatal("cloud enablement must not enable crowd sharing")
	}

	// Disabling needs no new consent and retains the historical record for display/audit.
	code, data, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":false}`)
	if code != http.StatusOK || data["cloud_opt_in"] != false || services.CloudOptIn() {
		t.Fatalf("disable: code=%d data=%v message=%v", code, data, message)
	}
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license/cloud-consent", "")
	if nested(t, data, "consented")["version"] != services.CloudConsentTextVersion {
		t.Fatalf("withdrawal erased historical consent: %#v", data)
	}

	// A historical record does not bypass confirmation on a later enable attempt.
	code, _, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true}`)
	if code != http.StatusBadRequest || message[0] != "license.cloudConsentRequired" || services.CloudOptIn() {
		t.Fatalf("re-enable without consent: code=%d message=%v enabled=%v", code, message, services.CloudOptIn())
	}
}

// Given 节点已开启云服务。
// When 读取 GET /license。
// Then 带回当前隐私文本版本与「确认是否落后」：界面据此用当前版本发起开启请求，并在文本更新后
// 引导重新确认（不写死版本号）。
func TestLicenseStatus_reportsConsentTextVersionAndStaleState(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"

	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if code != http.StatusOK || data["consent_text_version"] != services.CloudConsentTextVersion || data["consent_stale"] != false {
		t.Fatalf("license status consent projection: code=%d data=%v message=%v", code, data, message)
	}

	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody); code != http.StatusOK {
		t.Fatalf("enable: code=%d message=%v", code, message)
	}
	if _, err := db.GetDB().Exec(`UPDATE lazysoft_crowd_state SET cloud_consent_version='v1' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["consent_stale"] != true || data["cloud_services_usable"] != false || data["cloud_opt_in"] != true {
		t.Fatalf("stale consent must pause cloud services while the switch stays on: %#v", data)
	}
	if data["consent_text_version"] != services.CloudConsentTextVersion {
		t.Fatalf("stale state must still advertise the current text version: %#v", data)
	}
}
