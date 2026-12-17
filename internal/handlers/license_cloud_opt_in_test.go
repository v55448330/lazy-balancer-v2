package handlers

import (
	"net/http"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestLicense_featureCatalogListsAllFeaturesInCommunityAndPro(t *testing.T) {
	router, _, _ := setupLicenseTest(t)
	_, data, _ := licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	assertEightFeatureCatalogEntries(t, data)

	useCommunityEntitlement(t)
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	catalog := assertEightFeatureCatalogEntries(t, data)
	for _, raw := range catalog {
		entry := raw.(map[string]any)
		if entry["enabled"] != false {
			t.Errorf("community feature must be disabled: %+v", entry)
		}
	}
}

func assertEightFeatureCatalogEntries(t *testing.T, data map[string]any) []any {
	t.Helper()
	status := nested(t, data, "status")
	catalog, ok := status["feature_catalog"].([]any)
	if !ok || len(catalog) != 8 {
		t.Fatalf("status.feature_catalog must contain eight entries: %#v", status["feature_catalog"])
	}
	want := []string{"unlimited_nodes", "oidc", "commercial_waf", "commercial_ip", "cloud_mgmt", "security_audit", "auto_update", "crowd_telemetry"}
	for index, raw := range catalog {
		entry, ok := raw.(map[string]any)
		if !ok || entry["key"] != want[index] {
			t.Fatalf("catalog[%d] = %#v, want key %q", index, raw, want[index])
		}
		if entry["scope"] != "node" && entry["scope"] != "cloud" {
			t.Fatalf("catalog[%d] has invalid scope: %#v", index, entry)
		}
		if _, ok := entry["enabled"].(bool); !ok {
			t.Fatalf("catalog[%d].enabled must be boolean: %#v", index, entry)
		}
	}
	return catalog
}

func TestLicense_cloudOptInRoundTripAndConnectionContract(t *testing.T) {
	router, _, _ := setupLicenseTest(t)

	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true,"consent_version":"v1"}`)
	if code != http.StatusOK || data["cloud_opt_in"] != true {
		t.Fatalf("enable cloud opt-in: code=%d data=%v message=%v", code, data, message)
	}
	heartbeat := time.Date(2026, 12, 16, 2, 3, 4, 0, time.UTC)
	services.SetCloudAgentConnectionState("degraded", true, heartbeat, "cloud.timeout")
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["cloud_opt_in"] != true {
		t.Fatalf("GET cloud_opt_in = %#v", data["cloud_opt_in"])
	}
	connection := nested(t, data, "cloud_connection")
	if connection["state"] != "degraded" || connection["connected"] != true || connection["last_heartbeat_at"] != heartbeat.Format(time.RFC3339) || connection["last_error_key"] != "cloud.timeout" {
		t.Fatalf("cloud_connection = %+v", connection)
	}

	code, data, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":false}`)
	if code != http.StatusOK || data["cloud_opt_in"] != false {
		t.Fatalf("disable cloud opt-in: code=%d data=%v message=%v", code, data, message)
	}
	code, _, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `not-json`)
	if code != http.StatusBadRequest || message[0] != "common.invalidRequestParams" {
		t.Fatalf("malformed opt-in: code=%d message=%v", code, message)
	}
}

func TestLicense_cloudOptInImportWindowAndSlaveContract(t *testing.T) {
	for _, role := range []struct {
		name     string
		isMaster int
	}{
		{name: "master", isMaster: 1},
		{name: "slave", isMaster: 0},
	} {
		t.Run(role.name, func(t *testing.T) {
			router, _, _ := setupLicenseTest(t)
			if _, err := db.DB.Exec(`UPDATE global_config SET is_master=? WHERE id=1`, role.isMaster); err != nil {
				t.Fatalf("set node role: %v", err)
			}

			// Given an active import on either node role, the node-local write must
			// fast-fail without consuming the user's opt-in choice.
			closeWindow := beginImportWindowForTest(t)
			code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true,"consent_version":"v1"}`)
			if code != http.StatusConflict || len(message) == 0 || message[0] != "backup.importInProgressSaveBasicSettings" {
				t.Fatalf("import-window opt-in: code=%d message=%v", code, message)
			}
			if services.CloudOptIn() {
				t.Fatal("import-window rejection must not persist opt-in")
			}

			// When the import closes, both master and slave retain their existing
			// node-local opt-in behavior; the guard is not a master-only role gate.
			closeWindow()
			code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true,"consent_version":"v1"}`)
			if code != http.StatusOK || data["cloud_opt_in"] != true {
				t.Fatalf("post-import opt-in: code=%d data=%v message=%v", code, data, message)
			}
		})
	}
}

func TestLicense_cloudOptInRejectsCommunity(t *testing.T) {
	router, _, _ := setupLicenseTest(t)
	useCommunityEntitlement(t)
	code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", `{"enabled":true,"consent_version":"v1"}`)
	if code != http.StatusConflict || message[0] != "license.cloudOptInUnavailable" {
		t.Fatalf("community opt-in: code=%d message=%v", code, message)
	}
	if services.CloudOptIn() {
		t.Fatal("rejected opt-in must not persist")
	}
}
