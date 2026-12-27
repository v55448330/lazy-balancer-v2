package handlers

import (
	"net/http"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

func TestLicense_featureCatalogListsAllFeaturesInCommunityAndPro(t *testing.T) {
	router, _, _ := setupLicenseTest(t)
	_, data, _ := licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	assertFeatureCatalogEntries(t, data)

	useCommunityEntitlement(t)
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	catalog := assertFeatureCatalogEntries(t, data)
	for _, raw := range catalog {
		entry := raw.(map[string]any)
		if entry["enabled"] != false {
			t.Errorf("community feature must be disabled: %+v", entry)
		}
	}
}

func assertFeatureCatalogEntries(t *testing.T, data map[string]any) []any {
	t.Helper()
	status := nested(t, data, "status")
	catalog, ok := status["feature_catalog"].([]any)
	// 目录 = entitlement.AllFeatures（顺序即展示顺序）：不再写死数字与清单副本。
	want := entitlement.AllFeatures
	if !ok || len(catalog) != len(want) {
		t.Fatalf("status.feature_catalog must contain %d entries: %#v", len(want), status["feature_catalog"])
	}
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
	router, _, rec := setupLicenseTest(t)
	// 开关可操作的前提是节点持有云端凭据（代理令牌）：离线授权节点没有云服务开关，
	// 由下方离线负例单独钉住。
	rec.token = "tok-1"

	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody)
	if code != http.StatusOK || data["cloud_opt_in"] != true {
		t.Fatalf("enable cloud opt-in: code=%d data=%v message=%v", code, data, message)
	}
	heartbeat := time.Date(2026, 12, 16, 2, 3, 4, 0, time.UTC)
	services.SetCloudAgentConnectionState("degraded", true, heartbeat, "cloud.timeout")
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["cloud_opt_in"] != true {
		t.Fatalf("GET cloud_opt_in = %#v", data["cloud_opt_in"])
	}
	if data["cloud_opt_in_available"] != true {
		t.Fatalf("GET cloud_opt_in_available = %#v（持有凭据的在线节点必须可操作）", data["cloud_opt_in_available"])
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

// 离线授权节点（已激活、无任何云端凭据）开启必须 409 且不落库：它没有云服务开关，
// 保存开启只会得到「已开启/未配置」的自相矛盾状态。
func TestLicense_cloudOptIn_offlineLicensedNodeIsRejectedWithoutWrites(t *testing.T) {
	router, _, _ := setupLicenseTest(t) // 默认专业版已激活、无凭据

	code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody)
	if code != http.StatusConflict || message[0] != "license.cloudOptInUnavailable" {
		t.Fatalf("离线授权节点开启应 409 license.cloudOptInUnavailable: %d %v", code, message)
	}
	var optIn int
	var consentVersion string
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0), COALESCE(cloud_consent_version,'') FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn, &consentVersion); err != nil {
		t.Fatal(err)
	}
	if optIn != 0 || consentVersion != "" {
		t.Fatalf("被拒的开启不得写开关或确认记录: opt_in=%d consent=%q", optIn, consentVersion)
	}
	if services.CloudOutboundAllowed() {
		t.Fatal("离线节点开启被拒后出站门必须仍关")
	}

	// 可用性投影：离线授权节点没有云服务开关——界面据此置灰。
	_, data, _ := licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["cloud_opt_in_available"] != false {
		t.Fatalf("GET cloud_opt_in_available = %#v（离线授权节点必须为 false）", data["cloud_opt_in_available"])
	}

	// 残留开启收敛：旧版本允许保存的 cloud_opt_in=1（离线节点上无法恢复的状态）
	// 必须在读取授权状态时收敛为关闭并级联，无需用户操作。
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version='v0' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	_, data, _ = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if data["cloud_opt_in"] != false {
		t.Fatalf("GET cloud_opt_in = %#v（离线节点残留开启必须被收敛）", data["cloud_opt_in"])
	}
	var residual int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&residual); err != nil {
		t.Fatal(err)
	}
	if residual != 0 {
		t.Fatalf("读取授权状态后残留 cloud_opt_in=%d, want 0", residual)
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
			router, _, rec := setupLicenseTest(t)
			rec.token = "tok-1" // 节点本地选择：在线形态（持有凭据）的主从节点都可操作开关
			if _, err := db.DB.Exec(`UPDATE global_config SET is_master=? WHERE id=1`, role.isMaster); err != nil {
				t.Fatalf("set node role: %v", err)
			}

			// Given an active import on either node role, the node-local write must
			// fast-fail without consuming the user's opt-in choice.
			closeWindow := beginImportWindowForTest(t)
			code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody)
			if code != http.StatusConflict || len(message) == 0 || message[0] != "backup.importInProgressSaveBasicSettings" {
				t.Fatalf("import-window opt-in: code=%d message=%v", code, message)
			}
			if services.CloudOptIn() {
				t.Fatal("import-window rejection must not persist opt-in")
			}

			// When the import closes, both master and slave retain their existing
			// node-local opt-in behavior; the guard is not a master-only role gate.
			closeWindow()
			code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody)
			if code != http.StatusOK || data["cloud_opt_in"] != true {
				t.Fatalf("post-import opt-in: code=%d data=%v message=%v", code, data, message)
			}
		})
	}
}

func TestLicense_cloudOptInRejectsCommunity(t *testing.T) {
	router, _, _ := setupLicenseTest(t)
	useCommunityEntitlement(t)
	code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/cloud-opt-in", currentCloudConsentBody)
	if code != http.StatusConflict || message[0] != "license.cloudOptInUnavailable" {
		t.Fatalf("community opt-in: code=%d message=%v", code, message)
	}
	if services.CloudOptIn() {
		t.Fatal("rejected opt-in must not persist")
	}
}
