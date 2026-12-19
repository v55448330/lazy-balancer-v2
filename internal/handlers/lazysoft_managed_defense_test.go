package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestLicenseManagedDefenseAutoUpdate_persistsAndReturnsSourceFlags(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	router.PUT("/api/v1/license/managed-defense/auto-update", h.LicenseManagedDefenseAutoUpdate)

	// Given the shared managed-defense API. When one source is disabled.
	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"rule_packs","auto_update":false}`)
	// Then the response and a fresh /license read expose the persisted source choice.
	if code != http.StatusOK {
		t.Fatalf("update source flag: code=%d message=%v", code, message)
	}
	rulePacks := nested(t, data, "rule_packs")
	if rulePacks["auto_update"] != false || rulePacks["auto_update_known"] != true {
		t.Fatalf("rule pack flag response=%v", rulePacks)
	}
	code, data, message = licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if code != http.StatusOK {
		t.Fatalf("read license: code=%d message=%v", code, message)
	}
	managed := nested(t, data, "managed_defense")
	if nested(t, managed, "rule_packs")["auto_update"] != false || nested(t, managed, "ip_feed")["auto_update"] != true {
		t.Fatalf("source flags did not persist independently: %v", managed)
	}

	code, _, _ = licenseCall(t, router, http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"unknown","auto_update":true}`)
	if code != http.StatusBadRequest {
		t.Fatalf("unknown source code=%d, want 400", code)
	}
}

func TestLicenseManagedDefenseAutoUpdate_auditDetailRecordsSourceAndValue(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	if err := db.InitializeAuditDB(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	router.PUT("/api/v1/license/managed-defense/auto-update", h.LicenseManagedDefenseAutoUpdate)

	// Given a successful source flag change. When the operator audit entry is read back.
	code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/managed-defense/auto-update", `{"source":"ip_feed","auto_update":false}`)
	if code != http.StatusOK {
		t.Fatalf("update source flag: code=%d message=%v", code, message)
	}
	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='更新' AND resource='授权' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}

	// Then the entry names both the source and the resulting value: "who disabled which
	// auto-update" must be answerable from the audit log alone.
	if !strings.Contains(detail, "ip_feed") || !strings.Contains(detail, "false") {
		t.Fatalf("audit detail=%q, want the source and the resulting auto_update value", detail)
	}
}
func TestListBuiltinThreatLists_exposesStableLazyReferencesAndRawVersion(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	router.GET("/api/v1/security/threat-lists/builtin", h.ListBuiltinThreatLists)
	for _, item := range db.CommercialSystemLists() {
		if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,system) VALUES (?,'',1)`, item.Name); err != nil {
			t.Fatal(err)
		}
	}
	const rawVersion = "2026.12.18.0915"
	if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version=?,generated_at='2026-12-18T09:15:00Z',tier1_count=7,tier2_count=3,synced_at='2026-12-18 09:15:01' WHERE id=1`, rawVersion); err != nil {
		t.Fatal(err)
	}
	// installed 同时要求本地名单文件在位：已安装的夹具须带上两级名单文件。
	restoreWaf := services.OverrideThreatWafDirForTest(t.TempDir())
	defer restoreWaf()
	writeLazyTierFilesForTest(t)

	// Given installed Lazy content. When the policy selector reads its builtin catalog.
	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/security/threat-lists/builtin", "")
	// Then both stable tier keys carry their real reference IDs, counts and unshortened version.
	if code != http.StatusOK {
		t.Fatalf("builtin catalog: code=%d message=%v", code, message)
	}
	if data["professional"] != true || data["licensed"] != true || data["installed"] != true {
		t.Fatalf("availability state=%v", data)
	}
	lists, ok := data["lists"].([]any)
	if !ok || len(lists) != 2 {
		t.Fatalf("lists=%v, want two tiers", data["lists"])
	}
	for i, raw := range lists {
		item := raw.(map[string]any)
		wantName := fmt.Sprintf("lazysoft-cloud-tier%d", i+1)
		if item["name"] != wantName || item["list_id"] == float64(0) || item["version"] != rawVersion {
			t.Fatalf("tier %d identity/version=%v", i+1, item)
		}
		wantCount := float64(7)
		if i == 1 {
			wantCount = 3
		}
		if item["entry_count"] != wantCount {
			t.Fatalf("tier %d count=%v, want %v", i+1, item["entry_count"], wantCount)
		}
	}
}
