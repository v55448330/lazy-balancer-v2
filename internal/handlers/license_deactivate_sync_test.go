package handlers

import (
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestLicenseDeactivate_syncsCloudUnbindBeforeLocal(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "agent-token-online-1"
	fc := newFakeCloud(t, http.StatusOK, `{"deactivated":true}`)
	h.cfg.LazySoftCloudURL = fc.server.URL
	// Ensure cloud_opt_in is 1 beforehand so we verify it gets turned off after deactivate
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1 WHERE id=1`); err != nil {
		t.Fatalf("seed cloud_opt_in: %v", err)
	}

	code, _, _ := licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", `{}`)
	if code != http.StatusOK {
		t.Fatalf("deactivate with reachable cloud should return 200, got %d", code)
	}
	if fc.hits.Load() != 1 {
		t.Fatalf("must call cloud /edge/deactivate once before local clear, got %d hits", fc.hits.Load())
	}
	path, authHdr, body := fc.lastRequest()
	if path != "/api/v1/edge/deactivate" || !strings.HasPrefix(authHdr, "Bearer ") || len(authHdr) <= len("Bearer ") {
		t.Fatalf("unexpected cloud deactivate request: path=%s auth=%s body=%s", path, authHdr, body)
	}
	if rec.deactivated != 1 {
		t.Fatalf("local Deactivate must run after cloud unbind succeeds, count=%d", rec.deactivated)
	}
	var optIn int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn); err != nil {
		t.Fatal(err)
	}
	if optIn != 0 {
		t.Fatalf("cloud_opt_in must be reset to 0 on license deactivate, got %d", optIn)
	}
}

func TestLicenseDeactivate_cloudUnreachableBlocksByDefault(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "agent-token-online-2"
	fc := newFakeCloud(t, http.StatusInternalServerError, `{"error":{"code":"internal","message":"boom"}}`)
	h.cfg.LazySoftCloudURL = fc.server.URL

	// Default (cloud_sync omitted => true) must refuse silent local-only clear when cloud fails
	code, bodyMap, _ := licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", `{}`)
	if code != http.StatusBadGateway {
		t.Fatalf("cloud unreachable must return 502, got %d body=%v", code, bodyMap)
	}
	if rec.deactivated != 0 {
		t.Fatal("local Deactivate must NOT run when cloud unbind failed and cloud_sync was not explicitly false")
	}

	// Explicit cloud_sync=false allows user-confirmed local-only clear even when cloud is down
	code, _, _ = licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", `{"cloud_sync":false}`)
	if code != http.StatusOK || rec.deactivated != 1 {
		t.Fatalf("explicit cloud_sync=false must clear locally, got code=%d deactivated=%d", code, rec.deactivated)
	}
}

func TestLicenseDeactivate_offlineNoTokenClearsLocallyWithoutCloudCall(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "" // offline activated license has no AgentToken
	fc := newFakeCloud(t, http.StatusOK, `{}`)
	h.cfg.LazySoftCloudURL = fc.server.URL

	code, _, _ := licenseCall(t, router, http.MethodPost, "/api/v1/license/deactivate", `{}`)
	if code != http.StatusOK || rec.deactivated != 1 {
		t.Fatalf("offline license without AgentToken must deactivate locally, code=%d count=%d", code, rec.deactivated)
	}
	if fc.hits.Load() != 0 {
		t.Fatalf("offline license without token must not call cloud, got %d hits", fc.hits.Load())
	}
}
