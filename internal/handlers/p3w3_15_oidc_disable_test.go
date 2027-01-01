package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestP3OIDCUnentitledCanDisableSavedConfig(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	storeUsableOIDCConfig(t, idp)

	rec := doOIDCRequest(t, router, http.MethodPut, "/api/v1/settings/oidc", `{"enabled":false}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("entitled PUT enabled:false should return 200, got %d %s", rec.Code, rec.Body.String())
	}
	if data := responseData(t, doOIDCRequest(t, router, http.MethodGet, "/api/v1/settings/oidc", "")); data["enabled"] != false {
		t.Fatalf("entitled PUT enabled:false did not persist enabled=false in GET: %v", data)
	}

	storeUsableOIDCConfig(t, idp)
	useCommunityEntitlement(t)

	pub := doOIDCRequest(t, router, http.MethodGet, "/api/v1/auth/oidc/status", "")
	if data := responseData(t, pub); data["enabled"] != false {
		t.Fatalf("precondition: public oidc status must be enabled=false without entitlement, got %v", data)
	}
	settingsGet := doOIDCRequest(t, router, http.MethodGet, "/api/v1/settings/oidc", "")
	if settingsGet.Code != http.StatusOK || responseData(t, settingsGet)["enabled"] != true || responseData(t, settingsGet)["pro_feature_available"] != false {
		t.Fatalf("precondition: GET settings must return enabled=true and pro_feature_available=false, got %d %s", settingsGet.Code, settingsGet.Body.String())
	}

	rec = doOIDCRequest(t, router, http.MethodPut, "/api/v1/settings/oidc", `{"enabled":false}`)
	var body struct {
		MessageKey string `json:"message_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusOK {
		t.Fatalf("unentitled admin must be able to save disable (enabled:false) of saved OIDC config: got status=%d message_key=%q body=%s", rec.Code, body.MessageKey, rec.Body.String())
	}
	afterGet := doOIDCRequest(t, router, http.MethodGet, "/api/v1/settings/oidc", "")
	if data := responseData(t, afterGet); data["enabled"] != false {
		t.Fatalf("after unentitled disable save, GET settings enabled=%v want false", data["enabled"])
	}

	reEnable := doOIDCRequest(t, router, http.MethodPut, "/api/v1/settings/oidc", `{"enabled":true}`)
	if reEnable.Code != http.StatusForbidden {
		t.Fatalf("re-enabling OIDC without entitlement must still be refused with 403, got %d", reEnable.Code)
	}
}

func TestP3OIDCCommunityDeleteConfigControl(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	storeUsableOIDCConfig(t, idp)
	useCommunityEntitlement(t)

	rec := doOIDCRequest(t, router, http.MethodDelete, "/api/v1/settings/oidc", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("unentitled DELETE of saved OIDC config is the existing allowed clearing path, got %d %s", rec.Code, rec.Body.String())
	}
	data := responseData(t, doOIDCRequest(t, router, http.MethodGet, "/api/v1/settings/oidc", ""))
	if data["enabled"] != false {
		t.Fatalf("after unentitled DELETE, settings enabled=%v want false", data["enabled"])
	}
}
