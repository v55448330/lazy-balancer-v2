package handlers

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/services"
)

func TestLicenseActivate_resultMarksFirstCommunityToProWithoutEnablingServices(t *testing.T) {
	// Given a Community node with both outbound services disabled.
	router, h, rec := setupLicenseTest(t)
	rec.inactive = true
	cloud := newFakeCloud(t, http.StatusOK, `{"license":{"format_version":1,"signature_b64":"sig"},"agent_token":"tok-1","node_id":"node_1"}`)
	setLicenseCloud(t, h, cloud)

	// When the first online activation succeeds.
	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)

	// Then the response identifies the transition, without opting in to either service.
	if code != http.StatusOK {
		t.Fatalf("activate: code=%d message=%v", code, message)
	}
	activation := nested(t, data, "activation")
	if activation["method"] != "online" || activation["first_community_to_pro"] != true {
		t.Fatalf("activation result = %#v", activation)
	}
	if services.CloudOptIn() || services.CrowdTelemetryStatus().OptIn {
		t.Fatalf("activation must not enable cloud or crowd sharing: cloud=%v crowd=%v", services.CloudOptIn(), services.CrowdTelemetryStatus().OptIn)
	}
}

func TestLicenseImportOffline_resultMarksFirstCommunityToProWithoutEnablingServices(t *testing.T) {
	// Given a Community node importing its first offline Pro pack.
	router, _, rec := setupLicenseTest(t)
	rec.inactive = true

	// When the offline import succeeds.
	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", `{"format_version":1,"license":{"signature_b64":"sig"},"rule_packs":[],"ip_feed":{}}`)

	// Then the same activation contract identifies an offline first transition.
	if code != http.StatusOK {
		t.Fatalf("offline import: code=%d message=%v", code, message)
	}
	activation := nested(t, data, "activation")
	if activation["method"] != "offline" || activation["first_community_to_pro"] != true {
		t.Fatalf("activation result = %#v", activation)
	}
	if services.CloudOptIn() || services.CrowdTelemetryStatus().OptIn {
		t.Fatalf("offline import must not enable cloud or crowd sharing: cloud=%v crowd=%v", services.CloudOptIn(), services.CrowdTelemetryStatus().OptIn)
	}
}

func TestLicenseImportOffline_resultDoesNotMarkProRefreshAsFirstActivation(t *testing.T) {
	// Given an already active Pro node importing a refreshed offline pack.
	router, _, _ := setupLicenseTest(t)

	// When the import succeeds.
	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/offline", `{"format_version":1,"license":{"signature_b64":"sig"}}`)

	// Then this is not a first Community-to-Pro onboarding event.
	if code != http.StatusOK {
		t.Fatalf("offline refresh: code=%d message=%v", code, message)
	}
	activation := nested(t, data, "activation")
	if activation["method"] != "offline" || activation["first_community_to_pro"] != false {
		t.Fatalf("offline refresh activation result = %#v", activation)
	}
}

func TestLicenseActivate_resultDoesNotMarkProRenewalAsFirstActivation(t *testing.T) {
	// Given an already active Pro node renewing online.
	router, h, _ := setupLicenseTest(t)
	cloud := newFakeCloud(t, http.StatusOK, `{"license":{"format_version":1,"signature_b64":"sig"}}`)
	setLicenseCloud(t, h, cloud)

	// When activation succeeds again.
	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/activate", `{"license_key":"LBPRO-KEY"}`)

	// Then this is not a Community-to-Pro onboarding event.
	if code != http.StatusOK {
		t.Fatalf("renew: code=%d message=%v", code, message)
	}
	activation := nested(t, data, "activation")
	if activation["method"] != "online" || activation["first_community_to_pro"] != false {
		t.Fatalf("renewal activation result = %#v", activation)
	}
}
