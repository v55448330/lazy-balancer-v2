package services

import (
	"errors"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

func TestConsentCloudOptIn_requiresLicenseAndCurrentText(t *testing.T) {
	// Given a Community node with no cloud consent.
	setupIsolatedDB(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	// When enablement is attempted, then licensing and consent are independently enforced.
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); !errors.Is(err, ErrCloudOptInUnavailable) {
		t.Fatalf("Community enablement error = %v", err)
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	for _, version := range []string{"", "v0"} {
		if err := ConsentCloudOptIn(version, "zh-CN"); !errors.Is(err, ErrCloudConsentRequired) {
			t.Fatalf("consent version %q error = %v", version, err)
		}
	}
	if CloudOptIn() || CloudConsentStatus().Consented != nil {
		t.Fatalf("rejected enablement left state behind: enabled=%v consent=%+v", CloudOptIn(), CloudConsentStatus())
	}

	// A current-version confirmation atomically persists consent and enablement.
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("consent and enable: %v", err)
	}
	view := CloudConsentStatus()
	if !CloudOptIn() || view.TextVersion != CloudConsentTextVersion || view.Consented == nil {
		t.Fatalf("enabled=%v consent=%+v", CloudOptIn(), view)
	}
	if view.Consented.Version != CloudConsentTextVersion || view.Consented.ConsentedAt == "" || view.Consented.Locale != "zh-CN" {
		t.Fatalf("consent record = %+v", view.Consented)
	}
	if CrowdTelemetryStatus().OptIn {
		t.Fatal("cloud consent must not enable crowd sharing")
	}
}

func TestWithdrawCloudOptIn_stopsServiceAndRetainsHistoricalRecord(t *testing.T) {
	// Given an enabled node with a recorded consent.
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "en"); err != nil {
		t.Fatal(err)
	}

	// When consent is withdrawn, then the connection stops without erasing the audit record.
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if CloudOptIn() {
		t.Fatal("withdrawal must disable cloud service")
	}
	view := CloudConsentStatus()
	if view.Consented == nil || view.Consented.Locale != "en" {
		t.Fatalf("historical consent record = %+v", view)
	}

	// Re-enablement is a new explicit confirmation, not an implication of the old record.
	if err := ConsentCloudOptIn("", "en"); !errors.Is(err, ErrCloudConsentRequired) {
		t.Fatalf("re-enable without confirmation error = %v", err)
	}
	if CloudOptIn() {
		t.Fatal("historical consent must not silently re-enable cloud service")
	}
}
