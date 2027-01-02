package services

import (
	"errors"
	"testing"

	"lazy-balancer-v2/internal/db"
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
	for _, version := range []string{"", "v0", "v1"} { // v1 = 上一版文本：文本已实质性变更，旧确认不能再开启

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

// Given 节点已开启云服务，但确认记录落后于当前隐私文本版本（文本实质性变更后升级上来的节点）。
// When 读取开关与外发许可。
// Then 按关闭处理：不外发，依赖云服务的功能停用，但开关与依赖项偏好都还在；界面据 CloudConsentStale
// 引导重新确认，确认当前文本后立即恢复。
func TestCloudOptIn_staleConsentPausesOutboundUntilReconfirmed(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if CloudConsentTextVersion != "v4" {
		t.Fatalf("当前文本版本 = %q：补列真实资产字段并明确业务明细不持久保存，应递增到 v4", CloudConsentTextVersion)
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	markCloudConsentStale(t, "v1")

	if CloudOptIn() || CloudOutboundAllowed() {
		t.Fatalf("确认记录落后时云服务必须按关闭处理：opt_in=%v outbound=%v", CloudOptIn(), CloudOutboundAllowed())
	}
	if !CloudConsentStale() {
		t.Fatal("开关开着而确认落后，必须报告为待重新确认")
	}
	if view := CloudConsentStatus(); view.Consented == nil || view.Consented.Version != "v1" {
		t.Fatalf("历史确认记录必须保留供界面与审计展示: %+v", view)
	}

	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if !CloudOptIn() || !CloudOutboundAllowed() || CloudConsentStale() {
		t.Fatalf("重新确认当前文本后必须恢复：opt_in=%v outbound=%v stale=%v", CloudOptIn(), CloudOutboundAllowed(), CloudConsentStale())
	}
}

// markCloudConsentStale 把已开启节点的确认记录改回旧版本，模拟「文本递增后带着旧确认运行」。
func markCloudConsentStale(t *testing.T, version string) {
	t.Helper()
	database := db.GetDB()
	if database == nil {
		t.Fatal("database is not initialized")
	}
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET cloud_consent_version=? WHERE id=1`, version); err != nil {
		t.Fatal(err)
	}
}
