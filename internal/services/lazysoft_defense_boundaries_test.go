package services

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestSyncLazySoftContent_frozenUpdateServiceMakesNoCloudRequests(t *testing.T) {
	setupIsolatedDB(t)
	provider := &lazysoftFakeProvider{token: "tok-1", frozen: true}
	useLazySoftFakeProvider(t, provider)
	var requests atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "frozen license must not reach this server", http.StatusInternalServerError)
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, "key")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	if _, err := SyncLazySoftContent(context.Background()); !errors.Is(err, ErrLazySoftContentFrozen) {
		t.Fatalf("frozen sync error = %v, want ErrLazySoftContentFrozen", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("frozen update service made %d cloud requests", got)
	}
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); !errors.Is(err, ErrLazySoftContentFrozen) {
		t.Fatalf("frozen scheduled-task admission = %v, want ErrLazySoftContentFrozen", err)
	}
}

func TestBuildHTTPHandleChain_missingLibrariesEmitsOnlyManagedFeedPrecheck(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// An allow-mode GeoIP policy with no countries would fail full-policy rendering.
	// In the documented missing-library degradation it must not be evaluated at all.
	policy := &models.SecurityPolicy{
		Name: "full policy must stay out of degraded rendering", Mode: "blocking",
		PolicyType: models.PolicyTypeStage2, IPACLEnabled: true, IPACLMode: "deny", IPACLList: `["192.0.2.1"]`,
		GeoIPMode: "allow", GeoIPCountries: json.RawMessage(`[]`),
	}
	chain, err := buildHTTPHandleChain(
		SingleRuleConfig{CaddyID: "lb_degraded", Protocol: "http", ListenPort: 80, GlobalRequestBodyMaxSizeMB: 128, HealthCheckInterval: 10, HealthCheckTimeout: 2, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2},
		[]UpstreamConfig{{Host: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true}},
		&securityPolicyContext{securityLibsOK: false, policyByRule: map[string][]*models.SecurityPolicy{"lb_degraded": {policy}}},
	)
	if err != nil {
		t.Fatalf("degraded render evaluated full policies instead of managed-feed-only precheck: %v", err)
	}
	encoded, err := json.Marshal(chain)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if !strings.Contains(text, "id:14,phase:1,deny") {
		t.Fatalf("managed feed precheck missing from degraded render: %s", text)
	}
	for _, forbidden := range []string{"id:2,phase", "id:3,phase", "id:4,phase", "id:8,phase", "id:12,phase", "geoip"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("full-policy directive %q leaked into missing-library render: %s", forbidden, text)
		}
	}
}
