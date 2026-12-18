package services

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestGlobalManagedIPFeedEntries_respectsExplicitEnableAndDisable(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true, false} {
		if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=? WHERE id=1`, enabled); err != nil {
			t.Fatal(err)
		}
		entries, err := globalManagedIPFeedEntries()
		if err != nil {
			t.Fatalf("enabled=%v: %v", enabled, err)
		}
		if enabled && len(entries) == 0 {
			t.Fatal("explicitly enabled installed feed must emit entries")
		}
		if !enabled && len(entries) != 0 {
			t.Fatalf("disabled feed must not emit entries: %v", entries)
		}
		state, err := CommercialIPFeedState()
		if err != nil || state.Version == "" {
			t.Fatalf("disabling must retain last-known-good content: %+v err=%v", state, err)
		}
	}
}

func TestBuildIPPrecheckDirectives_disabledManagedFeedDoesNotBlock(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	disabled := mustDirectives(buildIPPrecheckDirectives(nil, "lb_feed_disabled"))
	if strings.Contains(disabled, "id:14") {
		t.Fatalf("disabled feed must not render its deny rule: %s", disabled)
	}
	if _, interrupted := runEngineTxMatchedRuleIDs(t, disabled, "203.0.113.9"); interrupted {
		t.Fatal("disabled feed must not interrupt the malicious source")
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	enabled := mustDirectives(buildIPPrecheckDirectives(nil, "lb_feed_enabled"))
	ids, interrupted := runEngineTxMatchedRuleIDs(t, enabled, "203.0.113.9")
	if !interrupted || !matchedIDsContain(ids, 14) {
		t.Fatalf("enabled feed must deny in the real engine: ids=%v interrupted=%v", ids, interrupted)
	}
}

func TestGenerateCaddyConfig_transactionReadsManagedIPFeedEnable(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled) VALUES ('lb_feed_gate','Feed gate','feed.example.test','http',18081,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled) VALUES ('lb_feed_gate','127.0.0.1',8080,1,1)`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	cfg := generateCaddyConfigFromStore(tx)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Managed Defense Service IP feed") {
		t.Fatalf("transactional config must include the just-enabled feed: %s", raw)
	}
}

func TestExplicitLazyIPFeedWrite_resolutionControlsTransactionalRender(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	lazyIPFeedResetPendingLocal.Store(true)
	t.Cleanup(func() { lazyIPFeedResetPendingLocal.Store(false) })
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled) VALUES ('lb_feed_explicit','Feed explicit','explicit.example.test','http',18082,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled) VALUES ('lb_feed_explicit','127.0.0.1',8080,1,1)`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1,lazy_ip_feed_reset_pending=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	finish := BeginLazyIPFeedExplicitWrite()
	cfg := generateCaddyConfigFromStore(tx)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Managed Defense Service IP feed") {
		t.Fatalf("explicit enable must render the precheck inside the transaction: %s", raw)
	}
	finish(true)
	if lazyIPFeedResetPendingLocal.Load() {
		t.Fatal("successful explicit resolution must clear the local pending flag")
	}
}

func TestSyncLazySoftContent_doesNotEnableIPFeed(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncLazySoftContent(context.Background()); err == nil {
		t.Fatal("offline test cloud must not fabricate a successful content update")
	}
	var enabled bool
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("content update must never turn on stage-1 IP enforcement")
	}
}
