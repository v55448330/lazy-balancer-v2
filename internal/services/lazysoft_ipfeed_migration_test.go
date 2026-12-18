package services

import (
	"testing"

	"lazy-balancer-v2/internal/db"
)

func lazyIPFeedMigrationState(t *testing.T) (enabled, migrated bool) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled,lazy_ip_feed_enable_migrated FROM global_config WHERE id=1`).Scan(&enabled, &migrated); err != nil {
		t.Fatal(err)
	}
	return enabled, migrated
}

func TestMigrateLazyIPFeedEnableDefault_masterAndSlaveLegacyShapes(t *testing.T) {
	t.Run("fresh install stays disabled and completes marker", func(t *testing.T) {
		setupIsolatedDB(t)
		restore := OverrideThreatWafDirForTest(t.TempDir())
		defer restore()
		if err := MigrateLazyIPFeedEnableDefault(); err != nil {
			t.Fatal(err)
		}
		enabled, migrated := lazyIPFeedMigrationState(t)
		if enabled || !migrated {
			t.Fatalf("enabled=%v migrated=%v, want false/true", enabled, migrated)
		}
	})

	t.Run("master with synced legacy state stays enabled", func(t *testing.T) {
		setupIsolatedDB(t)
		restore := OverrideThreatWafDirForTest(t.TempDir())
		defer restore()
		if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version='2026.12.18',synced_at='2026-12-18 00:00:00' WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLazyIPFeedEnableDefault(); err != nil {
			t.Fatal(err)
		}
		enabled, migrated := lazyIPFeedMigrationState(t)
		if !enabled || !migrated {
			t.Fatalf("enabled=%v migrated=%v, want true/true", enabled, migrated)
		}
		if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLazyIPFeedEnableDefault(); err != nil {
			t.Fatal(err)
		}
		enabled, _ = lazyIPFeedMigrationState(t)
		if enabled {
			t.Fatal("a subsequent restart must preserve the explicit disable")
		}
	})

	t.Run("slave with only synchronized feed files stays enabled", func(t *testing.T) {
		setupIsolatedDB(t)
		restore := OverrideThreatWafDirForTest(t.TempDir())
		defer restore()
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		feed := sampleIPFeed()
		if _, err := applyCommercialIPFeed(&feed); err != nil {
			t.Fatal(err)
		}
		// A slave receives files, not the master-local version/sync state row.
		if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version='',synced_at='',tier1_count=0,tier2_count=0,tier1_hash='',tier2_hash='' WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0,lazy_ip_feed_enabled=0,lazy_ip_feed_enable_migrated=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		if err := MigrateLazyIPFeedEnableDefault(); err != nil {
			t.Fatal(err)
		}
		enabled, migrated := lazyIPFeedMigrationState(t)
		if !enabled || !migrated {
			t.Fatalf("legacy slave enabled=%v migrated=%v, want true/true", enabled, migrated)
		}
	})
}

func TestApplyCommercialIPFeed_completesMarkerWithoutEnabling(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0,lazy_ip_feed_enable_migrated=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	enabled, migrated := lazyIPFeedMigrationState(t)
	if enabled || !migrated {
		t.Fatalf("new activation must not auto-enable: enabled=%v migrated=%v", enabled, migrated)
	}
	if err := MigrateLazyIPFeedEnableDefault(); err != nil {
		t.Fatal(err)
	}
	enabled, _ = lazyIPFeedMigrationState(t)
	if enabled {
		t.Fatal("restart after reactivation/sync must not enable a deliberately disabled feed")
	}
}

func TestEntitlementChanged_lossResyncRestartReactivationStaysDisabled(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	if err := MigrateLazyIPFeedEnableDefault(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	provider.inactive = true
	EntitlementChanged()
	// Cluster WAF-file synchronization can reinstall content without running the
	// master-only feed installer. It must not become legacy-upgrade evidence.
	if _, err := writeCommercialTierList(commercialTier1Source, []string{"203.0.113.0/24"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLazyIPFeedEnableDefault(); err != nil {
		t.Fatal(err)
	}
	provider.inactive = false
	EntitlementChanged()
	enabled, migrated := lazyIPFeedMigrationState(t)
	if enabled || !migrated {
		t.Fatalf("loss/resync/restart/reactivation enabled=%v migrated=%v, want false/true", enabled, migrated)
	}
}

func TestEntitlementChanged_retriesFailedResetBeforeConvergence(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	EntitlementChanged()
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1,lazy_ip_feed_enable_migrated=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`CREATE TRIGGER fail_lazy_ip_reset BEFORE UPDATE OF lazy_ip_feed_enabled ON global_config WHEN NEW.lazy_ip_feed_enabled=0 BEGIN SELECT RAISE(ABORT,'injected reset failure'); END`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS fail_lazy_ip_reset`) })
	provider.inactive = true
	reloads := 0
	SetLazySoftReloader(func() error { reloads++; return nil })
	t.Cleanup(func() { SetLazySoftReloader(nil) })
	EntitlementChanged()
	if !licenseRuntimeConvergencePending() {
		t.Fatal("failed reset must keep the loss transition pending for retry")
	}
	if _, err := db.DB.Exec(`DROP TRIGGER fail_lazy_ip_reset`); err != nil {
		t.Fatal(err)
	}
	reconcileLicenseRuntimeObservation()
	if licenseRuntimeConvergencePending() {
		t.Fatal("successful retry must complete convergence")
	}
	enabled, migrated := lazyIPFeedMigrationState(t)
	if enabled || !migrated {
		t.Fatalf("retry enabled=%v migrated=%v, want false/true", enabled, migrated)
	}
	if reloads != 2 {
		t.Fatalf("reloads=%d, want failed-reset attempt + successful retry", reloads)
	}
}

func TestEntitlementChanged_failedResetThenReactivationCannotEnable(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	EntitlementChanged()
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1,lazy_ip_feed_enable_migrated=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`CREATE TRIGGER fail_lazy_ip_reset BEFORE UPDATE OF lazy_ip_feed_enabled ON global_config WHEN NEW.lazy_ip_feed_enabled=0 BEGIN SELECT RAISE(ABORT,'injected reset failure'); END`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS fail_lazy_ip_reset`) })
	provider.inactive = true
	EntitlementChanged()
	provider.inactive = false
	EntitlementChanged()
	if _, err := db.DB.Exec(`DROP TRIGGER fail_lazy_ip_reset`); err != nil {
		t.Fatal(err)
	}
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	enabled, _ := lazyIPFeedMigrationState(t)
	if enabled {
		t.Fatal("reactivation before a failed reset is retried must not restore enforcement")
	}
}

func TestEntitlementChanged_entitledCompletesMarkerWithoutEnabling(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0,lazy_ip_feed_enable_migrated=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	EntitlementChanged()
	enabled, migrated := lazyIPFeedMigrationState(t)
	if enabled || !migrated {
		t.Fatalf("entitled reactivation must complete only the marker: enabled=%v migrated=%v", enabled, migrated)
	}
}
