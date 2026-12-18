package db

import "testing"

func TestLazyIPFeedEnableColumns_freshDefaults(t *testing.T) {
	openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatal(err)
	}
	if _, err := DB.Exec(`INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')`); err != nil {
		t.Fatal(err)
	}
	if err := ensureNewColumns(newColumnsRegistry, nil); err != nil {
		t.Fatal(err)
	}
	var enabled, migrated bool
	if err := DB.QueryRow(`SELECT lazy_ip_feed_enabled,lazy_ip_feed_enable_migrated FROM global_config WHERE id=1`).Scan(&enabled, &migrated); err != nil {
		t.Fatal(err)
	}
	if enabled || migrated {
		t.Fatalf("fresh defaults enabled=%v migrated=%v, want false/false", enabled, migrated)
	}
}
