package db

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestMigrateSecurityEventsColumns_addsCCEvidenceToLegacyTable(t *testing.T) {
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy-metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.Exec(`CREATE TABLE security_events (id INTEGER PRIMARY KEY AUTOINCREMENT)`); err != nil {
		t.Fatal(err)
	}
	if err := migrateSecurityEventsColumns(database); err != nil {
		t.Fatalf("migrate legacy security events: %v", err)
	}
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('security_events') WHERE name='cc_evidence'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("cc_evidence column count=%d, want 1", count)
	}
}
