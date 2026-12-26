package db

import "testing"

func TestPolicyTypeBackfill_responseHeadersDoesNotBecomeEmptyWAF(t *testing.T) {
	// Given an imported response policy whose type was omitted.
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec("INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')"); err != nil {
		t.Fatal(err)
	}
	if err := runMigrations(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO security_policies (name,policy_type,response_headers_x_content_type_options) VALUES ('untyped-response','', 'nosniff')`); err != nil {
		t.Fatal(err)
	}

	// When the idempotent startup backfill runs again.
	if err := runMigrations(); err != nil {
		t.Fatal(err)
	}

	// Then response features, not zero request features, determine the type.
	var policyType string
	if err := database.QueryRow(`SELECT policy_type FROM security_policies WHERE name='untyped-response'`).Scan(&policyType); err != nil {
		t.Fatal(err)
	}
	if policyType != "response_headers" {
		t.Fatalf("policy_type=%q, want response_headers", policyType)
	}
}
