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

func TestApplyDefaultSecurityPolicies_responseHeadersRecommendation(t *testing.T) {
	// Given a migrated database with the default catalog applied.
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	if _, err := database.Exec("INSERT INTO global_config (id,caddy_config) VALUES (1,'{}')"); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
	items, err := ApplyDefaultSecurityPolicies(0)
	if err != nil {
		t.Fatalf("apply defaults: %v", err)
	}

	// Then the general response-header recommendation is enabled, unbound, and baseline-only.
	if len(items) != 11 {
		t.Fatalf("apply items=%d, want 11 (2 lists + 9 policies)", len(items))
	}
	var policyType, xcto, referrer, frame, cspMode string
	var enabled, hsts bool
	var id int64
	if err := database.QueryRow(`SELECT id,policy_type,enabled,
		response_headers_x_content_type_options,response_headers_referrer_policy,response_headers_x_frame_options,
		response_headers_hsts_enabled,response_headers_csp_mode
		FROM security_policies WHERE name='基础响应安全头' AND is_default_policy=1`).Scan(
		&id, &policyType, &enabled, &xcto, &referrer, &frame, &hsts, &cspMode); err != nil {
		t.Fatalf("read response default: %v", err)
	}
	if policyType != "response_headers" || !enabled || xcto != "nosniff" || referrer != "strict-origin-when-cross-origin" ||
		frame != "SAMEORIGIN" || hsts || cspMode != "off" {
		t.Fatalf("response default mismatch: type=%q enabled=%v values=%q/%q/%q hsts=%v csp=%q", policyType, enabled, xcto, referrer, frame, hsts, cspMode)
	}
	var bindings int
	if err := database.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, id).Scan(&bindings); err != nil || bindings != 0 {
		t.Fatalf("default response policy auto-bound: count=%d err=%v", bindings, err)
	}

	// Ordinary apply is non-destructive to user edits.
	if _, err := database.Exec(`UPDATE security_policies SET response_headers_x_frame_options='DENY' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyDefaultSecurityPolicies(0); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if err := database.QueryRow(`SELECT response_headers_x_frame_options FROM security_policies WHERE id=?`, id).Scan(&frame); err != nil || frame != "DENY" {
		t.Fatalf("ordinary apply overwrote user edit: frame=%q err=%v", frame, err)
	}

	// Reset restores the recommendation and still creates no automatic binding.
	if _, err := ApplyDefaultSecurityPoliciesReset(0); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if err := database.QueryRow(`SELECT id,response_headers_x_frame_options,response_headers_referrer_policy,response_headers_x_content_type_options
		FROM security_policies WHERE name='基础响应安全头' AND is_default_policy=1`).Scan(&id, &frame, &referrer, &xcto); err != nil {
		t.Fatal(err)
	}
	if frame != "SAMEORIGIN" || referrer != "strict-origin-when-cross-origin" || xcto != "nosniff" {
		t.Fatalf("reset did not restore recommendation: %q/%q/%q", frame, referrer, xcto)
	}
	if err := database.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, id).Scan(&bindings); err != nil || bindings != 0 {
		t.Fatalf("reset auto-bound response policy: count=%d err=%v", bindings, err)
	}
}
