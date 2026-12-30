package services

import (
	"context"
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestCloudSlaveRuleCommandsRequireMasterAndCapsExcludeThem(t *testing.T) {
	setupIsolatedDB(t)
	setR6NodeRole(t, false)

	caps := CloudCommandCapabilities()
	for _, forbidden := range []string{"reload_config", "update_rule_packs", "update_ip_feed"} {
		for _, c := range caps {
			if c == forbidden {
				t.Fatalf("slave capabilities must not include rule/config command %q: %v", forbidden, caps)
			}
		}
		res, _, err := ExecuteCloudCommand(context.Background(), forbidden, json.RawMessage(`{}`))
		_ = res
		if err == nil {
			t.Fatalf("slave executing %q must be rejected", forbidden)
		}
	}

	diag, _, err := ExecuteCloudCommand(context.Background(), "collect_diagnostics", nil)
	if err != nil {
		t.Fatalf("slave must still allow read-only collect_diagnostics: %v", err)
	}
	if _, ok := diag.(map[string]any); !ok {
		t.Fatalf("collect_diagnostics expected map result, got %T", diag)
	}
}

func TestCollectCloudDiagnostics_RichOperationalSnapshot(t *testing.T) {
	setupIsolatedDB(t)
	out := collectCloudDiagnostics()

	if v, ok := out["goroutines"].(int); !ok || v < 1 {
		t.Fatalf("goroutines must be positive int, got %#v", out["goroutines"])
	}
	if v, ok := out["go_version"].(string); !ok || v == "" {
		t.Fatalf("go_version must be non-empty string, got %#v", out["go_version"])
	}
	if _, ok := out["disk_free_mb"]; !ok {
		t.Fatal("missing disk_free_mb in diagnostics")
	}
	link, ok := out["cloud_link"].(map[string]any)
	if !ok {
		t.Fatalf("cloud_link missing or wrong type: %T", out["cloud_link"])
	}
	if _, ok := link["connected"].(bool); !ok {
		t.Fatalf("cloud_link.connected must be bool: %#v", link)
	}
	cs, ok := out["cert_summary"].(map[string]any)
	if !ok {
		t.Fatalf("cert_summary missing or wrong type: %T", out["cert_summary"])
	}
	if _, ok := cs["total"]; !ok {
		t.Fatalf("cert_summary.total missing: %#v", cs)
	}
	if _, ok := out["cluster_sync"].(map[string]any); !ok {
		t.Fatalf("cluster_sync missing or wrong type: %T", out["cluster_sync"])
	}
	if _, ok := out["recent_errors"].([]string); !ok {
		t.Fatalf("recent_errors must be []string: %T", out["recent_errors"])
	}
}

func TestScenarioCCScaleModeOffManualAndSmart(t *testing.T) {
	setupIsolatedDB(t)
	stubAutotuneLicense(t, true)

	mkIntent := func(scaleMode, siteScale string) models.SecurityScenarioIntent {
		sites := map[string]json.RawMessage{}
		if siteScale != "" {
			raw, _ := json.Marshal(map[string]any{"scale": siteScale})
			sites["site-1"] = raw
		}
		ccParams, _ := json.Marshal(map[string]any{"scale_mode": scaleMode})
		return models.SecurityScenarioIntent{
			Enabled: map[string]bool{models.SecurityScenarioCC: true, models.SecurityScenarioErrorRateLimit: true},
			Sites:   sites,
			Params:  map[string]json.RawMessage{models.SecurityScenarioCC: ccParams},
		}
	}

	// off: only strength template (fixed standard scale baseline), ignoring site manual override and autotune.
	sc, src, _, err := scenarioSiteScale(scenarioSite{CaddyID: "site-1"}, mkIntent("off", "heavy"), scenarioTrafficEstimate{Scale: "heavy", RPS: 100})
	if err != nil {
		t.Fatal(err)
	}
	if sc != models.SecurityScenarioScaleBusiness || src != ScenarioScaleSourceManual {
		t.Fatalf("scale_mode=off must use fixed business baseline manual, got scale=%s source=%s", sc, src)
	}

	// smart: traffic autotune enabled -> auto estimated scale, ignoring manual site scale.
	sc, src, _, err = scenarioSiteScale(scenarioSite{CaddyID: "site-1"}, mkIntent("smart", "personal"), scenarioTrafficEstimate{Scale: "heavy", RPS: 100})
	if err != nil {
		t.Fatal(err)
	}
	if sc != "heavy" || src != ScenarioScaleSourceAuto {
		t.Fatalf("scale_mode=smart with entitlement must use estimated scale, got scale=%s source=%s", sc, src)
	}

	// manual: explicit site scale wins.
	sc, src, _, err = scenarioSiteScale(scenarioSite{CaddyID: "site-1"}, mkIntent("manual", "heavy"), scenarioTrafficEstimate{Scale: "personal", RPS: 100})
	if err != nil {
		t.Fatal(err)
	}
	if sc != "heavy" || src != ScenarioScaleSourceManual {
		t.Fatalf("scale_mode=manual must use manual scale, got scale=%s source=%s", sc, src)
	}
}

func TestScenarioCCBlockResponseSharedBlockPageAndNodeCount(t *testing.T) {
	database := setupIsolatedDB(t)

	intent := models.SecurityScenarioIntent{
		Enabled: map[string]bool{models.SecurityScenarioCC: true, models.SecurityScenarioErrorRateLimit: true},
		Params: map[string]json.RawMessage{
			models.SecurityScenarioCC:             json.RawMessage(`{"trigger_action":"reject","block_response_mode":"json","scale_mode":"manual"}`),
			models.SecurityScenarioErrorRateLimit: json.RawMessage(`{"status_codes":[404],"window_sec":60,"max_requests":10}`),
		},
	}
	rows, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, intent)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) < 2 {
		t.Fatalf("expected 4 scale rows, got %d", len(rows))
	}
	if rows[1].BlockResponseMode != "json" {
		t.Fatalf("cc row must apply block_response_mode=json, got mode=%q", rows[1].BlockResponseMode)
	}

	// Abnormal card path rule must not carry its own block_page_html / response override:
	// one merged policy has exactly one block page configuration (the CC card's).
	var bpID int
	var haveBP bool
	_ = database.QueryRow(`SELECT id FROM security_block_pages ORDER BY id LIMIT 1`).Scan(&bpID)
	if bpID > 0 {
		haveBP = true
		_, _ = db.DB.Exec(`UPDATE security_block_pages SET content='<html>r8-custom-bp</html>' WHERE id=?`, bpID)
	}
	if haveBP {
		rawAnom, _ := json.Marshal(map[string]any{"block_page": bpID, "block_response_mode": "html", "status_codes": []int{404}, "window_sec": 60, "max_requests": 10})
		intentAnom := intent
		intentAnom.Params = map[string]json.RawMessage{
			models.SecurityScenarioCC:             intent.Params[models.SecurityScenarioCC],
			models.SecurityScenarioErrorRateLimit: rawAnom,
		}
		rules, err := scenarioErrorRateLimitRules(intentAnom)
		if err != nil {
			t.Fatal(err)
		}
		if len(rules) == 0 {
			t.Fatal("expected errorRateLimit rule")
		}
		if rules[0].BlockPageHTML != "" || rules[0].BlockResponseMode != "" {
			t.Fatalf("errorRateLimit rule must fall back to shared policy block page, got html len=%d mode=%q", len(rules[0].BlockPageHTML), rules[0].BlockResponseMode)
		}
	}

	// Node count share: one approved slave + master = 2 nodes -> per-node RPS halves (ceil, floor 1).
	rps1 := rows[1].CCRPSLimit
	if _, err := database.Exec(`INSERT INTO nodes (name, mode, ip_address, port, is_approved) VALUES ('r8-slave-1','slave','10.0.0.2',8000,1)`); err != nil {
		t.Fatalf("insert approved slave node: %v", err)
	}
	rows2, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioCC, intent)
	if err != nil {
		t.Fatal(err)
	}
	wantHalf := (rps1 + 1) / 2
	if wantHalf < 1 {
		wantHalf = 1
	}
	if rows2[1].CCRPSLimit != wantHalf || rows2[1].CCRPSLimit >= rps1 {
		t.Fatalf("2-node cluster per-node RPS must share by node count: rps(1 node)=%d rps(2 nodes)=%d want=%d", rps1, rows2[1].CCRPSLimit, wantHalf)
	}
}
