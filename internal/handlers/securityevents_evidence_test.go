package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func postHumanEvidenceBatch(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	h := &SecurityEventsIPCServer{}
	req := httptest.NewRequest(http.MethodPost, services.SecurityEventsIPCIngestHumanPath, strings.NewReader(body))
	rec := httptest.NewRecorder()
	http.HandlerFunc(h.ingestRouter).ServeHTTP(rec, req)
	return rec
}

func TestSecurityEventsIPCHuman_persistsEvidenceOnlyForTriggerEvents(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	evidence := `{"version":1,"node_name":"edge-a","rule_id":"lb-evidence","ip_key":"2001:db8::","window_start":1786447300,"window_sec":10,"request_count":60,"status_4xx_count":12,"distinct_ua_count":8,"matched_reasons":["rps_spike","session_anomaly"],"thresholds":{"rps_limit":5,"ratio_4xx_percent":50,"session_anomaly":true,"session_ua_count":5},"action":"challenge"}`
	body := `[` +
		`{"ts":1786447300001,"rule_id":"lb-evidence","client_ip":"2001:db8::1","method":"GET","uri":"/challenge","kind":"challenge","reason":"rps_spike","cc_evidence":` + evidence + `},` +
		`{"ts":1786447300002,"rule_id":"lb-evidence","client_ip":"2001:db8::1","method":"POST","uri":"/fail","kind":"fail","reason":"rps_spike","cc_evidence":` + evidence + `},` +
		`{"ts":1786447300003,"rule_id":"lb-evidence","client_ip":"2001:db8::1","method":"GET","uri":"/reject","kind":"rate_reject","reason":"rps_spike","cc_evidence":` + evidence + `},` +
		`{"ts":1786447300004,"rule_id":"lb-evidence","client_ip":"2001:db8::1","method":"POST","uri":"/pass","kind":"pass","cc_evidence":` + evidence + `},` +
		`{"ts":1786447300005,"rule_id":"lb-legacy","client_ip":"203.0.113.8","method":"GET","uri":"/legacy","kind":"challenge"}` +
		`]`
	if rec := postHumanEvidenceBatch(t, body); rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	rows, err := db.MetricsDB.Query(`SELECT uri, COALESCE(cc_evidence,'') FROM security_events WHERE event_type='human' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var uri, raw string
		if err := rows.Scan(&uri, &raw); err != nil {
			t.Fatal(err)
		}
		got[uri] = raw
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("stored rows=%v, want challenge/fail/rate_reject/legacy; pass must stay absent", got)
	}
	for _, uri := range []string{"/challenge", "/fail", "/reject"} {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(got[uri]), &decoded); err != nil {
			t.Fatalf("%s evidence is not JSON: %q: %v", uri, got[uri], err)
		}
		if decoded["request_count"] != float64(60) || decoded["node_name"] != "edge-a" || decoded["ip_key"] != "2001:db8::" {
			t.Fatalf("%s evidence changed in persistence: %v", uri, decoded)
		}
	}
	if got["/legacy"] != "" {
		t.Fatalf("legacy evidence must stay unknown, got %q", got["/legacy"])
	}
}

func TestSecurityEventsIPCHuman_queryRetainsEvidenceAndLegacyUnknown(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	body := `[{"ts":1786447300001,"rule_id":"lb-query-evidence","client_ip":"203.0.113.9","method":"GET","uri":"/with","kind":"rate_reject","cc_evidence":{"version":1,"request_count":51,"matched_reasons":["rps_spike"],"action":"reject"}},{"ts":1786447300002,"rule_id":"lb-query-legacy","client_ip":"203.0.113.10","method":"GET","uri":"/without","kind":"challenge"}]`
	if rec := postHumanEvidenceBatch(t, body); rec.Code != http.StatusNoContent {
		t.Fatalf("ingest status=%d body=%s", rec.Code, rec.Body.String())
	}
	router := newSecurityEventsRouter(t)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/events?event_type=human&page_size=10", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("query status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Data struct {
			Events []struct {
				URI        string          `json:"uri"`
				CCEvidence json.RawMessage `json:"cc_evidence"`
			} `json:"events"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode query: %v", err)
	}
	if len(response.Data.Events) != 2 {
		t.Fatalf("events=%d, want 2", len(response.Data.Events))
	}
	byURI := map[string]json.RawMessage{}
	for _, event := range response.Data.Events {
		byURI[event.URI] = event.CCEvidence
	}
	if !strings.Contains(string(byURI["/with"]), `"request_count":51`) {
		t.Fatalf("query lost evidence: %s", byURI["/with"])
	}
	legacy := strings.TrimSpace(string(byURI["/without"]))
	if legacy != `""` && legacy != "null" && legacy != "" {
		t.Fatalf("legacy evidence must remain unknown, got %s", legacy)
	}
}

func TestSecurityEventsIPCHuman_rejectsMalformedEvidenceWithoutBackfill(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	body := `[{"ts":1786447300001,"rule_id":"lb-malformed-evidence","client_ip":"203.0.113.11","method":"GET","uri":"/bad","kind":"challenge","cc_evidence":[1,2,3]}]`
	if rec := postHumanEvidenceBatch(t, body); rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var raw string
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(cc_evidence,'') FROM security_events WHERE uri='/bad'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != "" {
		t.Fatalf("non-object evidence must stay unknown, got %q", raw)
	}
}
