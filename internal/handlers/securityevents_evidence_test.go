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

// TestSecurityEventsIPCHuman_evidenceCapMatchesDisclosure 常量单一源钉：人机
// 通道证据摄取上限必须等于 services 披露侧的 CC 证据常量——行帽口径把它计入
// 后，两侧分叉会造成「披露上限 < 摄取上限」的容量失真。边界形态：
// 恰好 16384 字节的合法 JSON 对象落库；16385 字节按证据未知落库（整体丢弃，
// 不截断成前缀）。
func TestSecurityEventsIPCHuman_evidenceCapMatchesDisclosure(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	if services.SecurityEventsCCEvidenceCapBytes != 16384 {
		t.Fatalf("services CC evidence cap=%d, want 16384（披露与摄取单一常量）", services.SecurityEventsCCEvidenceCapBytes)
	}
	buildEvidence := func(pad int) string {
		// {"k":"xxx..."}：构造恰为 cap 字节的合法 JSON 对象。
		inner := pad - 8 // {"k":"…"} 固定 8 字节框架
		return `{"k":"` + strings.Repeat("p", inner) + `"}`
	}
	atCap := buildEvidence(int(services.SecurityEventsCCEvidenceCapBytes))
	if len(atCap) != int(services.SecurityEventsCCEvidenceCapBytes) {
		t.Fatalf("fixture len=%d, want %d", len(atCap), services.SecurityEventsCCEvidenceCapBytes)
	}
	body := `[` +
		`{"ts":1786447300010,"rule_id":"lb-cap","client_ip":"203.0.113.21","method":"GET","uri":"/at-cap","kind":"challenge","cc_evidence":` + atCap + `},` +
		`{"ts":1786447300011,"rule_id":"lb-cap","client_ip":"203.0.113.22","method":"GET","uri":"/over-cap","kind":"challenge","cc_evidence":{"k":"` + strings.Repeat("p", int(services.SecurityEventsCCEvidenceCapBytes)) + `"}}` +
		`]`
	if rec := postHumanEvidenceBatch(t, body); rec.Code != http.StatusNoContent {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var atCapStored string
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(cc_evidence,'') FROM security_events WHERE uri='/at-cap'`).Scan(&atCapStored); err != nil {
		t.Fatal(err)
	}
	if len(atCapStored) != int(services.SecurityEventsCCEvidenceCapBytes) {
		t.Fatalf("at-cap evidence stored len=%d, want 原样保留 %d", len(atCapStored), services.SecurityEventsCCEvidenceCapBytes)
	}
	var overCapStored string
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(cc_evidence,'') FROM security_events WHERE uri='/over-cap'`).Scan(&overCapStored); err != nil {
		t.Fatal(err)
	}
	if overCapStored != "" {
		t.Fatalf("over-cap evidence stored len=%d, want 空（证据未知，不截断成前缀）", len(overCapStored))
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
