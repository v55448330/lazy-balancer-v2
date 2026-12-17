package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestListSecurityEvents_returnsCCEvidence(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityEventsRouter(t)
	evidence := `{"node_id":"node-a","window_count":1501,"window_sec":30,"reasons":["request_rate"]}`
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time,client_ip,event_type,rule_triggered,action,cc_evidence) VALUES ('2026-12-17 15:44:15','203.0.113.10','human','human_challenge','challenged',?)`, evidence); err != nil {
		t.Fatalf("seed cc event: %v", err)
	}
	recorder := getRequest(t, router, "/security/events")
	if recorder.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			Events []struct {
				CCEvidence json.RawMessage `json:"cc_evidence"`
			} `json:"events"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data.Events) != 1 || string(response.Data.Events[0].CCEvidence) != evidence {
		t.Fatalf("cc evidence projection = %s", recorder.Body.String())
	}
}
