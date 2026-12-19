package lbhuman

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func resetCCTriggerEvidenceForTest(t *testing.T) {
	t.Helper()
	ccTriggerEvidenceStore.Lock()
	ccTriggerEvidenceStore.entries = map[string]*ccTriggerEvidenceEntry{}
	ccTriggerEvidenceStore.Unlock()
	t.Cleanup(func() {
		ccTriggerEvidenceStore.Lock()
		ccTriggerEvidenceStore.entries = map[string]*ccTriggerEvidenceEntry{}
		ccTriggerEvidenceStore.Unlock()
	})
}

func decodeHumanEvidenceBatch(t *testing.T, r *http.Request) []map[string]any {
	t.Helper()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read IPC batch: %v", err)
	}
	var batch []map[string]any
	if err := json.Unmarshal(raw, &batch); err != nil {
		t.Fatalf("decode IPC batch %s: %v", raw, err)
	}
	return batch
}

func evidenceFromPayload(t *testing.T, row map[string]any) map[string]any {
	t.Helper()
	evidence, ok := row["cc_evidence"].(map[string]any)
	if !ok {
		t.Fatalf("cc_evidence missing or not an object: %#v", row)
	}
	return evidence
}

func TestEvalCC_matchedReasonsPreservePrimaryAndThreshold(t *testing.T) {
	stats := CCWindowStats{Count: 60, Status4xx: 60, UASetSize: 8, WindowSec: 10}
	got := evalCC(stats, ccThresholds{RPSLimit: 5, Ratio4xx: 50, SessionUACount: 5, SessionAnomaly: true})
	if !got.Triggered || got.Reason != "rps_spike" {
		t.Fatalf("primary trigger changed: %+v", got)
	}
	want := []string{"rps_spike", "4xx_ratio", "session_anomaly"}
	if len(got.MatchedReasons) != len(want) {
		t.Fatalf("matched reasons=%v, want %v", got.MatchedReasons, want)
	}
	for i := range want {
		if got.MatchedReasons[i] != want[i] {
			t.Fatalf("matched reasons=%v, want %v", got.MatchedReasons, want)
		}
	}
	if evalCC(CCWindowStats{Count: 50, WindowSec: 1}, ccThresholds{RPSLimit: 50}).Triggered {
		t.Fatal("50 requests at a 50/s one-second threshold must not trigger")
	}
	if !evalCC(CCWindowStats{Count: 51, WindowSec: 1}, ccThresholds{RPSLimit: 50}).Triggered {
		t.Fatal("51 requests at a 50/s one-second threshold must trigger")
	}
}

func TestServeHTTP_ccEvidenceSnapshotsPreTriggerWindow(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	t.Setenv("NODE_NAME", "edge-evidence")
	frozen := time.Date(2026, 12, 17, 1, 2, 3, 0, time.UTC)
	savedNow := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = savedNow })

	var batches [][]map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batches = append(batches, decodeHumanEvidenceBatch(t, r))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	resetHumanEventPosterForTest(t, srv.URL)

	for _, action := range []string{"challenge", "queue", "reject"} {
		h := &HumanHandler{HumanConfig: HumanConfig{
			Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "secret", RuleID: "lb-evidence-" + action,
			CCEnabled: true, CCRPSLimit: 5, CCWindowSec: 10, CC4xxRatio: 50,
			CCSession: true, CCSessionUA: 5, CCTriggerAction: action,
		}}
		key := h.RuleID + "|" + normalizeIP("2001:db8::1234")
		for i := range 60 {
			ccRecord(key, h.CCWindowSec, true, "ua-"+itoa(i%8))
		}
		req := httptest.NewRequest(http.MethodGet, "https://example.com/cc", nil)
		req.RemoteAddr = "[2001:db8::1234]:4321"
		next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
			t.Fatal("triggering request must not reach upstream")
			return nil
		})
		if err := h.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
			t.Fatalf("%s serve: %v", action, err)
		}
	}
	if !drainHumanEventsForTest(10 * time.Second) {
		t.Fatal("evidence events must drain")
	}
	if len(batches) != 3 {
		t.Fatalf("IPC batches=%d, want 3", len(batches))
	}
	for i, action := range []string{"challenge", "queue", "reject"} {
		if len(batches[i]) != 1 {
			t.Fatalf("batch %d rows=%d, want 1", i, len(batches[i]))
		}
		row := batches[i][0]
		wantKind := "challenge"
		if action == "reject" {
			wantKind = "rate_reject"
		}
		if row["kind"] != wantKind {
			t.Fatalf("%s IPC row=%v, want kind=%s", action, row, wantKind)
		}
		if action == "reject" {
			if _, has := row["reason"]; has {
				t.Fatalf("rate_reject 不得新增 reason 侧效应: %v", row)
			}
		} else if row["reason"] != "rps_spike" {
			t.Fatalf("%s IPC row=%v, want primary reason=rps_spike", action, row)
		}
		ev := evidenceFromPayload(t, row)
		if ev["version"] != float64(1) || ev["node_name"] != "edge-evidence" || ev["rule_id"] != "lb-evidence-"+action || ev["ip_key"] != "2001:db8::" {
			t.Fatalf("%s identity=%v", action, ev)
		}
		if ev["window_start"] != float64(frozen.Unix()) || ev["window_sec"] != float64(10) {
			t.Fatalf("%s window=%v", action, ev)
		}
		// The triggering request is rejected/challenged before ccRecord: all counts
		// describe the 60 earlier requests, never 61.
		if ev["request_count"] != float64(60) || ev["status_4xx_count"] != float64(60) || ev["distinct_ua_count"] != float64(8) {
			t.Fatalf("%s pre-trigger counters=%v", action, ev)
		}
		reasons, ok := ev["matched_reasons"].([]any)
		if !ok || len(reasons) != 3 || reasons[0] != "rps_spike" || reasons[1] != "4xx_ratio" || reasons[2] != "session_anomaly" {
			t.Fatalf("%s reasons=%v", action, ev["matched_reasons"])
		}
		thresholds, ok := ev["thresholds"].(map[string]any)
		if !ok || thresholds["rps_limit"] != float64(5) || thresholds["ratio_4xx_percent"] != float64(50) || thresholds["session_ua_count"] != float64(5) || thresholds["session_anomaly"] != true {
			t.Fatalf("%s thresholds=%v", action, ev["thresholds"])
		}
		if ev["action"] != action {
			t.Fatalf("action=%v, want %s", ev["action"], action)
		}
	}
}

func TestHumanEventDelivery_evidenceFailsWithChallengeAndNeverNormalEvents(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	var batches [][]map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batches = append(batches, decodeHumanEvidenceBatch(t, r))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	resetHumanEventPosterForTest(t, srv.URL)

	h := &HumanHandler{HumanConfig: HumanConfig{RuleID: "lb-fail-evidence", CCRPSLimit: 5, CCWindowSec: 10, CCTriggerAction: "challenge"}}
	stats := CCWindowStats{WindowStart: 100, WindowSec: 10, Count: 51, Status4xx: 4, UASetSize: 2}
	stashCCTriggerEvidence(h, "203.0.113.44", stats, []string{"rps_spike"})
	reportHumanEvent(h.RuleID, "203.0.113.44", http.MethodGet, "/", "challenge")
	reportHumanEvent(h.RuleID, "203.0.113.44", http.MethodPost, humanVerifyPath, "fail")
	// A second challenge without a new trigger must not reuse the old snapshot.
	reportHumanEvent(h.RuleID, "203.0.113.44", http.MethodGet, "/force", "challenge")
	reportHumanEvent(h.RuleID, "203.0.113.44", http.MethodPost, humanVerifyPath, "pass")
	if !drainHumanEventsForTest(10 * time.Second) {
		t.Fatal("events must drain")
	}
	if len(batches) != 4 {
		t.Fatalf("batches=%d, want 4", len(batches))
	}
	first := evidenceFromPayload(t, batches[0][0])
	failed := evidenceFromPayload(t, batches[1][0])
	if first["request_count"] != float64(51) || failed["request_count"] != float64(51) || failed["window_start"] != float64(100) {
		t.Fatalf("challenge/fail evidence mismatch: first=%v fail=%v", first, failed)
	}
	if _, ok := batches[2][0]["cc_evidence"]; ok {
		t.Fatalf("non-triggering challenge reused evidence: %v", batches[2][0])
	}
	if _, ok := batches[3][0]["cc_evidence"]; ok {
		t.Fatalf("pass must never carry trigger evidence: %v", batches[3][0])
	}
}

// 基线钉：普通放行只更新原有窗口计数，既不产生事件，也不分配触发快照。
func TestServeHTTP_normalRequestProducesNoEvidenceEvent(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	resetHumanEventPosterForTest(t, srv.URL)
	h := &HumanHandler{HumanConfig: HumanConfig{
		Mode: "auto", Type: "js", TTLMinutes: 30, Secret: "secret", RuleID: "lb-normal-no-event",
		CCEnabled: true, CCRPSLimit: 50, CCWindowSec: 10,
	}}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/normal", nil)
	req.RemoteAddr = "203.0.113.49:4321"
	nextCalled := false
	if err := h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
		return nil
	})); err != nil {
		t.Fatal(err)
	}
	if !nextCalled || calls != 0 {
		t.Fatalf("normal request next=%v IPC calls=%d, want upstream pass and no event", nextCalled, calls)
	}
	if got := ccPeek(h.RuleID+"|"+normalizeIP("203.0.113.49"), 10).Count; got != 1 {
		t.Fatalf("normal request counter=%d, want 1", got)
	}
	ccTriggerEvidenceStore.Lock()
	entries := len(ccTriggerEvidenceStore.entries)
	ccTriggerEvidenceStore.Unlock()
	if entries != 0 {
		t.Fatalf("normal request allocated evidence entries=%d", entries)
	}
}

func TestServeHTTP_forceChallengeDoesNotReuseCCTriggerEvidence(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	var batches [][]map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		batches = append(batches, decodeHumanEvidenceBatch(t, r))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	resetHumanEventPosterForTest(t, srv.URL)

	auto := &HumanHandler{HumanConfig: HumanConfig{RuleID: "lb-force-isolation", CCWindowSec: 10, CCTriggerAction: "challenge"}}
	stashCCTriggerEvidence(auto, "203.0.113.48", CCWindowStats{WindowStart: 100, WindowSec: 10, Count: 51}, []string{"rps_spike"})
	force := &HumanHandler{HumanConfig: HumanConfig{Mode: "force", Type: "js", TTLMinutes: 30, Secret: "secret", RuleID: auto.RuleID}}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/force", nil)
	req.RemoteAddr = "203.0.113.48:4321"
	if err := force.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
	if !drainHumanEventsForTest(10 * time.Second) {
		t.Fatal("force challenge must drain")
	}
	if len(batches) != 1 || len(batches[0]) != 1 {
		t.Fatalf("batches=%v, want one force challenge", batches)
	}
	if _, has := batches[0][0]["cc_evidence"]; has {
		t.Fatalf("force challenge must not reuse an automatic trigger snapshot: %v", batches[0][0])
	}
}

// 基线钉：证据字段不得改变既有丢失对账——队列满只计 events_dropped，
// IPC 连接失败只计 events_deliver_failed，两者不得互相吞并。
func TestHumanEventDelivery_evidenceQueueDropCountedSeparately(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	resetHumanEventPosterForTest(t, "http://127.0.0.1:1/unused")
	stopHumanEventWorkerForTest()
	// 登记一个不会运行的 worker 代，reportHumanEvent 的幂等启动因此保持
	// 队列静止，确定性覆盖 queue-full 分支。
	humanEventWorkerMu.Lock()
	humanEventWorkerStop = make(chan struct{})
	exited := make(chan struct{})
	close(exited)
	humanEventWorkerExited = exited
	humanEventWorkerMu.Unlock()
	t.Cleanup(stopHumanEventWorkerForTest)
	for range humanEventQueueCap {
		humanEventQueue <- humanEvent{kind: "challenge", ts: time.Now().UnixMilli()}
	}
	h := &HumanHandler{HumanConfig: HumanConfig{RuleID: "lb-drop-evidence", CCWindowSec: 10}}
	stashCCTriggerEvidence(h, "203.0.113.46", CCWindowStats{WindowStart: 100, WindowSec: 10, Count: 51}, []string{"rps_spike"})
	droppedBefore := humanEventDropped.Load()
	failedBefore := humanEventDeliverFailed.Load()
	reportHumanEvent(h.RuleID, "203.0.113.46", http.MethodGet, "/", "challenge")
	if got := humanEventDropped.Load() - droppedBefore; got != 1 {
		t.Fatalf("events_dropped delta=%d, want 1", got)
	}
	if got := humanEventDeliverFailed.Load() - failedBefore; got != 0 {
		t.Fatalf("queue drop must not count as IPC failure, delta=%d", got)
	}
}

func TestHumanEventDelivery_evidenceIPCFailureCountedSeparately(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	failedURL := srv.URL
	srv.Close() // 真实连接拒绝，不是 mock 错误返回。
	resetHumanEventPosterForTest(t, failedURL)
	h := &HumanHandler{HumanConfig: HumanConfig{RuleID: "lb-ipc-fail-evidence", CCWindowSec: 10}}
	stashCCTriggerEvidence(h, "203.0.113.47", CCWindowStats{WindowStart: 100, WindowSec: 10, Count: 51}, []string{"rps_spike"})
	droppedBefore := humanEventDropped.Load()
	failedBefore := humanEventDeliverFailed.Load()
	reportHumanEvent(h.RuleID, "203.0.113.47", http.MethodGet, "/", "challenge")
	if !drainHumanEventsForTest(10 * time.Second) {
		t.Fatal("failed IPC event must settle")
	}
	if got := humanEventDeliverFailed.Load() - failedBefore; got != 1 {
		t.Fatalf("events_deliver_failed delta=%d, want 1", got)
	}
	if got := humanEventDropped.Load() - droppedBefore; got != 0 {
		t.Fatalf("IPC failure must not count as queue drop, delta=%d", got)
	}
}

func TestCCTriggerEvidence_expiryAndBoundedConcurrentAccess(t *testing.T) {
	resetCCTriggerEvidenceForTest(t)
	frozen := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	savedNow := timeNow
	timeNow = func() time.Time { return frozen }
	t.Cleanup(func() { timeNow = savedNow })
	h := &HumanHandler{HumanConfig: HumanConfig{RuleID: "lb-expiry", CCWindowSec: 10}}
	for range ccTriggerEvidencePendingCap + 100 {
		stashCCTriggerEvidence(h, "203.0.113.45", CCWindowStats{WindowStart: frozen.Unix(), WindowSec: 10, Count: 51}, []string{"rps_spike"})
	}
	ccTriggerEvidenceStore.Lock()
	pending := len(ccTriggerEvidenceStore.entries[ccTriggerEvidenceKey(h.RuleID, "203.0.113.45")].pending)
	ccTriggerEvidenceStore.Unlock()
	if pending != ccTriggerEvidencePendingCap {
		t.Fatalf("pending evidence=%d, want bounded cap %d", pending, ccTriggerEvidencePendingCap)
	}
	frozen = frozen.Add(challengeTokenTTL + time.Second)
	if got := takeCCTriggerEvidence(h.RuleID, "203.0.113.45", "fail"); got != nil {
		t.Fatalf("expired evidence leaked into fail: %+v", got)
	}

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 300 {
				id := "lb-load-" + itoa((g*300+i)%(ccTriggerEvidenceKeyCap+50))
				h := &HumanHandler{HumanConfig: HumanConfig{RuleID: id, CCWindowSec: 10}}
				ip := "203.0.113." + itoa(g+1)
				stashCCTriggerEvidence(h, ip, CCWindowStats{WindowStart: frozen.Unix(), WindowSec: 10, Count: 51}, []string{"rps_spike"})
				_ = takeCCTriggerEvidence(id, ip, "challenge")
			}
		}(g)
	}
	wg.Wait()
	ccTriggerEvidenceStore.Lock()
	entries := len(ccTriggerEvidenceStore.entries)
	ccTriggerEvidenceStore.Unlock()
	if entries > ccTriggerEvidenceKeyCap {
		t.Fatalf("evidence keys=%d exceed cap %d", entries, ccTriggerEvidenceKeyCap)
	}
}
