package services

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func TestCrowdConsentedAtRFC3339AndLegacyCompat(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatalf("ConsentCrowdTelemetry: %v", err)
	}
	var stored string
	if err := db.DB.QueryRow(`SELECT consented_at FROM lazysoft_crowd_state WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339, stored); err != nil {
		t.Fatalf("stored consented_at %q must parse as RFC3339: %v", stored, err)
	}
	got := crowdConsentTimeRFC3339("2026-12-30 18:30:05")
	if got == "" {
		t.Fatal("legacy space-separated timestamp must convert to RFC3339")
	}
	parsed, err := time.Parse(time.RFC3339, got)
	if err != nil || parsed.UTC().Hour() != 18 || parsed.UTC().Minute() != 30 {
		t.Fatalf("converted legacy time %q invalid: %v", got, err)
	}
}

func TestCrowdReportByteBudgetAndNoOverlap(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	capture := &crowdCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}

	const total = 2200
	for i := range total {
		ip := "198.51." + strconv.Itoa(1+i/200) + "." + strconv.Itoa(i%200)
		insertSecurityEventForCrowd(t, ip, "waf", "blocked", "942100", "/test")
	}

	seenIPs := map[string]int{}
	runs := 0
	for {
		if err := runCrowdTelemetryReport(context.Background()); err != nil {
			t.Fatalf("run %d: %v", runs, err)
		}
		runs++
		for _, it := range capture.items(t, capture.count()-1) {
			seenIPs[it.SourceIP]++
		}
		st := CrowdTelemetryStatus()
		if st.Watermark > 0 && len(seenIPs) == total {
			break
		}
		if runs > 6 {
			t.Fatalf("expected backlog drained within 6 runs, got %d runs, unique IPs=%d", runs, len(seenIPs))
		}
	}
	if runs < 2 {
		t.Fatalf("expected byte budget to split 2200 items across multiple runs, got runs=%d", runs)
	}
	for ip, n := range seenIPs {
		if n != 1 {
			t.Fatalf("IP %s reported %d times (cross-batch duplicate)", ip, n)
		}
	}
}

func TestCrowdReport400PoisonSkippedWithoutStalling(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})

	var mu sync.Mutex
	acceptedIPs := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			Items []LazySoftCrowdReportItem `json:"items"`
		}
		_ = json.Unmarshal(raw, &body)
		poison := false
		for _, it := range body.Items {
			if it.SourceIP == "203.0.113.99" {
				poison = true
			}
		}
		if poison {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"code":"invalid_item","message":"bad item"}}`))
			return
		}
		mu.Lock()
		for _, it := range body.Items {
			acceptedIPs[it.SourceIP] += it.HitCount
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":1,"skipped":0,"promoted":0}`))
	}))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 7; i++ {
		insertSecurityEventForCrowd(t, "203.0.113."+strconv.Itoa(i), "waf", "blocked", "942100", "/ok")
	}
	insertSecurityEventForCrowd(t, "203.0.113.99", "waf", "blocked", "942100", "/poison")

	var maxID int64
	if err := db.MetricsDB.QueryRow(`SELECT MAX(id) FROM security_events`).Scan(&maxID); err != nil {
		t.Fatal(err)
	}
	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("400 poison must not stall whole round: %v", err)
	}
	mu.Lock()
	sum := 0
	for _, n := range acceptedIPs {
		sum += n
	}
	mu.Unlock()
	if sum != 7 {
		t.Fatalf("expected 7 non-poison hits accepted, got %d", sum)
	}
	if wm := CrowdTelemetryStatus().Watermark; wm != maxID {
		t.Fatalf("watermark must advance past poison batch: got %d want %d", wm, maxID)
	}
}

func TestCrowdReportNonRetryable401And409StopImmediately(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusConflict, http.StatusGone} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			setupIsolatedDBWithMetrics(t)
			useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"error":{"code":"rejected","message":"denied"}}`))
			}))
			defer server.Close()
			ConfigureLazySoftCloud(server.URL, "")
			t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
			if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
				t.Fatal(err)
			}
			insertSecurityEventForCrowd(t, "203.0.113.10", "waf", "blocked", "942100", "/x")
			err := runCrowdTelemetryReport(context.Background())
			if err == nil || !errors.Is(err, errCrowdNonRetryable) {
				t.Fatalf("HTTP %d must return non-retryable error, got %v", status, err)
			}
			if calls != 1 {
				t.Fatalf("HTTP %d must make exactly 1 request attempt, got %d", status, calls)
			}
		})
	}
}

func TestSecurityEventPolicyCategoryKeysMatchEventLogDropdown(t *testing.T) {
	cases := map[string]string{
		"human_slider":   "cc_protect",
		"cc_rate_reject": "cc_protect",
		"429":            "cc_protect",
		"2":              "ip_acl",
		"14":             "ip_acl",
		"3":              "trust_list",
		"12":             "trust_list",
		"11":             "body_anomaly",
		"8":              "geo_block",
		"942100":         "waf_crs",
		"10001":          "waf_custom",
		"1000001":        "waf_custom",
		"abc":            "other",
	}
	for input, want := range cases {
		if got := SecurityEventPolicyCategoryKey(input); got != want {
			t.Errorf("SecurityEventPolicyCategoryKey(%q) = %q, want %q", input, got, want)
		}
	}
	if got := SecurityEventPolicyCategoryKey(strconv.Itoa(GeoIPPrecheckSegmentBase + 5)); got != "geo_block" {
		t.Errorf("geoip precheck segment must map to geo_block, got %q", got)
	}
	if got := SecurityEventPolicyCategoryKey("810001"); got != "crawler_bot" {
		t.Errorf("crawler segment 810001 must map to crawler_bot, got %q", got)
	}
}
