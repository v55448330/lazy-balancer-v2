package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// QQ 慢鉴权期间其它 bot 的取 token 不应被全局锁阻塞；同 bot 缓存命中不重复请求。
func TestP3QQTokenFetchNotBlockedByOtherBotHTTP(t *testing.T) {
	t.Run("control_cached_token_reused_without_reauth", func(t *testing.T) {
		var hits int
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-cached","expires_in":"7200"}`))
		}))
		defer srv.Close()
		oldURL := qqTokenURL
		qqTokenURL = srv.URL
		t.Cleanup(func() { qqTokenURL = oldURL })

		m := &qqTokenManager{}
		first, err := m.ensureCred(context.Background(), "APP_C", "sec")
		if err != nil {
			t.Fatalf("first ensureCred: %v", err)
		}
		second, err := m.ensureCred(context.Background(), "APP_C", "sec")
		if err != nil {
			t.Fatalf("cached ensureCred: %v", err)
		}
		if first != "tok-cached" || second != first || hits != 1 {
			t.Fatalf("cache contract broken: first=%q second=%q authHits=%d, want 1 auth request", first, second, hits)
		}
	})

	t.Run("uncached_bot_not_blocked_by_slow_bot_auth", func(t *testing.T) {
		slowEntered := make(chan struct{})
		releaseSlow := make(chan struct{})
		var releaseOnce sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["appId"] == "APP_SLOW" {
				close(slowEntered)
				<-releaseSlow
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"tok-%s","expires_in":"7200"}`, body["appId"])
		}))
		defer srv.Close()
		oldURL := qqTokenURL
		qqTokenURL = srv.URL
		m := &qqTokenManager{}
		t.Cleanup(func() {
			releaseOnce.Do(func() { close(releaseSlow) })
			qqTokenURL = oldURL
		})

		slowDone := make(chan error, 1)
		go func() {
			_, err := m.ensureCred(context.Background(), "APP_SLOW", "sec")
			slowDone <- err
		}()
		select {
		case <-slowEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("slow bot auth request did not reach test server within 2s")
		}

		fastDone := make(chan error, 1)
		go func() {
			tok, err := m.ensureCred(context.Background(), "APP_FAST", "sec")
			if err == nil && tok != "tok-APP_FAST" {
				err = fmt.Errorf("unexpected fast token %q", tok)
			}
			fastDone <- err
		}()

		select {
		case err := <-fastDone:
			if err != nil {
				t.Fatalf("APP_FAST ensureCred failed: %v", err)
			}
		case <-time.After(600 * time.Millisecond):
			t.Errorf("APP_FAST ensureCred still blocked after 600ms while unrelated APP_SLOW HTTP auth is pending; per-bot token fetch must not serialize behind another bot's network IO")
		}

		releaseOnce.Do(func() { close(releaseSlow) })
		if err := <-slowDone; err != nil {
			t.Fatalf("APP_SLOW ensureCred after release: %v", err)
		}
		select {
		case <-fastDone:
		default:
		}
	})
}

// 挑战摘要窗口跨期且定时 flush 尚未运行时，必须先结算旧窗再开新窗，不丢已达阈值的旧窗统计。
func TestP3ChallengeWindowRolloverSettlesOldWindow(t *testing.T) {
	t.Run("control_in_window_accumulation_publishes_nothing", func(t *testing.T) {
		newNotifySettingsDB(t)
		resetBlockedStateForTest(t)
		t.Cleanup(func() { resetBlockedStateForTest(t) })
		before := PublishedCount(EvtChallengeSummary)
		for range 60 {
			recordChallengeSummary("cc_rps_spike", "203.0.113.10", false)
		}
		if got := PublishedCount(EvtChallengeSummary) - before; got != 0 {
			t.Fatalf("mid-window challenge summary published %d events, want 0", got)
		}
		challengeMu.Lock()
		count := challengeCurrent.count
		challengeMu.Unlock()
		if count != 60 {
			t.Fatalf("in-window challenge count=%d, want 60", count)
		}
	})

	t.Run("control_below_threshold_rollover_publishes_nothing", func(t *testing.T) {
		newNotifySettingsDB(t)
		resetBlockedStateForTest(t)
		t.Cleanup(func() { resetBlockedStateForTest(t) })
		for range 2 {
			recordChallengeSummary("cc_rps_spike", "203.0.113.11", false)
		}
		challengeMu.Lock()
		challengeCurrent.start = challengeCurrent.start.Add(-blockedWindow - time.Second)
		challengeMu.Unlock()

		before := PublishedCount(EvtChallengeSummary)
		recordChallengeSummary("cc_rps_spike", "203.0.113.12", false)
		if got := PublishedCount(EvtChallengeSummary) - before; got != 0 {
			t.Fatalf("below-threshold expired window published %d events, want 0", got)
		}
		challengeMu.Lock()
		count := challengeCurrent.count
		challengeMu.Unlock()
		if count != 1 {
			t.Fatalf("new window count after below-threshold rollover=%d, want 1", count)
		}
	})

	t.Run("expired_warn_window_settled_once_before_new_window", func(t *testing.T) {
		newNotifySettingsDB(t)
		resetBlockedStateForTest(t)
		t.Cleanup(func() { resetBlockedStateForTest(t) })
		_, warnAt, _ := BlockedThresholdsAll()
		oldCount := warnAt + 10
		for range oldCount {
			recordChallengeSummary("cc_rps_spike", "203.0.113.13", false)
		}
		challengeMu.Lock()
		challengeCurrent.start = challengeCurrent.start.Add(-blockedWindow - time.Second)
		challengeMu.Unlock()

		before := PublishedCount(EvtChallengeSummary)
		recordChallengeSummary("cc_rps_spike", "203.0.113.14", false)
		published := PublishedCount(EvtChallengeSummary) - before
		challengeMu.Lock()
		newCount := challengeCurrent.count
		challengeMu.Unlock()
		if published != 1 {
			t.Errorf("expired challenge window with %d events (warnAt=%d) published %d summary events on rollover, want exactly 1 (old window silently overwritten when new window starts)", oldCount, warnAt, published)
		}
		if newCount != 1 {
			t.Errorf("new challenge window count=%d after rollover, want 1 (current event starts fresh window)", newCount)
		}
	})
}
