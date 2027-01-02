package notify

import (
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func TestExpiredCertWarningDeliversToCriticalMinLevelWithPastTenseCopy(t *testing.T) {
	newNotifyTestDB(t)
	resetCertExpiryWarnForTest(t)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (7, 'webhook', 'w7', '{"url":"http://127.0.0.1:1/x"}', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled) VALUES (7, ?, 'critical', 1)`, EvtCertExpiryWarning)

	oldPublisher := certExpiryPublisher
	certExpiryPublisher = func(evt Event) { dispatch(evt) }
	t.Cleanup(func() { certExpiryPublisher = oldPublisher })

	now := time.Now()
	// Expired certificate must pass the critical subscription gate for this event.
	PublishCertExpiryWarning(81, "exp.example.test", now.Add(-2*time.Hour), now)
	if got := pendingRowCount(t, 7, EvtCertExpiryWarning); got != 1 {
		t.Fatalf("expired cert delivery count for min_level=critical subscriber = %d, want 1", got)
	}
	var title, body string
	if err := db.DB.QueryRow(`SELECT title, body FROM notification_deliveries WHERE user_id=7 AND event_type=?`, EvtCertExpiryWarning).Scan(&title, &body); err != nil {
		t.Fatalf("read delivery title/body: %v", err)
	}
	if !strings.Contains(title+body, "过期") || !strings.Contains(body, "已于") || strings.Contains(body, "将于") {
		t.Fatalf("expired notification copy must state past expiry, not future '将于': title=%q body=%q", title, body)
	}

	// Expiring-soon control: still warn, so a critical-only subscriber does NOT get it.
	PublishCertExpiryWarning(82, "soon.example.test", now.Add(5*24*time.Hour), now)
	if got := pendingRowCount(t, 7, EvtCertExpiryWarning); got != 1 {
		t.Fatalf("expiring-soon warn event must still be filtered by critical subscription: count=%d", got)
	}
}

func TestExpiredCertWarningNotSwallowedByPriorExpiringDedupWindow(t *testing.T) {
	newNotifyTestDB(t)
	resetCertExpiryWarnForTest(t)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (8, 'webhook', 'w8', '{"url":"http://127.0.0.1:1/y"}', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled) VALUES (8, ?, 'warn', 1)`, EvtCertExpiryWarning)

	oldPublisher := certExpiryPublisher
	certExpiryPublisher = func(evt Event) { dispatch(evt) }
	t.Cleanup(func() { certExpiryPublisher = oldPublisher })

	expires := time.Now().Add(3 * time.Hour)
	// While still expiring, sends a warn notification and arms its dedup window.
	PublishCertExpiryWarning(91, "cross.example.test", expires, expires.Add(-3*time.Hour))
	if got := pendingRowCount(t, 8, EvtCertExpiryWarning); got != 1 {
		t.Fatalf("initial expiring warn deliveries = %d, want 1", got)
	}
	// Once expired (still within 24h of the warn), must deliver a new critical expired alert immediately.
	PublishCertExpiryWarning(91, "cross.example.test", expires, expires.Add(2*time.Hour))
	if got := pendingRowCount(t, 8, EvtCertExpiryWarning); got != 2 {
		t.Fatalf("crossing into expired state within warn dedup window must emit a new critical alert: count=%d, want 2", got)
	}
	var bodies int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE user_id=8 AND event_type=? AND body LIKE ?`, EvtCertExpiryWarning, "%已于%").Scan(&bodies); err != nil || bodies != 1 {
		t.Fatalf("expected exactly 1 past-tense expired body row, got %d err=%v", bodies, err)
	}
}
