package services

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/notify"
)

func TestManualCertExpiryCheck_ExpiredUsesCriticalPastTenseAndExpiringKeepsWarn(t *testing.T) {
	database := setupIsolatedDB(t)
	newTaskLogDir(t)
	if _, err := database.Exec(`UPDATE global_config SET cert_expiry_days=30, is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expiredPEM, expiredKey := certificatePairForDomains(t, now.Add(-30*24*time.Hour), now.Add(-2*24*time.Hour), "manual-expired-critical.example.test")
	soonPEM, soonKey := certificatePairForDomains(t, now.Add(-25*24*time.Hour), now.Add(5*24*time.Hour), "manual-soon-warn.example.test")
	for i, row := range []struct {
		id, domain, cert, key string
	}{
		{"lb_manual_exp_crit", "manual-expired-critical.example.test", expiredPEM, expiredKey},
		{"lb_manual_soon_warn", "manual-soon-warn.example.test", soonPEM, soonKey},
	} {
		if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source,tls_cert,tls_key)
			VALUES (?, ?, 'http', ?, ?, 1, 1, 'manual', ?, ?)`,
			row.id, row.domain, row.domain, 18543+i, row.cert, row.key); err != nil {
			t.Fatal(err)
		}
	}

	oldPub := certManualExpiryPublish
	var mu sync.Mutex
	var captured []notify.Event
	certManualExpiryPublish = func(evt notify.Event) {
		mu.Lock()
		captured = append(captured, evt)
		mu.Unlock()
	}
	t.Cleanup(func() { certManualExpiryPublish = oldPub })

	if err := runManualCertExpiryCheck(context.Background(), newManualCertExpiryAlertGate()); err != nil {
		t.Fatalf("runManualCertExpiryCheck: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	var expEvt, soonEvt *notify.Event
	for i := range captured {
		e := &captured[i]
		switch e.Fields["1"] {
		case "manual-expired-critical.example.test":
			expEvt = e
		case "manual-soon-warn.example.test":
			soonEvt = e
		}
	}
	if expEvt == nil || soonEvt == nil {
		t.Fatalf("expected both expired and expiring events captured, got %d events: %+v", len(captured), captured)
	}
	if expEvt.Type != notify.EvtCertExpiryWarning {
		t.Fatalf("expired event type must stay %s for existing subscribers, got %s", notify.EvtCertExpiryWarning, expEvt.Type)
	}
	if expEvt.Level != notify.LevelCritical {
		t.Fatalf("expired cert level = %s, want critical so min_level=critical subscribers receive it", expEvt.Level)
	}
	if !(strings.Contains(expEvt.Body, "已于") && strings.Contains(expEvt.Body, "过期") && !strings.Contains(expEvt.Body, "将于")) {
		t.Fatalf("expired cert Body must use past-expiry wording without future '将于': title=%q body=%q", expEvt.Title, expEvt.Body)
	}
	if soonEvt.Level != notify.LevelWarn {
		t.Fatalf("expiring-soon cert level = %s, want warn unchanged", soonEvt.Level)
	}
}
