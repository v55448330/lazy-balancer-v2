package services

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/notify"
)

func TestSiteScaleEvalNotifyCatalogRegistered(t *testing.T) {
	if !notify.CatalogLookup(notify.EvtSiteScaleEvalChanged) {
		t.Fatal("event sec.site_scale_eval_changed must be registered in notify catalog")
	}
	found := false
	for _, item := range notify.CatalogExport() {
		if item.ID == notify.EvtSiteScaleEvalChanged {
			found = true
			if !item.DefaultSubscribed {
				t.Fatalf("event %s must be default subscribed (opt-out in notification center)", item.ID)
			}
			if item.Level != "warn" {
				t.Fatalf("expected warn level for default subscription consistency, got %s", item.Level)
			}
		}
	}
	if !found {
		t.Fatal("CatalogExport missing sec.site_scale_eval_changed")
	}
}

func TestPublishTrafficAutotuneSwitchNotificationPayload(t *testing.T) {
	var captured []notify.Event
	orig := autotuneNotifyPublish
	autotuneNotifyPublish = func(e notify.Event) { captured = append(captured, e) }
	t.Cleanup(func() { autotuneNotifyPublish = orig })

	publishTrafficAutotuneSwitchNotification(nil)
	if len(captured) != 0 {
		t.Fatal("nil items must not publish notification")
	}

	items := []autotuneScaleSwitchItem{
		{SiteLabel: "shop.example.com", FromScale: "business", ToScale: "heavy", SuggestedRPS: 95},
		{SiteLabel: "api.example.com", FromScale: "personal", ToScale: "business", SuggestedRPS: 25},
	}
	publishTrafficAutotuneSwitchNotification(items)
	if len(captured) != 1 {
		t.Fatalf("expected exactly one merged notification, got %d", len(captured))
	}
	ev := captured[0]
	if ev.Type != "sec.site_scale_eval_changed" {
		t.Fatalf("unexpected event type %q", ev.Type)
	}
	if ev.Fields["1"] != "2" {
		t.Fatalf("expected changed site count 2 in Fields[1], got %q", ev.Fields["1"])
	}
	body := ev.Fields["2"]
	for _, want := range []string{"shop.example.com", "中型", "大型", "api.example.com", "小型"} {
		if !strings.Contains(body, want) {
			t.Fatalf("notification summary %q missing %q", body, want)
		}
	}
}
