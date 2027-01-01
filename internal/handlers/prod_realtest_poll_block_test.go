package handlers

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 真实测试回查必须覆盖同一请求事件的短间隔落库窗口：首批非中断事件先可见、
// 稍后中断事件落库（或原地改判）时，不得提前返回并把结果判成「仅检测」。
func TestSiteRealTestPollCollectsLateBlockEvent(t *testing.T) {
	_ = newSiteTestEnv(t)

	cases := []struct {
		name       string
		caddyID    string
		uri        string
		txID       string
		updateSame bool
	}{
		{name: "late second batch block event", caddyID: "r-poll-batch", uri: "/poll-late-batch", txID: "tx-poll-batch-2"},
		{name: "late in place upgrade to block", caddyID: "r-poll-upg", uri: "/poll-late-upg", txID: "tx-poll-upg-1", updateSame: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lastID int64
			if err := db.MetricsDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_events`).Scan(&lastID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, uri, rule_triggered, action, event_type, transaction_id) VALUES (?, 1, '站点WAF', '203.0.113.9', ?, '10001', 'logged', 'waf', ?)`, tc.caddyID, tc.uri, tc.txID+"-first"); err != nil {
				t.Fatal(err)
			}
			landed := make(chan time.Time, 1)
			go func() {
				time.Sleep(150 * time.Millisecond)
				now := time.Now()
				if tc.updateSame {
					_, _ = db.MetricsDB.Exec(`UPDATE security_events SET action='blocked', rule_triggered='942100' WHERE rule_caddy_id=? AND transaction_id=?`, tc.caddyID, tc.txID+"-first")
				} else {
					_, _ = db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, uri, rule_triggered, action, event_type, transaction_id) VALUES (?, 1, '站点WAF', '203.0.113.9', ?, '942100', 'blocked', 'waf', ?)`, tc.caddyID, tc.uri, tc.txID)
				}
				landed <- now
			}()

			start := time.Now()
			res := services.SiteRealTestHTTP{StatusCode: 403}
			got := pollSiteTestEvents(tc.caddyID, lastID, "203.0.113.9", res)
			elapsed := time.Since(start)
			landAt := <-landed
			blockedCount := 0
			for _, e := range got {
				if e.Action == services.SecurityEventActionBlocked {
					blockedCount++
				}
			}
			outcome := siteRealTestOutcome(res, got)
			t.Logf("poll elapsed=%v (block landed after %v) returnedEvents=%d blockedInResult=%d outcome=%s", elapsed.Truncate(time.Millisecond), landAt.Sub(start).Truncate(time.Millisecond), len(got), blockedCount, outcome)
			if outcome != "blocked" || blockedCount == 0 {
				t.Errorf("pollSiteTestEvents returned outcome=%s (blocked events=%d, len=%d), want blocked: late block inside poll budget must be collected", outcome, blockedCount, len(got))
			}
		})
	}

	t.Run("already committed block events control", func(t *testing.T) {
		caddyID := "r-poll-control"
		var lastID int64
		if err := db.MetricsDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_events`).Scan(&lastID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, uri, rule_triggered, action, event_type, transaction_id) VALUES (?, 1, '站点WAF', '203.0.113.9', '/poll-ctl-a', '10001', 'logged', 'waf', 'tx-poll-ctl-1')`, caddyID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (rule_caddy_id, policy_id, policy_name, client_ip, uri, rule_triggered, action, event_type, transaction_id) VALUES (?, 1, '站点WAF', '203.0.113.9', '/poll-ctl-a', '942100', 'blocked', 'waf', 'tx-poll-ctl-2')`, caddyID); err != nil {
			t.Fatal(err)
		}
		res := services.SiteRealTestHTTP{StatusCode: 403}
		got := pollSiteTestEvents(caddyID, lastID, "203.0.113.9", res)
		if outcome := siteRealTestOutcome(res, got); outcome != "blocked" {
			t.Fatalf("control outcome=%s, want blocked (events=%+v)", outcome, got)
		}
	})
}
