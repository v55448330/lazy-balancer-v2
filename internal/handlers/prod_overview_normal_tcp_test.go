package handlers

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// 安全总览 raw 增量刷新锚定今日窗口：昨日与今日全局 TCP allowed 行同时存在时，
// 多次增量快照后今日正常 TCP 与主数值合计必须取今日窗口差分，不得回落成昨日值。
func TestSecurityOverviewIncrementalNormalTCPUsesTodayWindow(t *testing.T) {
	t.Run("consecutive incremental snapshots keep today tcp", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		resetSecurityOverviewAggCacheForTest()
		t.Cleanup(resetSecurityOverviewAggCacheForTest)

		day0 := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
		dayStarts := securityOverviewDayStarts(day0)
		ydayStart, todayStart := dayStarts[5], dayStarts[6]

		seedTCP := func(start time.Time, n int, offsetMin int) {
			t.Helper()
			for i := range n {
				ts := start.Add(time.Duration(offsetMin+i) * time.Minute).UTC().Format("2006-01-02 15:04:05")
				if _, err := db.MetricsDB.Exec(`INSERT INTO lb_l4_conn_history (timestamp, rule_id, allowed, denied, logged) VALUES (?, '', 1, 0, 0)`, ts); err != nil {
					t.Fatalf("seed lb_l4_conn_history: %v", err)
				}
			}
		}
		seedTCP(ydayStart, 27, 1)
		seedTCP(todayStart, 11, 1)

		key := securityOverviewAggCacheKey{metrics: db.MetricsDB, todayStart: todayStart.UTC().Format("2006-01-02 15:04:05"), tzName: "UTC"}
		cold, err := loadSecurityOverviewAggregates(db.MetricsDB, day0, key.todayStart, "UTC")
		if err != nil {
			t.Fatalf("cold load: %v", err)
		}
		t.Logf("cold snapshot: normalTodayTCP=%d normalYesterdayTCP=%d total=%d", cold.normalTodayTCP, cold.normalYesterdayTCP, cold.normalTodayHTTP+cold.normalTodayTCP)
		if cold.normalTodayTCP != 11 || cold.normalYesterdayTCP != 27 {
			t.Fatalf("cold baseline mismatch: today=%d yday=%d, want 11/27", cold.normalTodayTCP, cold.normalYesterdayTCP)
		}

		now1 := day0.Add(2 * time.Hour)
		seedTCP(todayStart, 6, 120)
		insertOverviewIncEvent(t, db.MetricsDB, overviewIncEvent{eventTime: "2026-11-03 11:58:00", ip: "203.0.113.61", triggered: "942100", msg: "SQL Injection", action: "blocked"})
		if _, err := refreshSecurityOverviewAggregates(db.MetricsDB, key, now1); err != nil {
			t.Fatalf("incremental refresh 1: %v", err)
		}
		cached1, err := loadSecurityOverviewAggregates(db.MetricsDB, now1, key.todayStart, "UTC")
		if err != nil {
			t.Fatalf("cached read 1: %v", err)
		}
		t.Logf("after incr 1 (@t+2h, trueTodayTCP=17): normalTodayTCP=%d normalYesterdayTCP=%d total=%d", cached1.normalTodayTCP, cached1.normalYesterdayTCP, cached1.normalTodayHTTP+cached1.normalTodayTCP)

		now2 := day0.Add(5 * time.Hour)
		seedTCP(todayStart, 4, 300)
		insertOverviewIncEvent(t, db.MetricsDB, overviewIncEvent{eventTime: "2026-11-03 14:58:00", ip: "203.0.113.62", triggered: "942100", msg: "SQL Injection", action: "blocked"})
		if _, err := refreshSecurityOverviewAggregates(db.MetricsDB, key, now2); err != nil {
			t.Fatalf("incremental refresh 2: %v", err)
		}
		cached2, err := loadSecurityOverviewAggregates(db.MetricsDB, now2, key.todayStart, "UTC")
		if err != nil {
			t.Fatalf("cached read 2: %v", err)
		}
		t.Logf("after incr 2 (@t+5h, trueTodayTCP=21): normalTodayTCP=%d normalYesterdayTCP=%d total=%d", cached2.normalTodayTCP, cached2.normalYesterdayTCP, cached2.normalTodayHTTP+cached2.normalTodayTCP)

		if cached1.normalTodayTCP != 17 {
			t.Errorf("incr snapshot 1 normalTodayTCP=%d, want today's 17 (yesterday baseline=27 must not be used)", cached1.normalTodayTCP)
		}
		if cached2.normalTodayTCP != 21 {
			t.Errorf("incr snapshot 2 normalTodayTCP=%d, want today's 21 (yesterday baseline=27 must not be used)", cached2.normalTodayTCP)
		}
		if cached1.normalTodayHTTP+cached1.normalTodayTCP != 17+cached1.normalTodayHTTP || cached2.normalTodayHTTP+cached2.normalTodayTCP != 21+cached2.normalTodayHTTP {
			t.Errorf("main normal request total not anchored to today TCP: totals=%d,%d", cached1.normalTodayHTTP+cached1.normalTodayTCP, cached2.normalTodayHTTP+cached2.normalTodayTCP)
		}
		if cached2.normalYesterdayTCP != 27 {
			t.Errorf("normalYesterdayTCP=%d, want 27", cached2.normalYesterdayTCP)
		}
	})

	t.Run("tcp window diff returns today first control", func(t *testing.T) {
		setupSecurityPolicyTestDB(t)
		day0 := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
		dayStarts := securityOverviewDayStarts(day0)
		ydayStart, todayStart := dayStarts[5], dayStarts[6]
		for _, pair := range []struct {
			start time.Time
			n     int
		}{{ydayStart, 9}, {todayStart, 4}} {
			for i := range pair.n {
				ts := pair.start.Add(time.Duration(i+1) * time.Minute).UTC().Format("2006-01-02 15:04:05")
				if _, err := db.MetricsDB.Exec(`INSERT INTO lb_l4_conn_history (timestamp, rule_id, allowed, denied, logged) VALUES (?, '', 1, 0, 0)`, ts); err != nil {
					t.Fatal(err)
				}
			}
		}
		today, yesterday, err := securityOverviewNormalTCPDiff(db.MetricsDB, ydayStart, todayStart)
		if err != nil || today != 4 || yesterday != 9 {
			t.Fatalf("securityOverviewNormalTCPDiff=(%d,%d,%v), want (4,9,nil)", today, yesterday, err)
		}
	})
}
