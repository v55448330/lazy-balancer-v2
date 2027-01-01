package handlers

import (
	"fmt"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

func TestTopIPLedgerBoundedAfterHighCardinalityIncrement(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	resetSecurityOverviewAggCacheForTest()
	t.Cleanup(resetSecurityOverviewAggCacheForTest)
	metrics := db.MetricsDB
	dayStarts := securityOverviewDayStarts(overviewIncTestToday)

	insertOverviewIncEvent(t, metrics, overviewIncEvent{
		eventTime: "2026-10-19 01:00:00", ip: "192.0.2.1", triggered: "942100", msg: "SQL Injection", action: "blocked",
	})
	_, prevState, err := computeSecurityOverviewAggregatesFull(metrics, dayStarts, overviewIncTestToday, time.Now(), false)
	if err != nil {
		t.Fatalf("full build seed state: %v", err)
	}

	const distinctNewIPs = 60000
	const heavyIPCount = 60
	tx, err := metrics.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO security_events (event_time,client_ip,rule_triggered,rule_msg,action) VALUES (?,?,?,?,?)`)
	if err != nil {
		t.Fatal(err)
	}
	for n := range distinctNewIPs {
		i := n + 1
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255)
		if _, err := stmt.Exec("2026-10-19 06:00:00", ip, "942100", "SQL Injection", "blocked"); err != nil {
			t.Fatal(err)
		}
	}
	for range heavyIPCount {
		if _, err := stmt.Exec("2026-10-19 06:00:00", "203.0.113.77", "942100", "SQL Injection", "blocked"); err != nil {
			t.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	_, nextState, err := refreshSecurityOverviewAggIncremental(metrics, prevState, dayStarts, overviewIncTestToday, time.Now())
	if err != nil {
		t.Fatalf("incremental refresh: %v", err)
	}
	const ledgerCap = 50000
	if len(nextState.topIPs) > ledgerCap {
		t.Fatalf("增量 topIPs 账本随去重 IP 基数无界膨胀：扫描 %d 个新增去重 IP 后 len(state.topIPs)=%d，超过容量阈值 %d 未淘汰也未回退全量重建",
			distinctNewIPs, len(nextState.topIPs), ledgerCap)
	}
	acc, ok := nextState.topIPs["203.0.113.77"]
	if !ok || acc.blocked != heavyIPCount {
		t.Fatalf("重铸/有界化后高强度源 IP 203.0.113.77 应保留且 blocked=%d，实际 ok=%v acc=%+v", heavyIPCount, ok, acc)
	}
}

func TestTopIPLedgerSmallIncrementPreservesExactCounts(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	resetSecurityOverviewAggCacheForTest()
	t.Cleanup(resetSecurityOverviewAggCacheForTest)
	metrics := db.MetricsDB
	dayStarts := securityOverviewDayStarts(overviewIncTestToday)

	for range 2 {
		insertOverviewIncEvent(t, metrics, overviewIncEvent{
			eventTime: "2026-10-19 01:00:00", ip: "192.0.2.1", triggered: "942100", msg: "SQL Injection", action: "blocked",
		})
	}
	_, prevState, err := computeSecurityOverviewAggregatesFull(metrics, dayStarts, overviewIncTestToday, time.Now(), false)
	if err != nil {
		t.Fatalf("full build seed state: %v", err)
	}

	wantBlocked := map[string]int{"192.0.2.1": 3, "10.10.0.1": 4, "10.10.0.2": 3, "10.10.0.3": 2}
	adds := map[string]int{"192.0.2.1": 1, "10.10.0.1": 4, "10.10.0.2": 3, "10.10.0.3": 2}
	for ip, n := range adds {
		for range n {
			insertOverviewIncEvent(t, metrics, overviewIncEvent{
				eventTime: "2026-10-19 06:00:00", ip: ip, triggered: "942100", msg: "SQL Injection", action: "blocked",
			})
		}
	}

	_, nextState, err := refreshSecurityOverviewAggIncremental(metrics, prevState, dayStarts, overviewIncTestToday, time.Now())
	if err != nil {
		t.Fatalf("incremental refresh: %v", err)
	}
	if len(nextState.topIPs) != len(wantBlocked) {
		t.Fatalf("阈值以下正常增量不得丢账或清空重建为种子子集：len(topIPs)=%d, want %d", len(nextState.topIPs), len(wantBlocked))
	}
	for ip, want := range wantBlocked {
		acc, ok := nextState.topIPs[ip]
		if !ok || acc.blocked != want {
			t.Fatalf("IP %s 增量累计 blocked=%d (ok=%v), want %d", ip, acc.blocked, ok, want)
		}
	}
}
