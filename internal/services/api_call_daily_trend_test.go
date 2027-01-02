package services

import (
	"fmt"
	"testing"
	"time"
)

func TestRESTCallOverview_trendMatchesDailyAggregateBeyondRing(t *testing.T) {
	now := time.Now().In(CurrentLocation())
	today := now.Format("2006-01-02")
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	fiveDaysAgo := now.AddDate(0, 0, -5).Format("2006-01-02")

	// Given：隔离进程内日聚合与环形，昨日日聚合有 120 次（不留在 200 条环里），今日真实采集 5000 次。
	apiCallMu.Lock()
	savedRing, savedDay := apiCallRing, apiCallDay
	apiCallRing = nil
	apiCallDay = map[string][2]int64{
		yesterday:   {120, 3},
		fiveDaysAgo: {7, 0},
	}
	apiCallMu.Unlock()
	t.Cleanup(func() {
		apiCallMu.Lock()
		apiCallRing, apiCallDay = savedRing, savedDay
		apiCallMu.Unlock()
	})

	for i := range 5000 {
		RecordRESTAPICallStart("probe-key", "GET", fmt.Sprintf("/api/v1/items/%d", i%17), "10.0.0.1")
	}

	// When
	ov := GetRESTCallOverview()

	// Then：今日趋势点与「今日调用」卡片完全同源同值（5000，而非环形容量 200）。
	if ov.TodayCalls != 5000 {
		t.Fatalf("TodayCalls=%d, want 5000", ov.TodayCalls)
	}
	if len(ov.Trend) != 7 {
		t.Fatalf("trend len=%d, want 7", len(ov.Trend))
	}
	if ov.Trend[6].Date != today || ov.Trend[6].Calls != ov.TodayCalls {
		t.Fatalf("trend today=%+v, want date=%s calls=%d（与今日调用卡同源一致）", ov.Trend[6], today, ov.TodayCalls)
	}
	if ov.Trend[5].Date != yesterday || ov.Trend[5].Calls != 120 {
		t.Fatalf("trend yesterday=%+v, want date=%s calls=120（来自日聚合而非 200 环）", ov.Trend[5], yesterday)
	}
	if ov.Trend[1].Date != fiveDaysAgo || ov.Trend[1].Calls != 7 {
		t.Fatalf("trend fiveDaysAgo=%+v, want date=%s calls=7", ov.Trend[1], fiveDaysAgo)
	}
	if ov.Trend[4].Calls != 0 {
		t.Fatalf("trend 无调用日=%d, want 补 0", ov.Trend[4].Calls)
	}
	if ov.TrendNote == "memory-window" {
		t.Fatalf("trend_note still claims memory-window after switching Trend to daily aggregate")
	}
}

func TestAPICallDay_retainsSevenCalendarDays(t *testing.T) {
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	dayAt := func(offset int) string { return now.AddDate(0, 0, offset).Format("2006-01-02") }

	apiCallMu.Lock()
	saved := apiCallDay
	apiCallDay = map[string][2]int64{
		dayAt(0):   {5, 1},
		dayAt(-1):  {3, 0},
		dayAt(-6):  {4, 0},
		dayAt(-7):  {9, 0},
		dayAt(-20): {100, 50},
	}
	pruneAPICallDayLocked(now)
	got := make(map[string][2]int64, len(apiCallDay))
	for k, v := range apiCallDay {
		got[k] = v
	}
	apiCallDay = saved
	apiCallMu.Unlock()

	for _, offset := range []int{0, -1, -6} {
		if _, ok := got[dayAt(offset)]; !ok {
			t.Fatalf("date %s (offset %d) pruned, want kept within 7-day window: %v", dayAt(offset), offset, got)
		}
	}
	for _, offset := range []int{-7, -20} {
		if _, ok := got[dayAt(offset)]; ok {
			t.Fatalf("date %s (offset %d) still kept beyond 7-day window: %v", dayAt(offset), offset, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("retained day buckets=%d, want 3 (bounded keys): %v", len(got), got)
	}
}
