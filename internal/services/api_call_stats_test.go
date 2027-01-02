package services

// REST API 调用采集钉测（API 接入页接入统计 REST 列数据源）：
//   - 占位 200→按请求 token 回写状态码（IsError 补记当日错误计数；
//     并发/交错完成时不得把状态码写到别的请求记录上）
//   - 当日聚合 today_calls/error_rate
//   - 趋势取按日聚合（与今日调用同源，7 天升序）
//   - 最近调用倒序上限 50、环形裁剪丢弃最旧
//   - 当日聚合日期键按天清理（保留近 7 个自然日）

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRESTCallOverview_todayAndErrorRate(t *testing.T) {
	tok := RecordRESTAPICallStart("probe-key", "GET", "/api/v1/config", "10.0.0.1")
	RecordRESTAPICallStatus(tok, 403) // 在途占位回写为 403
	tok = RecordRESTAPICallStart("probe-key", "GET", "/api/v1/notifications", "10.0.0.1")
	RecordRESTAPICallStatus(tok, 200)

	ov := GetRESTCallOverview()
	today := ov.TodayCalls
	if today < 2 {
		t.Fatalf("today_calls=%d, want ≥2（含本测试两笔）", today)
	}
	if ov.ErrorRate <= 0 || ov.ErrorRate > 1 {
		t.Fatalf("error_rate=%v, want (0,1]（含 403 回写）", ov.ErrorRate)
	}
	if len(ov.RecentCalls) == 0 {
		t.Fatal("recent_calls 空")
	}
	last := ov.RecentCalls[0]
	if last.Status != 200 || last.Path != "/api/v1/notifications" {
		t.Fatalf("最近调用尾记录=%+v", last)
	}
	if !strings.Contains(ov.RecentCalls[1].Path, "/api/v1/config") {
		t.Fatalf("第二新记录 path=%q", ov.RecentCalls[1].Path)
	}
}

// 交错完成：先入环的请求后完成，状态码必须写回自己的记录——按环形尾回写
// 会把 500 记到后入环（未完成）的请求上。
func TestRESTCallOverview_statusWritebackFollowsRequestToken(t *testing.T) {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	pathA := "/api/v1/probe-token-a-" + suffix
	pathB := "/api/v1/probe-token-b-" + suffix
	tokA := RecordRESTAPICallStart("probe-key", "GET", pathA, "10.0.0.9")
	tokB := RecordRESTAPICallStart("probe-key", "GET", pathB, "10.0.0.9")
	// A 先完成（B 仍在途）。
	RecordRESTAPICallStatus(tokA, 500)

	statuses := recentStatusByPath(GetRESTCallOverview())
	if got := statuses[pathA]; got != 500 {
		t.Fatalf("pathA status=%d, want 500（回写落到别的请求记录）", got)
	}
	if got := statuses[pathB]; got != 200 {
		t.Fatalf("pathB status=%d, want 200（未完成请求的占位状态被改写）", got)
	}
	RecordRESTAPICallStatus(tokB, 204)
}

// 并发完成：每个请求的 token 各自定位，互不覆盖。
func TestRESTCallOverview_concurrentWritebackIsolated(t *testing.T) {
	const n = 40
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	paths := make([]string, n)
	tokens := make([]APICallToken, n)
	for i := range n {
		paths[i] = fmt.Sprintf("/api/v1/probe-conc-%s-%d", suffix, i)
		tokens[i] = RecordRESTAPICallStart("probe-key", "GET", paths[i], "10.0.0.9")
	}
	want := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		want[i] = 200
		if i%2 == 0 {
			want[i] = 500
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			RecordRESTAPICallStatus(tokens[i], want[i])
		}(i)
	}
	wg.Wait()

	statuses := recentStatusByPath(GetRESTCallOverview())
	for i := range n {
		if got := statuses[paths[i]]; got != want[i] {
			t.Fatalf("request %d (%s) status=%d, want %d", i, paths[i], got, want[i])
		}
	}
}

func recentStatusByPath(ov RESTCallOverview) map[string]int {
	out := make(map[string]int, len(ov.RecentCalls))
	for _, r := range ov.RecentCalls {
		out[r.Path] = r.Status
	}
	return out
}

func TestRESTCallOverview_trendSevenDays(t *testing.T) {
	// 自播种：今日趋势点必须由本用例自己产生——依赖其它用例先写全局计数会
	// 在乱序/单独运行时假红（test-all 乱序轮实测）。
	for range 2 {
		tok := RecordRESTAPICallStart("probe-key", "GET", "/api/v1/probe-trend", "10.0.0.1")
		RecordRESTAPICallStatus(tok, 200)
	}
	ov := GetRESTCallOverview()
	if len(ov.Trend) != 7 {
		t.Fatalf("trend=%d 天, want 7", len(ov.Trend))
	}
	// 升序日期
	for i := 1; i < len(ov.Trend); i++ {
		if ov.Trend[i].Date <= ov.Trend[i-1].Date {
			t.Fatalf("trend 日期非升序: %v", ov.Trend)
		}
	}
	if ov.Trend[6].Calls < 2 {
		t.Fatalf("今日趋势点=%d, want ≥2", ov.Trend[6].Calls)
	}
}

// 当日聚合日期键只保留近 7 个自然日（长期运行下日期键按天累积，无界增长）。
func TestAPICallDay_prunesBeyondSevenDays(t *testing.T) {
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	today := now.Format("2006-01-02")
	yesterday := now.AddDate(0, 0, -1).Format("2006-01-02")
	sixDaysAgo := now.AddDate(0, 0, -6).Format("2006-01-02")
	sevenDaysAgo := now.AddDate(0, 0, -7).Format("2006-01-02")
	monthAgo := now.AddDate(0, 0, -30).Format("2006-01-02")

	apiCallMu.Lock()
	saved := apiCallDay
	apiCallDay = map[string][2]int64{
		today:        {5, 1},
		yesterday:    {3, 0},
		sixDaysAgo:   {2, 0},
		sevenDaysAgo: {9, 9},
		monthAgo:     {100, 50},
	}
	apiCallMu.Unlock()
	t.Cleanup(func() {
		apiCallMu.Lock()
		apiCallDay = saved
		apiCallMu.Unlock()
	})

	apiCallMu.Lock()
	pruneAPICallDayLocked(now)
	apiCallMu.Unlock()

	apiCallMu.Lock()
	defer apiCallMu.Unlock()
	if len(apiCallDay) != 3 {
		t.Fatalf("保留日期数=%d, want 3（近 7 个自然日内已出现的键）: %v", len(apiCallDay), apiCallDay)
	}
	for _, d := range []string{today, yesterday, sixDaysAgo} {
		if _, ok := apiCallDay[d]; !ok {
			t.Fatalf("近 7 日键 %s 被清: %v", d, apiCallDay)
		}
	}
}

// 环形裁剪的低估面（有界内存取舍，见 api_call_stats.go 裁剪处注释）：
// 请求在回写前被挤出窗口 → 回写成为空操作，当日 error_rate 按占位 200 计。
// 本用例把该行为钉成**已知契约**（不是 bug 修复）：窗口满后旧 token 的 5xx
// 不得改写任何记录、不得补记错误计数，且新记录不受影响。
func TestRecordRESTAPICallStatus_trimmedTokenWritebackIsNoop(t *testing.T) {
	apiCallMu.Lock()
	savedRing, savedDay := apiCallRing, apiCallDay
	apiCallRing, apiCallDay = nil, map[string][2]int64{}
	apiCallMu.Unlock()
	t.Cleanup(func() {
		apiCallMu.Lock()
		apiCallRing, apiCallDay = savedRing, savedDay
		apiCallMu.Unlock()
	})

	trimmedTok := RecordRESTAPICallStart("probe-key", "GET", "/api/v1/trimmed", "10.0.0.11")
	for i := 0; i < apiCallRingSize; i++ {
		RecordRESTAPICallStart("probe-key", "GET", fmt.Sprintf("/api/v1/filler-%d", i), "10.0.0.11")
	}
	// 已被挤出窗口：回写不得改写任何记录/错误计数。
	RecordRESTAPICallStatus(trimmedTok, 500)

	apiCallMu.Lock()
	ringLen := len(apiCallRing)
	today := apiCallDay[time.Now().Format("2006-01-02")]
	apiCallMu.Unlock()
	if ringLen != apiCallRingSize {
		t.Fatalf("ring=%d, want %d（裁剪后恒为容量）", ringLen, apiCallRingSize)
	}
	if today[1] != 0 {
		t.Fatalf("今日错误计数=%d, want 0（被裁剪请求的 5xx 回写是空操作——低估面）", today[1])
	}
	statuses := recentStatusByPath(GetRESTCallOverview())
	for path := range statuses {
		if path == "/api/v1/trimmed" {
			t.Fatalf("被裁剪记录仍在最近调用面: %v", statuses)
		}
	}
}

// pickZoneWithDifferentLocalDate 选一个此刻日历日 != time.Local 的 IANA 时区：
// Etc/GMT+12（UTC−12）与 Etc/GMT−14（UTC+14）的日历日恒不相同（偏移跨度
// 26h > 24h 必跨午夜），而 time.Local 的日历日必居两者之一（IANA 偏移域
// [−12,+14]），故候选至少一个成立。
func pickZoneWithDifferentLocalDate(t *testing.T) *time.Location {
	t.Helper()
	for _, name := range []string{"Etc/GMT+12", "Etc/GMT-14"} {
		loc, err := time.LoadLocation(name)
		if err != nil {
			t.Fatalf("load location %s: %v", name, err)
		}
		if time.Now().In(loc).Format("2006-01-02") != time.Now().Format("2006-01-02") {
			return loc
		}
	}
	t.Fatal("no candidate zone with a different calendar date than time.Local")
	return nil
}

// TestRESTCallOverview_followsConfiguredLocation 接入统计时间轴单源：日键与
// 展示串必须跟随配置时区（CurrentLocation），不得按启动时的进程时区
// （time.Local）计算——运行期改时区不重启窗口内与面板其余页面（走
// CurrentLocation）保持一致；配置时区与进程时区相同（常态）时结果不变。
func TestRESTCallOverview_followsConfiguredLocation(t *testing.T) {
	snapshotLocationState(t)
	loc := pickZoneWithDifferentLocalDate(t)
	if _, err := ConfigureLocation(loc.String()); err != nil {
		t.Fatalf("configure location: %v", err)
	}
	wantDate := time.Now().In(CurrentLocation()).Format("2006-01-02")
	if wantDate == time.Now().Format("2006-01-02") {
		t.Fatalf("setup: zone %s must differ in calendar date from time.Local", loc)
	}

	// When 配置时区 != 进程时区下采集一笔并回写 403。
	tok := RecordRESTAPICallStart("probe-key", "GET", "/api/v1/probe-tz", "10.0.0.5")
	RecordRESTAPICallStatus(tok, 403)
	ov := GetRESTCallOverview()

	// Then 今日聚合与 403 错误计数都落在配置时区的日期键上。
	apiCallMu.Lock()
	dayBucket := apiCallDay[wantDate]
	apiCallMu.Unlock()
	if dayBucket[0] == 0 || dayBucket[1] == 0 {
		t.Fatalf("day bucket %q = %+v, want calls>0 errors>0（日键必须落在配置时区日期，不得按启动时区）", wantDate, dayBucket)
	}

	// And 趋势尾点 = 配置时区今日且计入本笔。
	last := ov.Trend[len(ov.Trend)-1]
	if last.Date != wantDate || last.Calls == 0 {
		t.Fatalf("trend last=%+v, want date=%q calls>0（趋势按配置时区分桶）", last, wantDate)
	}

	// And 最近调用展示串 = 配置时区墙钟（与记录的 At 同一绝对时刻；RecentCalls 最新在前）。
	apiCallMu.Lock()
	recAt := apiCallRing[len(apiCallRing)-1].At
	apiCallMu.Unlock()
	got := ov.RecentCalls[0]
	if want := recAt.In(CurrentLocation()).Format("01-02 15:04:05"); got.Time != want {
		t.Fatalf("recent time=%q, want 配置时区墙钟 %q（展示串不得按启动时区预格式化）", got.Time, want)
	}
}

// TestRESTCallOverview_defaultLocationBasisUnchanged 常态回归（配置时区 ==
// 进程时区/默认值）：日键与展示串 == 按 CurrentLocation 直接计算的结果——
// 单源化不得改变两轴相同时的输出。
func TestRESTCallOverview_defaultLocationBasisUnchanged(t *testing.T) {
	tok := RecordRESTAPICallStart("probe-key", "GET", "/api/v1/probe-tz-default", "10.0.0.6")
	RecordRESTAPICallStatus(tok, 200)
	ov := GetRESTCallOverview()
	wantDate := time.Now().In(CurrentLocation()).Format("2006-01-02")
	if last := ov.Trend[len(ov.Trend)-1]; last.Date != wantDate {
		t.Fatalf("trend last date=%q, want %q（CurrentLocation 基准）", last.Date, wantDate)
	}
	apiCallMu.Lock()
	recAt := apiCallRing[len(apiCallRing)-1].At
	apiCallMu.Unlock()
	got := ov.RecentCalls[0]
	if want := recAt.In(CurrentLocation()).Format("01-02 15:04:05"); got.Time != want {
		t.Fatalf("recent time=%q, want %q（CurrentLocation 基准）", got.Time, want)
	}
}
