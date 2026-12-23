package handlers

// 投递趋势 7 日桶的日期序列契约：7 个日桶必须由同一时间快照派生——
// 循环体内逐次取当前时间会在跨 UTC 午夜的请求里输出不连续序列
// （缺当日、多出明日），前端对全部行求和后概览卡少计一整天。

import (
	"reflect"
	"testing"
	"time"
)

func TestDeliveryTrendDayBuckets_contiguousFromSingleSnapshot(t *testing.T) {
	// Given：固定时刻（含年内边界与年末午夜形态）。
	cases := []struct {
		name string
		now  time.Time
		want []string
	}{
		{
			name: "普通日",
			now:  time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC),
			want: []string{"2026-11-14", "2026-11-15", "2026-11-16", "2026-11-17", "2026-11-18", "2026-11-19", "2026-11-20"},
		},
		{
			name: "跨年",
			now:  time.Date(2027, 1, 1, 0, 0, 30, 0, time.UTC),
			want: []string{"2026-12-26", "2026-12-27", "2026-12-28", "2026-12-29", "2026-12-30", "2026-12-31", "2027-01-01"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// When / Then：恰好 7 天、逐日递增、末日=输入日、全部同源派生。
			got := deliveryTrendDayBuckets(tc.now)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("日桶序列=%v, want %v", got, tc.want)
			}
			if len(got) != 7 {
				t.Fatalf("日桶数=%d, want 7", len(got))
			}
		})
	}
}
