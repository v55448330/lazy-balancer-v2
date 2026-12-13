package notify

// 日报扩展数据源单测：formatBytes 单位换算边界。单位串 KMGTPE（KB..EB），
// ≥1 PiB 原实现单位下标越界 panic——日报渲染整页失败。

import (
	"fmt"
	"math"
	"testing"
)

func TestFormatBytes_unitBoundaries(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "0 B"},
		{1023, "1023 B"},
		{1024, "1.0 KB"},
		{1 << 20, "1.0 MB"},
		{1 << 30, "1.0 GB"},
		{1 << 40, "1.0 TB"},
		{1 << 50, "1.0 PB"},
		{2 << 50, "2.0 PB"},
		{1 << 60, "1.0 EB"},
		{math.MaxInt64, "8.0 EB"},
	}
	for _, tc := range cases {
		if got := formatBytes(tc.in); got != tc.want {
			t.Errorf("formatBytes(%d)=%q, want %q", tc.in, got, tc.want)
		}
	}
	if got := formatBytes(1536); got != "1.5 KB" {
		t.Errorf("formatBytes(1536)=%q, want 1.5 KB", got)
	}
	if got := fmt.Sprint(formatBytes(-1)); got != "-1 B" {
		t.Errorf("负值=%q, want -1 B（<unit 原样）", got)
	}
}
