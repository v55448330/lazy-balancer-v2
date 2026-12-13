package notify

import (
	"testing"
	"time"
)

// botBackoff 退避序列钉测：指数序列必须在 60s 严格封顶。
// 此前实现先翻倍后判界（翻倍结果未经截断），attempt≥7 返回 64s，
// 超出「1s→2s→…→60s 封顶」的注释承诺。
func TestBotBackoffCapsStrictlyAtMinute(t *testing.T) {
	want := []time.Duration{
		time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 32 * time.Second, time.Minute, time.Minute, time.Minute, time.Minute,
	}
	for attempt, w := range want {
		if got := botBackoff(attempt + 1); got != w {
			t.Fatalf("botBackoff(%d)=%v, want %v", attempt+1, got, w)
		}
	}
	for _, attempt := range []int{0, -3} {
		if got := botBackoff(attempt); got != time.Second {
			t.Fatalf("botBackoff(%d)=%v, want 1s（非正 attempt 按首退避）", attempt, got)
		}
	}
}
