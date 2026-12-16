package handlers

import (
	"testing"
	"time"
)

func TestCloudBackupNextRunRFC3339_preservesWallClockZone(t *testing.T) {
	// Given the task monitor's local wall-clock representation and an Asia/Shanghai settings page.
	loc := time.FixedZone("UTC+8", 8*60*60)
	if got := cloudBackupNextRunRFC3339("2026-12-17 09:07:15", loc); got != "2026-12-17T09:07:15+08:00" {
		t.Fatalf("next_run_at = %q, want the same wall clock with its UTC offset", got)
	}
	if got := cloudBackupNextRunRFC3339("not-a-time", loc); got != "" {
		t.Fatalf("invalid schedule = %q, want empty", got)
	}
}
