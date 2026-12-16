package services

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

func TestCloudBackupTaskView_reusesUnifiedScheduleProjection(t *testing.T) {
	// Given a cloud-backup periodic task with one completed run and automatic scheduling enabled.
	setupIsolatedDB(t)
	e := taskengine.NewEngine(taskengine.Options{})
	t.Cleanup(e.Stop)
	if err := e.Register(taskengine.Descriptor{
		ID: CloudBackupTaskID, Family: "cloud", Name: "云备份", Kind: taskengine.KindPeriodic, RunsOn: taskengine.RoleMasterOnly,
		IntervalFn: func() time.Duration { return 6 * time.Hour },
		Run:        func(taskengine.RunContext) error { return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RunSync(CloudBackupTaskID, "manual", "tester"); err != nil {
		t.Fatal(err)
	}
	e.StartLoop(CloudBackupTaskID)
	previous := TaskEngine()
	SetTaskEngineForTest(e)
	t.Cleanup(func() { SetTaskEngineForTest(previous) })

	// When reading the cloud-backup settings schedule, it must be the exact task-monitor projection.
	got, ok := CloudBackupTaskView()
	if !ok {
		t.Fatal("cloud-backup task row not found")
	}
	var unified TaskInfo
	for _, row := range collectEngineFamilies(e) {
		if row.ID == CloudBackupTaskID {
			unified = row
		}
	}
	if got.NextRunAt == "" || got.NextRunAt != unified.NextRunAt {
		t.Fatalf("next_run_at = %q, unified projection = %q", got.NextRunAt, unified.NextRunAt)
	}
	if got.LastRun == nil || got.LastRun.Result != "success" {
		t.Fatalf("last run = %+v, want unified success history", got.LastRun)
	}
}
