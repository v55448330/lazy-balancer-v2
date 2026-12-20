package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

func TestCloudAgentTaskDriver_preservesRestartExhaustion(t *testing.T) {
	setupIsolatedDB(t)
	e := taskengine.NewEngine(taskengine.Options{DaemonRestartDelays: []time.Duration{time.Millisecond}})
	t.Cleanup(e.Stop)
	if err := e.Register(taskengine.Descriptor{
		ID: CloudAgentTaskID, Family: "cloud", Name: "cloud", Kind: taskengine.KindDaemon, RunsOn: taskengine.RoleAny,
		Run: func(taskengine.RunContext) error { return errors.New("injected daemon failure") },
	}); err != nil {
		t.Fatal(err)
	}
	previous := TaskEngine()
	SetTaskEngineForTest(e)
	t.Cleanup(func() { SetTaskEngineForTest(previous) })
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	e.StartLoop(CloudAgentTaskID)

	// Given an exhausted daemon restart budget requiring manual recovery.
	deadline := time.Now().Add(3 * time.Second)
	for {
		meta, _ := e.Lookup(CloudAgentTaskID)
		if meta.RestartExhausted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("restart budget was not exhausted: %+v", meta)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// When automatic eligibility reconciliation runs, it must not clear that terminal failure state.
	SyncCloudAgentTaskDriver()
	meta, _ := e.Lookup(CloudAgentTaskID)
	if meta.LoopOn || !meta.RestartExhausted {
		t.Fatalf("automatic reconciliation restarted an exhausted daemon: %+v", meta)
	}
}
