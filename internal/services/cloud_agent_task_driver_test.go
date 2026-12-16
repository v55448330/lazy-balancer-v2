package services

import (
	"context"
	"errors"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

func TestCloudAgentTaskDriver_requiresEligibilityAndPreservesExplicitStop(t *testing.T) {
	te := newWireTestEngine(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })

	// Given a community build whose daemon was started by the legacy default list.
	te.StartLoop(CloudAgentTaskID)
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(CloudAgentTaskID); meta.LoopOn {
		t.Fatal("community cloud-agent must be stopped, not left running idle")
	}
	if err := CheckTaskEntitlement(CloudAgentTaskID); !errors.Is(err, ErrTaskNotEntitled) {
		t.Fatalf("community manual cloud-agent start must be denied: %v", err)
	}

	// When licensed and explicitly opted in, the same reconciliation starts the daemon.
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	if meta, _ := te.Lookup(CloudAgentTaskID); !meta.LoopOn {
		t.Fatal("licensed opt-in must start cloud-agent")
	}
	if err := CheckTaskEntitlement(CloudAgentTaskID); err != nil {
		t.Fatalf("eligible cloud-agent manual start = %v", err)
	}
	if meta, _ := te.Lookup(CloudAgentTaskID); meta.Kind != taskengine.KindDaemon {
		t.Fatalf("cloud-agent kind = %v, want daemon", meta.Kind)
	}

	// Then an explicit user stop survives opt-in toggles and entitlement reconciliation.
	if err := RecordTaskLoopPref(CloudAgentTaskID, false); err != nil {
		t.Fatal(err)
	}
	te.StopLoop(CloudAgentTaskID)
	if err := SetCloudOptIn(false); err != nil {
		t.Fatal(err)
	}
	if err := SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	EntitlementChanged()
	if meta, _ := te.Lookup(CloudAgentTaskID); meta.LoopOn {
		t.Fatal("automatic reconciliation must not revive an explicitly stopped cloud-agent")
	}
}
