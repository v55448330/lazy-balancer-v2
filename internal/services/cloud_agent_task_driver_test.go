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
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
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
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	EntitlementChanged()
	if meta, _ := te.Lookup(CloudAgentTaskID); meta.LoopOn {
		t.Fatal("automatic reconciliation must not revive an explicitly stopped cloud-agent")
	}
}

// 回归形状（端到端实测时钉下）：授权变更（激活、换新授权激活、清除）后，云代理的调度态
// 必须随之重新对账——凭据消失即停，新凭据到位即重新运行。此契约由既有的 daemon 自管理
// 循环满足（条件不满足时在体内等待，不退出），本测试防止后续改动把它改成「退出后靠
// 别处重新拉起」的形态——那种形态下只发唤醒信号拉不起已停止的常驻任务。
func TestEntitlementChanged_resyncsCloudAgentLoop(t *testing.T) {
	te := newWireTestEngine(t)
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SyncEntitlementTaskDrivers()
	if meta, _ := te.Lookup(CloudAgentTaskID); !meta.LoopOn {
		t.Fatal("precondition: online opt-in node must have cloud-agent running")
	}

	// Given 授权被云端吊销后本地收回：凭据消失，代理被停掉。
	entitlement.SetProvider(nil)
	EntitlementChanged()
	if meta, _ := te.Lookup(CloudAgentTaskID); meta.LoopOn {
		t.Fatal("after the licence is withdrawn cloud-agent must be stopped")
	}

	// When 同一台机器用新授权重新激活（新凭据到位）。
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-2"})
	EntitlementChanged()

	// Then 云代理必须重新运行——不能停在「未授权」等下一次开关切换。
	if meta, _ := te.Lookup(CloudAgentTaskID); !meta.LoopOn {
		t.Fatal("activating a new licence must restart cloud-agent")
	}
}
