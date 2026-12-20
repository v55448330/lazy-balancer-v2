package services

import (
	"context"
	"testing"
	"time"

	"lazy-balancer-v2/internal/entitlement"
)

func TestCloudOptIn_requiresLicenseAndControlsConnectionProjection(t *testing.T) {
	setupIsolatedDB(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	// Given：社区版默认关闭。When：未经受权尝试开启。Then：明确拒绝且不落库。
	if CloudOptIn() {
		t.Fatal("cloud opt-in must default to false")
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err == nil {
		t.Fatal("community edition must not enable cloud reporting")
	}
	if got := CloudConnection(); got.State != "disabled" || got.Connected {
		t.Fatalf("community/opt-out connection = %+v, want disabled", got)
	}

	// 有效 Pro 可逐节点开启；代理回调提供真实连接与心跳状态。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("enable cloud opt-in: %v", err)
	}
	if !CloudOptIn() {
		t.Fatal("cloud opt-in must persist")
	}
	heartbeat := time.Date(2026, 12, 16, 1, 2, 3, 0, time.UTC)
	SetCloudAgentConnectionState("online", true, heartbeat, "")
	got := CloudConnection()
	if got.State != "online" || !got.Connected || got.LastHeartbeatAt != heartbeat.Format(time.RFC3339) || got.LastErrorKey != "" {
		t.Fatalf("reported cloud connection = %+v", got)
	}

	// 关闭优先于陈旧的 online 回调，禁止 UI 显示仍在线。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	got = CloudConnection()
	if got.State != "disabled" || got.Connected {
		t.Fatalf("opt-out must override stale agent state: %+v", got)
	}
}

func TestCloudAgentEligible_requiresOptInAndSupportsEnrollmentCredentials(t *testing.T) {
	setupIsolatedDB(t)
	SetCloudAgentRun(func(ctx context.Context) error { return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if cloudAgentEligible() {
		t.Fatal("activation alone must never silently enable cloud reporting")
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if !cloudAgentEligible() {
		t.Fatal("licensed, opted-in node with agent token must be eligible")
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "", clusterID: "cluster-test", enrollmentToken: "enroll-test"})
	if !cloudAgentEligible() {
		t.Fatal("cluster enrollment identity must allow the first enroll before an agent token exists")
	}
}
