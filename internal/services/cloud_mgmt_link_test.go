package services

import (
	"context"
	"testing"
)

func TestR6CloudMgmtLinkEnabled_SlaveLinkWithoutCrowdConsent(t *testing.T) {
	setupIsolatedDB(t)
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	prevCloudSettings := lazySoftCloud.Load()
	t.Cleanup(func() { lazySoftCloud.Store(prevCloudSettings) })
	lazySoftCloud.Store(&lazySoftCloudSettings{URL: "https://cloud.example.test"})

	// 从节点：本地 cloud_opt_in / opt_in 都未开启，但持有集群注册身份且云服务管理连接已配置。
	setR6NodeRole(t, false)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{clusterID: "clu-1", enrollmentToken: "enr-1"})

	if CloudOptIn() {
		t.Fatal("precondition: local cloud opt-in must remain off")
	}
	if CrowdTelemetryStatus().OptIn {
		t.Fatal("precondition: crowd telemetry opt-in must remain off")
	}
	if !CloudMgmtLinkEnabled() {
		t.Fatal("slave with cloud_mgmt license + cluster identity + cloud origin must enable management link")
	}
	if !cloudAgentEligible() || !cloudAgentNodeQualified() {
		t.Fatal("cloud agent must be eligible on linked slave without local cloud_opt_in")
	}
	if m := CloudHeartbeatMetrics(); m.CrowdOptIn {
		t.Fatal("management link must never masquerade as crowd telemetry consent in heartbeat")
	}
	if _, _, err := ExecuteCloudCommand(context.Background(), "sync_ip_list", []byte(`{"entries":[]}`)); err == nil {
		t.Fatal("slave management link must still reject config write commands")
	}

	// 对照：从节点缺 EnrollmentToken 或云端地址未配置或授权无 cloud_mgmt 时不建立管理连接。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{clusterID: "clu-1", token: "tok-only"})
	if CloudMgmtLinkEnabled() {
		t.Fatal("missing enrollment token must not auto-enable slave management link")
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{clusterID: "clu-1", enrollmentToken: "enr-1"})
	lazySoftCloud.Store(&lazySoftCloudSettings{URL: ""})
	if CloudMgmtLinkEnabled() {
		t.Fatal("unconfigured cloud origin must not enable slave management link")
	}
	lazySoftCloud.Store(&lazySoftCloudSettings{URL: "https://cloud.example.test"})
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{clusterID: "clu-1", enrollmentToken: "enr-1", inactive: true})
	if CloudMgmtLinkEnabled() {
		t.Fatal("unlicensed cloud_mgmt must not enable slave management link")
	}

	// 主节点：云服务开关未开启时不因 URL 配置自动建立连接；本机开启 CloudOptIn 后可连。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-master", clusterID: "clu-1"})
	setR6NodeRole(t, true)
	if CloudMgmtLinkEnabled() {
		t.Fatal("master must still require CloudOptIn for management link")
	}
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	if !CloudMgmtLinkEnabled() || !CloudOptIn() {
		t.Fatal("master with valid CloudOptIn must enable management link")
	}
}
