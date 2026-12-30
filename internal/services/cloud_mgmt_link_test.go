package services

import (
	"context"
	"testing"
)

func TestCloudMgmtLinkEnabled_SlaveLinkRequiresLocalCloudOptIn(t *testing.T) {
	setupIsolatedDB(t)
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	prevCloudSettings := lazySoftCloud.Load()
	t.Cleanup(func() { lazySoftCloud.Store(prevCloudSettings) })
	lazySoftCloud.Store(&lazySoftCloudSettings{URL: "https://cloud.example.test"})

	// 从节点：本地 cloud_opt_in 未开启时，即使持有集群注册身份也不直连云控管理通道（用户裁定集群级跟随）。
	setR6NodeRole(t, false)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{clusterID: "clu-1", enrollmentToken: "enr-1"})

	if CloudOptIn() {
		t.Fatal("precondition: local cloud opt-in must remain off")
	}
	if CrowdTelemetryStatus().OptIn {
		t.Fatal("precondition: crowd telemetry opt-in must remain off")
	}
	if CloudMgmtLinkEnabled() || cloudAgentEligible() || cloudAgentNodeQualified() {
		t.Fatal("slave with cloud_opt_in=0 must not enable management link or cloud agent")
	}

	// 从节点开启云服务后管理连接可用，但仍不自动打开众包遥测 opt_in，也不允许从节点配置写指令。
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("enable cloud services on slave: %v", err)
	}
	if !CloudMgmtLinkEnabled() || !cloudAgentEligible() {
		t.Fatal("slave with local cloud opt-in must enable management link")
	}
	if m := CloudHeartbeatMetrics(); m.CrowdOptIn || CrowdTelemetryStatus().OptIn {
		t.Fatal("management link must never masquerade as crowd telemetry consent")
	}
	if _, _, err := ExecuteCloudCommand(context.Background(), "sync_ip_list", []byte(`{"entries":[]}`)); err == nil {
		t.Fatal("slave must still reject config write commands")
	}

	// 关闭云服务后立即断开管理连接资格（双向生效门）。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	if CloudMgmtLinkEnabled() || cloudAgentEligible() {
		t.Fatal("withdrawing cloud opt-in must immediately disable management link")
	}

	// 未获 cloud_mgmt 授权时即使开关残留也不连接。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{clusterID: "clu-1", token: "tok", inactive: true})
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	if cloudAgentEligible() {
		t.Fatal("unlicensed cloud_mgmt must not make cloud agent eligible")
	}

	// 主节点同样以 CloudOptIn 为前提。
	setR6NodeRole(t, true)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-master", clusterID: "clu-1"})
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if CloudMgmtLinkEnabled() {
		t.Fatal("master must require CloudOptIn for management link")
	}
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	if !CloudMgmtLinkEnabled() || !CloudOptIn() {
		t.Fatal("master with valid CloudOptIn must enable management link")
	}
}
