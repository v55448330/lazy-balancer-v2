package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/entitlement"
)

// 任意节点（含从节点）建立云端 WS 管理连接都必须以本节点云服务有效开启为前提：
// 从节点持有集群注册身份但本机 cloud_opt_in 关闭时不得直连云控上报心跳/数据。
func TestCloudMgmtLinkRequiresCloudOptInForAllRoles(t *testing.T) {
	setupIsolatedDB(t)
	SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	prevCloudSettings := lazySoftCloud.Load()
	t.Cleanup(func() { lazySoftCloud.Store(prevCloudSettings) })
	lazySoftCloud.Store(&lazySoftCloudSettings{URL: "https://cloud.example.test"})

	setR6NodeRole(t, false)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "slave-token", clusterID: "clu-1", enrollmentToken: "enr-1"})
	if _, err := dbExecForR6(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0, cloud_consent_version='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if CloudMgmtLinkEnabled() || cloudAgentEligible() {
		t.Fatal("slave with cloud_opt_in=0 must NOT establish cloud management link even with cluster identity")
	}

	// 从节点显式开启云服务后允许连接；关闭后立即断开资格。
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("enable cloud services on slave: %v", err)
	}
	if !CloudMgmtLinkEnabled() || !cloudAgentEligible() {
		t.Fatal("slave with cloud_opt_in enabled and cluster identity must be eligible")
	}
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	if CloudMgmtLinkEnabled() {
		t.Fatal("slave link must stop immediately after cloud opt-in is withdrawn")
	}
}

// 被动失权（从节点同步到主节点空授权、云端吊销回调清除本地授权）统一经
// EntitlementChanged 收敛：凡回到社区版（未激活）时，必须级联关闭本机云服务开关
// 与云备份等依赖开关，停掉云端任务，不残留 cloud_opt_in=1 或依赖开关开启。
func TestEntitlementChanged_UnlicensedCascadeDisablesCloudServices(t *testing.T) {
	setupIsolatedDB(t)
	provider := &lazysoftFakeProvider{token: "agent-token-1", clusterID: "clu-1", enrollmentToken: "enr-1"}
	useLazySoftOnlineNode(t, provider) // 开启 cloud_opt_in=1
	if _, err := dbExecForR6(`UPDATE global_config SET cloud_backup_enabled=1, lazysoft_rule_packs_auto_update=1, lazysoft_ip_feed_auto_update=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if !CloudOptInSwitch() || !CloudOutboundAllowed() {
		t.Fatal("precondition: online cloud opt-in active")
	}

	// 模拟 ApplyClusterLicenseSync 收到空授权 / 云端吊销回调把本机授权清除回社区版。
	provider.inactive = true
	provider.token = ""
	provider.clusterID = ""
	provider.enrollmentToken = ""
	_ = entitlement.CurrentStatus() // 触发缓存重读路径（EntitlementChanged 内部也会读）
	EntitlementChanged()

	if CloudOptInSwitch() {
		t.Fatal("cascade on unlicensed must turn off local cloud_opt_in switch")
	}
	// 出站与云 agent 运行门四点对账：开关记录、HTTP 出站门、云 agent 连接资格全部关闭。
	if CloudOutboundAllowed() || cloudAgentEligible() || CloudMgmtLinkEnabled() {
		t.Fatalf("unlicensed cascade must close outbound and cloud agent gates: outbound=%v agent=%v mgmt=%v", CloudOutboundAllowed(), cloudAgentEligible(), CloudMgmtLinkEnabled())
	}
}

// 主节点关闭云服务后从节点同步关闭；主节点重新开启时被联动关闭的从节点跟随恢复；
// 从节点本机原本就由用户手动关闭的，不随主节点开启被擅自打开。
func TestApplySnapshot_SlaveFollowsMasterCloudServicesSwitch(t *testing.T) {
	cluster, database := newClusterTestService(t)
	masterProvider := &lazysoftFakeProvider{token: "master-token", clusterID: "cluster-1", enrollmentToken: "enr-master"}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	// 主节点在隔离库开启云服务（供导出快照字段）。
	useLazySoftFakeProvider(t, masterProvider)
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("master cloud opt-in: %v", err)
	}
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.MasterSyncSwitches == nil || snapshot.MasterSyncSwitches.CloudServices == nil || !*snapshot.MasterSyncSwitches.CloudServices {
		t.Fatal("master snapshot MasterSyncSwitches.CloudServices must reflect master enabled cloud opt-in")
	}
	// 切换到从节点身份与从节点本地 DB 状态。
	slaveDB := setupIsolatedDB(t)
	_ = database
	caddySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddySrv.Close()
	if _, err := slaveDB.Exec(`UPDATE global_config SET is_master=0, master_url='', cluster_token='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	syncService := NewSyncService(slaveDB, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddySrv.URL}, NewCaddyService(caddySrv.URL))

	// 从节点当前云服务开着。
	if _, err := slaveDB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}

	applyOnSlave := func(on bool) {
		t.Helper()
		s := snapshot
		sw := *s.MasterSyncSwitches
		sw.CloudServices = &on
		s.MasterSyncSwitches = &sw
		if err := syncService.applySnapshot(context.Background(), s); err != nil {
			t.Fatalf("applySnapshot with master CloudServices=%v: %v", on, err)
		}
	}

	// 1. 主节点关闭云服务 → 从节点 cloud_opt_in 与云备份跟随关闭。
	if _, err := slaveDB.Exec(`UPDATE global_config SET cloud_backup_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	applyOnSlave(false)
	if CloudOptInSwitch() {
		t.Fatal("slave cloud_opt_in must turn off after master turned cloud services off")
	}
	if CloudOutboundAllowed() || cloudAgentEligible() {
		t.Fatal("slave outbound and cloud agent gates must be closed after master turned cloud services off")
	}

	// 2. 主节点重新开启云服务 → 此前被主节点联动关闭的从节点跟随恢复开启。
	applyOnSlave(true)
	if !CloudOptInSwitch() {
		t.Fatal("slave cloud_opt_in must follow master back to enabled when it was paused by master")
	}

	// 3. 从节点用户手动关闭 → 主节点开启时不得擅自替用户打开。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	applyOnSlave(true)
	if CloudOptInSwitch() {
		t.Fatal("slave explicitly turned off by local user must not be auto-enabled by master snapshot")
	}

	// 4. 旧主节点快照不带 CloudServices 字段（nil）→ 不干预从节点本地开关。
	applyOnSlave(true)
	sNil := snapshot
	swNil := *snapshot.MasterSyncSwitches
	swNil.CloudServices = nil
	sNil.MasterSyncSwitches = &swNil
	// 先手动给从节点开启云服务。
	if _, err := slaveDB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	if err := syncService.applySnapshot(context.Background(), sNil); err != nil {
		t.Fatalf("applySnapshot legacy switches: %v", err)
	}
	if !CloudOptInSwitch() {
		t.Fatal("legacy snapshot without CloudServices must not alter slave cloud opt-in")
	}
}

func TestSlaveSyncFollowsMasterViaNotModifiedHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-LB-Cloud-Opt-In", "0")
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()
	slaveDB := setupIsolatedDB(t)
	if _, err := slaveDB.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='tok', applied_version=5, sync_fingerprint='fp' WHERE id=1`, srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := slaveDB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	caddySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddySrv.Close()
	s := NewSyncService(slaveDB, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddySrv.URL}, NewCaddyService(caddySrv.URL))
	if _, err := s.Pull(context.Background()); err != nil {
		t.Fatalf("Pull returned 304 error: %v", err)
	}
	if CloudOptInSwitch() {
		t.Fatal("slave on 304 with X-LB-Cloud-Opt-In: 0 must follow master and disable cloud_opt_in")
	}
}
