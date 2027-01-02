package services

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/entitlement"
)

func TestSlaveLocalWithdrawClearsMasterPauseMarkerAndBlocksAutoResume(t *testing.T) {
	cluster, _ := newClusterTestService(t)
	masterProvider := &lazysoftFakeProvider{token: "master-token", clusterID: "cluster-1", enrollmentToken: "enr-master"}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	useLazySoftFakeProvider(t, masterProvider)
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("master cloud opt-in: %v", err)
	}
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}

	slaveDB := setupIsolatedDB(t)
	caddySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddySrv.Close()
	if _, err := slaveDB.Exec(`UPDATE global_config SET is_master=0, master_url='', cluster_token='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	syncService := NewSyncService(slaveDB, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddySrv.URL}, NewCaddyService(caddySrv.URL))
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
			t.Fatalf("applySnapshot master CloudServices=%v: %v", on, err)
		}
	}

	// 1. Master disables cloud services -> slave follows pause and sets follow-pause marker=1.
	applyOnSlave(false)
	if !loadMasterCloudPausedByFollow() {
		t.Fatal("precondition: master pause must set follow marker=1 on slave")
	}

	// 2. While marker=1, local admin explicitly withdraws cloud opt-in.
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatalf("local WithdrawCloudOptIn failed: %v", err)
	}
	if CloudOptInSwitch() {
		t.Fatal("local cloud switch must be off after WithdrawCloudOptIn")
	}

	// 3. Master turns cloud services back on -> user-overridden slave must NOT auto-resume.
	applyOnSlave(true)
	if CloudOptInSwitch() {
		t.Fatal("slave must NOT auto-resume cloud services after local admin explicitly withdrew opt-in")
	}
	if CloudOutboundAllowed() {
		t.Fatal("slave outbound must stay closed after local admin explicit withdraw")
	}
}

func TestSlaveWithdrawReturnsErrorWhenPauseMarkerClearFails(t *testing.T) {
	setupIsolatedDB(t)
	slaveDB := setupIsolatedDB(t)
	if _, err := slaveDB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := slaveDB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1`, CloudConsentTextVersion); err != nil {
		t.Fatal(err)
	}
	if err := saveMasterCloudPausedByFollow(true); err != nil {
		t.Fatal(err)
	}

	// Occupy marker file path with a non-empty directory so atomic rename fails.
	p := masterCloudPausedStatePath()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+"/blocker", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := WithdrawCloudOptIn(); err == nil {
		t.Fatal("WithdrawCloudOptIn must return error when follow-pause marker cannot be persisted")
	}
}
