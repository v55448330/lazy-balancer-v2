package services

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/entitlement"
)

type clusterLicenseRecordingProvider struct {
	lazysoftFakeProvider
	payload  entitlement.ClusterLicenseSync
	applied  []entitlement.ClusterLicenseSync
	applyErr error
}

func (p *clusterLicenseRecordingProvider) ClusterLicenseSync() (entitlement.ClusterLicenseSync, error) {
	return p.payload, nil
}

func (p *clusterLicenseRecordingProvider) ApplyClusterLicenseSync(payload entitlement.ClusterLicenseSync) error {
	p.applied = append(p.applied, payload)
	return p.applyErr
}

func TestClusterSnapshot_carriesAndAppliesSignedLicenseWithoutNodeCredential(t *testing.T) {
	cluster, database := newClusterTestService(t)
	masterProvider := &clusterLicenseRecordingProvider{
		lazysoftFakeProvider: lazysoftFakeProvider{token: "master-private-agent-token"},
		payload: entitlement.ClusterLicenseSync{
			License:   []byte(`{"format_version":1,"claim":{"license_key":"LBPRO-TEST"},"signature_b64":"signed"}`),
			ClusterID: "cluster-1", EnrollmentToken: "enrollment-secret",
		},
	}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ClusterLicense == nil || snapshot.ClusterLicense.ClusterID != "cluster-1" {
		t.Fatalf("snapshot must carry signed cluster license: %+v", snapshot.ClusterLicense)
	}

	slaveProvider := &clusterLicenseRecordingProvider{}
	entitlement.SetProvider(slaveProvider)
	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	syncService := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddy.URL}, NewCaddyService(caddy.URL))
	if err := syncService.applySnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("apply snapshot: %v", err)
	}
	if len(slaveProvider.applied) != 1 || slaveProvider.applied[0].ClusterID != "cluster-1" {
		t.Fatalf("slave did not apply cluster license: %+v", slaveProvider.applied)
	}
}

func TestClusterSnapshot_licenseApplyFailureAbortsSnapshot(t *testing.T) {
	cluster, database := newClusterTestService(t)
	masterProvider := &clusterLicenseRecordingProvider{payload: entitlement.ClusterLicenseSync{License: []byte(`{"signed":true}`)}}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	slaveProvider := &clusterLicenseRecordingProvider{applyErr: errors.New("invalid signature")}
	entitlement.SetProvider(slaveProvider)
	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	syncService := NewSyncService(database, &config.Config{DataDir: t.TempDir()}, NewCaddyService("http://127.0.0.1:1"))
	if err := syncService.applySnapshot(context.Background(), snapshot); err == nil {
		t.Fatal("invalid signed license must abort snapshot application")
	}
	var appliedVersion int
	if err := database.QueryRow(`SELECT applied_version FROM global_config WHERE id=1`).Scan(&appliedVersion); err != nil || appliedVersion != 0 {
		t.Fatalf("failed license application must not advance snapshot: version=%d err=%v", appliedVersion, err)
	}
}
