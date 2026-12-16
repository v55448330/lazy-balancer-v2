package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestCloudHeartbeatMetrics_reportsRealMasterAndSlaveTopology(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", clusterID: "cluster-test", enrollmentToken: "enroll-test", nodeKey: "master-node"})
	useFakeCloudHost(t, &fakeCloudCommandHost{snapshot: CloudHostSnapshot{NodeName: "master-a", Version: "v2.5.0"}})
	now := time.Now().UTC()
	health := `{"caddy_ok":true,"rules_count":3,"last_sync_error":"","node_key":"slave-node","lb_version":"v2.5.1"}`
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,mode,ip_address,port,is_approved,health_json,last_seen) VALUES
		(7,'edge-online','slave','10.0.0.7',8000,1,?,?),
		(8,'edge-offline','slave','10.0.0.8',8000,1,'{"caddy_ok":false}',?),
		(9,'edge-pending','slave','10.0.0.9',8000,0,'',NULL)`,
		health, now.Format("2006-01-02 15:04:05"), now.Add(-24*time.Hour).Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
	}

	metrics := CloudHeartbeatMetrics()
	if metrics.ClusterID != "cluster-test" || metrics.NodeKey != "master-node" {
		t.Fatalf("cluster identity = %q/%q", metrics.ClusterID, metrics.NodeKey)
	}
	if len(metrics.Nodes) != 4 {
		t.Fatalf("master must report itself plus every real slave, got %+v", metrics.Nodes)
	}
	byName := map[string]CloudHeartbeatNode{}
	for _, node := range metrics.Nodes {
		byName[node.Name] = node
	}
	master := byName["master-a"]
	if master.Role != "master" || master.State != "online" || master.LBVersion != "v2.5.0" || master.NodeKey != "master-node" {
		t.Errorf("master topology = %+v", master)
	}
	online := byName["edge-online"]
	if online.Role != "slave" || online.State != "online" || online.NodeKey != "slave-node" || online.LastSeen == "" || online.LBVersion != "v2.5.1" {
		t.Errorf("online slave topology = %+v", online)
	}
	var decoded struct {
		CaddyOK bool `json:"caddy_ok"`
	}
	if err := json.Unmarshal(online.Health, &decoded); err != nil || !decoded.CaddyOK {
		t.Errorf("health must preserve the real snapshot: %s err=%v", online.Health, err)
	}
	if got := byName["edge-offline"].State; got != "offline" {
		t.Errorf("stale slave must be offline, got %q", got)
	}
	if got := byName["edge-pending"].State; got != "pending" {
		t.Errorf("unapproved slave must be pending, got %q", got)
	}
}

func TestClusterReport_carriesCloudNodeKeyAndVersion(t *testing.T) {
	_, database := newClusterTestService(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", nodeKey: "slave-node"})
	received := make(chan models.ClusterReport, 1)
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report models.ClusterReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
		}
		received <- report
		w.WriteHeader(http.StatusOK)
	}))
	defer master.Close()
	if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='cluster-token' WHERE id=1`, master.URL); err != nil {
		t.Fatal(err)
	}
	service := NewSyncService(database, &config.Config{DataDir: t.TempDir(), Version: "v2.5.1"}, nil)
	if err := service.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	report := <-received
	if report.Health.NodeKey != "slave-node" || report.Health.LBVersion != "v2.5.1" {
		t.Fatalf("cluster health identity = %+v", report.Health)
	}
}

func TestCloudHeartbeatMetrics_slaveOmitsMasterTopology(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", clusterID: "cluster-test", nodeKey: "slave-node"})
	useFakeCloudHost(t, &fakeCloudCommandHost{snapshot: CloudHostSnapshot{NodeName: "slave-a", Version: "v2.5.0"}})
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	metrics := CloudHeartbeatMetrics()
	if len(metrics.Nodes) != 0 {
		t.Fatalf("slave heartbeat must leave master-only topology empty; its authenticated connection reports its own state: %+v", metrics.Nodes)
	}
}
