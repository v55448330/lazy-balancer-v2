package services

// 集群快照授权修订号回退冲突（主节点从旧备份恢复：下发的 license_revision
// 低于从节点在位授权）：保留本节点较新授权，其余节照常应用（applied_version
// 照常推进），以独立错误码上表面 last_sync_error；后续无冲突的应用周期自动
// 清除。其余授权应用错误仍中止整份快照（既有契约）。

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/i18n"
	"lazy-balancer-v2/internal/models"
)

func TestClusterSnapshot_licenseRevisionAheadContinuesSnapshot(t *testing.T) {
	// Given：主节点快照携带授权载荷，从节点在位授权修订号更高（叠加层返回
	// 类型化冲突错误）。
	cluster, database := newClusterTestService(t)
	masterProvider := &clusterLicenseRecordingProvider{payload: entitlement.ClusterLicenseSync{License: []byte(`{"signed":true}`)}}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	slaveProvider := &clusterLicenseRecordingProvider{applyErr: &entitlement.LicenseRevisionStaleError{}}
	entitlement.SetProvider(slaveProvider)
	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	syncService := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddy.URL}, NewCaddyService(caddy.URL))

	// When：应用快照。
	if err := syncService.applySnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("授权修订回退冲突不得中止快照应用: %v", err)
	}

	// Then：applied_version 照常推进到快照版本。
	var appliedVersion int
	if err := database.QueryRow(`SELECT applied_version FROM global_config WHERE id=1`).Scan(&appliedVersion); err != nil {
		t.Fatal(err)
	}
	if appliedVersion != snapshot.Version {
		t.Fatalf("applied_version=%d, want %d（其余节照常应用）", appliedVersion, snapshot.Version)
	}
	// Then：授权步骤确实被调用（载荷照常下发，保留与否由叠加层决定）。
	if len(slaveProvider.applied) != 1 {
		t.Fatalf("license apply calls=%d, want 1", len(slaveProvider.applied))
	}
	// Then：last_sync_error 以独立错误码 + 稳定键中文母本上表面。
	var stored string
	if err := database.QueryRow(`SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	message, code := decodeSyncError(stored)
	if code != models.SyncErrorCodeLicenseRevisionConflict {
		t.Fatalf("sync error code=%q, want license_revision_conflict", code)
	}
	if message != i18n.T("cluster.licenseRevisionAhead") {
		t.Fatalf("sync error message=%q, want catalog text of cluster.licenseRevisionAhead", message)
	}
}

func TestClusterSnapshot_licenseRevisionConflictClearsOnCleanApply(t *testing.T) {
	// Given：第一轮冲突落告警。
	cluster, database := newClusterTestService(t)
	masterProvider := &clusterLicenseRecordingProvider{payload: entitlement.ClusterLicenseSync{License: []byte(`{"signed":true}`)}}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	slaveProvider := &clusterLicenseRecordingProvider{applyErr: &entitlement.LicenseRevisionStaleError{}}
	entitlement.SetProvider(slaveProvider)
	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	syncService := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddy.URL}, NewCaddyService(caddy.URL))
	if err := syncService.applySnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("first apply: %v", err)
	}

	// When：主节点授权已更新（不再冲突），版本推进后下发新快照。
	if _, err := database.Exec(`UPDATE global_config SET is_master=1, cluster_version=cluster_version+1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	snapshot2, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	slaveProvider.applyErr = nil
	if err := syncService.applySnapshot(context.Background(), snapshot2); err != nil {
		t.Fatalf("second apply: %v", err)
	}

	// Then：告警自动清除、applied_version 推进到新版本。
	var stored string
	if err := database.QueryRow(`SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "" {
		t.Fatalf("last_sync_error=%q, want 空（无冲突的首个应用周期自动清除）", stored)
	}
	var appliedVersion int
	if err := database.QueryRow(`SELECT applied_version FROM global_config WHERE id=1`).Scan(&appliedVersion); err != nil {
		t.Fatal(err)
	}
	if appliedVersion != snapshot2.Version {
		t.Fatalf("applied_version=%d, want %d", appliedVersion, snapshot2.Version)
	}
}

func TestSyncService_roundEndClear_keepsActiveLicenseRevisionConflict(t *testing.T) {
	// Given：冲突告警在库且冲突仍在途（本轮为 304 稳态）。
	cluster, database := newClusterTestService(t)
	masterProvider := &clusterLicenseRecordingProvider{payload: entitlement.ClusterLicenseSync{License: []byte(`{"signed":true}`)}}
	entitlement.SetProvider(masterProvider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	slaveProvider := &clusterLicenseRecordingProvider{applyErr: &entitlement.LicenseRevisionStaleError{}}
	entitlement.SetProvider(slaveProvider)
	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	// 可用 Caddy 桩：重载失败标记（apply_ok_reload_failed）会覆盖告警，
	// 那是既有的标记互作；本用例只验「无标记时冲突告警不被周期末清空」。
	caddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer caddy.Close()
	syncService := NewSyncService(database, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddy.URL}, NewCaddyService(caddy.URL))
	if err := syncService.applySnapshot(context.Background(), snapshot); err != nil {
		t.Fatalf("first apply: %v", err)
	}

	// When：周期末成功路径的清空（Pull defer / run 循环同款调用）。
	syncService.recordSyncError(context.Background(), nil, nil)

	// Then：冲突在途期间告警保持可见（快照无变化的稳态周期不得清掉）。
	var stored string
	if err := database.QueryRow(`SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	message, code := decodeSyncError(stored)
	if code != models.SyncErrorCodeLicenseRevisionConflict || message != i18n.T("cluster.licenseRevisionAhead") {
		t.Fatalf("stored=%q code=%q, want 冲突告警保持可见", stored, code)
	}
}

func TestEntitlement_wrappedStaleErrorStillRecognized(t *testing.T) {
	// Given：叠加层侧把哨兵再包装一层（fmt.Errorf %w）。
	err := fmt.Errorf("集群授权应用: %w", &entitlement.LicenseRevisionStaleError{})
	// Then：类型识别（禁止文案子串分类）。
	if !entitlement.IsLicenseRevisionStale(err) {
		t.Fatalf("wrapped stale error must be recognized: %v", err)
	}
	// Then：非 stale 授权错误不误判。
	if entitlement.IsLicenseRevisionStale(errors.New("invalid signature")) {
		t.Fatal("generic license error must not match")
	}
}
