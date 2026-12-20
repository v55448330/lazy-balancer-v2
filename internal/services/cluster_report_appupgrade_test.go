package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// Given 从节点向主节点上报。
// When 组装上报。
// Then 带上本机的升级状态，判定只读数据目录里的守护心跳与升级状态文件——不依赖升级服务是否被
// 面板初始化过（从节点从不打开自己的升级页）：有新鲜心跳就是 compose 形态；有升级在途或已有
// 结果时带状态、阶段、目标版本与原因。
func TestClusterReport_carriesAppUpgradeStatus(t *testing.T) {
	_, database := newClusterTestService(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", nodeKey: "slave-node"})
	received := make(chan models.ClusterReport, 4)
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
	dataDir := t.TempDir()
	root := filepath.Join(dataDir, "app-upgrades")
	service := NewSyncService(database, &config.Config{DataDir: dataDir, Version: "v2.5.1"}, nil)
	reportOnce := func() *models.ClusterNodeAppUpgradeStatus {
		t.Helper()
		if err := service.Report(context.Background()); err != nil {
			t.Fatal(err)
		}
		return (<-received).Health.AppUpgrade
	}

	// 没有守护容器：按最保守的单容器形态上报，不带任何状态。
	if got := reportOnce(); got == nil || got.RuntimeShape != appupgrade.ShapeNonCompose || got.State != "" {
		t.Fatalf("without a guardian the report must carry the conservative shape: %+v", got)
	}

	// 守护心跳新鲜：compose 形态——此刻没有任何面板初始化过升级服务。
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appupgrade.GuardianHeartbeatPath(root), []byte(time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := reportOnce(); got == nil || got.RuntimeShape != appupgrade.ShapeCompose || got.State != "" {
		t.Fatalf("a fresh guardian heartbeat must report the compose shape without a panel ever initialising the upgrade service: %+v", got)
	}

	// 在途状态（「拉取镜像中」）：上报带回状态、阶段与目标版本。
	jobID := strings.Repeat("a1", 16)
	jobDir := filepath.Join(root, "jobs", jobID)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{ID: jobID, State: appupgrade.StateRunning, Stage: appupgrade.StagePulling,
		TargetVersion: "v2.5.2-beta", Events: []appupgrade.StatusEvent{}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte(jobID), 0o600); err != nil {
		t.Fatal(err)
	}
	got := reportOnce()
	if got == nil || got.State != appupgrade.StateRunning || got.Stage != appupgrade.StagePulling || got.TargetVersion != "v2.5.2-beta" ||
		got.UpdatedAt == "" || got.RuntimeShape != appupgrade.ShapeCompose {
		t.Fatalf("report must carry the node's real upgrade status: %+v", got)
	}
}
