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

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// Given 从节点向主节点上报。
// When 组装上报。
// Then 带上本机的升级状态：运行形态恒带（主节点面板据此决定「升级版本」给不给按钮）；
// 有升级在途或已有结果时带状态、阶段、目标版本与原因。升级服务未装配时按最保守的单容器形态上报。
func TestClusterReport_carriesAppUpgradeStatus(t *testing.T) {
	_, database := newClusterTestService(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", nodeKey: "slave-node"})
	received := make(chan models.ClusterReport, 2)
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
	if report.Health.AppUpgrade == nil || report.Health.AppUpgrade.RuntimeShape != appupgrade.ShapeNonCompose || report.Health.AppUpgrade.State != "" {
		t.Fatalf("without the upgrade service the report must still carry the conservative shape: %+v", report.Health.AppUpgrade)
	}

	// 装配后带真实状态：这里放一份「拉取镜像中」的在途状态，上报应带回状态、阶段与目标版本。
	upgrade, err := appupgrade.NewService(appupgrade.Config{DataDir: t.TempDir(), CurrentVersion: "v2.5.1", ContainerName: "lazy-balancer-slave"})
	if err != nil {
		t.Fatal(err)
	}
	SetAppUpgradeService(upgrade)
	t.Cleanup(func() { SetAppUpgradeService(nil) })
	jobID := strings.Repeat("a1", 16)
	jobDir := filepath.Join(upgrade.Root(), "jobs", jobID)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{ID: jobID, State: appupgrade.StateRunning, Stage: appupgrade.StagePulling,
		TargetVersion: "v2.5.2-beta", Events: []appupgrade.StatusEvent{}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(upgrade.Root(), "current"), []byte(jobID), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := service.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	report = <-received
	got := report.Health.AppUpgrade
	if got == nil || got.State != appupgrade.StateRunning || got.Stage != appupgrade.StagePulling || got.TargetVersion != "v2.5.2-beta" ||
		got.UpdatedAt == "" || got.RuntimeShape != appupgrade.ShapeNonCompose {
		t.Fatalf("report must carry the node's real upgrade status: %+v", got)
	}
}
