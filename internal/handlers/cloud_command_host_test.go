package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func newExtendedCloudHostForTest(t *testing.T) (cloudCommandHost, string) {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	dataDir := t.TempDir()
	if err := db.Initialize(dataDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})
	cfg := &config.Config{DataDir: dataDir}
	h := &Handlers{
		cfg:            cfg,
		clusterService: services.NewClusterService(db.DB, dataDir),
		syncService:    services.NewSyncService(db.DB, cfg, nil),
	}
	return cloudCommandHost{h: h}, dataDir
}

func writeMasterPinFile(t *testing.T, dataDir, hostPort string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(hostPort))
	p := filepath.Join(dataDir, "cluster_ca_pins", hex.EncodeToString(sum[:]))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("sha256-fp\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCloudCommandHostExtended_forgetPinsScopes(t *testing.T) {
	host, dataDir := newExtendedCloudHostForTest(t)
	ctx := context.Background()

	// Given：主节点 + 两台从节点，只有节点 41 有已钉扎文件。
	if _, err := db.DB.Exec(`INSERT INTO nodes (id,name,ip_address,port,protocol,access_url,is_approved) VALUES
		(41,'slave-a','172.18.0.11',8000,'https','https://slave-a.example:8443',1),
		(42,'slave-b','172.18.0.12',8000,'https','https://slave-b.example:8443',1)`); err != nil {
		t.Fatal(err)
	}
	pinA := writeMasterPinFile(t, dataDir, "slave-a.example:8443")

	// 主节点上 self 必须拒绝，且不能误删从节点钉。
	if _, err := host.CloudForgetClusterPins(ctx, "self"); err == nil {
		t.Fatal("master role must reject scope self")
	}
	if _, err := os.Stat(pinA); err != nil {
		t.Fatalf("master scope=self rejection must keep slave pin files: %v", err)
	}

	// all_nodes 清除全部有钉节点并跳过无钉节点，重复执行幂等返回 0。
	cleared, err := host.CloudForgetClusterPins(ctx, "all_nodes")
	if err != nil || cleared != 1 {
		t.Fatalf("all_nodes cleared=%d err=%v, want cleared=1", cleared, err)
	}
	if _, err := os.Stat(pinA); !os.IsNotExist(err) {
		t.Fatalf("slave-a pin file should be removed, stat err=%v", err)
	}
	again, err := host.CloudForgetClusterPins(ctx, "all_nodes")
	if err != nil || again != 0 {
		t.Fatalf("second all_nodes should be idempotent 0, got %d err=%v", again, err)
	}

	// 切到从节点角色：all_nodes 拒绝；self 走 SyncService.ForgetPins 清空 pin 目录。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := host.CloudForgetClusterPins(ctx, "all_nodes"); err == nil {
		t.Fatal("slave role must reject scope all_nodes")
	}
	masterPin := writeMasterPinFile(t, dataDir, "master.example:8443")
	selfCleared, err := host.CloudForgetClusterPins(ctx, "self")
	if err != nil || selfCleared < 1 {
		t.Fatalf("self cleared=%d err=%v, want >=1", selfCleared, err)
	}
	if _, err := os.Stat(masterPin); !os.IsNotExist(err) {
		t.Fatalf("self ForgetPins must delete pin files, stat err=%v", err)
	}
}

func TestCloudCommandHostExtended_syncSettingsAndCaddyGuards(t *testing.T) {
	host, _ := newExtendedCloudHostForTest(t)
	ctx := context.Background()

	// Caddy 配置缺席时必须明确报错，不触发任何进程操作。
	hostNoCfg := cloudCommandHost{h: &Handlers{}}
	if _, err := hostNoCfg.CloudControlCaddy("start_caddy"); err == nil {
		t.Fatal("missing caddy config must return error")
	}

	// 主节点可改同步开关；sync_now 在主节点不支持且在改开关前先行失败。
	rules, sec, started, err := host.CloudApplySyncSettings(ctx, new(false), nil, false)
	if err != nil || rules != false || sec != true || started != false {
		t.Fatalf("master switch update: rules=%v sec=%v started=%v err=%v", rules, sec, started, err)
	}
	if _, _, _, err := host.CloudApplySyncSettings(ctx, new(true), new(false), true); err == nil {
		t.Fatal("sync_now on master must fail")
	}
	st, err := host.h.clusterService.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.SyncRules != false || st.SyncSecurity != true {
		t.Fatalf("failed sync_now on master must not partially apply switches: %+v", st)
	}

	// 从节点改开关一律拒绝。
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := host.CloudApplySyncSettings(ctx, new(true), nil, false); err == nil {
		t.Fatal("slave role must reject switch change")
	}
}
