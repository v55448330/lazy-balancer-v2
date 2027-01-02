package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func TestPullClusterSnapshot_reportsPostCommitReloadFailureHonestly(t *testing.T) {
	run := func(t *testing.T, caddyLoadStatus int) (*httptest.ResponseRecorder, string) {
		t.Helper()
		oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
		if err := db.Initialize(t.TempDir()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = db.Close()
			db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
			db.SetDB(oldDB)
		})

		// 先在主节点角色下构建并签名一份真实规范快照，再切为从节点拉取它。
		if _, err := db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		signed, changed, err := services.NewClusterService(db.DB, "").Snapshot(context.Background(), 0, "", "manual-sync-token")
		if err != nil || !changed {
			t.Fatalf("build master snapshot: changed=%v err=%v", changed, err)
		}

		master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(models.APIResponse{Code: 0, Data: signed})
		}))
		t.Cleanup(master.Close)

		var loadCalls atomic.Int32
		caddyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/load" {
				loadCalls.Add(1)
				w.WriteHeader(caddyLoadStatus)
				if caddyLoadStatus >= 400 {
					_, _ = w.Write([]byte("caddy rejected config"))
				}
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(caddyServer.Close)

		if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='manual-sync-token', applied_version=0, sync_fingerprint='', last_sync_error='' WHERE id=1`, master.URL); err != nil {
			t.Fatal(err)
		}
		syncService := services.NewSyncService(db.DB, &config.Config{DataDir: t.TempDir(), CaddyAdminURL: caddyServer.URL}, services.NewCaddyService(caddyServer.URL))
		t.Cleanup(syncService.Stop)
		h := &Handlers{syncService: syncService, clusterService: services.NewClusterService(db.DB, "")}

		gin.SetMode(gin.TestMode)
		response := httptest.NewRecorder()
		ginContext, _ := gin.CreateTestContext(response)
		ginContext.Request = httptest.NewRequest("POST", "/api/v1/cluster/sync/pull", nil).WithContext(context.Background())
		h.PullClusterSnapshot(ginContext)

		var stored string
		if err := db.DB.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
			t.Fatal(err)
		}
		return response, stored
	}

	t.Run("reload failure after commit returns failure status and audit", func(t *testing.T) {
		response, lastSyncErr := run(t, http.StatusInternalServerError)
		if response.Code == http.StatusOK {
			t.Fatalf("manual sync must not return 200 when Caddy reload failed after DB commit: body=%s", response.Body.String())
		}
		if response.Code != http.StatusBadGateway {
			t.Fatalf("status=%d body=%s, want 502", response.Code, response.Body.String())
		}
		var body models.APIResponse
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.MessageKey != "caddy.configReloadFailed" || body.MessageKey == "cluster.manualSyncCompleted" {
			t.Fatalf("unexpected message_key=%q body=%s", body.MessageKey, response.Body.String())
		}
		if !strings.Contains(lastSyncErr, "apply_ok_reload_failed") {
			t.Fatalf("last_sync_error must keep reload failure marker, got %q", lastSyncErr)
		}
		var partialAudits int
		if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='手动同步' AND detail LIKE '%apply_ok_reload_failed%'`).Scan(&partialAudits); err != nil {
			t.Fatal(err)
		}
		if partialAudits == 0 {
			t.Fatal("manual sync with reload failure must record non-success audit with failure detail")
		}
	})

	t.Run("healthy reload still returns 200 manualSyncCompleted", func(t *testing.T) {
		response, lastSyncErr := run(t, http.StatusOK)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), "cluster.manualSyncCompleted") {
			t.Fatalf("body=%s, want cluster.manualSyncCompleted", response.Body.String())
		}
		if strings.Contains(lastSyncErr, "apply_ok_reload_failed") {
			t.Fatalf("healthy sync must not keep reload failure marker: %q", lastSyncErr)
		}
	})
}
