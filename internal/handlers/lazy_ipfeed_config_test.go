package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

type lazyIPFeedLossEntitlement struct{ recordingEntitlement }

func (p *lazyIPFeedLossEntitlement) FeatureEnabled(feature string) bool {
	if p.inactive {
		return false
	}
	return p.recordingEntitlement.FeatureEnabled(feature)
}

func TestLazyIPFeedConfig_roundTripAndCaddyChangePlan(t *testing.T) {
	h := newBackupTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/config", h.GetConfig)
	router.PUT("/config", h.UpdateConfig)
	router.POST("/config/preview", h.PreviewConfigUpdate)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	for _, enabled := range []bool{true, false} {
		if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enable_migrated=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		body := `{"lazy_ip_feed_enabled":` + map[bool]string{true: "true", false: "false"}[enabled] + `}`
		preview := request(http.MethodPost, "/config/preview", body)
		if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), "affects_caddy\":true") {
			t.Fatalf("preview enabled=%v status=%d body=%s", enabled, preview.Code, preview.Body.String())
		}
		saved := request(http.MethodPut, "/config", body)
		if saved.Code != http.StatusOK {
			t.Fatalf("save enabled=%v status=%d body=%s", enabled, saved.Code, saved.Body.String())
		}
		var stored, migrated bool
		if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled,lazy_ip_feed_enable_migrated FROM global_config WHERE id=1`).Scan(&stored, &migrated); err != nil {
			t.Fatal(err)
		}
		if stored != enabled || !migrated {
			t.Fatalf("stored=%v migrated=%v, want %v/true", stored, migrated, enabled)
		}
		got := request(http.MethodGet, "/config", "")
		if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), body[1:len(body)-1]) {
			t.Fatalf("GET enabled=%v status=%d body=%s", enabled, got.Code, got.Body.String())
		}
	}
}

func TestImportConfigBackup_lazyIPFeedEnabledNullRestoresAsDisabled(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedCurrentAdminShared(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	backup := configBackupJSON(t, map[string][]map[string]any{}, map[string]any{"lazy_ip_feed_enabled": nil})
	response := postImportShared(t, h.ImportConfigBackup, "/config/import", backup)
	if response.Code != http.StatusOK {
		t.Fatalf("NULL must normalize to the schema default instead of rolling back: status=%d body=%s", response.Code, response.Body.String())
	}
	var enabled bool
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("explicit NULL must restore as disabled")
	}
}

func TestImportConfigBackup_lazyIPFeedEnabledTrueCompletesLocalMarker(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedCurrentAdminShared(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0,lazy_ip_feed_enable_migrated=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	backup := configBackupJSON(t, map[string][]map[string]any{}, map[string]any{"lazy_ip_feed_enabled": true})
	response := postImportShared(t, h.ImportConfigBackup, "/config/import", backup)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var enabled, migrated bool
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled,lazy_ip_feed_enable_migrated FROM global_config WHERE id=1`).Scan(&enabled, &migrated); err != nil {
		t.Fatal(err)
	}
	if !enabled || !migrated {
		t.Fatalf("restore enabled=%v migrated=%v, want true/true", enabled, migrated)
	}
	if err := services.MigrateLazyIPFeedEnableDefault(); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("restart migration must not overwrite the explicitly restored setting")
	}
}

func TestImportConfigBackup_queueFailureFinalizesCommittedLazyIPFeedEnable(t *testing.T) {
	withIsolatedGlobal(t)
	h := newBackupTestHandlers(t)
	seedCurrentAdminShared(t)
	fixtureRoot := t.TempDir()
	restore := services.OverrideThreatWafDirForTest(fixtureRoot)
	defer restore()
	oldIPListDir := services.IPListDataDir
	services.IPListDataDir = filepath.Join(fixtureRoot, "ip-lists")
	defer func() { services.IPListDataDir = oldIPListDir }()
	if _, err := services.ApplyOfflineIPFeed(services.LazySoftIPFeedSnapshot{Version: "2026.12.18", UpdatedAt: "2026-12-18T00:00:00Z", Tier1CIDRs: []string{"203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled) VALUES ('lb_queue_feed','Queue feed','queue.example.test','http',18083,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled) VALUES ('lb_queue_feed','127.0.0.1',8080,1,1)`); err != nil {
		t.Fatal(err)
	}
	provider := &lazyIPFeedLossEntitlement{}
	entitlement.SetProvider(provider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	services.EntitlementChanged()
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`CREATE TRIGGER fail_lazy_pending_write BEFORE UPDATE OF lazy_ip_feed_reset_pending ON global_config BEGIN SELECT RAISE(ABORT,'injected pending failure'); END`); err != nil {
		t.Fatal(err)
	}
	provider.inactive = true
	services.EntitlementChanged()
	if _, err := db.DB.Exec(`DROP TRIGGER fail_lazy_pending_write`); err != nil {
		t.Fatal(err)
	}
	if !services.IsLazyIPFeedResetPendingLocally() {
		t.Fatal("fixture must create a process-local pending reset")
	}
	// 恢复授权读取面但保留待处理标记，单独验证显式恢复的提交收尾。
	provider.inactive = false

	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)
	oldRequeue := requeueNonTerminalCertJobs
	requeueNonTerminalCertJobs = func() error { return errors.New("injected post-commit queue failure") }
	t.Cleanup(func() { requeueNonTerminalCertJobs = oldRequeue })
	backup := buildBackup(t, backupFixtureOptions{FillAll: true, Tables: map[string][]map[string]any{
		"lb_rules":  {{"caddy_id": "lb_queue_feed", "name": "Queue feed", "protocol": "http", "domain": "queue.example.test", "listen_port": 18083, "enabled": 1}},
		"upstreams": {{"rule_id": "lb_queue_feed", "host": "127.0.0.1", "port": 8080, "weight": 1, "enabled": 1}},
	}, Config: map[string]any{"lazy_ip_feed_enabled": true}, EmptyConfigIfNil: true})
	response := importBackupShared(h, t, backup)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"partial":true`) {
		t.Fatalf("status=%d body=%s, want committed partial success", response.Code, response.Body.String())
	}
	if services.IsLazyIPFeedResetPendingLocally() {
		t.Fatal("post-commit queue failure must not roll back the local explicit-write resolution")
	}
	var enabled, pending bool
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled,lazy_ip_feed_reset_pending FROM global_config WHERE id=1`).Scan(&enabled, &pending); err != nil {
		t.Fatal(err)
	}
	if !enabled || pending {
		t.Fatalf("enabled=%v pending=%v, want true/false", enabled, pending)
	}
	if _, err := services.ApplyOfflineIPFeed(services.LazySoftIPFeedSnapshot{Version: "2026.12.18", UpdatedAt: "2026-12-18T00:00:00Z", Tier1CIDRs: []string{"203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	cfg := services.GenerateCaddyConfig()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Managed Defense Service IP feed") {
		t.Fatalf("committed explicit enable must render after queue failure: %s", raw)
	}
}

func TestLazyIPFeedConfig_rejectsStringBooleanInBackup(t *testing.T) {
	backup := configBackup{Config: map[string]any{"lazy_ip_feed_enabled": "true"}}
	if err := validateV2BackupBooleanTypes(backup); err == nil {
		t.Fatal("string boolean must be rejected")
	}
	backup.Config["lazy_ip_feed_enabled"] = true
	if err := validateV2BackupBooleanTypes(backup); err != nil {
		t.Fatalf("native boolean must be accepted: %v", err)
	}
}
