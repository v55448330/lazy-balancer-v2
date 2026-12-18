package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func TestConfigBackup_legacyLazyIPFeedKeysNeverExportOrImport(t *testing.T) {
	// Given all three retired columns still exist in a pre-migration database and
	// carry values that would be dangerous to propagate to another node.
	h := newBackupTestHandlers(t)
	columns := []string{"lazy_ip_feed_enabled", "lazy_ip_feed_enable_migrated", "lazy_ip_feed_reset_pending"}
	for _, column := range columns {
		if _, err := db.DB.Exec(`ALTER TABLE global_config ADD COLUMN ` + column + ` BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=1,lazy_ip_feed_enable_migrated=1,lazy_ip_feed_reset_pending=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.GET("/config/export", h.ExportConfigBackup)
	router.POST("/config/import", h.ImportConfigBackup)

	// When exporting. Then the protected keys are absent even though the columns exist.
	exportResponse := httptest.NewRecorder()
	router.ServeHTTP(exportResponse, httptest.NewRequest(http.MethodGet, "/config/export", nil))
	if exportResponse.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", exportResponse.Code, exportResponse.Body.String())
	}
	exported := string(unpackExportBody(t, exportResponse.Body.Bytes()))
	var document struct {
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal([]byte(exported), &document); err != nil {
		t.Fatal(err)
	}
	for _, key := range columns {
		if _, exists := document.Config[key]; exists {
			t.Errorf("legacy key %s leaked into export", key)
		}
	}

	// Given a valid legacy backup that does carry those keys. When imported before
	// migration has dropped the columns. Then their existing local values stay unchanged.
	if _, err := db.DB.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0,lazy_ip_feed_enable_migrated=0,lazy_ip_feed_reset_pending=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	legacy := buildBackup(t, backupFixtureOptions{FillAll: true, Config: map[string]any{
		"lazy_ip_feed_enabled": true, "lazy_ip_feed_enable_migrated": true, "lazy_ip_feed_reset_pending": true,
	}})
	importResponse := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/config/import", strings.NewReader(legacy))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(importResponse, request)
	if importResponse.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", importResponse.Code, importResponse.Body.String())
	}
	var enabled, migrated, pending bool
	if err := db.DB.QueryRow(`SELECT lazy_ip_feed_enabled,lazy_ip_feed_enable_migrated,lazy_ip_feed_reset_pending FROM global_config WHERE id=1`).Scan(&enabled, &migrated, &pending); err != nil {
		t.Fatal(err)
	}
	if enabled || migrated || pending {
		t.Fatalf("legacy protected keys were imported: enabled=%v migrated=%v pending=%v", enabled, migrated, pending)
	}
}
