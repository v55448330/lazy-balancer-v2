package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

// 后台翻译刷新的目标版本必须取节点当前已安装 CRS 版本，本地缓存版本只用于
// 接口响应展示当前缓存代际。
func TestCRSI18nRefreshVersionAlignment(t *testing.T) {
	gin.SetMode(gin.TestMode)
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize db: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})

	// 按 CloudOutboundAllowed 在线契约，后台云端拉取要求云开关已确认开启且持有云端凭据。
	if _, err := db.DB.Exec(`INSERT INTO lazysoft_crowd_state (id, cloud_opt_in, cloud_consent_version) VALUES (1, 1, ?) ON CONFLICT(id) DO UPDATE SET cloud_opt_in=1, cloud_consent_version=excluded.cloud_consent_version`, services.CloudConsentTextVersion); err != nil {
		t.Fatalf("enable cloud opt-in for online test: %v", err)
	}
	entitlement.SetProvider(&recordingEntitlement{fingerprint: "fp:crs-test", token: "crs-online-test-token"})
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })

	installedVer := "v4.29.0"
	if _, err := db.DB.Exec(`INSERT INTO security_crs_version (id, version) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET version = excluded.version`, installedVer); err != nil {
		t.Fatalf("set installed crs version: %v", err)
	}

	cachedVer := "v4.27.0"
	cacheFile := filepath.Join(db.DataDir(), "crs-i18n-zh.json")
	if err := os.WriteFile(cacheFile, []byte(`{"crs_version":"`+cachedVer+`","messages":{"msg-1001":"本地已缓存的规则标题"}}`), 0o644); err != nil {
		t.Fatal(err)
	}

	versionCh := make(chan string, 8)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/crs-i18n/zh" {
			hits.Add(1)
			reqVer := r.URL.Query().Get("version")
			versionCh <- reqVer
			respVer := reqVer
			if respVer == "" {
				respVer = "v4.29.0"
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"crs_version":"` + respVer + `","messages":{"msg-1001":"新版云端规则标题"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	oldCloudURL := services.LazySoftCloudURL()
	services.ConfigureLazySoftCloud(srv.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud(oldCloudURL, "") })

	t.Run("handler_requests_installed_version_not_cached_version", func(t *testing.T) {
		var requested string
		// 后台 goroutine 写盘完成后再进入下一子测试，避免与显式拉取交错覆盖缓存。
		defer func() {
			if requested == "" {
				return
			}
			wantCached := requested
			if wantCached == "" {
				wantCached = installedVer
			}
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) && services.CachedCRSI18nVersion() != wantCached {
				time.Sleep(20 * time.Millisecond)
			}
		}()
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/security/crs/msg-zh", nil)
		(&Handlers{}).GetCRSI18nZh(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body struct {
			Data struct {
				CRSVersion string            `json:"crs_version"`
				Messages   map[string]string `json:"messages"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if body.Data.Messages == nil {
			t.Fatalf("messages 字段不得缺失: %s", rec.Body.String())
		}

		select {
		case requested = <-versionCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("后台未发起云端翻译刷新请求 (hits=%d)", hits.Load())
		}
		if requested != installedVer {
			t.Errorf("后台刷新请求的 version=%q, want 当前已安装 CRS 版本 %q（缓存版本 %q 仅用于响应展示）", requested, installedVer, cachedVer)
		}
	})

	t.Run("fetch_explicit_version_control", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		n, err := services.FetchAndCacheCRSI18nZh(ctx, srv.URL, "v4.29.1")
		if err != nil || n != 1 {
			t.Fatalf("FetchAndCacheCRSI18nZh n=%d err=%v", n, err)
		}
		select {
		case v := <-versionCh:
			if v != "v4.29.1" {
				t.Fatalf("explicit fetch version=%q, want v4.29.1", v)
			}
		case <-time.After(time.Second):
			t.Fatal("explicit fetch did not reach server")
		}
	})
}
