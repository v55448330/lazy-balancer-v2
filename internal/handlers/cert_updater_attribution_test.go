package handlers

// 更新者列契约（2026-11-30 用户裁定：有更新时间的表必须有更新者列）：
// CA 提供商 / DNS 配置的写路径把会话用户写入 updated_by，列表解析成用户名/显示名；
// 内置预置与无会话身份（机器通道）保持 0，列表不出用户名（前端显示“系统/—”）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func TestCAProviderAndDNSConfigRecordUpdater(t *testing.T) {
	h := newBackupTestHandlers(t)
	h.caProviderService = services.NewCAProviderService()
	gin.SetMode(gin.TestMode)

	seedUser := func(username, display string) int {
		t.Helper()
		res, err := db.DB.Exec(`INSERT INTO users (username, password_hash, role, display_name) VALUES (?, 'x', 'admin', ?)`, username, display)
		if err != nil {
			t.Fatalf("seed user %s: %v", username, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return int(id)
	}
	alice := seedUser("updater-alice", "更新者甲")
	bob := seedUser("updater-bob", "更新者乙")

	withSession := func(uid int) gin.HandlerFunc {
		return func(c *gin.Context) { c.Set("user_id", uid); c.Next() }
	}
	do := func(router *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK && recorder.Code != http.StatusCreated {
			t.Fatalf("%s %s status=%d body=%s", method, path, recorder.Code, recorder.Body.String())
		}
		return recorder
	}
	updaterOf := func(table string, id int) int {
		t.Helper()
		var updater int
		if err := db.DB.QueryRow(`SELECT COALESCE(updated_by,0) FROM `+table+` WHERE id=?`, id).Scan(&updater); err != nil {
			t.Fatal(err)
		}
		return updater
	}

	seedCA := func(name string) int {
		t.Helper()
		res, err := db.DB.Exec(`INSERT INTO ca_providers (name,provider,directory_url,credentials,max_concurrent,min_interval_ms,enabled)
			VALUES (?,'zerossl','https://acme.zerossl.com/v2/DV90','',1,2000,1)`, name)
		if err != nil {
			t.Fatalf("seed CA provider: %v", err)
		}
		id, _ := res.LastInsertId()
		return int(id)
	}
	caID := seedCA("ZeroSSL-updater")
	seedID := seedCA("ZeroSSL-seed")

	// ① 无会话身份（机器通道）：updated_by 保持 0。
	anon := gin.New()
	anon.PUT("/ca-providers/:id", h.UpdateCAProvider)
	anon.PUT("/certificate-configs/:id", h.UpdateCertificateConfig)
	do(anon, http.MethodPut, fmt.Sprintf("/ca-providers/%d", caID), `{"name":"ZeroSSL-anon"}`)
	if got := updaterOf("ca_providers", caID); got != 0 {
		t.Fatalf("无会话更新 updated_by=%d, want 0", got)
	}

	// ② 带会话更新：updated_by = 会话用户；列表带用户名/显示名，预置行（0）不带。
	authed := gin.New()
	authed.Use(withSession(alice))
	authed.PUT("/ca-providers/:id", h.UpdateCAProvider)
	authed.GET("/ca-providers", h.ListCAProviders)
	authed.POST("/certificate-configs", h.CreateCertificateConfig)
	authed.PUT("/certificate-configs/:id", h.UpdateCertificateConfig)
	authed.GET("/certificate-configs", h.ListCertificateConfigs)
	do(authed, http.MethodPut, fmt.Sprintf("/ca-providers/%d", caID), `{"name":"ZeroSSL-alice"}`)
	if got := updaterOf("ca_providers", caID); got != alice {
		t.Fatalf("会话更新 updated_by=%d, want %d", got, alice)
	}
	var caList struct{ Data []models.CAProvider }
	if err := json.Unmarshal(do(authed, http.MethodGet, "/ca-providers", "").Body.Bytes(), &caList); err != nil {
		t.Fatal(err)
	}
	byID := map[int]models.CAProvider{}
	for _, p := range caList.Data {
		byID[p.ID] = p
	}
	if p := byID[caID]; p.UpdatedBy != alice || p.UpdatedByUsername != "updater-alice" || p.UpdatedByDisplayName != "更新者甲" {
		t.Fatalf("会话更新行=%+v, want 更新者甲", p)
	}
	if p := byID[seedID]; p.UpdatedBy != 0 || p.UpdatedByUsername != "" || p.UpdatedByDisplayName != "" {
		t.Fatalf("预置行=%+v, want updated_by=0 且无用户名", p)
	}

	// ③ DNS 配置：创建者即首个更新者；另一用户更新后改为后者；无会话更新不抹掉。
	do(authed, http.MethodPost, "/certificate-configs", `{"name":"dns-updater","dns_provider":"dnspod","dns_credentials":{"auth_mode":"dnspod","app_id":"1","app_token":"t"},"enabled":true}`)
	var cfgID int
	if err := db.DB.QueryRow(`SELECT id FROM certificate_configs WHERE name='dns-updater'`).Scan(&cfgID); err != nil {
		t.Fatalf("read created config: %v", err)
	}
	if got := updaterOf("certificate_configs", cfgID); got != alice {
		t.Fatalf("创建 DNS 配置 updated_by=%d, want 创建者 %d", got, alice)
	}
	bobRouter := gin.New()
	bobRouter.Use(withSession(bob))
	bobRouter.PUT("/certificate-configs/:id", h.UpdateCertificateConfig)
	do(bobRouter, http.MethodPut, fmt.Sprintf("/certificate-configs/%d", cfgID), `{"name":"dns-updater-2"}`)
	if got := updaterOf("certificate_configs", cfgID); got != bob {
		t.Fatalf("更新 DNS 配置 updated_by=%d, want %d", got, bob)
	}
	do(anon, http.MethodPut, fmt.Sprintf("/certificate-configs/%d", cfgID), `{"name":"dns-updater-3"}`)
	if got := updaterOf("certificate_configs", cfgID); got != bob {
		t.Fatalf("无会话更新抹掉了更新者: updated_by=%d, want %d", got, bob)
	}
	var dnsList struct{ Data []models.CertificateConfig }
	if err := json.Unmarshal(do(authed, http.MethodGet, "/certificate-configs", "").Body.Bytes(), &dnsList); err != nil {
		t.Fatal(err)
	}
	if len(dnsList.Data) != 1 || dnsList.Data[0].UpdatedByUsername != "updater-bob" || dnsList.Data[0].UpdatedByDisplayName != "更新者乙" {
		t.Fatalf("DNS 配置列表=%+v, want 更新者乙", dnsList.Data)
	}
}
