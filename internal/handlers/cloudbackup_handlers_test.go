package handlers

// 云备份与规则误报的面板接口：设置读写、恢复密钥只返回一次、误报只按规则号累计。

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func registerCloudBackupRoutes(router *gin.Engine, h *Handlers) {
	router.GET("/api/v1/license/crowd-consent", h.LicenseCrowdConsent)
	router.GET("/api/v1/settings/cloud-backup", h.CloudBackupSettings)
	router.PUT("/api/v1/settings/cloud-backup", h.UpdateCloudBackupSettings)
	router.GET("/api/v1/settings/cloud-backup/recovery-key", h.CloudBackupRecoveryKey)
	router.POST("/api/v1/security/events/:id/false-positive", h.SecurityEventFalsePositive)
}

func TestLicense_crowdConsent_reportsTextVersionAndRecord(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	registerCloudBackupRoutes(router, nil)

	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/license/crowd-consent", "")
	if code != http.StatusOK || data["text_version"] != services.CrowdConsentTextVersion || data["consented"] != nil {
		t.Fatalf("未同意时应只有文本版本: %d %v %v", code, data, message)
	}

	if code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true,"consent_version":"v1","locale":"en"}`); code != http.StatusOK {
		t.Fatalf("opt in: %d %v", code, message)
	}
	code, data, message = licenseCall(t, router, http.MethodGet, "/api/v1/license/crowd-consent", "")
	consented, _ := data["consented"].(map[string]any)
	if code != http.StatusOK || consented["version"] != "v1" || consented["locale"] != "en" || consented["consented_at"] == "" {
		t.Fatalf("同意后应返回记录: %d %v %v", code, data, message)
	}
}

func TestCloudBackup_settingsRoundTripAndGates(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	registerCloudBackupRoutes(router, nil)

	// Given: 默认关闭、间隔 24 小时、保留 14 份；没有可达云端时列表带稳定错误键
	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/settings/cloud-backup", "")
	if code != http.StatusOK || data["enabled"] != false || data["interval_hours"] != float64(24) || data["keep"] != float64(14) || data["licensed"] != true {
		t.Fatalf("默认值不符: %d %v %v", code, data, message)
	}
	if data["backups_error_key"] != "cloudbackup.cloudFailed" {
		t.Fatalf("云端不可达时应给稳定错误键: %v", data["backups_error_key"])
	}

	// When: 只改间隔与保留份数
	code, data, message = licenseCall(t, router, http.MethodPut, "/api/v1/settings/cloud-backup", `{"interval_hours":12,"keep":7}`)
	if code != http.StatusOK || data["interval_hours"] != float64(12) || data["keep"] != float64(7) {
		t.Fatalf("部分更新: %d %v %v", code, data, message)
	}
	enabled, interval, keep, err := services.CloudBackupSettings()
	if err != nil || enabled || interval != 12 || keep != 7 {
		t.Fatalf("设置未持久化: %v %d %d %v", enabled, interval, keep, err)
	}

	// 越界值 400
	if code, _, message = licenseCall(t, router, http.MethodPut, "/api/v1/settings/cloud-backup", `{"interval_hours":3}`); code != http.StatusBadRequest || message[0] != "cloudbackup.settingsInvalid" {
		t.Fatalf("越界间隔应 400: %d %v", code, message)
	}

	// 社区版不能开启
	useCommunityEntitlement(t)
	if code, _, message = licenseCall(t, router, http.MethodPut, "/api/v1/settings/cloud-backup", `{"enabled":true}`); code != http.StatusConflict || message[0] != "cloudbackup.notLicensed" {
		t.Fatalf("社区版开启应 409: %d %v", code, message)
	}
}

func TestCloudBackup_recoveryKeyReturnedOnlyWhenCreated(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	registerCloudBackupRoutes(router, h)

	// 云端替身：首次没有租户密钥，上传后原样回显收到的公钥
	var uploaded atomic.Value
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/tenant-key"):
			if uploaded.Load() == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"public_key_b64":"` + uploaded.Load().(string) + `"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tenant-key"):
			var body struct {
				PublicKeyB64 string `json:"public_key_b64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			uploaded.Store(body.PublicKeyB64)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })
	services.SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/settings/cloud-backup/recovery-key", "")
	if code != http.StatusOK {
		t.Fatalf("首次应返回恢复密钥: %d %v", code, message)
	}
	key, _ := data["recovery_key"].(string)
	if len(strings.Split(key, "-")) != 13 {
		t.Fatalf("恢复密钥应为 13 组: %q", key)
	}

	code, _, message = licenseCall(t, router, http.MethodGet, "/api/v1/settings/cloud-backup/recovery-key", "")
	if code != http.StatusConflict || message[0] != "cloudbackup.recoveryKeyShownOnce" {
		t.Fatalf("第二次不得再返回: %d %v", code, message)
	}
}

// cloudBackupRawCall 发一次原始请求并返回记录仪（下载接口回的是文件，不是信封）。
func cloudBackupRawCall(t *testing.T, router http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/cloud-backup/download", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)
	return res
}

func TestCloudBackup_downloadReturnsDecryptedBackupFile(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	router.POST("/api/v1/settings/cloud-backup/download", h.CloudBackupDownload)

	// Given: 另一台设备上传的备份（本节点没有它的设备密钥，只能凭恢复密钥打开）
	plaintext := []byte("\x1f\x8b\x08\x00backup-bytes")
	devicePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tenantPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header, chunks, err := services.SealCloudBackup(plaintext, services.CloudBackupMeta{NodeID: "node-a", TenantID: "tenant-1", LBVersion: "v2.5.0", Sections: []string{"rules"}}, devicePriv, tenantPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	raw := services.EncodeCloudBackup(header, chunks)
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/edge/backups/bk-1/download" {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(raw)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })
	services.SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	// When: 不带恢复密钥 → Then: 400 稳定键（与还原预览同一口径），不回文件
	res := cloudBackupRawCall(t, router, `{"backup_id":"bk-1"}`)
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "cloudbackup.restoreInvalidKey") {
		t.Fatalf("缺恢复密钥应 400: %d %s", res.Code, res.Body.String())
	}

	// When: 带恢复密钥 → Then: 200 附件，正文即解密后的备份文件
	res = cloudBackupRawCall(t, router, `{"backup_id":"bk-1","recovery_key":`+strconv.Quote(services.FormatRecoveryKey(tenantPriv))+`}`)
	if res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), plaintext) {
		t.Fatalf("应返回解密后的备份: %d %q", res.Code, res.Body.Bytes())
	}
	if got := res.Header().Get("Content-Disposition"); got != `attachment; filename="cloud-bk-1.lbbak"` {
		t.Fatalf("附件头不符: %q", got)
	}
	if got := res.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("内容类型不符: %q", got)
	}

	// When: 缺 backup_id → Then: 400
	if res = cloudBackupRawCall(t, router, `{}`); res.Code != http.StatusBadRequest {
		t.Fatalf("缺 backup_id 应 400: %d", res.Code)
	}
}

func TestSecurityEvent_falsePositiveCountsByRuleOnly(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	registerCloudBackupRoutes(router, h)
	if db.MetricsDB == nil {
		t.Fatal("前置：指标库未初始化")
	}
	res, err := db.MetricsDB.Exec(`INSERT INTO security_events (client_ip, event_type, action, rule_triggered, uri, method) VALUES ('203.0.113.7','waf','blocked','98011','/?a=1','GET')`)
	if err != nil {
		t.Fatal(err)
	}
	eventID, _ := res.LastInsertId()
	plain, _ := db.MetricsDB.Exec(`INSERT INTO security_events (client_ip, event_type, action, rule_triggered, uri, method) VALUES ('203.0.113.8','waf','blocked','','/x','GET')`)
	plainID, _ := plain.LastInsertId()

	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/security/events/999999/false-positive", "")
	if code != http.StatusBadRequest {
		t.Fatalf("不存在的事件应 400: %d %v", code, message)
	}
	code, _, message = licenseCall(t, router, http.MethodPost, "/api/v1/security/events/"+strconv.FormatInt(plainID, 10)+"/false-positive", "")
	if code != http.StatusBadRequest || message[0] != "security.falsePositiveRuleMissing" {
		t.Fatalf("没有规则号的事件应 400: %d %v", code, message)
	}
	code, data, message = licenseCall(t, router, http.MethodPost, "/api/v1/security/events/"+strconv.FormatInt(eventID, 10)+"/false-positive", "")
	if code != http.StatusAccepted || data["rule_id"] != "98011" {
		t.Fatalf("应按规则号记录: %d %v %v", code, data, message)
	}
}
