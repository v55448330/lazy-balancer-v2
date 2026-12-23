package handlers

// 云备份的取回面共用一道授权门：还原预览、正式还原与下载都必须满足云备份条件
// （云服务开启、授权含云端能力、有节点凭据）。关闭云服务后节点仍持有既发的
// Agent Token，但不得再凭它向云端取回备份或改写本机配置。
// 409 原因键按「先授权、后离线、后开关」排序：已激活但没有云端凭据的离线授权
// 节点没有「云服务」开关，必须与「授权含能力但没开云服务」区分开。

import (
	"crypto/ecdh"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// cloudBackupSealedBackup 造一份「另一台设备上传」的备份：本节点没有它的设备密钥，
// 只能凭恢复密钥打开（与真实跨节点恢复同一形态）。
func cloudBackupSealedBackup(t *testing.T) (raw []byte, recoveryKey string) {
	t.Helper()
	devicePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tenantPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header, chunks, err := services.SealCloudBackup(
		[]byte("ciphertext-for-gate-probe"),
		services.CloudBackupMeta{NodeID: "node-a", TenantID: "tenant-1", LBVersion: "v9.9.9-test", Sections: []string{"rules"}},
		devicePriv, tenantPriv.PublicKey())
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return services.EncodeCloudBackup(header, chunks), services.FormatRecoveryKey(tenantPriv)
}

func TestCloudBackup_restoreEndpointsShareLicensedGate(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	router.POST("/api/v1/settings/cloud-backup/restore/preview", h.CloudBackupRestorePreview)
	router.POST("/api/v1/settings/cloud-backup/restore", h.CloudBackupRestore)
	router.POST("/api/v1/settings/cloud-backup/download", h.CloudBackupDownload)

	raw, recoveryKey := cloudBackupSealedBackup(t)
	var downloads atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/edge/backups/bk-1/download" {
			downloads.Add(1)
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
	if _, err := db.DB.Exec(`UPDATE global_config SET auto_backup_frequency='weekly' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	body := `{"backup_id":"bk-1","recovery_key":` + strconv.Quote(recoveryKey) + `}`

	// Given: 云服务开启且授权齐备 → 预览越过授权门继续走取回链（密文可解开，
	// 但明文不是合法备份体，得到的是导入校验的 400，不是授权 409）。
	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/restore/preview", body)
	if code == http.StatusConflict || strings.Contains(strings.Join(message, " "), "cloudServicesOff") {
		t.Fatalf("开启状态下预览不得被授权门拦截: %d %v", code, message)
	}
	licensedLegDownloads := downloads.Load()

	// When: 管理员关闭云服务（既有 Agent Token 仍留在节点上）
	if err := services.WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}

	// Then: 预览、正式还原与下载都被同一道门拦下；云端零下载，本机配置未被还原。
	for name, path := range map[string]string{
		"preview":  "/api/v1/settings/cloud-backup/restore/preview",
		"restore":  "/api/v1/settings/cloud-backup/restore",
		"download": "/api/v1/settings/cloud-backup/download",
	} {
		code, _, message := licenseCall(t, router, http.MethodPost, path, body)
		if code != http.StatusConflict || message[0] != "license.cloudServicesOff" {
			t.Fatalf("%s: 关闭云服务后应 409 license.cloudServicesOff: %d %v", name, code, message)
		}
	}
	if got := downloads.Load(); got != licensedLegDownloads {
		t.Fatalf("关闭云服务后不得有任何云端下载: licensed-leg=%d after-withdraw=%d", licensedLegDownloads, got)
	}
	var frequency string
	if err := db.DB.QueryRow(`SELECT COALESCE(auto_backup_frequency,'') FROM global_config WHERE id=1`).Scan(&frequency); err != nil {
		t.Fatal(err)
	}
	if frequency != "weekly" {
		t.Fatalf("被拦截的还原不得改动本机配置: auto_backup_frequency=%q", frequency)
	}
}

func TestCloudBackup_unavailableKeyNamesOfflineLicensedNode(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	// 已激活专业版但没有云端凭据（离线授权）：该节点没有「云服务」开关，
	// 409 原因不得说成「云服务已关闭」。
	rec.token = ""
	registerCloudBackupRoutes(router, nil)

	code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/settings/cloud-backup",
		`{"enabled":true,"frequency":"daily","time":"03:00","day":1,"keep":7,"sections":["rules"]}`)
	if code != http.StatusConflict || message[0] != "license.offlineLicensedNoSync" {
		t.Fatalf("离线授权节点开启云备份应 409 license.offlineLicensedNoSync: %d %v", code, message)
	}
}
