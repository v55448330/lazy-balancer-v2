package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestCloudBackupRecoveryKeyReset_RotatesAndRollsBackOnCloudFailure(t *testing.T) {
	preserveCloudBackupLastResetState(t)
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-reset-1"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	h.cfg.DataDir = dir
	services.SetCloudBackupDataDir(dir)
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	var mu sync.Mutex
	cloudPub := ""
	rotateStatus := http.StatusOK
	var rotateCalls int
	var lastAuth string

	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/edge/backups/tenant-key":
			if cloudPub == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"public_key_b64": cloudPub})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/edge/backups/tenant-key":
			var body struct {
				PublicKeyB64 string `json:"public_key_b64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cloudPub = body.PublicKeyB64
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/edge/backups/tenant-key/rotate":
			rotateCalls++
			lastAuth = r.Header.Get("Authorization")
			if rotateStatus != http.StatusOK {
				w.WriteHeader(rotateStatus)
				_, _ = w.Write([]byte(`{"error":{"code":"rotate_rejected"}}`))
				return
			}
			var body struct {
				PublicKeyB64 string `json:"public_key_b64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			cloudPub = body.PublicKeyB64
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })

	// 先生成初始租户密钥（写入本地 tenant_pub 并上传云端公钥）。
	initialKey, created, err := services.EnsureTenantKey(context.Background())
	if err != nil || !created || initialKey == "" {
		t.Fatalf("initial EnsureTenantKey failed: key=%q created=%v err=%v", initialKey, created, err)
	}
	pubPath := filepath.Join(dir, "license", "tenant_pub")
	oldPubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}

	router.GET("/api/v1/settings/cloud-backup", h.CloudBackupSettings)
	router.POST("/api/v1/settings/cloud-backup/recovery-key/reset", h.CloudBackupRecoveryKeyReset)

	// GET /settings/cloud-backup 带 recovery_key_initialized=true
	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/settings/cloud-backup", "")
	if code != http.StatusOK || data["recovery_key_initialized"] != true {
		t.Fatalf("expected recovery_key_initialized=true: code=%d data=%v msg=%v", code, data, message)
	}

	// 未带 confirm:true 一律 400，且不触碰公钥或调用云端
	for _, body := range []string{`{}`, `{"confirm":false}`} {
		code, _, _ = licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", body)
		if code != http.StatusBadRequest {
			t.Fatalf("confirm missing must be 400, got %d", code)
		}
	}
	if rotateCalls != 0 {
		t.Fatalf("failed confirm must not call cloud rotate: calls=%d", rotateCalls)
	}

	// 云端 rotate 失败：本地 tenant_pub 必须回滚到旧公钥字节，云端公钥不变。
	rotateStatus = http.StatusInternalServerError
	code, _, _ = licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", `{"confirm":true}`)
	if code < 400 {
		t.Fatalf("cloud rotate failure must return error status, got %d", code)
	}
	afterFailRaw, rerr := os.ReadFile(pubPath)
	if rerr != nil || string(afterFailRaw) != string(oldPubRaw) {
		t.Fatalf("local tenant_pub not rolled back after cloud rotate failure: rerr=%v got=%q want=%q", rerr, afterFailRaw, oldPubRaw)
	}
	mu.Lock()
	if cloudPub != strings.TrimSpace(string(oldPubRaw)) || rotateCalls != 1 {
		t.Fatalf("cloud pub changed unexpectedly on failed rotate: cloudPub=%q rotateCalls=%d", cloudPub, rotateCalls)
	}
	mu.Unlock()

	// 云端 rotate 成功：返回新恢复密钥（与 services.ParseRecoveryKey 兼容），公私钥配对，文件 0600。
	rotateStatus = http.StatusOK
	code, data, message = licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", `{"confirm":true}`)
	if code != http.StatusOK {
		t.Fatalf("reset failed: code=%d msg=%v", code, message)
	}
	newKey, _ := data["recovery_key"].(string)
	priv, err := services.ParseRecoveryKey(newKey)
	if err != nil {
		t.Fatalf("returned recovery key not parseable by services.ParseRecoveryKey: %v (%q)", err, newKey)
	}
	wantPubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	newPubRaw, err := os.ReadFile(pubPath)
	if err != nil || strings.TrimSpace(string(newPubRaw)) != wantPubB64 {
		t.Fatalf("local tenant_pub mismatch with new private key: err=%v got=%q want=%q", err, strings.TrimSpace(string(newPubRaw)), wantPubB64)
	}
	mu.Lock()
	if cloudPub != wantPubB64 || lastAuth != "Bearer tok-reset-1" {
		t.Fatalf("cloud rotate got wrong pub or auth: pub=%q auth=%q", cloudPub, lastAuth)
	}
	mu.Unlock()
	info, _ := os.Stat(pubPath)
	if info != nil && info.Mode().Perm() != 0o600 {
		t.Fatalf("tenant_pub perm = %v, want 0600", info.Mode().Perm())
	}
	if rows := auditRows(t, "重置", "云备份"); len(rows) == 0 {
		t.Fatal("successful recovery key reset must record audit row")
	}
	// 从节点只读拒绝
	_, _ = db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`)
	if code, _, _ = licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", `{"confirm":true}`); code != http.StatusForbidden {
		t.Fatalf("slave must get 403 on reset, got %d", code)
	}
}
