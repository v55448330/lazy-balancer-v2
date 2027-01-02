package handlers

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/services"
)

func preserveCloudBackupLastResetState(t *testing.T) {
	t.Helper()
	withIsolatedGlobal(t)
	cloudBackupResetMu.Lock()
	key, pub, at := cloudBackupLastResetKey, cloudBackupLastResetPub, cloudBackupLastResetAt
	cloudBackupResetMu.Unlock()
	t.Cleanup(func() {
		cloudBackupResetMu.Lock()
		cloudBackupLastResetKey, cloudBackupLastResetPub, cloudBackupLastResetAt = key, pub, at
		cloudBackupResetMu.Unlock()
	})
}

func TestCloudBackupRecoveryKeyReset_reconcilesCommittedCloudPubAndPreservesPending(t *testing.T) {
	withIsolatedGlobal(t)
	preserveCloudBackupLastResetState(t)
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-reset-reconcile"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	h.cfg.DataDir = dir
	services.SetCloudBackupDataDir(dir)
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	cloudBackupResetMu.Lock()
	cloudBackupLastResetKey = ""
	cloudBackupLastResetPub = ""
	cloudBackupResetMu.Unlock()
	t.Cleanup(func() {
		cloudBackupResetMu.Lock()
		cloudBackupLastResetKey = ""
		cloudBackupLastResetPub = ""
		cloudBackupResetMu.Unlock()
	})

	var mu sync.Mutex
	cloudPub := ""
	rotateMode := "ok" // ok | commit_then_502 | commit_then_drop | reject_500
	getFailCount := 0

	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/edge/backups/tenant-key":
			if getFailCount > 0 {
				getFailCount--
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"temporary gateway failure"}`))
				return
			}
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
			switch rotateMode {
			case "reject_500":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"rotate rejected before commit"}`))
				return
			default:
				var body struct {
					PublicKeyB64 string `json:"public_key_b64"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				// 云端真实语义：先落库提交 P_new 再写响应。
				cloudPub = body.PublicKeyB64
				if rotateMode == "commit_then_drop" {
					hj, ok := w.(http.Hijacker)
					if !ok {
						t.Errorf("response writer does not support hijack")
						return
					}
					conn, _, err := hj.Hijack()
					if err != nil {
						t.Errorf("hijack failed: %v", err)
						return
					}
					_ = conn.Close()
					return
				}
				if rotateMode == "commit_then_502" {
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte(`{"error":"upstream reset after commit"}`))
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok"}`))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })

	initialKey, created, err := services.EnsureTenantKey(t.Context())
	if err != nil || !created || initialKey == "" {
		t.Fatalf("initial EnsureTenantKey failed: key=%q created=%v err=%v", initialKey, created, err)
	}

	router.GET("/api/v1/settings/cloud-backup/recovery-key", h.CloudBackupRecoveryKey)
	router.POST("/api/v1/settings/cloud-backup/recovery-key/reset", h.CloudBackupRecoveryKeyReset)

	pubPath := filepath.Join(dir, "license", "tenant_pub")
	pendingPath := filepath.Join(dir, "license", "tenant_key_pending")

	pubOfKey := func(t *testing.T, formatted string) string {
		t.Helper()
		priv, err := services.ParseRecoveryKey(formatted)
		if err != nil {
			t.Fatalf("parse recovery key failed: %v", err)
		}
		return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	}
	localPub := func(t *testing.T) string {
		t.Helper()
		raw, err := os.ReadFile(pubPath)
		if err != nil {
			t.Fatalf("read local tenant_pub: %v", err)
		}
		return strings.TrimSpace(string(raw))
	}

	t.Run("commit then HTTP 502 response: read-back confirms cloud committed and delivers recovery key", func(t *testing.T) {
		cloudBackupResetMu.Lock()
		cloudBackupLastResetKey = ""
		cloudBackupResetMu.Unlock()
		mu.Lock()
		rotateMode = "commit_then_502"
		getFailCount = 0
		mu.Unlock()

		code, data, _ := licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", `{"confirm":true}`)
		if code != http.StatusOK {
			t.Fatalf("reset with cloud committed should succeed after read-back reconcile, got code=%d data=%v", code, data)
		}
		recKey, _ := data["recovery_key"].(string)
		if recKey == "" {
			t.Fatal("missing recovery_key in reset response")
		}
		mu.Lock()
		wantPub := cloudPub
		mu.Unlock()
		if got := pubOfKey(t, recKey); got != wantPub {
			t.Fatalf("delivered recovery key pub=%s, want cloud committed pub=%s", got, wantPub)
		}
		if got := localPub(t); got != wantPub {
			t.Fatalf("local tenant_pub=%s, want %s", got, wantPub)
		}
		if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
			t.Fatalf("pending file should be cleaned after confirmed delivery, stat err=%v", err)
		}
	})

	t.Run("commit then connection drop and read-back fails: pending 0600 retained then retrievable via recovery-key endpoint", func(t *testing.T) {
		cloudBackupResetMu.Lock()
		cloudBackupLastResetKey = ""
		cloudBackupResetMu.Unlock()
		mu.Lock()
		rotateMode = "commit_then_drop"
		getFailCount = 1 // 本次 reset 内部回读失败一次 → 结果未知；后续重试 GET 恢复正常
		mu.Unlock()

		code, _, _ := licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", `{"confirm":true}`)
		if code < 500 {
			t.Fatalf("unconfirmed rotate outcome must return 5xx retryable error, got %d", code)
		}
		mu.Lock()
		committedPub := cloudPub
		mu.Unlock()

		info, statErr := os.Stat(pendingPath)
		if statErr != nil {
			t.Fatalf("tenant_key_pending must exist when rotate outcome unknown: %v", statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("tenant_key_pending perm=%v, want 0600", info.Mode().Perm())
		}

		// 对账找回入口（GET /settings/cloud-backup/recovery-key → EnsureTenantKey）必须交付配对恢复密钥。
		getCode, getData, getMsg := licenseCall(t, router, http.MethodGet, "/api/v1/settings/cloud-backup/recovery-key", "")
		if getCode != http.StatusOK {
			t.Fatalf("recovery-key retrieval after reconnect status=%d msg=%v, want 200 (key must be recoverable from pending)", getCode, getMsg)
		}
		recKey, _ := getData["recovery_key"].(string)
		if recKey == "" || pubOfKey(t, recKey) != committedPub {
			t.Fatalf("retrieved recovery key does not pair with cloud committed pub %s", committedPub)
		}
		if got := localPub(t); got != committedPub {
			t.Fatalf("local tenant_pub after reconcile=%s, want %s", got, committedPub)
		}
		if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
			t.Fatalf("pending file must be cleaned after EnsureTenantKey delivers key, stat err=%v", err)
		}
	})

	t.Run("explicit rejection without commit and confirmed old cloud pub: rolls back local pub and cleans pending", func(t *testing.T) {
		cloudBackupResetMu.Lock()
		cloudBackupLastResetKey = ""
		cloudBackupResetMu.Unlock()
		beforeLocal := localPub(t)
		mu.Lock()
		beforeCloud := cloudPub
		rotateMode = "reject_500"
		getFailCount = 0
		mu.Unlock()

		code, _, _ := licenseCall(t, router, http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", `{"confirm":true}`)
		if code != http.StatusBadGateway {
			t.Fatalf("uncommitted rejection status=%d, want 502", code)
		}
		if got := localPub(t); got != beforeLocal {
			t.Fatalf("local tenant_pub not rolled back to old pub: got=%s want=%s", got, beforeLocal)
		}
		mu.Lock()
		afterCloud := cloudPub
		mu.Unlock()
		if afterCloud != beforeCloud {
			t.Fatalf("cloud pub changed on rejected rotate: got=%s want=%s", afterCloud, beforeCloud)
		}
		if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
			t.Fatalf("pending file must be cleaned after confirmed rollback, stat err=%v", err)
		}
	})
}
