package middleware

// 云备份恢复私钥读取守卫与防缓存契约：GET /settings/cloud-backup/recovery-key
// 会铸造并一次性返回恢复私钥，敏感度等同写操作——管理员属主的只读 API Key
// 必须 403，mfa_write_guard 下缺少或过期 mfa_ts 的 JWT 必须 428；获授权会话
// 的响应必须带 Cache-Control: no-store（GET 与 reset 同口径）。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	jwt "github.com/golang-jwt/jwt/v5"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/handlers"
	"lazy-balancer-v2/internal/services"
)

type cloudKeyEntitlementStub struct{ entitlement.Provider }

func (cloudKeyEntitlementStub) FeatureEnabled(feature string) bool {
	return feature == entitlement.FeatureCloudMgmt
}
func (cloudKeyEntitlementStub) AgentToken() string { return "cloud-key-guard-agent-token" }
func (cloudKeyEntitlementStub) Status() entitlement.Status {
	return entitlement.Status{Active: true, Features: []string{entitlement.FeatureCloudMgmt}}
}

type cloudKeyMock struct {
	mu          sync.Mutex
	pubKey      string
	putCalls    int
	rotateCalls int
}

func (m *cloudKeyMock) counts() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.putCalls, m.rotateCalls
}

func setupCloudKeyMock(t *testing.T, dataDir string) *cloudKeyMock {
	t.Helper()
	mock := &cloudKeyMock{}
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/edge/backups/tenant-key":
			mock.mu.Lock()
			pub := mock.pubKey
			mock.mu.Unlock()
			if pub == "" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":"tenant_key_not_found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"public_key_b64": pub})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/edge/backups/tenant-key":
			var body struct {
				PublicKeyB64 string `json:"public_key_b64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mock.mu.Lock()
			mock.pubKey = body.PublicKeyB64
			mock.putCalls++
			mock.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/edge/backups/tenant-key/rotate":
			var body struct {
				PublicKeyB64 string `json:"public_key_b64"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mock.mu.Lock()
			mock.pubKey = body.PublicKeyB64
			mock.rotateCalls++
			mock.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"unexpected_path"}`))
		}
	}))
	t.Cleanup(cloud.Close)

	entitlement.SetProvider(cloudKeyEntitlementStub{})
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })
	services.SetCloudBackupDataDir(dataDir)
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	if _, err := db.DB.Exec("UPDATE global_config SET is_master=1, mfa_write_guard=1 WHERE id=1"); err != nil {
		t.Fatalf("set master + mfa_write_guard: %v", err)
	}
	if _, err := db.DB.Exec("UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=? WHERE id=1",
		services.CloudConsentTextVersion); err != nil {
		t.Fatalf("enable cloud opt in: %v", err)
	}
	if !services.CloudBackupLicensed() {
		t.Fatalf("测试前置：CloudBackupLicensed 应为 true")
	}
	return mock
}

func newCloudKeyGuardRouter(t *testing.T, dataDir string) *gin.Engine {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		restoreTestDBHandles(oldDB, oldMetricsDB, oldAuditDB)
	})
	cfg := &config.Config{
		Port: freeTestPort(t), StaticDir: t.TempDir(), DataDir: dataDir,
		CaddyAdminURL: "http://127.0.0.1:1", CaddyMetricsURL: "http://127.0.0.1:1/metrics",
		MetricsInterval: 60, NodeName: "node-test", JWTSecret: "test-secret",
	}
	caddy := services.NewCaddyService(cfg.CaddyAdminURL)
	handler := handlers.NewHandlers(handlers.Dependencies{
		Config: cfg, CaddyService: caddy, MetricsService: services.NewMetricsService(cfg.CaddyMetricsURL, 60),
		SyncService: services.NewSyncService(db.DB, cfg, caddy), ClusterService: services.NewClusterService(db.DB, ""),
		CAProviderService: services.NewCAProviderService(),
	})
	return SetupRouter(handler, cfg)
}

func seedCloudKeyMFAAdmin(t *testing.T, id int, username string) {
	t.Helper()
	secret, _, err := services.MFAGenerateSecret(username)
	if err != nil {
		t.Fatalf("generate MFA secret: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled,password_version,mfa_enabled,mfa_secret)
		VALUES (?,?,?,?,1,0,1,?)`, id, username, "hash", "admin", secret); err != nil {
		t.Fatalf("seed MFA admin: %v", err)
	}
}

func signCloudKeyJWT(t *testing.T, userID int, username string, mfaTs int64) string {
	t.Helper()
	claims := jwt.MapClaims{
		"user_id": float64(userID), "username": username, "pwd_ver": float64(0),
		"jti": fmt.Sprintf("ck-%d-%d", userID, time.Now().UnixNano()), "exp": time.Now().Add(time.Hour).Unix(),
	}
	if mfaTs > 0 {
		claims["mfa_ts"] = mfaTs
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return tok
}

func callCloudKeyEndpoint(router http.Handler, method, path, body, bearer, apiKey string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func assertNoPrivateKeyMaterial(t *testing.T, rec *httptest.ResponseRecorder, dataDir string, mock *cloudKeyMock) {
	t.Helper()
	if strings.Contains(rec.Body.String(), `"recovery_key"`) {
		t.Errorf("被拒绝响应不得携带 recovery_key 私钥字段: status=%d", rec.Code)
	}
	var body struct {
		MessageKey string `json:"message_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.MessageKey == "" {
		t.Errorf("拒绝响应应携带稳定 message_key: key=%q err=%v", body.MessageKey, err)
	}
	putCalls, _ := mock.counts()
	if putCalls != 0 {
		t.Errorf("被拒绝请求不得触发云端租户公钥上传铸造: putCalls=%d", putCalls)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "license", "tenant_pub")); !os.IsNotExist(err) {
		t.Errorf("被拒绝请求不得落盘本地恢复公钥文件 err=%v", err)
	}
}

func TestCloudBackupRecoveryKey_ReadOnlyAndStepUpGuardsBlockPrivateKey(t *testing.T) {
	const keyPath = "/api/v1/settings/cloud-backup/recovery-key"

	t.Run("admin_read_only_api_key_cannot_read_or_mint_recovery_key", func(t *testing.T) {
		// Given：管理员属主的只读 API Key，且云端尚无恢复公钥（首次铸造窗口）
		dataDir := t.TempDir()
		router := newCloudKeyGuardRouter(t, dataDir)
		mock := setupCloudKeyMock(t, dataDir)
		addRouteTestAPIKeyWithReadOnly(t, 5301, "cloud-ro-admin", "admin", "lb_sk_cloudroadm12345", true)

		// When：用只读 API Key GET 恢复私钥
		rec := requestWithAPIKey(router, http.MethodGet, keyPath, "lb_sk_cloudroadm12345")

		// Then：只读 Key 守卫 403 拦截，绝不进入铸造与私钥返回
		if rec.Code != http.StatusForbidden {
			t.Errorf("管理员只读 API Key GET recovery-key 应 403，实际 status=%d", rec.Code)
		}
		assertNoPrivateKeyMaterial(t, rec, dataDir, mock)
	})

	t.Run("stale_or_missing_mfa_ts_admin_jwt_requires_step_up_before_key", func(t *testing.T) {
		// Given：mfa_write_guard=1、已启用 MFA 的管理员，分别持无 mfa_ts 与过期 mfa_ts 的 JWT
		dataDir := t.TempDir()
		router := newCloudKeyGuardRouter(t, dataDir)
		mock := setupCloudKeyMock(t, dataDir)
		seedCloudKeyMFAAdmin(t, 5302, "cloud-mfa-admin")

		for _, tc := range []struct {
			name  string
			mfaTs int64
		}{
			{name: "missing_mfa_ts", mfaTs: 0},
			{name: "expired_mfa_ts", mfaTs: time.Now().Add(-10 * time.Minute).Unix()},
		} {
			// When
			tok := signCloudKeyJWT(t, 5302, "cloud-mfa-admin", tc.mfaTs)
			rec := callCloudKeyEndpoint(router, http.MethodGet, keyPath, "", tok, "")

			// Then：MFA step-up 守卫 428，绝不进入 handler 铸造或返回私钥
			if rec.Code != http.StatusPreconditionRequired {
				t.Errorf("%s: MFA 未过写验证应 428，实际 status=%d", tc.name, rec.Code)
			}
			if strings.Contains(rec.Body.String(), `"recovery_key"`) {
				t.Errorf("%s: 428 拒绝响应不得包含恢复私钥", tc.name)
			}
			if put, _ := mock.counts(); put != 0 {
				t.Errorf("%s: step-up 未通过不得触发云端公钥上传 putCalls=%d", tc.name, put)
			}
		}
	})
}

func TestCloudBackupRecoveryKey_AuthorizedSessionAndNoStoreShapes(t *testing.T) {
	const (
		keyPath   = "/api/v1/settings/cloud-backup/recovery-key"
		resetPath = "/api/v1/settings/cloud-backup/recovery-key/reset"
	)

	t.Run("authorized_get_and_reset_responses_are_no_store", func(t *testing.T) {
		// Given：MFA 写验证在有效期内的管理员 JWT
		dataDir := t.TempDir()
		router := newCloudKeyGuardRouter(t, dataDir)
		_ = setupCloudKeyMock(t, dataDir)
		seedCloudKeyMFAAdmin(t, 5401, "fresh-mfa-admin")
		freshToken := signCloudKeyJWT(t, 5401, "fresh-mfa-admin", time.Now().Unix())

		// When：首次 GET 恢复密钥 + POST reset 轮换
		getRec := callCloudKeyEndpoint(router, http.MethodGet, keyPath, "", freshToken, "")
		resetRec := callCloudKeyEndpoint(router, http.MethodPost, resetPath, `{"confirm":true}`, freshToken, "")

		// Then：授权会话可达 handler 拿到一次性私钥，且两个响应都禁缓存 no-store
		for _, tc := range []struct {
			name string
			rec  *httptest.ResponseRecorder
		}{
			{name: "GET recovery-key", rec: getRec},
			{name: "POST recovery-key/reset", rec: resetRec},
		} {
			if tc.rec.Code != http.StatusOK || !strings.Contains(tc.rec.Body.String(), `"recovery_key"`) {
				t.Errorf("%s 持新鲜 step-up JWT 应 200 返回私钥: status=%d", tc.name, tc.rec.Code)
			}
			if cc := tc.rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("%s 返回一次性恢复私钥必须 Cache-Control=no-store，实际 %q", tc.name, cc)
			}
		}
	})

	t.Run("one_time_semantics_preserve_second_get_conflict", func(t *testing.T) {
		// Given：已用授权会话完成首次获取
		dataDir := t.TempDir()
		router := newCloudKeyGuardRouter(t, dataDir)
		_ = setupCloudKeyMock(t, dataDir)
		seedCloudKeyMFAAdmin(t, 5402, "once-admin")
		tok := signCloudKeyJWT(t, 5402, "once-admin", time.Now().Unix())
		first := callCloudKeyEndpoint(router, http.MethodGet, keyPath, "", tok, "")
		if first.Code != http.StatusOK {
			t.Fatalf("首次授权获取应 200: status=%d", first.Code)
		}

		// When：再次 GET
		second := callCloudKeyEndpoint(router, http.MethodGet, keyPath, "", tok, "")

		// Then：409 稳定 message_key，不再回传私钥
		var body struct {
			MessageKey string `json:"message_key"`
		}
		_ = json.Unmarshal(second.Body.Bytes(), &body)
		if second.Code != http.StatusConflict || body.MessageKey != "cloudbackup.recoveryKeyShownOnce" ||
			strings.Contains(second.Body.String(), `"recovery_key"`) {
			t.Fatalf("第二次 GET 应 409 cloudbackup.recoveryKeyShownOnce 且不返私钥: status=%d key=%q", second.Code, body.MessageKey)
		}
	})

	t.Run("non_admin_key_anonymous_and_unconfirmed_reset_never_leak_key", func(t *testing.T) {
		// Given：非管理员只读 Key、匿名请求、未确认 reset 三种边界身份/载荷
		dataDir := t.TempDir()
		router := newCloudKeyGuardRouter(t, dataDir)
		mock := setupCloudKeyMock(t, dataDir)
		addRouteTestAPIKeyWithReadOnly(t, 5403, "user-ro-key", "user", "lb_sk_userrokey12345", true)
		seedCloudKeyMFAAdmin(t, 5404, "boundary-admin")
		tok := signCloudKeyJWT(t, 5404, "boundary-admin", time.Now().Unix())

		// When
		userKeyRec := requestWithAPIKey(router, http.MethodGet, keyPath, "lb_sk_userrokey12345")
		anonRec := callCloudKeyEndpoint(router, http.MethodGet, keyPath, "", "", "")
		badReset := callCloudKeyEndpoint(router, http.MethodPost, resetPath, `{"confirm":false}`, tok, "")

		// Then：403 / 401 / 400，均不返回私钥、不轮换云端公钥
		if userKeyRec.Code != http.StatusForbidden || anonRec.Code != http.StatusUnauthorized || badReset.Code != http.StatusBadRequest {
			t.Errorf("边界请求状态不符: nonAdminKey=%d anon=%d unconfirmedReset=%d (want 403/401/400)",
				userKeyRec.Code, anonRec.Code, badReset.Code)
		}
		for _, rec := range []*httptest.ResponseRecorder{userKeyRec, anonRec, badReset} {
			if strings.Contains(rec.Body.String(), `"recovery_key"`) {
				t.Errorf("边界拒绝响应不得包含 recovery_key")
			}
		}
		if put, rotate := mock.counts(); put != 0 || rotate != 0 {
			t.Errorf("边界拒绝请求不得触发公钥生成或轮换: put=%d rotate=%d", put, rotate)
		}
	})
}
