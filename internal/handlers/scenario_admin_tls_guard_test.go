package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 场景 apply 开启「面板 HTTPS」（adminProtect.panel_tls_enabled=true）前的证书探针门契约：
// executeScenarioPlan 不得只按意图直写 global_config.admin_tls_enabled=1；
// 必须与 /admin-tls 保存侧同源校验当前证书配置（mode 白名单、upload 证书/私钥非空配对且未过期）
// 并通过 ResolveCertificate 探针。未就绪时返回 ValidationError → HTTP 400 + 稳定 message_key，
// 整个场景事务回滚（admin_tls_enabled/mfa_write_guard/意图均保持原值）且不触发 restartProcess，
// 避免面板以不可解析证书重启进入崩溃循环。

func scenarioAdminTLSGuardExpiredPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77),
		Subject:      pkix.Name{CommonName: "expired.example.test"},
		NotBefore:    time.Now().Add(-72 * time.Hour),
		NotAfter:     time.Now().Add(-48 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func scenarioAdminTLSGuardSeedIntent(t *testing.T, panelTLS bool) string {
	t.Helper()
	in := models.DefaultSecurityScenarioIntent()
	in.IntentVersion = 3
	in.Enabled[models.SecurityScenarioAdminProtect] = true
	in.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(
		`{"allowed_addresses":["10.0.0.0/8"],"mfa_write_guard":false,"panel_tls_enabled":` +
			map[bool]string{true: "true", false: "false"}[panelTLS] + `}`)
	if err := services.SaveSecurityScenarioIntent(in, 1); err != nil {
		t.Fatalf("seed scenario intent: %v", err)
	}
	var raw string
	if err := db.DB.QueryRow(`SELECT state FROM security_scenario_state WHERE id=1`).Scan(&raw); err != nil {
		t.Fatalf("read seeded state: %v", err)
	}
	return raw
}

func scenarioAdminTLSGuardApplyBody(params string) map[string]any {
	in := models.DefaultSecurityScenarioIntent()
	in.IntentVersion = 3
	in.Enabled[models.SecurityScenarioAdminProtect] = true
	in.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(params)
	return map[string]any{"intent": in}
}

func TestScenarioApplyAdminTLS_CertificateProbeGate(t *testing.T) {
	setupEnv := func(t *testing.T) (*Handlers, *gin.Engine, *int) {
		t.Helper()
		withIsolatedGlobal(t)
		h := newBackupTestHandlers(t)
		h.cfg.DataDir = t.TempDir()
		restarts := new(int)
		services.SetRestartRequiredHandler(func() { *restarts++ })
		t.Cleanup(func() { services.SetRestartRequiredHandler(nil) })
		services.SetSecurityScenarioReloader(func() error { return nil })
		t.Cleanup(func() { services.SetSecurityScenarioReloader(nil) })
		gin.SetMode(gin.TestMode)
		r := gin.New()
		r.PUT("/admin-tls", h.UpdateAdminTLS)
		r.PUT("/security/scenarios/apply", h.ApplySecurityScenarios)
		return h, r, restarts
	}

	const wantEnableTLSParams = `{"allowed_addresses":["10.0.0.0/8"],"mfa_write_guard":true,"panel_tls_enabled":true}`

	rejectCases := []struct {
		name string
		seed func(t *testing.T, r *gin.Engine, restarts *int)
	}{
		{
			name: "upload_mode_empty_cert_after_legal_admin_tls_step1",
			seed: func(t *testing.T, r *gin.Engine, restarts *int) {
				// 真实两步 API 链第一步：PUT /admin-tls {enabled:false, mode:'upload'} 合法落库。
				rec := putJSON(t, r, "/admin-tls", map[string]any{"enabled": false, "mode": "upload"})
				if rec.Code != http.StatusOK {
					t.Fatalf("step1 PUT /admin-tls status=%d body=%s, want 200", rec.Code, rec.Body.String())
				}
				*restarts = 0
			},
		},
		{
			name: "upload_mode_garbage_pem",
			seed: func(t *testing.T, _ *gin.Engine, _ *int) {
				if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='upload',
					admin_tls_cert='not-a-pem-cert', admin_tls_key='not-a-pem-key' WHERE id=1`); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "upload_mode_mismatched_cert_and_key",
			seed: func(t *testing.T, _ *gin.Engine, _ *int) {
				cert1, _ := certMaterialTestPair(t)
				_, key2 := certMaterialTestPair(t)
				if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='upload',
					admin_tls_cert=?, admin_tls_key=? WHERE id=1`, cert1, key2); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "upload_mode_expired_cert",
			seed: func(t *testing.T, _ *gin.Engine, _ *int) {
				certPEM, keyPEM := scenarioAdminTLSGuardExpiredPair(t)
				if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='upload',
					admin_tls_cert=?, admin_tls_key=? WHERE id=1`, certPEM, keyPEM); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			// Given 本地全局 TLS 关闭且证书材料不可用（前两步各自为合法 API 调用），后台保护场景基线已存
			_, r, restarts := setupEnv(t)
			tc.seed(t, r, restarts)
			beforeState := scenarioAdminTLSGuardSeedIntent(t, false)
			if _, err := db.DB.Exec(`UPDATE global_config SET mfa_write_guard=0 WHERE id=1`); err != nil {
				t.Fatal(err)
			}
			*restarts = 0

			// When 场景接口打开后台保护且 panel_tls_enabled=true
			rec := putJSON(t, r, "/security/scenarios/apply", scenarioAdminTLSGuardApplyBody(wantEnableTLSParams))

			// Then 400 + 稳定 message_key 拒绝、不触发重启、整事务回滚零脏写
			var env map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &env)
			msgKey, _ := env["message_key"].(string)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("scenario apply enabling panel TLS with unusable cert: status=%d body=%s, want 400", rec.Code, rec.Body.String())
			} else if msgKey == "" {
				t.Errorf("rejection must carry a stable message_key, body=%s", rec.Body.String())
			}
			if *restarts != 0 {
				t.Errorf("restartProcess must NOT be triggered on rejected scenario apply, got %d restarts", *restarts)
			}
			var tlsOn, mwOn int
			if err := db.DB.QueryRow(`SELECT COALESCE(admin_tls_enabled,0), COALESCE(mfa_write_guard,0) FROM global_config WHERE id=1`).Scan(&tlsOn, &mwOn); err != nil {
				t.Fatalf("read global_config switches: %v", err)
			}
			if tlsOn != 0 || mwOn != 0 {
				t.Errorf("rejected scenario apply must roll back all global_config writes: admin_tls_enabled=%d (want 0), mfa_write_guard=%d (want 0)", tlsOn, mwOn)
			}
			var afterState string
			if err := db.DB.QueryRow(`SELECT state FROM security_scenario_state WHERE id=1`).Scan(&afterState); err != nil {
				t.Fatal(err)
			}
			if afterState != beforeState {
				t.Errorf("rejected scenario apply must not persist intent changes:\n got=%s\nwant=%s", afterState, beforeState)
			}
		})
	}

	t.Run("selfsigned_ready_enables_panel_tls", func(t *testing.T) {
		// Given 自签名来源就绪
		_, r, _ := setupEnv(t)
		if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='selfsigned', admin_tls_cert='', admin_tls_key='' WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		scenarioAdminTLSGuardSeedIntent(t, false)

		// When 场景开启面板 HTTPS
		rec := putJSON(t, r, "/security/scenarios/apply", scenarioAdminTLSGuardApplyBody(`{"allowed_addresses":["10.0.0.0/8"],"panel_tls_enabled":true}`))
		// Then 正常开启且库内配置可通过 ResolveCertificate 解析
		if rec.Code != http.StatusOK {
			t.Fatalf("selfsigned panel TLS apply status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var tlsOn int
		if err := db.DB.QueryRow(`SELECT COALESCE(admin_tls_enabled,0) FROM global_config WHERE id=1`).Scan(&tlsOn); err != nil || tlsOn != 1 {
			t.Fatalf("admin_tls_enabled=%d err=%v, want 1", tlsOn, err)
		}
		cfg, err := services.LoadAdminTLSConfigE()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.ResolveCertificate(t.TempDir()); err != nil {
			t.Fatalf("stored admin TLS config must resolve a usable certificate: %v", err)
		}
	})

	t.Run("upload_ready_with_stored_valid_pair_enables_panel_tls", func(t *testing.T) {
		// Given upload 来源已存有合法配对的证书与私钥（尚未启用）
		_, r, _ := setupEnv(t)
		certPEM, keyPEM := certMaterialTestPair(t)
		if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='upload', admin_tls_cert=?, admin_tls_key=? WHERE id=1`, certPEM, keyPEM); err != nil {
			t.Fatal(err)
		}
		scenarioAdminTLSGuardSeedIntent(t, false)

		// When 场景开启面板 HTTPS
		rec := putJSON(t, r, "/security/scenarios/apply", scenarioAdminTLSGuardApplyBody(`{"allowed_addresses":["10.0.0.0/8"],"panel_tls_enabled":true}`))
		// Then 正常开启且证书对可解析
		if rec.Code != http.StatusOK {
			t.Fatalf("upload panel TLS apply status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		cfg, err := services.LoadAdminTLSConfigE()
		if err != nil || !cfg.Enabled {
			t.Fatalf("admin TLS must be enabled after apply: cfg=%+v err=%v", cfg, err)
		}
		if _, err := cfg.ResolveCertificate(t.TempDir()); err != nil {
			t.Fatalf("stored upload certificate must resolve: %v", err)
		}
	})

	t.Run("panel_tls_off_with_empty_upload_keeps_tls_off_and_applies_other_switches", func(t *testing.T) {
		// Given upload 来源证书为空、面板 TLS 原本关闭
		_, r, _ := setupEnv(t)
		if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='upload', admin_tls_cert='', admin_tls_key='', mfa_write_guard=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		scenarioAdminTLSGuardSeedIntent(t, false)

		// When 开启后台保护但未开面板 HTTPS（只开 MFA 写验证）
		rec := putJSON(t, r, "/security/scenarios/apply", scenarioAdminTLSGuardApplyBody(`{"allowed_addresses":["10.0.0.0/8"],"mfa_write_guard":true,"panel_tls_enabled":false}`))
		// Then 不受证书门误伤，正常 200 且 TLS 保持关闭、MFA 开关生效
		if rec.Code != http.StatusOK {
			t.Fatalf("panel_tls_enabled=false apply should not be blocked by empty upload cert: status=%d body=%s", rec.Code, rec.Body.String())
		}
		var tlsOn, mwOn int
		if err := db.DB.QueryRow(`SELECT COALESCE(admin_tls_enabled,0), COALESCE(mfa_write_guard,0) FROM global_config WHERE id=1`).Scan(&tlsOn, &mwOn); err != nil {
			t.Fatal(err)
		}
		if tlsOn != 0 || mwOn != 1 {
			t.Fatalf("expected admin_tls_enabled=0 and mfa_write_guard=1, got tls=%d mw=%d", tlsOn, mwOn)
		}
	})
}
