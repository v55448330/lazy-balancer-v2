package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// ── OIDC 局部更新不得把启用配置置成「非全体且无名单」死态 ──

func TestOIDCSettingsUpdate_partialUpdateCannotDisableAllUsers(t *testing.T) {
	idp := newMockIdP(t)
	router, _ := setupOIDCTest(t, idp)
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":true}`)

	putRaw := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/oidc", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	readStored := func() OIDCConfig {
		t.Helper()
		var raw string
		if err := db.DB.QueryRow(`SELECT COALESCE(oidc_config,'') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var cfg OIDCConfig
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}

	// 1) 已启用 allow_all=true 下局部 PUT {"allow_all_users":false} → 400，库值不变。
	if rec := putRaw(`{"allow_all_users":false}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "auth.oidcAllowAllRequired") {
		t.Fatalf("局部关闭 allow_all_users 且无名单应 400 auth.oidcAllowAllRequired: %d %s", rec.Code, rec.Body.String())
	}
	if cfg := readStored(); !cfg.allowAll() || !cfg.Enabled {
		t.Fatalf("被拒绝的写入不得改库: enabled=%v allowAll=%v", cfg.Enabled, cfg.allowAll())
	}

	// 2) 已启用 allow_all=false + allowed_groups=[g1] 下清空最后名单 → 400，库值不变。
	putOIDCConfig(t, router, `{`+oidcBaseCfg(idp)+`,"allow_all_users":false,"allowed_groups":["g1"]}`)
	if rec := putRaw(`{"allowed_groups":[]}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "auth.oidcAllowAllRequired") {
		t.Fatalf("清空最后名单且无 allow_all 应 400: %d %s", rec.Code, rec.Body.String())
	}
	if cfg := readStored(); len(cfg.AllowedGroups) != 1 || cfg.AllowedGroups[0] != "g1" {
		t.Fatalf("被拒绝的清空不得改库: groups=%v", cfg.AllowedGroups)
	}

	// 3) 只配拒绝名单（未被拒即放行）是合法形态，局部 PUT 应放行。
	if rec := putRaw(`{"denied_groups":["contractors"]}`); rec.Code != http.StatusOK {
		t.Fatalf("带拒绝名单的局部保存应 200: %d %s", rec.Code, rec.Body.String())
	}

	// 4) 存量已启用且 AllowAllUsers=nil 的配置局部保存仍物化为显式 true。
	legacy := OIDCConfig{Enabled: true, Issuer: "https://sso.example.com", ClientID: "test-client", ClientSecret: "s"}
	legacyBytes, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET oidc_config=? WHERE id=1`, string(legacyBytes)); err != nil {
		t.Fatal(err)
	}
	if rec := putRaw(`{"display_name":"Team SSO"}`); rec.Code != http.StatusOK {
		t.Fatalf("存量 nil 配置局部保存应自动物化并 200: %d %s", rec.Code, rec.Body.String())
	}
	if cfg := readStored(); !cfg.allowAll() || cfg.AllowAllUsers == nil || cfg.DisplayName != "Team SSO" {
		t.Fatalf("存量配置物化失败: allowAllUsers=%v display=%q", cfg.AllowAllUsers, cfg.DisplayName)
	}
}

// ── 管理员改他人密码：Web 会话失效、API Key 保留、发出密码事件 ──

func TestAdminUpdateUserPassword_sessionAndKeyAndEventContracts(t *testing.T) {
	h := newBackupTestHandlers(t)
	h.cfg.JWTSecret = "user-session-test-secret"
	seedUserAuditTest(t, 1, "admin", "admin", true)
	seedUserAuditTest(t, 20, "targetuser", "user", true)
	oldHash, err := bcrypt.GenerateFromPassword([]byte("OldPass123!"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE users SET password_hash=?, password_version=5 WHERE id=20`, string(oldHash)); err != nil {
		t.Fatal(err)
	}
	plainKey := "lb_sk_session_keep_test_key_123456"
	keySum := sha256.Sum256([]byte(plainKey))
	if _, err := db.DB.Exec(`INSERT INTO api_keys (name,key_hash,key_prefix,created_by,is_enabled,api_enabled,mcp_enabled) VALUES ('ci',?,?,20,1,1,1)`, hex.EncodeToString(keySum[:]), plainKey[:12]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ResolveAPIKeyIdentity(db.DB, plainKey); err != nil {
		t.Fatalf("前置 API Key 应可解析: %v", err)
	}
	oldToken, _, err := signSessionJWT(h.cfg.JWTSecret, 20, "targetuser", "user", 5, 0, "")
	if err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.PUT("/users/:id", func(c *gin.Context) {
		c.Set("user_id", 1)
		c.Set("username", "admin")
		c.Set("role", "admin")
		h.UpdateUser(c)
	})

	// Given 目标用户持有改密前签发的 Web 会话 JWT 与有效 API Key
	// When 管理员只提交新密码（不提交 current_password）执行 PUT /users/:id
	resetBefore := notify.PublishedCount(notify.EvtPasswordReset)
	updBefore := notify.PublishedCount(notify.EvtUserUpdated)
	req := httptest.NewRequest(http.MethodPut, "/users/20", strings.NewReader(`{"password":"NewPass123!"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("管理员改密无需当前密码，应 200: %d %s", rec.Code, rec.Body.String())
	}

	// Then 旧 Web JWT 的 pwd_ver 与库内 password_version 失配（jwtAuth 据此 401）
	var pwdVersion int64
	if err := db.DB.QueryRow(`SELECT password_version FROM users WHERE id=20`).Scan(&pwdVersion); err != nil {
		t.Fatal(err)
	}
	if pwdVersion != 6 {
		t.Fatalf("改密后 password_version=%d, want 6", pwdVersion)
	}
	parsed, err := jwt.Parse(oldToken, func(*jwt.Token) (any, error) { return []byte(h.cfg.JWTSecret), nil })
	if err != nil {
		t.Fatalf("旧 JWT 签名本身仍合法（由 pwd_ver 判定失效）: %v", err)
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok || claims["pwd_ver"] != float64(5) {
		t.Fatalf("旧 JWT pwd_ver 应仍为 5: %v", parsed.Claims)
	}
	if claims["pwd_ver"].(float64) == float64(pwdVersion) {
		t.Fatalf("旧 Web 会话 pwd_ver 未失效: claim=%v db=%d", claims["pwd_ver"], pwdVersion)
	}

	// API Key 不受影响仍可认证
	id, err := db.ResolveAPIKeyIdentity(db.DB, plainKey)
	if err != nil || id.UserID != 20 {
		t.Fatalf("改密不得吊销 API Key: id=%+v err=%v", id, err)
	}
	// 旧密码已不可校验、新密码可校验
	var newHash string
	if err := db.DB.QueryRow(`SELECT password_hash FROM users WHERE id=20`).Scan(&newHash); err != nil {
		t.Fatal(err)
	}
	if bcrypt.CompareHashAndPassword([]byte(newHash), []byte("OldPass123!")) == nil || bcrypt.CompareHashAndPassword([]byte(newHash), []byte("NewPass123!")) != nil {
		t.Fatal("密码哈希未按新密码落库")
	}
	// 通知事件：管理员改他人密码发 1 条 password_reset、0 条 user_updated
	if d := notify.PublishedCount(notify.EvtPasswordReset) - resetBefore; d != 1 {
		t.Fatalf("管理员改密 EvtPasswordReset 增量=%d, want 1", d)
	}
	if d := notify.PublishedCount(notify.EvtUserUpdated) - updBefore; d != 0 {
		t.Fatalf("纯改密 EvtUserUpdated 增量=%d, want 0", d)
	}

	// 非管理员本人经 PUT /users/:id 改密 → 发 password_changed（1 条），不误发 password_reset。
	changedBefore := notify.PublishedCount(notify.EvtPasswordChanged)
	resetBefore = notify.PublishedCount(notify.EvtPasswordReset)
	selfRec := serveUserMutationAs(h, http.MethodPut, "/users/20", `{"password":"SelfNew123!"}`, 20, "user", h.UpdateUser)
	if selfRec.Code != http.StatusOK {
		t.Fatalf("本人 PUT 改密应 200: %d %s", selfRec.Code, selfRec.Body.String())
	}
	if d := notify.PublishedCount(notify.EvtPasswordChanged) - changedBefore; d != 1 {
		t.Fatalf("本人改密 EvtPasswordChanged 增量=%d, want 1", d)
	}
	if d := notify.PublishedCount(notify.EvtPasswordReset) - resetBefore; d != 0 {
		t.Fatalf("本人非重置路径不得发 EvtPasswordReset, delta=%d", d)
	}

	// PATCH /users/me 既有契约不变：缺 current_password 拒绝，携带正确值成功且 API Key 仍有效。
	mePatch := func(body string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPatch, "/users/me", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set("user_id", 20)
		c.Set("role", "user")
		h.UpdateCurrentUser(c)
		return w.Code
	}
	if code := mePatch(`{"password":"Another123!"}`); code == http.StatusOK {
		t.Fatalf("PATCH /users/me 缺 current_password 不得成功")
	}
	if code := mePatch(`{"password":"Another123!","current_password":"SelfNew123!"}`); code != http.StatusOK {
		t.Fatalf("PATCH /users/me 正确 current_password 应 200: %d", code)
	}
	if _, err := db.ResolveAPIKeyIdentity(db.DB, plainKey); err != nil {
		t.Fatalf("PATCH /users/me 改密后 API Key 仍须有效: %v", err)
	}
}

// ── 备份导入 global_config 含 null：预览/导入一致且不炸 GET /config ──

func TestImportGlobalConfigNulls_preservesConfigReadAndSkipsNull(t *testing.T) {
	h := newBackupTestHandlers(t)
	g := secImportGuardRouter(h)
	g.GET("/config", func(c *gin.Context) {
		c.Set("role", "admin")
		c.Set("auth_type", "jwt")
		h.GetConfig(c)
	})
	seedUserAuditTest(t, 1, "admin", "admin", true)

	var caID int
	_ = db.DB.QueryRow(`SELECT id FROM ca_providers ORDER BY id LIMIT 1`).Scan(&caID)
	if _, err := db.DB.Exec(`UPDATE global_config SET log_level='warn', sync_interval=300, trusted_proxy_enabled=0, caddy_config='{}', default_ca_provider_id=? WHERE id=1`, caID); err != nil {
		t.Fatal(err)
	}
	caRows, err := dumpTable(context.Background(), db.DB, "ca_providers")
	if err != nil {
		t.Fatal(err)
	}

	getConfig := func() (int, map[string]any) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/config", nil)
		g.ServeHTTP(w, req)
		var env struct {
			Data map[string]any `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		return w.Code, env.Data
	}
	// 基线：改前 GET /config 正常。
	if code, _ := getConfig(); code != http.StatusOK {
		t.Fatalf("导入前 GET /config 应 200: %d", code)
	}

	body := buildBackup(t, backupFixtureOptions{
		Sections: []string{"users"},
		Tables:   map[string][]map[string]any{"ca_providers": caRows},
		Config: map[string]any{
			"log_level": nil, "sync_interval": nil, "caddy_config": nil,
			"trusted_proxy_enabled": nil, "default_ca_provider_id": nil,
		},
	})
	// 预览与实际导入同一校验链：预览可导入则导入不得 500，导入后 GET /config 必须 200 且原值保留。
	pv := postValidateBytes(t, h, []byte(body))
	if !pv.Valid {
		t.Fatalf("null 跳过覆盖语义下预览应 valid=true: %s", pv.Error)
	}
	impRec := secImportGuardRequest(t, g, "/config/import", body, "")
	if impRec.Code != http.StatusOK {
		t.Fatalf("含 null 的全局配置导入不应 500/失败: %d %s", impRec.Code, impRec.Body.String())
	}
	code, cfg := getConfig()
	if code != http.StatusOK {
		t.Fatalf("导入后 GET /config 必须 200, got %d body=%v", code, cfg)
	}
	if cfg["log_level"] != "warn" || cfg["sync_interval"] != float64(300) {
		t.Fatalf("null 不应覆盖既有配置: log_level=%v sync_interval=%v", cfg["log_level"], cfg["sync_interval"])
	}
	if cfg["caddy_config"] != "{}" || cfg["default_ca_provider_id"] != float64(caID) {
		t.Fatalf("caddy_config / default_ca_provider_id 原值被改动: %v %v", cfg["caddy_config"], cfg["default_ca_provider_id"])
	}

	// 回归：非 null 合法值照常写入；caddy_config 非字符串形态被明确拒绝。
	validBody := buildBackup(t, backupFixtureOptions{
		Sections: []string{"users"},
		Tables:   map[string][]map[string]any{"ca_providers": caRows},
		Config:   map[string]any{"log_level": "error", "sync_interval": 120},
	})
	if r := secImportGuardRequest(t, g, "/config/import", validBody, ""); r.Code != http.StatusOK {
		t.Fatalf("非 null 正常配置导入应 200: %d %s", r.Code, r.Body.String())
	}
	if _, cfg := getConfig(); cfg["log_level"] != "error" || cfg["sync_interval"] != float64(120) {
		t.Fatalf("非 null 值应正常落库: %v %v", cfg["log_level"], cfg["sync_interval"])
	}

	badBody := buildBackup(t, backupFixtureOptions{
		Sections: []string{"users"},
		Tables:   map[string][]map[string]any{"ca_providers": caRows},
		Config:   map[string]any{"caddy_config": 12345},
	})
	if pvBad := postValidateBytes(t, h, []byte(badBody)); pvBad.Valid {
		t.Fatal("caddy_config 非字符串形态预览必须 valid=false")
	}
	if r := secImportGuardRequest(t, g, "/config/import", badBody, ""); r.Code != http.StatusBadRequest {
		t.Fatalf("caddy_config 非字符串导入应 400: %d", r.Code)
	}
}

// ── security_scenario_state 单例行保护 ──

func TestImportSecurityScenarioState_rejectsEmptyOrWrongIDRows(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedUserAuditTest(t, 1, "admin", "admin", true)
	g := secImportGuardRouter(h)
	localState := secImportGuardLocalState(t, models.DefaultSecurityScenarioIntent())
	validIntent, err := json.Marshal(models.DefaultSecurityScenarioIntent())
	if err != nil {
		t.Fatal(err)
	}
	validState := string(validIntent)

	assertUntouched := func(t *testing.T) {
		t.Helper()
		rows, err := db.DB.Query(`SELECT id, COALESCE(state,'') FROM security_scenario_state`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			var id int
			var state string
			if err := rows.Scan(&id, &state); err != nil {
				t.Fatal(err)
			}
			count++
			if id != 1 || state != localState {
				t.Fatalf("非法导入不得改动本地单行场景状态: id=%d state 改变=%v", id, state != localState)
			}
		}
		if count != 1 {
			t.Fatalf("security_scenario_state 行数=%d, want 1", count)
		}
	}

	for _, tc := range []struct {
		name string
		rows []map[string]any
	}{
		{"empty array wipes singleton", []map[string]any{}},
		{"row id not one", []map[string]any{{"id": 2, "state": validState}}},
		{"two rows", []map[string]any{{"id": 1, "state": validState}, {"id": 2, "state": validState}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := buildBackup(t, backupFixtureOptions{
				Sections: []string{"security"},
				Tables:   map[string][]map[string]any{"security_scenario_state": tc.rows},
			})
			if pv := postValidateBytes(t, h, []byte(body)); pv.Valid {
				t.Fatalf("非法 security_scenario_state 预览必须 valid=false")
			}
			rec := secImportGuardRequest(t, g, "/config/import", body, "")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("非法 security_scenario_state 导入应 400, got %d body=%s", rec.Code, rec.Body.String())
			}
			assertUntouched(t)
		})
	}

	// 合法 id=1 单行仍正常导入且保持单行。
	okBody := buildBackup(t, backupFixtureOptions{
		Sections: []string{"security"},
		Tables: map[string][]map[string]any{"security_scenario_state": {{
			"id": 1, "state": validState, "updated_by": 1, "updated_at": "2027-01-01 00:00:00",
		}}},
	})
	if rec := secImportGuardRequest(t, g, "/config/import", okBody, ""); rec.Code != http.StatusOK {
		t.Fatalf("合法 id=1 场景状态导入应 200: %d %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_scenario_state WHERE id=1`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("导入后 id=1 行必须存在且唯一: n=%d err=%v", n, err)
	}
}

// ── 省略 lb_rules / default_ca_provider_id 与显式空的证书任务/文件语义 ──

func TestImportOmittedLbRules_certJobViewAndCertFiles(t *testing.T) {
	domain := "liveacme.example.com"
	certPEM, keyPEM := selfSignedCertWithExpiry(t, domain, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))

	seedLive := func(t *testing.T, h *Handlers) {
		t.Helper()
		seedUserAuditTest(t, 1, "admin", "admin", true)
		if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source) VALUES ('rulekeep1','keep rule',?,'http',18081,1,1,'acme_dns')`, domain); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,cert_pem,key_pem) VALUES ('rulekeep1',?,'issued',?,?)`, domain, certPEM, keyPEM); err != nil {
			t.Fatal(err)
		}
		if err := services.WriteCertFiles("rulekeep1", certPEM, keyPEM); err != nil {
			t.Fatal(err)
		}
	}
	var certDir string
	certFilesExist := func() bool {
		if _, err := os.Stat(filepath.Join(certDir, "rulekeep1.crt")); err != nil {
			return false
		}
		_, err := os.Stat(filepath.Join(certDir, "rulekeep1.key"))
		return err == nil
	}
	liveJobCount := func() int {
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM cert_jobs WHERE rule_id='rulekeep1' AND status='issued' AND cert_pem<>''`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("omitted lb_rules with bad cert_jobs rejected and files kept", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		certDir = t.TempDir()
		t.Cleanup(services.SetCertDirForTest(certDir))
		seedLive(t, h)
		g := secImportGuardRouter(h)
		g.GET("/config", func(c *gin.Context) {
			c.Set("role", "admin")
			c.Set("auth_type", "jwt")
			h.GetConfig(c)
		})

		// 场景 1：cert_jobs 为空数组而 lb_rules 缺席（live ACME 规则仍在）→ 拒绝。
		emptyJobs := buildBackup(t, backupFixtureOptions{
			Sections: []string{"rules"},
			Tables:   map[string][]map[string]any{"cert_jobs": {}},
		})
		if pv := postValidateBytes(t, h, []byte(emptyJobs)); pv.Valid {
			t.Fatalf("省略 lb_rules 但携带空 cert_jobs 时预览必须 valid=false, got valid=true")
		} else if strings.Contains(pv.Error, "管理员") {
			t.Fatalf("预览失败原因必须是证书任务不变量而非管理员夹具: %s", pv.Error)
		}
		if rec := secImportGuardRequest(t, g, "/config/import", emptyJobs, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("省略 lb_rules 携带空 cert_jobs 导入应 400: %d %s", rec.Code, rec.Body.String())
		}
		if liveJobCount() != 1 || !certFilesExist() {
			t.Fatalf("拒绝后 live 任务行与磁盘证书文件必须原样保留: jobs=%d files=%v", liveJobCount(), certFilesExist())
		}

		// 场景 2：cert_jobs 携带错域行而 lb_rules 缺席 → 同样整包 400 拒绝。
		wrongDomainJobs := []map[string]any{{
			"id": 1, "rule_id": "rulekeep1", "domain": "other.example.com", "status": "issued",
			"cert_pem": certPEM, "key_pem": keyPEM,
		}}
		wrongJobs := buildBackup(t, backupFixtureOptions{
			Sections: []string{"rules"},
			Tables:   map[string][]map[string]any{"cert_jobs": wrongDomainJobs},
		})
		if pv := postValidateBytes(t, h, []byte(wrongJobs)); pv.Valid {
			t.Fatal("错域 cert_jobs 在 lb_rules 缺席时预览也必须按 live 规则判 valid=false")
		} else if !strings.Contains(pv.Error, "域名") {
			t.Fatalf("预览失败原因应点名任务域名不一致: %s", pv.Error)
		}
		if rec := secImportGuardRequest(t, g, "/config/import", wrongJobs, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("错域 cert_jobs 导入应 400: %d", rec.Code)
		}
		if liveJobCount() != 1 || !certFilesExist() {
			t.Fatal("拒绝后 live 任务与证书文件不得变化")
		}

		// 场景 3：cert_jobs 省略 lb_rules 但携带合法匹配任务 → 导入成功且文件与 /config 正常。
		dumpedJobs, err := dumpTable(context.Background(), db.DB, "cert_jobs")
		if err != nil {
			t.Fatal(err)
		}
		okJobs := buildBackup(t, backupFixtureOptions{
			Sections: []string{"rules"},
			Tables:   map[string][]map[string]any{"cert_jobs": dumpedJobs},
		})
		if pv := postValidateBytes(t, h, []byte(okJobs)); !pv.Valid {
			t.Fatalf("携带匹配合法任务且省略 lb_rules 的备份应可导入: %s", pv.Error)
		}
		if rec := secImportGuardRequest(t, g, "/config/import", okJobs, ""); rec.Code != http.StatusOK {
			t.Fatalf("合法 cert_jobs 替换（lb_rules 缺席）应 200: %d %s", rec.Code, rec.Body.String())
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config", nil))
		if w.Code != http.StatusOK || !certFilesExist() || liveJobCount() != 1 {
			t.Fatalf("导入后 /config=%d 文件保留=%v jobs=%d", w.Code, certFilesExist(), liveJobCount())
		}

		// 场景 4：显式空数组 lb_rules:[] 仍执行清空语义（规则被移除）。
		clearRules := buildBackup(t, backupFixtureOptions{
			Sections: []string{"rules"},
			Tables:   map[string][]map[string]any{"lb_rules": {}},
		})
		if rec := secImportGuardRequest(t, g, "/config/import", clearRules, ""); rec.Code != http.StatusOK {
			t.Fatalf("显式空 lb_rules 清空导入应 200: %d %s", rec.Code, rec.Body.String())
		}
		var ruleLeft int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM lb_rules WHERE caddy_id='rulekeep1'`).Scan(&ruleLeft); err != nil || ruleLeft != 0 {
			t.Fatalf("显式空 lb_rules 应清空规则: left=%d err=%v", ruleLeft, err)
		}
	})

	t.Run("omitted default_ca_provider_id keeps live value", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		certDir = t.TempDir()
		t.Cleanup(services.SetCertDirForTest(certDir))
		seedLive(t, h)
		g := secImportGuardRouter(h)
		g.GET("/config", func(c *gin.Context) {
			c.Set("role", "admin")
			c.Set("auth_type", "jwt")
			h.GetConfig(c)
		})
		if _, err := db.DB.Exec(`UPDATE global_config SET default_ca_provider_id=7 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		caRows, err := dumpTable(context.Background(), db.DB, "ca_providers")
		if err != nil {
			t.Fatal(err)
		}
		body := buildBackup(t, backupFixtureOptions{
			Sections: []string{"users"},
			Tables:   map[string][]map[string]any{"ca_providers": caRows},
			Config:   map[string]any{"acme_email": "ops@example.com"},
		})
		if rec := secImportGuardRequest(t, g, "/config/import", body, ""); rec.Code != http.StatusOK {
			t.Fatalf("省略 default_ca_provider_id 的导入应 200: %d %s", rec.Code, rec.Body.String())
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config", nil))
		var env struct {
			Data map[string]any `json:"data"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &env) != nil {
			t.Fatalf("GET /config 失败: %d %s", w.Code, w.Body.String())
		}
		cfg := env.Data
		if cfg["default_ca_provider_id"] != float64(7) || !certFilesExist() {
			t.Fatalf("省略 default_ca_provider_id 不得改动本机原值或证书文件: got %v files=%v", cfg["default_ca_provider_id"], certFilesExist())
		}
	})
}

// ── 攻击弹框游标窗口：私网/保留噪声不得挤掉公网攻击 ──

func TestGetSecurityEventToastSummary_privateNoiseCannotCrowdOutPublicAttacks(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	now := time.Now().UTC().Truncate(time.Second).Format("2006-01-02 15:04:05")
	insert := func(ip string) int64 {
		t.Helper()
		res, err := db.MetricsDB.Exec(`INSERT INTO security_events
			(event_time, client_ip, method, uri, event_type, rule_triggered, rule_msg, action)
			VALUES (?, ?, 'GET', '/attack', 'crs', '942100', 'SQL Injection', 'blocked')`, now, ip)
		if err != nil {
			t.Fatalf("insert %s: %v", ip, err)
		}
		id, _ := res.LastInsertId()
		return id
	}

	baselineID := insert("93.184.216.10")
	// 公网攻击先落库，随后 1300 条私网/保留/回环噪声晚落库挤占最新窗口。
	insert("93.184.216.7")
	insert("93.184.216.7")
	insert("8.8.8.8")
	noiseIPs := []string{"10.1.2.3", "192.168.1.9", "127.0.0.1", "172.16.5.5", "100.64.1.1", "192.0.2.44", "169.254.0.5", "::1", "2001:db8::5"}
	for i := range 1300 {
		ip := noiseIPs[i%len(noiseIPs)]
		if !isMissingOrReservedIP(ip) {
			t.Fatalf("测试前提：%s 应被 isMissingOrReservedIP 判为保留/私网", ip)
		}
		insert(ip)
	}

	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.GET("/security/events/toast-summary", h.GetSecurityEventToastSummary)

	call := func(sinceID int64) ([]map[string]any, int64) {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/security/events/toast-summary?since_id="+fmt.Sprint(sinceID), nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		var payload struct {
			Data struct {
				Groups []map[string]any `json:"groups"`
				NextID int64            `json:"next_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		return payload.Data.Groups, payload.Data.NextID
	}

	var maxEventID int64
	if err := db.MetricsDB.QueryRow(`SELECT MAX(id) FROM security_events`).Scan(&maxEventID); err != nil {
		t.Fatal(err)
	}
	groups, nextID := call(baselineID)
	counts := map[string]int64{}
	for _, g := range groups {
		ip := g["client_ip"].(string)
		if isMissingOrReservedIP(ip) {
			t.Fatalf("分组里不得出现私网/保留地址: %s", ip)
		}
		counts[ip] += int64(g["count"].(float64))
	}
	if counts["93.184.216.7"] != 2 || counts["8.8.8.8"] != 1 {
		t.Fatalf("私网噪声不得挤掉窗口内公网攻击: counts=%v groups=%v", counts, groups)
	}
	if nextID != maxEventID {
		t.Fatalf("全部消费后 next_id=%d, want maxID=%d", nextID, maxEventID)
	}
	// 用 next_id 续拉：不得重弹也不得有漏网私网组。
	groups2, _ := call(nextID)
	if len(groups2) != 0 {
		t.Fatalf("游标续拉不得重复弹出已消费分组: %v", groups2)
	}
}

// ── 云备份保留份数 1–90，本地自动备份仍 1–30 ──

func TestCloudAndLocalBackupKeepRanges_independentUpperBounds(t *testing.T) {
	router, h, _ := setupLicenseTest(t)
	router.PUT("/api/v1/settings/cloud-backup", h.UpdateCloudBackupSettings)
	router.PUT("/api/v1/settings/auto-backup", h.UpdateAutoBackupSettings)

	body := func(keep int) string {
		return fmt.Sprintf(`{"enabled":false,"frequency":"daily","time":"03:00","day":1,"keep":%d,"sections":["rules"]}`, keep)
	}
	for _, keep := range []int{1, 30, 45, 90} {
		code, _, msg := licenseCall(t, router, http.MethodPut, "/api/v1/settings/cloud-backup", body(keep))
		if code != http.StatusOK {
			t.Fatalf("云备份 keep=%d 应 200: code=%d msg=%v", keep, code, msg)
		}
		_, stored, err := services.CloudBackupSettings()
		if err != nil || stored.Keep != keep {
			t.Fatalf("云备份 keep=%d 应落库: stored=%d err=%v", keep, stored.Keep, err)
		}
	}
	for _, keep := range []int{0, -1, 91} {
		code, _, msg := licenseCall(t, router, http.MethodPut, "/api/v1/settings/cloud-backup", body(keep))
		if code != http.StatusBadRequest || len(msg) == 0 || msg[0] != "backup.autoBackupKeepOutOfRange" {
			t.Fatalf("云备份 keep=%d 应 400 backup.autoBackupKeepOutOfRange: code=%d msg=%v", keep, code, msg)
		}
	}

	// 本地自动备份上限维持 1–30 不变。
	for _, keep := range []int{1, 30} {
		code, _, msg := licenseCall(t, router, http.MethodPut, "/api/v1/settings/auto-backup", body(keep))
		if code != http.StatusOK {
			t.Fatalf("本地自动备份 keep=%d 应 200: code=%d msg=%v", keep, code, msg)
		}
	}
	for _, keep := range []int{0, 31, 90} {
		code, _, msg := licenseCall(t, router, http.MethodPut, "/api/v1/settings/auto-backup", body(keep))
		if code != http.StatusBadRequest || len(msg) == 0 || msg[0] != "backup.autoBackupKeepOutOfRange" {
			t.Fatalf("本地自动备份 keep=%d 应 400 backup.autoBackupKeepOutOfRange: code=%d msg=%v", keep, code, msg)
		}
	}
}
