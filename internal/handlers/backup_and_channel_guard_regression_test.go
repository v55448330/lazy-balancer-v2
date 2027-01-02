package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

func seedPanelGuardGlobalColumns(t *testing.T, mw, ml, tls int) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE global_config SET mfa_write_guard=?, mfa_lockout_enabled=?, admin_tls_enabled=?, admin_tls_mode='selfsigned' WHERE id=1`, mw, ml, tls); err != nil {
		t.Fatalf("seed global_config panel columns: %v", err)
	}
}

func readPanelGuardGlobalColumns(t *testing.T) (mw, ml, tls int) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0), COALESCE(admin_tls_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml, &tls); err != nil {
		t.Fatalf("read global_config panel columns: %v", err)
	}
	return mw, ml, tls
}

func adminProtectIntentState(t *testing.T, enabled bool, params string) string {
	t.Helper()
	in := models.DefaultSecurityScenarioIntent()
	in.IntentVersion = 3
	in.Enabled[models.SecurityScenarioAdminProtect] = enabled
	if params != "" {
		in.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(params)
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func seedLocalEnabledAdmin(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT OR IGNORE INTO users (id, username, password_hash, role, is_enabled) VALUES (9901, 'local-panel-admin', 'hash', 'admin', 1)`); err != nil {
		t.Fatalf("seed local admin: %v", err)
	}
}

func importFullBackupWithPanelGuard(t *testing.T, h *Handlers, remoteState string, cfg map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	seedLocalEnabledAdmin(t)
	body := buildBackup(t, backupFixtureOptions{
		FillAll: true,
		Omit:    map[string]struct{}{"users": {}},
		Config:  cfg,
		Tables: map[string][]map[string]any{
			"security_scenario_state": {{
				"id":         1,
				"state":      remoteState,
				"updated_by": 1,
				"updated_at": "2026-12-01 00:00:00",
			}},
		},
	})
	return importBackupShared(h, t, body)
}

func TestImportPanelGuardAlignsGlobalConfigWithPreservedIntent(t *testing.T) {
	t.Run("guard_off_preserved_overrides_remote_three_columns", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		services.RecordRuntimeAdminTLS(services.AdminTLSConfig{Enabled: false, Mode: "selfsigned"})
		t.Cleanup(func() {
			services.ResetRuntimeAdminTLSForTest()
			_ = services.ConfigureLogLevel("info")
		})

		localState := adminProtectIntentState(t, false, `{"allowed_addresses":["192.0.2.10"],"panel_tls_enabled":false,"mfa_write_guard":false,"mfa_lockout_enabled":false}`)
		seedPanelGuardLocal(t, localState)
		seedPanelGuardGlobalColumns(t, 0, 0, 0)

		remoteState := adminProtectIntentState(t, true, `{"allowed_addresses":["10.99.99.0/24"],"panel_tls_enabled":true,"mfa_write_guard":true,"mfa_lockout_enabled":true}`)
		rec := importFullBackupWithPanelGuard(t, h, remoteState, map[string]any{
			"log_level": "debug", "mfa_write_guard": true, "mfa_lockout_enabled": true,
			"admin_tls_enabled": 1, "admin_tls_mode": "selfsigned",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("import status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}

		got, err := services.LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		if got.Enabled[models.SecurityScenarioAdminProtect] {
			t.Fatal("local adminProtect off intent must be preserved")
		}
		mw, ml, tls := readPanelGuardGlobalColumns(t)
		if mw != 0 || ml != 0 || tls != 0 {
			t.Fatalf("global_config three columns=(%d,%d,%d), want (0,0,0) aligned with preserved guard-off intent", mw, ml, tls)
		}
		// 非保护配置（日志级别）仍正常导入生效。
		if services.CurrentLogLevel() != "debug" {
			t.Fatalf("non-protected log_level=%q, want debug", services.CurrentLogLevel())
		}
	})

	t.Run("guard_on_preserved_subswitches_override_remote_columns", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		services.RecordRuntimeAdminTLS(services.AdminTLSConfig{Enabled: false, Mode: "selfsigned"})
		t.Cleanup(services.ResetRuntimeAdminTLSForTest)

		localState := adminProtectIntentState(t, true, `{"allowed_addresses":["192.0.2.10"],"panel_tls_enabled":false,"mfa_write_guard":false,"mfa_lockout_enabled":true}`)
		seedPanelGuardLocal(t, localState)
		seedPanelGuardGlobalColumns(t, 0, 1, 0)

		remoteState := adminProtectIntentState(t, true, `{"allowed_addresses":["10.99.99.0/24"],"panel_tls_enabled":true,"mfa_write_guard":true,"mfa_lockout_enabled":false}`)
		rec := importFullBackupWithPanelGuard(t, h, remoteState, map[string]any{
			"log_level": "info", "mfa_write_guard": true, "mfa_lockout_enabled": false,
			"admin_tls_enabled": 1, "admin_tls_mode": "selfsigned",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("import status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		mw, ml, tls := readPanelGuardGlobalColumns(t)
		if mw != 0 || ml != 1 || tls != 0 {
			t.Fatalf("global_config three columns=(%d,%d,%d), want local (0,1,0)", mw, ml, tls)
		}
		got, err := services.LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		if !got.Enabled[models.SecurityScenarioAdminProtect] {
			t.Fatal("local adminProtect on must be preserved")
		}
		var params struct {
			MW  *bool `json:"mfa_write_guard"`
			ML  *bool `json:"mfa_lockout_enabled"`
			TLS *bool `json:"panel_tls_enabled"`
		}
		_ = json.Unmarshal(got.Params[models.SecurityScenarioAdminProtect], &params)
		if params.MW == nil || *params.MW || params.ML == nil || !*params.ML || params.TLS == nil || *params.TLS {
			t.Fatalf("preserved intent params not aligned with local sub-switches: %+v", params)
		}
	})

	t.Run("security_section_only_skips_config_but_aligns_guard_columns", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedLocalEnabledAdmin(t)
		services.RecordRuntimeAdminTLS(services.AdminTLSConfig{Enabled: false, Mode: "selfsigned"})
		t.Cleanup(services.ResetRuntimeAdminTLSForTest)

		seedPanelGuardLocal(t, adminProtectIntentState(t, false, `{"allowed_addresses":["192.0.2.10"]}`))
		seedPanelGuardGlobalColumns(t, 1, 1, 1)
		remoteState := adminProtectIntentState(t, true, `{"panel_tls_enabled":true,"mfa_write_guard":true}`)
		body := buildBackup(t, backupFixtureOptions{
			FillAll:  true,
			Sections: []string{"security"},
			Omit:     map[string]struct{}{"users": {}},
			Tables: map[string][]map[string]any{
				"security_scenario_state": {{"id": 1, "state": remoteState, "updated_by": 1, "updated_at": "2026-12-01 00:00:00"}},
			},
		})
		gin.SetMode(gin.TestMode)
		r := gin.New()
		r.POST("/config/import", h.ImportConfigBackup)
		req := httptest.NewRequest(http.MethodPost, "/config/import?sections=security", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("security-only import status=%d body=%s", rec.Code, rec.Body.String())
		}
		mw, ml, tls := readPanelGuardGlobalColumns(t)
		if mw != 0 || ml != 0 || tls != 0 {
			t.Fatalf("security-only import left columns=(%d,%d,%d), want (0,0,0)", mw, ml, tls)
		}
	})
}

func seedPanelGuardLocal(t *testing.T, raw string) {
	t.Helper()
	var in models.SecurityScenarioIntent
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		t.Fatal(err)
	}
	in.IntentVersion = 3
	if err := services.SaveSecurityScenarioIntent(in, 1); err != nil {
		t.Fatalf("save local intent: %v", err)
	}
}

func channelGuardRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "channel-tester")
		c.Next()
	})
	r.POST("/notification/channels", h.CreateNotificationChannel)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	r.GET("/notification/channels", h.ListNotificationChannels)
	return r
}

func doChannelGuardReq(g *gin.Engine, method, path string, payload map[string]any) (*httptest.ResponseRecorder, map[string]any) {
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func TestNonAdminChannelTargetStyleBypassBlocked(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES
		(8101,'ch-owner','x','user',1),(8102,'ch-other','x','user',1),(8103,'ch-admin','x','admin',1)`); err != nil {
		t.Fatal(err)
	}
	owner := channelGuardRouter(h, 8101, "user")
	other := channelGuardRouter(h, 8102, "user")
	admin := channelGuardRouter(h, 8103, "admin")

	// 1) 非管理员合法创建本人自定义 webhook（样式走 style_config）→ 成功。
	rec, out := doChannelGuardReq(owner, http.MethodPost, "/notification/channels", map[string]any{
		"type": "webhook", "name": "my-hook", "target": `{"url":"https://1.1.1.1/hook"}`,
		"style_config": map[string]any{"method": "POST", "headers": map[string]any{"X-Api-Key": "k1"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("legit non-admin webhook create status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	chID := int64(out["data"].(map[string]any)["id"].(float64))
	var storedTarget, storedStyle string
	if err := db.DB.QueryRow(`SELECT target, COALESCE(style_config,'{}') FROM notification_channels WHERE id=?`, chID).Scan(&storedTarget, &storedStyle); err != nil {
		t.Fatal(err)
	}
	assertWireMatchesStyle(t, chID, storedTarget, storedStyle)

	// 2) 非管理员经 target 注入未校验 method / Cookie 头 / 模板键 → 拒绝，且不落库。
	injections := []string{
		`{"url":"https://1.1.1.1/inject1","method":"GET","headers":{"Cookie":"session=evil"}}`,
		`{"url":"https://1.1.1.1/inject2","method":"TRACE"}`,
		`{"url":"https://1.1.1.1/inject3","headers":{"Host":"evil.internal"}}`,
		`{"url":"https://1.1.1.1/inject4","payload_template":"not-json"}`,
	}
	for i, target := range injections {
		rec, _ := doChannelGuardReq(owner, http.MethodPost, "/notification/channels", map[string]any{
			"type": "webhook", "name": fmt.Sprintf("inj-%d", i), "target": target,
			"style_config": map[string]any{"method": "POST"},
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("target injection %s status=%d body=%s, want 400", target, rec.Code, rec.Body.String())
		}
	}
	// 管理员同样不得把样式塞进 target（任何角色统一目标键契约）。
	rec, _ = doChannelGuardReq(admin, http.MethodPost, "/notification/channels", map[string]any{
		"type": "webhook", "name": "admin-inj", "target": `{"url":"https://1.1.1.1/admin","method":"GET","headers":{"Cookie":"x"}}`,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("admin target injection status=%d, want 400", rec.Code)
	}

	// 3) 非管理员更新本人通道：target 注入被拒且原数据不变。
	path := "/notification/channels/" + strconv.FormatInt(chID, 10)
	rec, _ = doChannelGuardReq(owner, http.MethodPut, path, map[string]any{
		"target":       `{"url":"https://1.1.1.1/hook","method":"DELETE","headers":{"Cookie":"evil"}}`,
		"style_config": map[string]any{"method": "POST"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("update target injection status=%d, want 400", rec.Code)
	}

	// 4) 合法更新本人样式 → 界面 style_config 与实发一致；关闭样式后实发立即不再携带。
	rec, _ = doChannelGuardReq(owner, http.MethodPut, path, map[string]any{
		"style_config": map[string]any{"method": "GET", "headers": map[string]any{"Authorization": "Bearer ok-token"}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("legit style update status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	_ = db.DB.QueryRow(`SELECT target, COALESCE(style_config,'{}') FROM notification_channels WHERE id=?`, chID).Scan(&storedTarget, &storedStyle)
	assertWireMatchesStyle(t, chID, storedTarget, storedStyle)

	rec, _ = doChannelGuardReq(owner, http.MethodPut, path, map[string]any{
		"style_config": map[string]any{"method": "", "headers": map[string]any{}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("clear style status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	_ = db.DB.QueryRow(`SELECT target, COALESCE(style_config,'{}') FROM notification_channels WHERE id=?`, chID).Scan(&storedTarget, &storedStyle)
	mergedRaw := notify.MergeStyleIntoTarget(storedTarget, storedStyle)
	var merged map[string]any
	_ = json.Unmarshal([]byte(mergedRaw), &merged)
	if _, ok := merged["method"]; ok {
		t.Fatalf("cleared method still sent in merged target: %s", mergedRaw)
	}
	if _, ok := merged["headers"]; ok {
		t.Fatalf("cleared headers still sent in merged target: %s", mergedRaw)
	}

	// 5) 合并优先级：style_config 覆盖 target 同名样式键。
	prec := notify.MergeStyleIntoTarget(
		`{"url":"https://1.1.1.1/hook","method":"GET","headers":{"Cookie":"old"}}`,
		`{"method":"POST","headers":{"X-Api-Key":"new"}}`,
	)
	var precMap map[string]any
	_ = json.Unmarshal([]byte(prec), &precMap)
	if precMap["method"] != "POST" {
		t.Fatalf("MergeStyleIntoTarget must prefer style_config method over target, got %s", prec)
	}

	// 6) email target 只允许 email 本体键；模板塞进 target 被拒。
	rec, _ = doChannelGuardReq(owner, http.MethodPost, "/notification/channels", map[string]any{
		"type": "email", "name": "mail-ok", "target": `{"email":"ops@example.com"}`,
		"style_config": map[string]any{"subject_template": "Alert {{title}}"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("legit email channel status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	rec, _ = doChannelGuardReq(owner, http.MethodPost, "/notification/channels", map[string]any{
		"type": "email", "name": "mail-bad", "target": `{"email":"ops@example.com","body_template":"` + strings.Repeat("x", 5000) + `"}`,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("email template in target status=%d, want 400", rec.Code)
	}

	// 7) 属主边界：他人不可改我的通道；我仍可正常改名（2026-12-07 非管理员管理本人通知裁定）。
	rec, _ = doChannelGuardReq(other, http.MethodPut, path, map[string]any{"name": "stolen"})
	if rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
		t.Fatalf("non-owner update status=%d, want 403/404", rec.Code)
	}
	rec, _ = doChannelGuardReq(owner, http.MethodPut, path, map[string]any{"name": "renamed-by-owner"})
	if rec.Code != http.StatusOK {
		t.Fatalf("owner rename status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

func assertWireMatchesStyle(t *testing.T, id int64, target, style string) {
	t.Helper()
	var styleMap map[string]any
	if err := json.Unmarshal([]byte(style), &styleMap); err != nil {
		t.Fatalf("channel %d style_config invalid JSON: %v", id, err)
	}
	mergedRaw := notify.MergeStyleIntoTarget(target, style)
	var merged map[string]any
	if err := json.Unmarshal([]byte(mergedRaw), &merged); err != nil {
		t.Fatal(err)
	}
	for k, v := range styleMap {
		gotRaw, _ := json.Marshal(merged[k])
		wantRaw, _ := json.Marshal(v)
		if string(gotRaw) != string(wantRaw) {
			t.Fatalf("channel %d wire key %s=%s != displayed style_config %s", id, k, gotRaw, wantRaw)
		}
	}
}
