package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func newAutobanApplyRegressionRouter(t *testing.T) (*gin.Engine, *atomic.Int32) {
	t.Helper()
	withIsolatedGlobal(t)
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})

	loadStatus := &atomic.Int32{}
	loadStatus.Store(http.StatusOK)
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/load") {
			code := int(loadStatus.Load())
			w.WriteHeader(code)
			if code >= 400 {
				_, _ = w.Write([]byte("injected caddy /load failure"))
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(fakeCaddy.Close)

	gin.SetMode(gin.TestMode)
	oldLibsProbe := autobanSecurityLibsReady
	autobanSecurityLibsReady = func() (bool, bool) { return true, true }
	t.Cleanup(func() { autobanSecurityLibsReady = oldLibsProbe })
	services.SetConfigLoadRerun(func(string) error { return nil })
	t.Cleanup(func() { services.SetConfigLoadRerun(nil) })
	services.SetSecurityScenarioReloader(func() error { return nil })
	t.Cleanup(func() { services.SetSecurityScenarioReloader(nil) })

	h := &Handlers{caddyService: services.NewCaddyService(fakeCaddy.URL)}
	router := gin.New()
	router.PUT("/security/autoban", h.UpdateAutobanConfig)
	return router, loadStatus
}

func autobanPutBody(enabled, dryRun bool) map[string]any {
	return map[string]any{
		"enabled": enabled, "dry_run": dryRun, "threshold": 10, "window_minutes": 5,
		"duration": "1h", "scope": "blocked,logged", "escalation": "off",
	}
}

func caddyApplyBannerText(t *testing.T) string {
	t.Helper()
	var s string
	if err := db.DB.QueryRow(`SELECT COALESCE(caddy_apply_error,'') FROM global_config WHERE id=1`).Scan(&s); err != nil {
		t.Fatalf("read caddy_apply_error: %v", err)
	}
	return s
}

// 启停保存遇 Caddy /load 4xx 拒绝或 5xx 失败时不得返回 200 假成功，DB 必须回滚且写入失败横幅。
func TestUpdateAutobanConfigRollsBackWhenCaddyApplyFails(t *testing.T) {
	router, loadStatus := newAutobanApplyRegressionRouter(t)

	rec := putJSON(t, router, "/security/autoban", autobanPutBody(true, false))
	if rec.Code != http.StatusOK {
		t.Fatalf("初始开启自动封禁失败: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if cfg, _ := services.GetAutobanConfig(); !cfg.Enabled {
		t.Fatal("前置条件：初始开启后 DB enabled 应为 true")
	}

	// 4xx 配置拒绝：必须非 200，且库态回滚到 enabled=true。
	loadStatus.Store(http.StatusBadRequest)
	rec = putJSON(t, router, "/security/autoban", autobanPutBody(false, false))
	if rec.Code == http.StatusOK {
		t.Errorf("Caddy 4xx 拒绝时 PUT /security/autoban 仍返回 200: %s", rec.Body.String())
	} else if rec.Code != http.StatusBadRequest {
		t.Errorf("Caddy 4xx 配置拒绝期望 HTTP 400，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	if cfg, _ := services.GetAutobanConfig(); !cfg.Enabled {
		t.Errorf("Caddy 4xx 拒绝后 global_config.autoban_enabled 未回滚（仍为 false）")
	}
	if s := caddyApplyBannerText(t); s == "" {
		t.Errorf("Caddy 4xx 拒绝后未写入 caddy_apply_error 持久失败横幅")
	}
	intent, err := services.LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if !intent.Enabled[models.SecurityScenarioAutoban] {
		t.Errorf("Caddy 拒绝后场景意图开关也被改成了 false（未随事务回滚）")
	}

	// 5xx 失败：同样不得返回 200 纯成功文案，库态仍保持 enabled=true。
	loadStatus.Store(http.StatusInternalServerError)
	rec = putJSON(t, router, "/security/autoban", autobanPutBody(false, false))
	var resp models.APIResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if rec.Code == http.StatusOK || resp.MessageKey == "security.autoBanConfigUpdated" {
		t.Errorf("Caddy 5xx 失败时返回了纯成功响应: status=%d messageKey=%s", rec.Code, resp.MessageKey)
	}
	if cfg, _ := services.GetAutobanConfig(); !cfg.Enabled {
		t.Errorf("Caddy 5xx 失败后 global_config.autoban_enabled 未回滚（仍为 false）")
	}
	if s := caddyApplyBannerText(t); s == "" {
		t.Errorf("Caddy 5xx 失败后 caddy_apply_error 横幅为空")
	}
}

// 场景意图落库失败时 PUT 返回 500，global_config 不得先行提交成半保存态。
func TestUpdateAutobanConfigNoHalfSaveWhenScenarioStateWriteFails(t *testing.T) {
	router, _ := newAutobanApplyRegressionRouter(t)
	if rec := putJSON(t, router, "/security/autoban", autobanPutBody(true, false)); rec.Code != http.StatusOK {
		t.Fatalf("初始开启失败: %s", rec.Body.String())
	}
	for _, q := range []string{
		`CREATE TRIGGER http_ab_fail_intent_upd BEFORE UPDATE ON security_scenario_state BEGIN SELECT RAISE(FAIL, 'injected intent write failure'); END`,
		`CREATE TRIGGER http_ab_fail_intent_ins BEFORE INSERT ON security_scenario_state BEGIN SELECT RAISE(FAIL, 'injected intent write failure'); END`,
	} {
		if _, err := db.DB.Exec(q); err != nil {
			t.Fatalf("install trigger: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS http_ab_fail_intent_upd`)
		_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS http_ab_fail_intent_ins`)
	})

	rec := putJSON(t, router, "/security/autoban", autobanPutBody(false, false))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("场景意图写库失败期望 HTTP 500，实际 %d (%s)", rec.Code, rec.Body.String())
	}
	cfg, err := services.GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled {
		t.Errorf("返回 500 保存失败后 global_config.autoban_enabled 已变成 false（半保存分裂）")
	}
	intent, _ := services.LoadSecurityScenarioIntent()
	if !intent.Enabled[models.SecurityScenarioAutoban] {
		t.Errorf("场景意图被部分改写为 false")
	}
}
