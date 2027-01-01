package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 跨机备份导入 security 分类时的面板守卫保护契约：
// 1. security_scenario_state.state 必须是合法 JSON 对象，且意图/参数取值过与
//    ApplySecurityScenarios 保存侧同源的校验门（allowed_addresses 合法 IP/CIDR、
//    mode/mode_overrides/level_overrides 值域、场景键白名单）；畸形行在导入侧 400、
//    预览侧 valid=false，且本地行零写入。
// 2. 本地管理入口意图（panel_guard / adminProtect 的开关与允许地址）属本机管理面
//    入口策略，跨机备份导入默认保留本地值，不被源机白名单静默覆盖（推荐归属方案）；
//    同一份备份的其余非破坏性场景意图字段仍正常导入。

func secImportGuardRouter(h *Handlers) *gin.Engine {
	gin.SetMode(gin.TestMode)
	g := gin.New()
	g.POST("/config/import", func(c *gin.Context) {
		c.Set("user_id", 1)
		c.Set("role", "admin")
		h.ImportConfigBackup(c)
	})
	g.POST("/config/import/validate", func(c *gin.Context) {
		c.Set("user_id", 1)
		c.Set("role", "admin")
		h.ValidateConfigImport(c)
	})
	return g
}

func secImportGuardRequest(t *testing.T, g *gin.Engine, path, body, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func secImportGuardBackup(t *testing.T, rawState string) string {
	t.Helper()
	return buildBackup(t, backupFixtureOptions{
		FillAll:  true,
		Sections: []string{"security"},
		Tables: map[string][]map[string]any{
			"security_scenario_state": {{
				"id":         1,
				"state":      rawState,
				"updated_by": 1,
				"updated_at": "2026-12-01 00:00:00",
			}},
		},
		EmptyConfigIfNil: true,
	})
}

func secImportGuardLocalState(t *testing.T, intent models.SecurityScenarioIntent) string {
	t.Helper()
	intent.IntentVersion = 3
	if err := services.SaveSecurityScenarioIntent(intent, 1); err != nil {
		t.Fatalf("seed local scenario intent: %v", err)
	}
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(state,'') FROM security_scenario_state WHERE id=1`).Scan(&raw); err != nil {
		t.Fatalf("read local scenario state: %v", err)
	}
	return raw
}

func TestSecurityImportScenarioState_ParamValidationGate(t *testing.T) {
	baseIntent := func() models.SecurityScenarioIntent {
		in := models.DefaultSecurityScenarioIntent()
		in.IntentVersion = 3
		return in
	}

	type rejectCase struct {
		name  string
		state string
	}
	var badIP models.SecurityScenarioIntent = baseIntent()
	badIP.Enabled[models.SecurityScenarioAdminProtect] = true
	badIP.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["not-an-ip"]}`)

	var badScalar models.SecurityScenarioIntent = baseIntent()
	badScalar.Enabled[models.SecurityScenarioAdminProtect] = true
	badScalar.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":"10.0.0.1"}`)

	var badModeOverride models.SecurityScenarioIntent = baseIntent()
	badModeOverride.ModeOverrides[models.SecurityScenarioAdminProtect] = "bogus-mode"

	var badGlobalMode models.SecurityScenarioIntent = baseIntent()
	badGlobalMode.Mode = "bogus-global-mode"

	var unknownKey models.SecurityScenarioIntent = baseIntent()
	unknownKey.Enabled["totallyUnknownScenario"] = true

	mustJSON := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal state: %v", err)
		}
		return string(raw)
	}

	rejectCases := []rejectCase{
		{name: "state_not_object_array", state: `[1,2,3]`},
		{name: "state_broken_json", state: `{broken-json`},
		{name: "admin_protect_invalid_allowed_ip", state: mustJSON(badIP)},
		{name: "admin_protect_allowed_addresses_not_array", state: mustJSON(badScalar)},
		{name: "admin_protect_invalid_mode_override", state: mustJSON(badModeOverride)},
		{name: "invalid_global_mode", state: mustJSON(badGlobalMode)},
		{name: "unknown_scenario_key", state: mustJSON(unknownKey)},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newBackupTestHandlers(t)
			seedCurrentAdminShared(t)
			local := baseIntent()
			local.Mode = "blocking"
			beforeState := secImportGuardLocalState(t, local)
			g := secImportGuardRouter(h)
			body := secImportGuardBackup(t, tc.state)

			// When 预览同一份含畸形场景意图的 security 备份
			prevRec := secImportGuardRequest(t, g, "/config/import/validate?sections=security", body, "192.0.2.50:45678")
			var prev struct {
				Data importValidateResponse `json:"data"`
			}
			if err := json.Unmarshal(prevRec.Body.Bytes(), &prev); err != nil {
				t.Fatalf("decode preview response: %v body=%s", err, prevRec.Body.String())
			}
			// Then 预览必须判不可导入
			if prevRec.Code != http.StatusOK {
				t.Errorf("preview http status=%d body=%s, want 200 with valid=false", prevRec.Code, prevRec.Body.String())
			}
			if prev.Data.Valid {
				t.Errorf("preview Valid=true for malformed scenario state %q, want valid=false", tc.name)
			}

			// When 提交导入
			impRec := secImportGuardRequest(t, g, "/config/import?sections=security", body, "192.0.2.50:45678")
			// Then 整包 400 拒绝且本地 security_scenario_state 零脏写
			if impRec.Code != http.StatusBadRequest {
				t.Errorf("import status=%d body=%s, want 400 rejecting invalid security_scenario_state", impRec.Code, impRec.Body.String())
			}
			var afterState string
			if err := db.DB.QueryRow(`SELECT COALESCE(state,'') FROM security_scenario_state WHERE id=1`).Scan(&afterState); err != nil {
				t.Fatalf("read scenario state after import: %v", err)
			}
			if afterState != beforeState {
				t.Errorf("rejected import must not write security_scenario_state:\n got=%s\nwant=%s", afterState, beforeState)
			}
		})
	}

	t.Run("valid_scenario_state_and_params_import_cleanly", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedCurrentAdminShared(t)
		local := baseIntent()
		secImportGuardLocalState(t, local)

		valid := baseIntent()
		valid.Mode = "detection"
		valid.Enabled[models.SecurityScenarioCC] = true
		valid.Enabled[models.SecurityScenarioAdminProtect] = false
		valid.ModeOverrides[models.SecurityScenarioAdminProtect] = "detection"
		valid.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.0/24","198.51.100.7"]}`)
		raw, err := json.Marshal(valid)
		if err != nil {
			t.Fatal(err)
		}
		body := secImportGuardBackup(t, string(raw))
		g := secImportGuardRouter(h)

		prevRec := secImportGuardRequest(t, g, "/config/import/validate?sections=security", body, "192.0.2.50:45678")
		var prev struct {
			Data importValidateResponse `json:"data"`
		}
		if err := json.Unmarshal(prevRec.Body.Bytes(), &prev); err != nil || !prev.Data.Valid {
			t.Fatalf("valid backup must preview valid=true, err=%v body=%s", err, prevRec.Body.String())
		}
		impRec := secImportGuardRequest(t, g, "/config/import?sections=security", body, "192.0.2.50:45678")
		if impRec.Code != http.StatusOK {
			t.Fatalf("valid security import status=%d body=%s, want 200", impRec.Code, impRec.Body.String())
		}
		got, err := services.LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		if got.Mode != "detection" || !got.Enabled[models.SecurityScenarioCC] {
			t.Fatalf("imported non-panel scenario intent not applied: mode=%q cc=%v", got.Mode, got.Enabled[models.SecurityScenarioCC])
		}
	})
}

func TestSecurityImportPanelGuard_CrossMachineWhitelistDoesNotLockOutOperator(t *testing.T) {
	mustState := func(t *testing.T, enabled bool, allowlist string) models.SecurityScenarioIntent {
		in := models.DefaultSecurityScenarioIntent()
		in.IntentVersion = 3
		in.Enabled[models.SecurityScenarioAdminProtect] = enabled
		if allowlist != "" {
			in.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(allowlist)
		}
		return in
	}

	t.Run("remote_guard_on_does_not_overwrite_local_off_guard", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedCurrentAdminShared(t)
		// Given 本机后台保护关闭；源机开启后台保护且白名单只含源机网段，其余意图改为 detection。
		local := mustState(t, false, `{"allowed_addresses":["192.0.2.10"]}`)
		secImportGuardLocalState(t, local)

		remote := mustState(t, true, `{"allowed_addresses":["10.99.99.99"],"mfa_write_guard":true}`)
		remote.Mode = "detection"
		remote.ModeOverrides[models.SecurityScenarioAdminProtect] = "blocking"
		raw, _ := json.Marshal(remote)
		g := secImportGuardRouter(h)
		body := secImportGuardBackup(t, string(raw))

		// When 操作者（非回环、不在源机白名单 10.99.99.99 内）执行 security 分类导入
		operatorAddr := "192.0.2.50:45678"
		impRec := secImportGuardRequest(t, g, "/config/import?sections=security", body, operatorAddr)
		// Then 导入保留本地 panel_guard 意图（不因远端白名单把操作者锁死），其余场景意图正常导入
		if impRec.Code != http.StatusOK {
			t.Fatalf("import status=%d body=%s, want 200 (local panel_guard preserved)", impRec.Code, impRec.Body.String())
		}
		got, err := services.LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		if got.Enabled[models.SecurityScenarioAdminProtect] {
			t.Errorf("cross-machine import must preserve local adminProtect switch (local was off), got enabled=true")
		}
		if got.Mode != "detection" {
			t.Errorf("non-panel scenario fields should still import (mode): got %q, want %q", got.Mode, "detection")
		}
		snap := services.CurrentPanelGuardSnapshot()
		if !services.PanelGuardAllows(snap, operatorAddr) {
			t.Errorf("operator RemoteAddr %s locked out by imported panel guard snapshot: %+v", operatorAddr, snap)
		}
	})

	t.Run("foreign_whitelist_does_not_replace_local_admin_allowlist", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		seedCurrentAdminShared(t)
		// Given 本机已开启后台保护，白名单仅含操作者 192.0.2.10
		local := mustState(t, true, `{"allowed_addresses":["192.0.2.10"]}`)
		secImportGuardLocalState(t, local)

		remote := mustState(t, true, `{"allowed_addresses":["10.99.99.99"]}`)
		remote.ModeOverrides[models.SecurityScenarioAdminProtect] = "blocking"
		raw, _ := json.Marshal(remote)
		g := secImportGuardRouter(h)
		body := secImportGuardBackup(t, string(raw))

		// When 操作者从 192.0.2.10 导入他机 security 备份
		operatorAddr := "192.0.2.10:51234"
		impRec := secImportGuardRequest(t, g, "/config/import?sections=security", body, operatorAddr)
		// Then 本地白名单不被源机名单静默替换，操作者 IP 持续在允许集内
		if impRec.Code != http.StatusOK {
			t.Fatalf("import status=%d body=%s, want 200 (local panel_guard preserved)", impRec.Code, impRec.Body.String())
		}
		got, err := services.LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			AllowedAddresses []string `json:"allowed_addresses"`
		}
		if rawParam, ok := got.Params[models.SecurityScenarioAdminProtect]; ok {
			_ = json.Unmarshal(rawParam, &p)
		}
		joined := strings.Join(p.AllowedAddresses, ",")
		if strings.Contains(joined, "10.99.99.99") || !strings.Contains(joined, "192.0.2.10") {
			t.Errorf("local adminProtect allowed_addresses must be preserved on cross-machine import, got %v", p.AllowedAddresses)
		}
		snap := services.CurrentPanelGuardSnapshot()
		if !snap.Enabled || !services.PanelGuardAllows(snap, operatorAddr) {
			t.Errorf("local panel guard must stay enabled and allow operator %s, snapshot=%+v", operatorAddr, snap)
		}
	})
}
