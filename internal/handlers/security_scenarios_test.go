package handlers

// 场景防护三接口的 handler 级契约（计划第 4 节）：
//   - GET /security/scenarios 视图透传（字段形状由 services 视图层测试逐项钉）；
//   - PUT /security/scenarios/apply：dry_run=true 预览零写入零审计零事件（与
//     其它预览类接口同口径）；实做落库+注入重载成功；重载失败=「已保存但未
//     生效」退化（200+键化提示+横幅+事件照发）；校验失败 400 键化信封；
//     导入窗口 409；畸形 dry_run 400（fail-closed，防止预览误变实做）；
//   - POST /security/scenarios/:key/reset：恢复标准回模板；未知键 404（既有
//     未找到口径=404+稳定键信封）。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

type scenarioEndpointsEnv struct {
	h        *Handlers
	router   *gin.Engine
	mu       sync.Mutex
	events   []notify.Event
	reloads  int
	reloadFn func() error
}

func (e *scenarioEndpointsEnv) capturedEvents() []notify.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]notify.Event(nil), e.events...)
}

func (e *scenarioEndpointsEnv) reloadCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.reloads
}

// newScenarioEndpointsEnv 建库 + fake Caddy + 场景三路由 + 重载/通知双缝。
func newScenarioEndpointsEnv(t *testing.T) *scenarioEndpointsEnv {
	t.Helper()
	withIsolatedGlobal(t)
	t.Cleanup(func() { importWindowActive.Store(0) })
	setupSecurityPolicyTestDB(t)
	e := &scenarioEndpointsEnv{}
	e.h = newFakeCaddyHandlers(t)
	e.router = gin.New()
	e.router.Use(func(c *gin.Context) {
		c.Set("user_id", 7)
		c.Set("username", "admin")
		c.Next()
	})
	e.router.GET("/security/scenarios", e.h.ListSecurityScenarios)
	e.router.PUT("/security/scenarios/apply", e.h.ApplySecurityScenarios)
	e.router.POST("/security/scenarios/:key/reset", e.h.ResetSecurityScenario)

	// 事务内下发与重载回调共用同一 fake Caddy admin：/load 走 e.reloadFn 失败注入并计 reloads。
	reloadRunning := []byte("{}")
	reloadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if r.Method == http.MethodGet && r.URL.Path == "/config/" {
			_, _ = w.Write(reloadRunning)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/load" {
			b, _ := io.ReadAll(r.Body)
			if e.reloadFn != nil {
				if err := e.reloadFn(); err != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(err.Error()))
					return
				}
			}
			e.reloads++
			reloadRunning = b
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(reloadSrv.Close)
	e.reloadFn = func() error { return nil }
	e.h.caddyService = services.NewCaddyService(reloadSrv.URL)
	e.h.caddyService.SetCLIValidatorForTest(func([]byte) error { return nil })
	oldReloader := func() error {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.reloadFn()
	}
	services.SetSecurityScenarioReloader(oldReloader)
	t.Cleanup(func() {
		services.SetSecurityScenarioReloader(nil)
		services.SetSecurityScenarioTxHooks(nil)
	})

	oldPublish := notifyPublish
	notifyPublish = func(evt notify.Event) {
		e.mu.Lock()
		e.events = append(e.events, evt)
		e.mu.Unlock()
	}
	t.Cleanup(func() { notifyPublish = oldPublish })
	return e
}

func (e *scenarioEndpointsEnv) do(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, path, nil)
	} else {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

// scenarioEndpointResponse 通用信封解码（data 原样保留为原始 JSON）。
type scenarioEndpointResponse struct {
	Code         int             `json:"code"`
	Message      string          `json:"message"`
	MessageKey   string          `json:"message_key"`
	MessageParms []string        `json:"message_params"`
	Data         json.RawMessage `json:"data"`
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) scenarioEndpointResponse {
	t.Helper()
	var resp scenarioEndpointResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rec.Body.String())
	}
	return resp
}

func applyResultOf(t *testing.T, raw json.RawMessage) *services.SecurityScenarioApplyResult {
	t.Helper()
	var res services.SecurityScenarioApplyResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decode apply result: %v", err)
	}
	return &res
}

func auditRowsByAction(t *testing.T, action string) int {
	t.Helper()
	var n int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action=? AND resource='场景防护'`, action).Scan(&n); err != nil {
		t.Fatalf("count audit %q: %v", action, err)
	}
	return n
}

func policyRowCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies`).Scan(&n); err != nil {
		t.Fatalf("count policies: %v", err)
	}
	return n
}

// GET 视图透传：200 信封 + data 形状存在（逐字段形状由视图层测试钉）。
func TestSecurityScenarioEndpoints_viewPassthrough(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	rec := env.do(t, http.MethodGet, "/security/scenarios", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	var view services.SecurityScenarioView
	if err := json.Unmarshal(resp.Data, &view); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	// 目录全量下发：条数 = 目录规模（含虚拟补丁场景）。
	if len(view.Catalog) != len(services.SecurityScenarioCatalog()) {
		t.Fatalf("catalog=%d, want %d（目录全量下发）", len(view.Catalog), len(services.SecurityScenarioCatalog()))
	}
	if view.Intent.Strength != models.SecurityScenarioStrengthStandard {
		t.Fatalf("intent.strength=%q, want standard（零值意图回落标准档）", view.Intent.Strength)
	}
}

// dry_run=true：只算不写——零落库、零重载、零审计、零通知；预览与实做同差分。
func TestSecurityScenarioEndpoints_applyDryRunWritesNothing(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	rec := env.do(t, http.MethodPut, "/security/scenarios/apply?dry_run=true", `{"intent":{"enabled":{"cc":true}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	res := applyResultOf(t, resp.Data)
	if !res.DryRun || res.Applied || res.Reloaded {
		t.Fatalf("dry_run 结果=%+v, want dry_run=true/applied=false/reloaded=false", res)
	}
	if len(res.Actions) == 0 {
		t.Fatal("预览无动作条目（预览与实做必须同差分）")
	}
	if n := policyRowCount(t); n != 0 {
		t.Fatalf("dry_run 落库 %d 行, want 0", n)
	}
	if n := env.reloadCount(); n != 0 {
		t.Fatalf("dry_run 触发重载 %d 次, want 0", n)
	}
	if n := auditRowsByAction(t, "更新"); n != 0 {
		t.Fatalf("dry_run 留审计 %d 行, want 0（预览类接口口径）", n)
	}
	if events := env.capturedEvents(); len(events) != 0 {
		t.Fatalf("dry_run 发事件 %+v, want 0", events)
	}
}

// 实做：落库 + 注入重载成功 + 操作审计 + 变更通知。
func TestSecurityScenarioEndpoints_applyPersistsAndReloads(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	res := applyResultOf(t, resp.Data)
	if res.DryRun || !res.Applied || !res.Reloaded {
		t.Fatalf("实做结果=%+v, want dry_run=false/applied=true/reloaded=true", res)
	}
	if n := env.reloadCount(); n != 1 {
		t.Fatalf("重载次数=%d, want 1", n)
	}
	if n := policyRowCount(t); n == 0 {
		t.Fatal("实做未落托管策略行")
	}
	if n := auditRowsByAction(t, "更新"); n != 1 {
		t.Fatalf("应用审计=%d 行, want 1", n)
	}
	events := env.capturedEvents()
	if len(events) == 0 || events[0].Type != notify.EvtPolicyChanged {
		t.Fatalf("事件=%+v, want EvtPolicyChanged", events)
	}
	if events[0].Fields["2"] != "应用了场景防护" {
		t.Fatalf("事件动作=%q, want 应用了场景防护", events[0].Fields["2"])
	}
}

// 校验失败：稳定键信封 400，校验发生在事务前=零写入。
func TestSecurityScenarioEndpoints_applyValidationFailed(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{"strength":"bogus"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp.MessageKey != "security.scenarioStrengthUnknown" {
		t.Fatalf("message_key=%q, want security.scenarioStrengthUnknown", resp.MessageKey)
	}
	if n := policyRowCount(t); n != 0 {
		t.Fatalf("校验失败落库 %d 行, want 0", n)
	}
	if n := env.reloadCount(); n != 0 {
		t.Fatalf("校验失败触发重载 %d 次, want 0", n)
	}
}

// 畸形 body 400；dry_run 非布尔值 400（fail-closed：预览意图不得静默变实做）。
func TestSecurityScenarioEndpoints_applyMalformedBodyAndDryRun(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	if rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":`); rec.Code != http.StatusBadRequest {
		t.Fatalf("畸形 body status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := env.do(t, http.MethodPut, "/security/scenarios/apply?dry_run=yes", `{"intent":{}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("dry_run=yes status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if n := policyRowCount(t); n != 0 {
		t.Fatalf("畸形请求落库 %d 行, want 0", n)
	}
}

// 导入窗口 409 fast-fail。
func TestSecurityScenarioEndpoints_applyImportWindow409(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	beginImportWindowForTest(t)
	rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{}}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if resp := decodeEnvelope(t, rec); resp.MessageKey != "backup.importInProgressScenarioApply" {
		t.Fatalf("message_key=%q, want backup.importInProgressScenarioApply", resp.MessageKey)
	}
}

// 重载失败=已保存未生效：200 + 键化提示 + 横幅 + 事件照发（与旧默认策略
// apply 的退化提交口径一致）。
func TestSecurityScenarioEndpoints_applyReloadFailureDegraded(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	env.mu.Lock()
	env.reloadFn = func() error { return fmt.Errorf("caddy admin unreachable") }
	env.mu.Unlock()

	rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200（退化提交不阻断保存）", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp.MessageKey != "security.savedButCaddyReloadFailed" {
		t.Fatalf("message_key=%q, want security.savedButCaddyReloadFailed", resp.MessageKey)
	}
	res := applyResultOf(t, resp.Data)
	if !res.Applied || res.Reloaded {
		t.Fatalf("退化结果=%+v, want applied=true/reloaded=false", res)
	}
	found := false
	for _, n := range res.Notices {
		if n.Code == services.ScenarioNoticeReloadFailed {
			found = true
		}
	}
	if !found {
		t.Fatalf("notices 缺 reload_failed: %+v", res.Notices)
	}
	var banner string
	if err := db.DB.QueryRow(`SELECT COALESCE(caddy_apply_error,'') FROM global_config WHERE id=1`).Scan(&banner); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if banner == "" {
		t.Fatal("退化提交未写 caddy_apply_error 横幅")
	}
	if events := env.capturedEvents(); len(events) == 0 {
		t.Fatal("退化提交未发事件（通知面漏报）")
	}
}

// 恢复标准：改坏的托管行回到模板值（managed_hash 复原=自定义消失）。
func TestSecurityScenarioEndpoints_resetRestoresTemplate(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	if rec := env.do(t, http.MethodPut, "/security/scenarios/apply", `{"intent":{}}`); rec.Code != http.StatusOK {
		t.Fatalf("apply status=%d body=%s", rec.Code, rec.Body.String())
	}
	var beforeName, beforeHash, beforeGroups string
	if err := db.DB.QueryRow(`SELECT name, COALESCE(managed_hash,''), COALESCE(crs_rule_groups,'') FROM security_policies WHERE scenario_key='webAttack' ORDER BY id LIMIT 1`).
		Scan(&beforeName, &beforeHash, &beforeGroups); err != nil {
		t.Fatalf("read webAttack row: %v", err)
	}
	if beforeHash == "" {
		t.Fatalf("webAttack 行 managed_hash=%q, want 非空（应用后即托管身份）", beforeHash)
	}
	if _, err := db.DB.Exec(`UPDATE security_policies SET anomaly_threshold=1 WHERE scenario_key='webAttack'`); err != nil {
		t.Fatalf("tamper row: %v", err)
	}

	rec := env.do(t, http.MethodPost, "/security/scenarios/webAttack/reset", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	res := applyResultOf(t, resp.Data)
	if !res.Applied {
		t.Fatalf("恢复结果=%+v, want applied=true", res)
	}
	hasUpdate := false
	for _, a := range res.Actions {
		if a.Op == services.ScenarioActionUpdatePolicy && a.Scenario == models.SecurityScenarioWebAttack {
			hasUpdate = true
		}
	}
	if !hasUpdate {
		t.Fatalf("actions 缺 webAttack 更新: %+v", res.Actions)
	}
	var afterName, afterHash, afterGroups string
	if err := db.DB.QueryRow(`SELECT name, COALESCE(managed_hash,''), COALESCE(crs_rule_groups,'') FROM security_policies WHERE scenario_key='webAttack' ORDER BY id LIMIT 1`).
		Scan(&afterName, &afterHash, &afterGroups); err != nil {
		t.Fatalf("reread webAttack row: %v", err)
	}
	if afterName != beforeName || afterHash != beforeHash || afterGroups != beforeGroups {
		t.Fatalf("恢复后行漂移: name %q→%q hash %q→%q groups %q→%q", beforeName, afterName, beforeHash, afterHash, beforeGroups, afterGroups)
	}
	if n := auditRowsByAction(t, "恢复"); n != 1 {
		t.Fatalf("恢复标准审计=%d 行, want 1", n)
	}
}

// 未知场景键：404 + 稳定键信封（既有未找到口径）。
func TestSecurityScenarioEndpoints_resetUnknownKey404(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	rec := env.do(t, http.MethodPost, "/security/scenarios/bogus/reset", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s, want 404", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp.MessageKey != "security.scenarioKeyUnknown" {
		t.Fatalf("message_key=%q, want security.scenarioKeyUnknown", resp.MessageKey)
	}
	if len(resp.MessageParms) == 0 || resp.MessageParms[0] != "bogus" {
		t.Fatalf("params=%v, want [bogus]", resp.MessageParms)
	}
}

// 恢复标准导入窗口 409。
func TestSecurityScenarioEndpoints_resetImportWindow409(t *testing.T) {
	env := newScenarioEndpointsEnv(t)
	beginImportWindowForTest(t)
	rec := env.do(t, http.MethodPost, "/security/scenarios/webAttack/reset", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if resp := decodeEnvelope(t, rec); resp.MessageKey != "backup.importInProgressScenarioReset" {
		t.Fatalf("message_key=%q, want backup.importInProgressScenarioReset", resp.MessageKey)
	}
}

// 通知分流（纯函数）：策略动作→policy 类、托管名单→list 类、自动封禁→
// autoban 类；名单名与动作摘要取自动作条目。
func TestScenarioNotifyEvents_routeByOpKind(t *testing.T) {
	empty := &services.SecurityScenarioApplyResult{}
	if kinds := scenarioEventKindsOf(empty); kinds != (scenarioEventKinds{}) {
		t.Fatalf("零动作 kinds=%+v, want 全 false", kinds)
	}
	res := &services.SecurityScenarioApplyResult{Actions: []services.SecurityScenarioAction{
		{Op: services.ScenarioActionCreatePolicy, Scenario: models.SecurityScenarioWebAttack, Name: "WAF"},
		{Op: services.ScenarioActionUpsertIPList, Scenario: models.SecurityScenarioAdminProtect, Name: "管理后台允许地址"},
		{Op: services.ScenarioActionSetAutoban, Scenario: models.SecurityScenarioAutoban},
	}}
	kinds := scenarioEventKindsOf(res)
	if !kinds.policy || !kinds.list || !kinds.autoban {
		t.Fatalf("kinds=%+v, want 三类全 true", kinds)
	}
	if names := scenarioIPListNames(res); len(names) != 1 || names[0] != "管理后台允许地址" {
		t.Fatalf("名单名=%v, want [管理后台允许地址]", names)
	}
	summary := scenarioActionSummary(res)
	for _, want := range []string{"策略新建 1", "托管名单 1", "自动封禁 1"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("摘要=%q 缺 %q", summary, want)
		}
	}
	if got := scenarioActionSummary(empty); got != "无变更" {
		t.Fatalf("零动作摘要=%q, want 无变更", got)
	}
}
