package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/taskengine"
)

func scenIntegrityViewCard(t *testing.T, key string) SecurityScenarioStatus {
	t.Helper()
	v, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatalf("GetSecurityScenarioView: %v", err)
	}
	for _, s := range v.Scenarios {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("scenario card %s missing", key)
	return SecurityScenarioStatus{}
}

func scenIntegrityDBCustomRules(t *testing.T, scenarioKey string) []models.CustomRule {
	t.Helper()
	ids := scenarioPolicyIDsByScenarioKey(t, scenarioKey)
	if len(ids) != 1 {
		t.Fatalf("scenario %s policy row count=%d, want 1", scenarioKey, len(ids))
	}
	row := scenarioPolicyRowByID(t, ids[0])
	return resolvePolicyCustomRules(row.CustomRules, nil)
}

func TestScenarioResetAdminProtectGuardConsistency(t *testing.T) {
	scenarioTestEnv(t)
	intent := resetTestAllOffIntent()
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.0/24"],"mfa_write_guard":true,"mfa_lockout_enabled":true}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("initial apply adminProtect: %v", err)
	}
	snap := CurrentPanelGuardSnapshot()
	if !snap.Enabled || !PanelGuardAllows(snap, "203.0.113.8:12345") || PanelGuardAllows(snap, "198.51.100.9:12345") {
		t.Fatalf("precondition guard state wrong: %+v", snap)
	}
	if !scenIntegrityViewCard(t, models.SecurityScenarioAdminProtect).Enabled {
		t.Fatal("precondition adminProtect card must be enabled")
	}

	// 恢复标准清空默认白名单后：保存值、卡片显示、托管名单、守卫放行行为与面板开关必须一致。
	if _, err := ResetSecurityScenario(models.SecurityScenarioAdminProtect, 1); err != nil {
		t.Fatalf("ResetSecurityScenario(adminProtect): %v", err)
	}
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	card := scenIntegrityViewCard(t, models.SecurityScenarioAdminProtect)
	snapAfter := CurrentPanelGuardSnapshot()
	var mw, ml int
	if err := db.DB.QueryRow(`SELECT COALESCE(mfa_write_guard,0), COALESCE(mfa_lockout_enabled,0) FROM global_config WHERE id=1`).Scan(&mw, &ml); err != nil {
		t.Fatal(err)
	}
	if stored.Enabled[models.SecurityScenarioAdminProtect] || card.Enabled || snapAfter.Enabled {
		t.Fatalf("after reset adminProtect must be consistently off: intentEnabled=%v cardEnabled=%v guardEnabled=%v",
			stored.Enabled[models.SecurityScenarioAdminProtect], card.Enabled, snapAfter.Enabled)
	}
	if mw != 0 || ml != 0 {
		t.Fatalf("after reset panel guard mfa switches must be 0, got mw=%d ml=%d", mw, ml)
	}
	if len(snapAfter.Entries) != 0 {
		t.Fatalf("after reset guard entries must be empty, got %v", snapAfter.Entries)
	}
	var listEntries string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE scenario_key=? ORDER BY id LIMIT 1`,
		models.SecurityScenarioAdminProtect).Scan(&listEntries); err != nil {
		t.Fatalf("read adminProtect managed list: %v", err)
	}
	var listVals []map[string]any
	if err := json.Unmarshal([]byte(listEntries), &listVals); err != nil || len(listVals) != 0 {
		t.Fatalf("managed IP list entries must be empty after reset, got %s (err=%v)", listEntries, err)
	}
	if !PanelGuardAllows(snapAfter, "198.51.100.9:12345") {
		t.Fatal("disabled guard must allow external client (guard inactive)")
	}

	// 开关双向：重新开启后白名单与守卫同步恢复，卡片同步显示开启。
	reopen := resetTestAllOffIntent()
	reopen.Enabled[models.SecurityScenarioAdminProtect] = true
	reopen.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.0/24"]}`)
	if _, err := ApplySecurityScenarios(reopen, false, 1); err != nil {
		t.Fatalf("reopen adminProtect: %v", err)
	}
	if s := CurrentPanelGuardSnapshot(); !s.Enabled || PanelGuardAllows(s, "198.51.100.9:12345") || !scenIntegrityViewCard(t, models.SecurityScenarioAdminProtect).Enabled {
		t.Fatalf("reopen adminProtect failed to restore guard+card: snap=%+v", s)
	}
}

func TestScenarioResetCrossScenarioProjections(t *testing.T) {
	t.Run("webAttackResetKeepsFalsePositiveHostExclusions", func(t *testing.T) {
		scenarioTestEnv(t)
		seedScenarioSite(t, 1, "lb_rs_web", "http", "rs-web.example.test")
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioWebAttack] = true
		in.Enabled[models.SecurityScenarioFalsePositive] = true
		in.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":5}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		rowBefore := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0])
		beforeExcl := string(rowBefore.CRSExcludedRules)
		if !strings.Contains(beforeExcl, `"host"`) || !strings.Contains(beforeExcl, "rs-web.example.test") {
			t.Fatalf("precondition webAttack row missing host-scoped FP exclusions: %s", beforeExcl)
		}
		if _, err := db.DB.Exec(`UPDATE security_policies SET crs_excluded_rules='[]' WHERE scenario_key=?`, models.SecurityScenarioWebAttack); err != nil {
			t.Fatal(err)
		}
		if _, err := ResetSecurityScenario(models.SecurityScenarioWebAttack, 1); err != nil {
			t.Fatalf("Reset(webAttack): %v", err)
		}
		rowAfter := scenarioPolicyRowByID(t, int64(rowBefore.ID))
		var entries []CRSExcludedEntry
		if err := json.Unmarshal(rowAfter.CRSExcludedRules, &entries); err != nil {
			t.Fatal(err)
		}
		hasHostFP := false
		for _, e := range entries {
			if e.Scope == "host" && strings.Contains(e.Hosts, "rs-web.example.test") {
				hasHostFP = true
			}
		}
		if !hasHostFP {
			t.Fatalf("Reset(webAttack) dropped cross-scenario FP host exclusions: %s", string(rowAfter.CRSExcludedRules))
		}
		if SecurityScenarioIsCustomized(models.SecurityScenarioWebAttack, *rowAfter) {
			t.Fatal("webAttack row still customized after reset")
		}
		stored, _ := LoadSecurityScenarioIntent()
		dry, err := ApplySecurityScenarios(stored, true, 1)
		if err != nil {
			t.Fatal(err)
		}
		if scenarioHasAction(dry, ScenarioActionUpdatePolicy, models.SecurityScenarioWebAttack) || scenarioHasAction(dry, ScenarioActionRetemplatePolicy, models.SecurityScenarioWebAttack) {
			t.Fatalf("next normal Apply would flip webAttack rows again after reset: %+v", dry.Actions)
		}
	})

	t.Run("falsePositiveResetProjectsDefaultExclusionsOntoWebAttack", func(t *testing.T) {
		scenarioTestEnv(t)
		seedScenarioSite(t, 1, "lb_rs_fp", "http", "rs-fp.example.test")
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioWebAttack] = true
		in.Enabled[models.SecurityScenarioFalsePositive] = true
		in.Params[models.SecurityScenarioFalsePositive] = json.RawMessage(`{"categories":["non_ascii_body"]}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := ResetSecurityScenario(models.SecurityScenarioFalsePositive, 1); err != nil {
			t.Fatalf("Reset(falsePositive): %v", err)
		}
		stored, _ := LoadSecurityScenarioIntent()
		dry, err := ApplySecurityScenarios(stored, true, 1)
		if err != nil {
			t.Fatal(err)
		}
		if scenarioHasAction(dry, ScenarioActionUpdatePolicy, models.SecurityScenarioWebAttack) {
			t.Fatalf("Reset(falsePositive) did not leave webAttack at normal Apply projection: %+v", dry.Actions)
		}
		if !scenIntegrityViewCard(t, models.SecurityScenarioFalsePositive).Enabled {
			t.Fatal("Reset(falsePositive) must not turn off FP switch")
		}
	})

	t.Run("threatIntelResetRestoresCommunityRefs", func(t *testing.T) {
		scenarioTestEnv(t)
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioThreatIntel] = true
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		pids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioThreatIntel)
		if len(pids) != 1 {
			t.Fatalf("threatIntel rows=%d", len(pids))
		}
		rowDef := scenarioPolicyRowByID(t, pids[0])
		in.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"block_status_code":403}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`UPDATE security_policies SET ip_acl_list_refs='[999999]' WHERE id=?`, pids[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := ResetSecurityScenario(models.SecurityScenarioThreatIntel, 1); err != nil {
			t.Fatalf("Reset(threatIntel): %v", err)
		}
		after := scenarioPolicyRowByID(t, pids[0])
		if after.IPACLListRefs != rowDef.IPACLListRefs {
			t.Fatalf("threatIntel refs after reset=%s, want template default %s", after.IPACLListRefs, rowDef.IPACLListRefs)
		}
		if SecurityScenarioIsCustomized(models.SecurityScenarioThreatIntel, *after) {
			t.Fatal("threatIntel row still customized after reset")
		}
		stored, _ := LoadSecurityScenarioIntent()
		dry, err := ApplySecurityScenarios(stored, true, 1)
		if err != nil {
			t.Fatal(err)
		}
		if scenarioHasAction(dry, ScenarioActionUpdatePolicy, models.SecurityScenarioThreatIntel) {
			t.Fatalf("next Apply would rewrite threatIntel after reset: %+v", dry.Actions)
		}
	})

	t.Run("autobanResetRestoresPolicyRowAndGlobalColumns", func(t *testing.T) {
		scenarioTestEnv(t)
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioAutoban] = true
		in.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"block_status_code":404,"autoban_threshold":42}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		defPols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAutoban, models.DefaultSecurityScenarioIntent())
		if err != nil {
			t.Fatal(err)
		}
		pids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioAutoban)
		if len(pids) == 0 {
			t.Fatal("autoban policy row missing after apply")
		}
		if _, err := ResetSecurityScenario(models.SecurityScenarioAutoban, 1); err != nil {
			t.Fatalf("Reset(autoban): %v", err)
		}
		after := scenarioPolicyRowByID(t, pids[0])
		if after.BlockStatusCode != defPols[0].BlockStatusCode {
			t.Fatalf("autoban row block_status_code=%d after reset, want template default %d", after.BlockStatusCode, defPols[0].BlockStatusCode)
		}
		wantCfg, err := SecurityScenarioAutobanConfigForIntent(models.DefaultSecurityScenarioIntent())
		if err != nil {
			t.Fatal(err)
		}
		gotCfg, err := GetAutobanConfig()
		if err != nil {
			t.Fatal(err)
		}
		if gotCfg.Threshold != wantCfg.Threshold {
			t.Fatalf("autoban global threshold=%d after reset, want %d", gotCfg.Threshold, wantCfg.Threshold)
		}
		if !gotCfg.Enabled {
			t.Fatal("Reset(autoban) must preserve enabled switch")
		}
		stored, _ := LoadSecurityScenarioIntent()
		var pm map[string]any
		_ = json.Unmarshal(stored.Params[models.SecurityScenarioAutoban], &pm)
		if _, ok := pm["block_status_code"]; ok {
			t.Fatalf("block_status_code param not cleared: %s", string(stored.Params[models.SecurityScenarioAutoban]))
		}
	})
}

func TestScenarioResetAtomicIntentAndTrustedProxy(t *testing.T) {
	t.Run("trustedProxyResetSucceedsAndRestoresDefaults", func(t *testing.T) {
		scenarioTestEnv(t)
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioTrustedProxy] = true
		in.Params[models.SecurityScenarioTrustedProxy] = json.RawMessage(`{"strict":true,"tp_headers":["CF-Connecting-IP"]}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		res, err := ResetSecurityScenario(models.SecurityScenarioTrustedProxy, 1)
		if err != nil {
			t.Fatalf("Reset(trustedProxy) must not error, got %v", err)
		}
		if !res.Applied {
			t.Fatalf("Reset(trustedProxy) expected applied=true, got %+v", res)
		}
		var strict int
		var headers string
		if err := db.DB.QueryRow(`SELECT COALESCE(trusted_proxy_strict,0), COALESCE(trusted_proxy_headers,'[]') FROM global_config WHERE id=1`).Scan(&strict, &headers); err != nil {
			t.Fatal(err)
		}
		if strict != 0 || strings.Contains(headers, "CF-Connecting-IP") {
			t.Fatalf("trustedProxy global columns not restored to defaults: strict=%d headers=%s", strict, headers)
		}
		if !scenIntegrityViewCard(t, models.SecurityScenarioTrustedProxy).Enabled {
			t.Fatal("Reset(trustedProxy) must keep trustedProxy switch enabled")
		}
		stored, _ := LoadSecurityScenarioIntent()
		if _, ok := stored.Params[models.SecurityScenarioTrustedProxy]; ok {
			t.Fatalf("trustedProxy params still present after reset: %s", string(stored.Params[models.SecurityScenarioTrustedProxy]))
		}
	})

	t.Run("policyTxFailureRollsBackIntentDeletion", func(t *testing.T) {
		scenarioTestEnv(t)
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioWebAttack] = true
		in.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":15}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		// 真实 SQLite 触发器注入策略行写入失败，验证意图删除与策略写入同事务回滚。
		if _, err := db.DB.Exec(`CREATE TRIGGER trg_fail_reset_pol BEFORE UPDATE ON security_policies
			WHEN NEW.scenario_key='webAttack' BEGIN SELECT RAISE(ABORT, 'injected policy failure'); END`); err != nil {
			t.Fatal(err)
		}
		defer db.DB.Exec(`DROP TRIGGER IF EXISTS trg_fail_reset_pol`)

		if _, err := ResetSecurityScenario(models.SecurityScenarioWebAttack, 1); err == nil {
			t.Fatal("expected Reset to fail when policy UPDATE is aborted")
		}
		stored, err := LoadSecurityScenarioIntent()
		if err != nil {
			t.Fatal(err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(stored.Params[models.SecurityScenarioWebAttack], &rawMap); err != nil {
			t.Fatalf("intent params.webAttack must survive rollback, got missing: %v", err)
		}
		if v, ok := rawMap["anomaly_threshold"].(float64); !ok || int(v) != 15 {
			t.Fatalf("rolled-back anomaly_threshold=%v, want 15", rawMap["anomaly_threshold"])
		}
	})

	t.Run("intentTxFailureRollsBackPolicyRestore", func(t *testing.T) {
		scenarioTestEnv(t)
		in := resetTestAllOffIntent()
		in.Enabled[models.SecurityScenarioWebAttack] = true
		in.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":15}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatal(err)
		}
		pid := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioWebAttack)[0]
		beforeRow := scenarioPolicyRowByID(t, pid)
		if _, err := db.DB.Exec(`UPDATE security_policies SET anomaly_threshold=1 WHERE id=?`, pid); err != nil {
			t.Fatal(err)
		}
		// 触发器让意图落库失败：同事务内已经执行的策略行更新也必须一并回滚。
		for _, trig := range []string{
			`CREATE TRIGGER trg_fail_intent_ins BEFORE INSERT ON security_scenario_state BEGIN SELECT RAISE(ABORT, 'injected intent failure'); END`,
			`CREATE TRIGGER trg_fail_intent_upd BEFORE UPDATE ON security_scenario_state BEGIN SELECT RAISE(ABORT, 'injected intent failure'); END`,
		} {
			if _, err := db.DB.Exec(trig); err != nil {
				t.Fatal(err)
			}
		}
		defer func() {
			_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS trg_fail_intent_ins`)
			_, _ = db.DB.Exec(`DROP TRIGGER IF EXISTS trg_fail_intent_upd`)
		}()

		if _, err := ResetSecurityScenario(models.SecurityScenarioWebAttack, 1); err == nil {
			t.Fatal("expected Reset to fail when intent upsert is aborted")
		}
		afterRow := scenarioPolicyRowByID(t, pid)
		if afterRow.AnomalyThreshold != 1 || afterRow.AnomalyThreshold == beforeRow.AnomalyThreshold {
			t.Fatalf("policy row update must roll back when intent write fails: before=%d after=%d tampered=1",
				beforeRow.AnomalyThreshold, afterRow.AnomalyThreshold)
		}
		stored, _ := LoadSecurityScenarioIntent()
		var rawMap map[string]any
		if err := json.Unmarshal(stored.Params[models.SecurityScenarioWebAttack], &rawMap); err != nil {
			t.Fatalf("intent params must stay unchanged on rollback: %v", err)
		}
	})
}

func TestScenarioCSRFExplicitMethodsApplyAndEngine(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_csrf_m", "http", "csrf-m.example.test")
	in := resetTestAllOffIntent()
	in.IntentVersion = 3
	in.Enabled[models.SecurityScenarioCSRF] = true
	in.Params[models.SecurityScenarioCSRF] = json.RawMessage(`{"methods":["GET","HEAD"],"strictness":"all_requests"}`)
	if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
		t.Fatalf("ApplySecurityScenarios csrf GET,HEAD: %v", err)
	}
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	var pm map[string]any
	if err := json.Unmarshal(stored.Params[models.SecurityScenarioCSRF], &pm); err != nil {
		t.Fatal(err)
	}
	arr, _ := pm["methods"].([]any)
	gotMethods := make([]string, 0, len(arr))
	for _, v := range arr {
		gotMethods = append(gotMethods, v.(string))
	}
	if !reflect.DeepEqual(gotMethods, []string{"GET", "HEAD"}) {
		t.Fatalf("stored csrf methods=%v, want [GET HEAD]", gotMethods)
	}
	rules := scenIntegrityDBCustomRules(t, models.SecurityScenarioCSRF)
	headers := map[string]string{"Origin": "https://evil.example.test", "Cookie": "sid=abc"}
	for _, method := range []string{"GET", "HEAD"} {
		if !runCSRFCorazaRule(t, rules, method, "/order", "csrf-m.example.test", headers) {
			t.Fatalf("Coraza must block cross-site %s with GET/HEAD selected", method)
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if runCSRFCorazaRule(t, rules, method, "/order", "csrf-m.example.test", headers) {
			t.Fatalf("Coraza must NOT block cross-site %s when only GET,HEAD selected", method)
		}
	}
}

func TestScenarioWaitingRoomEffectiveQueueParams(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_wr_p", "http", "wr-p.example.test")

	in := resetTestAllOffIntent()
	in.Enabled[models.SecurityScenarioCC] = true
	in.Enabled[models.SecurityScenarioWaitingRoom] = true
	in.Sites["lb_wr_p"] = json.RawMessage(`{"scale":"personal"}`)
	if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
		t.Fatal(err)
	}

	var qPersonal scenarioQueueConfig
	personalRowFound := false
	for _, p := range GetSecurityPoliciesForRule("lb_wr_p") {
		if p.PolicyType != models.PolicyTypeStage2 || len(p.QueueConfig) == 0 {
			continue
		}
		if err := json.Unmarshal(p.QueueConfig, &qPersonal); err == nil {
			personalRowFound = true
			break
		}
	}
	if !personalRowFound {
		t.Fatal("no queue_config policy bound to personal site")
	}
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	lvDef := view.LevelDefaults[models.SecurityScenarioWaitingRoom][models.SecurityScenarioStrengthStandard]
	if lvDef["max_active"] != qPersonal.MaxActive || lvDef["capacity"] != qPersonal.Capacity {
		t.Fatalf("dialog level defaults max_active/capacity=(%v,%v) != actual personal queue_config (%d,%d)",
			lvDef["max_active"], lvDef["capacity"], qPersonal.MaxActive, qPersonal.Capacity)
	}

	// 显式提交 500/5000 不得被基准比较删键吞掉。
	over := in
	over.Params = copyIntentParamsMap(in.Params)
	over.Params[models.SecurityScenarioWaitingRoom] = json.RawMessage(`{"max_active":500,"capacity":5000}`)
	if _, err := ApplySecurityScenarios(over, false, 1); err != nil {
		t.Fatal(err)
	}
	stored, _ := LoadSecurityScenarioIntent()
	var pm map[string]any
	if err := json.Unmarshal(stored.Params[models.SecurityScenarioWaitingRoom], &pm); err != nil {
		t.Fatalf("waitingRoom params must be stored: %v", err)
	}
	if pm["max_active"] != float64(500) || pm["capacity"] != float64(5000) {
		t.Fatalf("explicit max_active/capacity swallowed from stored params: %s", string(stored.Params[models.SecurityScenarioWaitingRoom]))
	}
	checkedQ := false
	for _, p := range GetSecurityPoliciesForRule("lb_wr_p") {
		if p.PolicyType != models.PolicyTypeStage2 || len(p.QueueConfig) == 0 {
			continue
		}
		var q scenarioQueueConfig
		if json.Unmarshal(p.QueueConfig, &q) == nil {
			checkedQ = true
			if q.MaxActive != 500 || q.Capacity != 5000 {
				t.Fatalf("rendered queue_config max_active=%d capacity=%d, want 500/5000", q.MaxActive, q.Capacity)
			}
		}
	}
	if !checkedQ {
		t.Fatal("no queue_config checked after override apply")
	}

	// 畸形值显式报错且不改库内已存意图。
	for _, bad := range []string{`{"max_active":0}`, `{"max_active":100001}`, `{"capacity":"bad"}`} {
		badIn := in
		badIn.Params = copyIntentParamsMap(in.Params)
		badIn.Params[models.SecurityScenarioWaitingRoom] = json.RawMessage(bad)
		if _, err := ApplySecurityScenarios(badIn, false, 1); err == nil {
			t.Fatalf("invalid waitingRoom params must fail Apply: %s", bad)
		}
	}
	afterBad, _ := LoadSecurityScenarioIntent()
	if string(afterBad.Params[models.SecurityScenarioWaitingRoom]) != string(stored.Params[models.SecurityScenarioWaitingRoom]) {
		t.Fatal("failed invalid apply must not overwrite stored waitingRoom params")
	}
}

func TestScenarioViewDefaultListParamsMatchEngine(t *testing.T) {
	scenarioTestEnv(t)

	listOf := func(intent models.SecurityScenarioIntent, key, field string) []string {
		t.Helper()
		raw, ok := intent.Params[key]
		if !ok {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			return nil
		}
		arr, _ := m[field].([]any)
		out := make([]string, 0, len(arr))
		for _, v := range arr {
			s, _ := v.(string)
			out = append(out, s)
		}
		return out
	}

	// 新实例未保存参数：视图 intent.params 下发给弹框与卡片摘要的三项列表初值必须等于引擎默认全集。
	view, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	csrfTpls, _ := SecurityScenarioPolicyTemplates(models.SecurityScenarioCSRF, models.DefaultSecurityScenarioIntent())
	var csrfRules []models.CustomRule
	_ = json.Unmarshal(csrfTpls[0].CustomRules, &csrfRules)
	engineMethods := ""
	for _, c := range csrfRules[0].Conditions {
		if c.Target == "method" {
			engineMethods = c.Pattern
		}
	}
	if got := strings.Join(listOf(view.Intent, models.SecurityScenarioCSRF, "methods"), ","); got != engineMethods || engineMethods == "" {
		t.Fatalf("fresh view csrf methods=%q, want engine default %q", got, engineMethods)
	}
	if got := listOf(view.Intent, models.SecurityScenarioHotlink, "protected_extensions"); len(got) != len(hotlinkDefaultProtectedExtensions) {
		t.Fatalf("fresh view hotlink protected_extensions count=%d, want %d", len(got), len(hotlinkDefaultProtectedExtensions))
	}
	if got := listOf(view.Intent, models.SecurityScenarioLoginProtect, "login_paths"); !reflect.DeepEqual(got, []string{"/login"}) {
		t.Fatalf("fresh view loginProtect login_paths=%v, want [/login]", got)
	}
	if scenIntegrityViewCard(t, models.SecurityScenarioHotlink).ParamsCustomized || scenIntegrityViewCard(t, models.SecurityScenarioCSRF).ParamsCustomized {
		t.Fatal("filling display defaults must not mark params_customized=true")
	}

	// 显式非空值原样展示；显式空数组（8A 引擎回落默认全集）在视图同样展示引擎实际生效默认集。
	stored := models.DefaultSecurityScenarioIntent()
	stored.Params[models.SecurityScenarioCSRF] = json.RawMessage(`{"methods":["GET","POST"]}`)
	stored.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"protected_extensions":["jpg"]}`)
	stored.Params[models.SecurityScenarioLoginProtect] = json.RawMessage(`{"login_paths":[]}`)
	if err := SaveSecurityScenarioIntent(stored, 1); err != nil {
		t.Fatal(err)
	}
	view2, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	if got := listOf(view2.Intent, models.SecurityScenarioCSRF, "methods"); !reflect.DeepEqual(got, []string{"GET", "POST"}) {
		t.Fatalf("explicit csrf methods overwritten in view: %v", got)
	}
	if got := listOf(view2.Intent, models.SecurityScenarioHotlink, "protected_extensions"); !reflect.DeepEqual(got, []string{"jpg"}) {
		t.Fatalf("explicit hotlink extensions overwritten in view: %v", got)
	}
	if got := listOf(view2.Intent, models.SecurityScenarioLoginProtect, "login_paths"); !reflect.DeepEqual(got, []string{"/login"}) {
		t.Fatalf("empty login_paths fallback in view=%v, want [/login]", got)
	}
}
func TestScenarioHotlinkAndLoginProtectEmptyListSemantics(t *testing.T) {
	// 8A 裁定：空清单/未设意图回落默认保护全集；非空显式列表只用显式列表。
	for _, paramsJSON := range []string{"", `{"protected_extensions":[]}`} {
		in := models.DefaultSecurityScenarioIntent()
		if paramsJSON != "" {
			in.Params[models.SecurityScenarioHotlink] = json.RawMessage(paramsJSON)
		}
		pols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioHotlink, in)
		if err != nil {
			t.Fatal(err)
		}
		var rules []models.CustomRule
		if err := json.Unmarshal(pols[0].CustomRules, &rules); err != nil {
			t.Fatal(err)
		}
		refHdr := map[string]string{"Referer": "https://external-referrer.test/page"}
		if !runCSRFCorazaRule(t, rules, "GET", "/assets/a.png", "shop.example.test", refHdr) {
			t.Fatalf("empty/missing protected_extensions must still protect default ext .png: %s", paramsJSON)
		}
		if runCSRFCorazaRule(t, rules, "GET", "/index.html", "shop.example.test", refHdr) {
			t.Fatalf(".html is not in default protected extensions and must not be blocked: %s", paramsJSON)
		}
	}

	explicit := models.DefaultSecurityScenarioIntent()
	explicit.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"protected_extensions":["jpg"]}`)
	pols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioHotlink, explicit)
	if err != nil {
		t.Fatal(err)
	}
	var rules []models.CustomRule
	if err := json.Unmarshal(pols[0].CustomRules, &rules); err != nil {
		t.Fatal(err)
	}
	refHdr := map[string]string{"Referer": "https://external-referrer.test/page"}
	if !runCSRFCorazaRule(t, rules, "GET", "/a.jpg", "shop.example.test", refHdr) {
		t.Fatal("explicit ['jpg'] must block hotlink .jpg")
	}
	if runCSRFCorazaRule(t, rules, "GET", "/a.png", "shop.example.test", refHdr) {
		t.Fatal("explicit ['jpg'] must NOT block .png")
	}

	// 非法扩展名显式报错。
	badHL := models.DefaultSecurityScenarioIntent()
	badHL.Params[models.SecurityScenarioHotlink] = json.RawMessage(`{"protected_extensions":["bad.ext"]}`)
	if _, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioHotlink, badHL); err == nil {
		t.Fatal("malformed protected_extensions must return validation error")
	}

	strength := scenarioStrengthLevels[models.SecurityScenarioStrengthStandard]
	for _, tc := range []struct {
		params string
		want   []string
	}{
		{``, []string{"/login"}},
		{`{"login_paths":[]}`, []string{"/login"}},
		{`{"login_paths":["/admin/login","/member/signin"]}`, []string{"/admin/login", "/member/signin"}},
	} {
		in := models.DefaultSecurityScenarioIntent()
		if tc.params != "" {
			in.Params[models.SecurityScenarioLoginProtect] = json.RawMessage(tc.params)
		}
		lr, err := scenarioLoginProtectRules(strength, in)
		if err != nil {
			t.Fatal(err)
		}
		if len(lr) != 1 || !reflect.DeepEqual(lr[0].PathPrefixes, tc.want) {
			t.Fatalf("login_paths params=%s PathPrefixes=%v, want %v", tc.params, lr[0].PathPrefixes, tc.want)
		}
	}
}

func TestTrafficAutotuneAutoSwitchRevertRestoresPriorScale(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_at_rev", "http", "at-rev.example.test")
	stubAutotuneLicense(t, true)
	origNotify := autotuneNotifyPublish
	autotuneNotifyPublish = func(notify.Event) {}
	t.Cleanup(func() { autotuneNotifyPublish = origNotify })

	dir := t.TempDir()
	origDir := scenarioAutotuneStateDir
	scenarioAutotuneStateDir = func() string { return dir }
	t.Cleanup(func() { scenarioAutotuneStateDir = origDir })

	m := autotuneTestMetricsDB(t)
	loc := CurrentLocation()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, loc)
	// 30 个小时桶稳定 100 RPS 净速率 → 估算规模 heavy。
	var cum int64
	base := now.Add(-31 * time.Hour)
	for i := 0; i <= 30; i++ {
		cum += 100 * 3600
		ts := base.Add(time.Duration(i) * time.Hour).UTC().Format("2006-01-02 15:04:05")
		if _, err := m.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total, requests_blocked) VALUES (?, ?, ?, 0)`,
			"lb_at_rev", ts, cum); err != nil {
			t.Fatal(err)
		}
	}

	in := resetTestAllOffIntent()
	in.Enabled[models.SecurityScenarioCC] = true
	in.Params[models.SecurityScenarioCC] = json.RawMessage(`{"scale_mode":"smart","traffic_autotune_mode":"auto"}`)
	if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
		t.Fatalf("initial apply: %v", err)
	}
	st := loadTrafficAutotuneState()
	rt := st.Sites["lb_at_rev"]
	rt.AppliedScale = "personal"
	rt.UpStreak = 1
	st.Sites["lb_at_rev"] = rt
	if err := saveTrafficAutotuneState(st); err != nil {
		t.Fatal(err)
	}

	n, err := evaluateTrafficAutotunePatrol(now)
	if err != nil {
		t.Fatalf("evaluateTrafficAutotunePatrol: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 switched site, got %d", n)
	}
	stAfterSwitch := loadTrafficAutotuneState()
	if len(stAfterSwitch.History) == 0 {
		t.Fatal("auto switch must push a revert history entry")
	}
	if got := stAfterSwitch.History[len(stAfterSwitch.History)-1].BeforeScales["lb_at_rev"]; got != "personal" {
		t.Fatalf("BeforeScales[lb_at_rev]=%q, want prior running scale %q", got, "personal")
	}

	boundNameHas := func(suffix string) bool {
		for _, p := range GetSecurityPoliciesForRule("lb_at_rev") {
			if p.PolicyType == models.PolicyTypeStage2 && strings.HasSuffix(p.Name, suffix) {
				return true
			}
		}
		return false
	}
	if !boundNameHas(db.SecurityScenarioPolicyNameCCScaleHeavy) {
		t.Fatal("after auto switch site must be bound to heavy CC row")
	}

	if _, err := ApplyTrafficAutotuneAction("revert", "", 1); err != nil {
		t.Fatalf("revert action: %v", err)
	}
	stAfterRevert := loadTrafficAutotuneState()
	if got := stAfterRevert.Sites["lb_at_rev"].AppliedScale; got != "personal" {
		t.Fatalf("after revert AppliedScale=%q, want personal", got)
	}
	if len(stAfterRevert.History) != len(stAfterSwitch.History)-1 {
		t.Fatalf("revert must consume exactly 1 history entry, got %d -> %d", len(stAfterSwitch.History), len(stAfterRevert.History))
	}
	if !boundNameHas(db.SecurityScenarioPolicyNameCCScalePersonal) || boundNameHas(db.SecurityScenarioPolicyNameCCScaleHeavy) {
		t.Fatalf("after revert site must be rebound to personal CC row")
	}
}

func TestLogRetentionCalendarCutoffMonthEnd(t *testing.T) {
	loc := time.Local
	cases := []struct {
		name    string
		now     time.Time
		keepAt  time.Time // 旧 AddDate 溢出 cutoff 之前、但真实日历 cutoff 之后 → 必须保留
		expired time.Time // 真实日历 cutoff 之前 → 必须删除
		exact   time.Time // 恰好等于真实日历 cutoff → Before 为 false，必须保留
	}{
		{
			name: "mar31_non_leap_2300_boundary",
			now:  time.Date(2027, 3, 31, 0, 0, 1, 0, loc),
			// 真实 cutoff = 2/28 00:00:01；旧 AddDate 溢出 cutoff = 3/3 00:00:01。
			keepAt:  time.Date(2027, 3, 1, 12, 0, 0, 0, loc),
			expired: time.Date(2027, 2, 28, 0, 0, 0, 0, loc),
			exact:   time.Date(2027, 2, 28, 0, 0, 1, 0, loc),
		},
		{
			name: "leap_mar31_0001_boundary",
			now:  time.Date(2028, 3, 31, 0, 1, 0, 0, loc),
			// 闰年真实 cutoff = 2/29 00:01:00；旧溢出 = 3/2 00:01:00。
			keepAt:  time.Date(2028, 3, 1, 0, 0, 1, 0, loc),
			expired: time.Date(2028, 2, 28, 23, 59, 59, 0, loc),
			exact:   time.Date(2028, 2, 29, 0, 1, 0, 0, loc),
		},
		{
			name: "may31_2359_boundary",
			now:  time.Date(2027, 5, 31, 23, 59, 59, 0, loc),
			// 真实 cutoff = 4/30 23:59:59；旧溢出 = 5/1 23:59:59。
			keepAt:  time.Date(2027, 5, 1, 12, 0, 0, 0, loc),
			expired: time.Date(2027, 4, 30, 23, 59, 0, 0, loc),
			exact:   time.Date(2027, 4, 30, 23, 59, 59, 0, loc),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scenarioTestEnv(t)
			if _, err := db.DB.Exec(`UPDATE global_config SET audit_retention_months=1 WHERE id=1`); err != nil {
				t.Fatal(err)
			}
			logDir := t.TempDir()
			taskDir := filepath.Join(logDir, "tasks")
			certDir := filepath.Join(logDir, "certjobs")
			for _, d := range []string{taskDir, certDir} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			oldLogDir := taskengine.LogDir()
			taskengine.SetLogDir(logDir)
			t.Cleanup(func() { taskengine.SetLogDir(oldLogDir) })

			logFile := filepath.Join(logDir, "runtime.log")
			appBase := "runtime.log."
			makeFile := func(path string, mtime time.Time) {
				t.Helper()
				if err := os.WriteFile(path, []byte("log"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(path, mtime, mtime); err != nil {
					t.Fatal(err)
				}
			}
			makeFile(filepath.Join(logDir, appBase+"keep_app"), tc.keepAt)
			makeFile(filepath.Join(logDir, appBase+"exact_app"), tc.exact)
			makeFile(filepath.Join(logDir, appBase+"expired_app"), tc.expired)
			makeFile(filepath.Join(taskDir, "task_keep.log"), tc.keepAt)
			makeFile(filepath.Join(taskDir, "task_expired.log"), tc.expired)
			makeFile(filepath.Join(certDir, "certjob-r1_keep.log"), tc.keepAt)
			makeFile(filepath.Join(certDir, "certjob-r1_expired.log"), tc.expired)

			origNow := logCleanupNow
			logCleanupNow = func() time.Time { return tc.now }
			t.Cleanup(func() { logCleanupNow = origNow })

			res := RuntimeLogCleanupOnce(context.Background(), logFile)
			for _, p := range []string{
				filepath.Join(logDir, appBase+"keep_app"),
				filepath.Join(logDir, appBase+"exact_app"),
				filepath.Join(taskDir, "task_keep.log"),
				filepath.Join(certDir, "certjob-r1_keep.log"),
			} {
				if _, err := os.Stat(p); err != nil {
					t.Fatalf("file within calendar retention must survive, got deleted %s: %v", filepath.Base(p), err)
				}
			}
			for _, p := range []string{
				filepath.Join(logDir, appBase+"expired_app"),
				filepath.Join(taskDir, "task_expired.log"),
				filepath.Join(certDir, "certjob-r1_expired.log"),
			} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("expired file must be deleted: %s (err=%v)", filepath.Base(p), err)
				}
			}
			if res.AppRemoved != 1 {
				t.Fatalf("AppRemoved=%d, want 1", res.AppRemoved)
			}
		})
	}
}

func TestCertJobsActiveDBHandleSwapSafety(t *testing.T) {
	database := setupIsolatedDB(t)
	if err := database.Ping(); err != nil {
		t.Fatal(err)
	}
	db.SetDB(nil)
	if certJobsActive() {
		t.Fatal("nil current DB handle must return false")
	}
	// 已关闭的句柄：QueryRow 返回 database is closed 错误，按安全网语义返回 true，绝不 panic。
	closedPool, err := sqlOpenCertTestDB(t)
	if err != nil {
		t.Fatal(err)
	}
	_ = closedPool.Close()
	db.SetDB(closedPool)
	if !certJobsActive() {
		t.Fatal("closed DB pool query error should follow safety-net semantics (true)")
	}
	db.SetDB(database)

	origDB := db.DB
	origCur := db.GetDB()
	defer func() {
		db.DB = origDB
		db.SetDB(origCur)
	}()

	poolA, err := sqlOpenCertTestDB(t)
	if err != nil {
		t.Fatal(err)
	}
	defer poolA.Close()
	var stop sync.WaitGroup
	stop.Add(1)
	go func() {
		defer stop.Done()
		for range 200 {
			db.SetDB(nil)
			db.DB = nil
			db.SetDB(poolA)
			db.DB = poolA
		}
	}()
	for range 400 {
		_ = certJobsActive()
	}
	stop.Wait()
	db.DB = origDB
	db.SetDB(origCur)
}

func sqlOpenCertTestDB(t *testing.T) (*sql.DB, error) {
	t.Helper()
	pool, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "cert_jobs_check.db"))
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(`CREATE TABLE cert_jobs (status TEXT, ca_available_after TEXT, renewal_attempts INTEGER);
		CREATE TABLE global_config (id INTEGER PRIMARY KEY, cert_renewal_attempts INTEGER);
		INSERT INTO global_config (id, cert_renewal_attempts) VALUES (1, 5);`); err != nil {
		_ = pool.Close()
		return nil, err
	}
	return pool, nil
}
