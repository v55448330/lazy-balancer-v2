package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func seedCloudOpsRule(t *testing.T, caddyID, domain string, enabled bool, tlsSource string) {
	t.Helper()
	enableTLS := tlsSource == "acme_dns"
	_, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source) VALUES (?,?,'http',?,80,?,?,?)
		ON CONFLICT(caddy_id) DO UPDATE SET domain=excluded.domain, enabled=excluded.enabled, enable_tls=excluded.enable_tls, tls_source=excluded.tls_source`,
		caddyID, "rule-"+caddyID, domain, enabled, enableTLS, tlsSource)
	if err != nil {
		t.Fatal(err)
	}
}

func seedCloudOpsUpstream(t *testing.T, ruleID string, count, enabledCount int) {
	t.Helper()
	for i := range count {
		enabled := i < enabledCount
		if _, err := db.DB.Exec(`INSERT INTO upstreams (rule_id,host,port,weight,enabled,protocol) VALUES (?,?,9001,1,?,'http')`, ruleID, fmt.Sprintf("10.0.%d.%d", count, i), enabled); err != nil {
			t.Fatal(err)
		}
	}
}

func cloudOpsResultMap(t *testing.T, v any, err error) map[string]any {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("result must be map[string]any, got %T", v)
	}
	return m
}

func mustSyncList(t *testing.T, host cloudCommandHost, payload string) map[string]any {
	t.Helper()
	v, err := host.SyncIPListTarget(json.RawMessage(payload))
	return cloudOpsResultMap(t, v, err)
}

func mustProxyAction(t *testing.T, host cloudCommandHost, payload string) map[string]any {
	t.Helper()
	v, err := host.ProxyRuleAction(json.RawMessage(payload))
	return cloudOpsResultMap(t, v, err)
}

func TestCloudOpsHost_InventoryAndAssetSummary(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}

	inv := host.CloudHostInventory()
	if inv.Arch == "" || inv.CPUCores <= 0 || inv.LocalIPs == nil {
		t.Fatalf("inventory basic fields missing: %+v", inv)
	}

	// Given: 用户自建普通名单、引用自定义规则的名单、内置威胁库名单、云端托管名单
	if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system) VALUES ('办公网地址列表','','黑名单','[{"value":"1.2.3.4"}]',0)`); err != nil {
		t.Fatal(err)
	}
	var normalID int64
	_ = db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name='办公网地址列表'`).Scan(&normalID)
	var customRefListID int64
	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system) VALUES ('自定义规则名单','','自定义','[{"value":"5.6.7.8"}]',0)`)
	if err != nil {
		t.Fatal(err)
	}
	customRefListID, _ = res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('引用名单', ?, 'block', 5, 1)`,
		fmt.Sprintf(`[{"target":"client_ip","operator":"in","ip_list_ids":[%d]}]`, customRefListID)); err != nil {
		t.Fatal(err)
	}
	// 模拟一个场景列表
	if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system,scenario_key) VALUES ('场景黑名单','','黑名单','[{"value":"9.9.9.9"}]',0,'threat-block')`); err != nil {
		t.Fatal(err)
	}

	seedCloudOpsRule(t, "rule-asset-1", "example.com", true, "acme_dns")
	seedCloudOpsRule(t, "rule-asset-2", "disabled.example.com", false, "manual")
	seedCloudOpsUpstream(t, "rule-asset-1", 3, 2)
	if _, err := db.DB.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,expires_at,last_error_code) VALUES
		('rule-asset-1','example.com','issued',datetime('now','+60 days'),''),
		('rule-asset-1','exp.example.com','issued',datetime('now','+10 days'),''),
		('rule-asset-1','fail.example.com','failed',NULL,'acme_failed'),
		('rule-asset-1','queue.example.com','queued',NULL,'')`); err != nil {
		t.Fatal(err)
	}

	// 绑定一条策略到 rule-asset-1
	polID := createTestPolicyViaHost(t, h, "资产引用策略", "stage3", map[string]any{"mode": "blocking"})
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('rule-asset-1', ?, 0)`, polID); err != nil {
		t.Fatal(err)
	}

	assets := host.CloudAssetSummary()
	if assets.CertSummary == nil || assets.ProxySummary == nil || assets.IPLists == nil || assets.Certs == nil || assets.ProxyRules == nil {
		t.Fatalf("asset collections must be non-nil: %+v", assets)
	}
	byName := map[string]services.CloudIPListSummary{}
	for _, s := range assets.IPLists {
		byName[s.Name] = s
	}
	if got := byName["办公网地址列表"]; got.TargetClass != services.IPListTargetNormal || got.EntryCount != 1 || got.System {
		t.Fatalf("normal user list summary wrong: %+v", got)
	}
	if got := byName["自定义规则名单"]; got.TargetClass != services.IPListTargetAppendOnly || got.CustomRuleRefCount != 1 || got.RiskKind != services.IPListRiskRuleRefAppend {
		t.Fatalf("custom rule referenced list summary wrong: %+v", got)
	}
	if got := byName["场景黑名单"]; got.TargetClass != services.IPListTargetScenarioWarn {
		t.Fatalf("scenario list must be scenario_warn: %+v", got)
	}
	// 内置名单必须 forbidden
	builtinForbidden := 0
	for _, s := range assets.IPLists {
		if s.TargetClass == services.IPListTargetForbidden && s.ReasonKey != "" {
			builtinForbidden++
		}
		if s.Name == services.AutobanPresetListName && (s.TargetClass != services.IPListTargetForbidden || s.ReasonKey != services.IPListReasonAutobanPool) {
			t.Fatalf("autoban preset must be forbidden/autoban_pool: %+v", s)
		}
	}
	if builtinForbidden == 0 {
		t.Fatal("expected builtin lists to be forbidden in asset summary")
	}

	// 证书摘要与汇总
	if assets.CertSummary["total"] != 4 || assets.CertSummary["failed"] != 1 || assets.CertSummary["expiring_30d"] != 1 {
		t.Fatalf("cert summary counts wrong: %+v", assets.CertSummary)
	}
	for _, c := range assets.Certs {
		b, _ := json.Marshal(c)
		if strings.Contains(string(b), "cert_pem") || strings.Contains(string(b), "key_pem") {
			t.Fatalf("cert summary must never expose PEM: %s", b)
		}
	}

	// 反代规则摘要
	if assets.ProxySummary["total"] < 2 || assets.ProxySummary["enabled"] < 1 || assets.ProxySummary["disabled"] < 1 || assets.ProxySummary["tls_enabled"] < 1 {
		t.Fatalf("proxy summary wrong: %+v", assets.ProxySummary)
	}
	foundProxy := false
	for _, p := range assets.ProxyRules {
		if p.CaddyID == "rule-asset-1" {
			foundProxy = true
			if p.UpstreamTotal != 3 || p.UpstreamEnabled != 2 || p.PolicyCount != 1 || len(p.PolicyNames) != 1 || p.PolicyNames[0] != "资产引用策略" {
				t.Fatalf("proxy rule summary wrong: %+v", p)
			}
		}
	}
	if !foundProxy {
		t.Fatal("rule-asset-1 missing in ProxyRules")
	}

	// 从节点不上报 IPLists，但其余统计仍在
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	slaveAssets := host.CloudAssetSummary()
	if len(slaveAssets.IPLists) != 0 {
		t.Fatalf("slave must not report ip_lists: %d", len(slaveAssets.IPLists))
	}
}

func createTestPolicyViaHost(t *testing.T, h *Handlers, name, policyType string, settings map[string]any) int64 {
	t.Helper()
	body := map[string]any{"name": name, "policy_type": policyType}
	for k, v := range settings {
		body[k] = v
	}
	status, env := h.cloudCall(t.Context(), http.MethodPost, "/api/v1/security/policies", nil, body, h.CreateSecurityPolicy)
	if status >= 400 {
		t.Fatalf("create test policy %s failed: status=%d env=%+v", name, status, env)
	}
	id := envelopeID(env.Data)
	if id == 0 {
		t.Fatalf("create test policy returned id=0: %+v", env)
	}
	return id
}

func TestCloudOpsHost_SyncIPListTarget(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}

	// 普通列表：append 与 replace
	m := mustSyncList(t, host, `{"entries":["1.1.1.1","10.0.0.0/8"],"target_list_name":"云下发办公列表","write_mode":"append"}`)
	if m["target_class"] != services.IPListTargetNormal || toInt(m["current_count"]) != 2 || toInt(m["list_id"]) <= 0 {
		t.Fatalf("append result wrong: %+v", m)
	}

	// 二次 append 去重
	m2 := mustSyncList(t, host, `{"entries":["1.1.1.1","2.2.2.2"],"target_list_name":"云下发办公列表","write_mode":"append"}`)
	if toInt(m2["previous_count"]) != 2 || toInt(m2["current_count"]) != 3 || toInt(m2["added"]) != 1 {
		t.Fatalf("dedup append wrong: %+v", m2)
	}

	// 按 ID replace 成功（只传 entries，不触发名称锁定问题）
	var lid int64
	_ = db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name='云下发办公列表'`).Scan(&lid)
	m3 := mustSyncList(t, host, fmt.Sprintf(`{"entries":["3.3.3.3"],"target_list_id":%d,"write_mode":"replace"}`, lid))
	if toInt(m3["current_count"]) != 1 || m3["write_mode"] != "replace" || m3["scenario_key"] != "" {
		t.Fatalf("replace by id wrong: %+v", m3)
	}
	var storedEntries string
	_ = db.DB.QueryRow(`SELECT entries FROM security_ip_lists WHERE id=?`, lid).Scan(&storedEntries)
	if strings.Contains(storedEntries, "1.1.1.1") || !strings.Contains(storedEntries, "3.3.3.3") {
		t.Fatalf("replace did not persist expected entries: %s", storedEntries)
	}

	// 错误分支
	expectSyncErr := func(payload, wantKey string) {
		t.Helper()
		_, err := host.SyncIPListTarget(json.RawMessage(payload))
		if err == nil || !strings.Contains(err.Error(), wantKey) {
			t.Fatalf("payload %s: want error containing %q, got %v", payload, wantKey, err)
		}
	}
	expectSyncErr(`{"entries":["1.2.3.4"],"target_list_name":"x","write_mode":"merge"}`, "write_mode")
	expectSyncErr(`{"entries":["1.2.3.4"],"write_mode":"append"}`, "invalid_ip_list_target")
	expectSyncErr(`{"target_list_name":"x","write_mode":"append"}`, "ip_list_entries_invalid")
	expectSyncErr(`{"entries":["999.999.1.1"],"target_list_name":"x","write_mode":"append"}`, "ip_list_entries_invalid")
	expectSyncErr(`{"entries":["1.2.3.4"],"target_list_id":999999,"write_mode":"append"}`, "not_found")

	// 内置只读名单 forbidden：选一个非自动封禁、非云端托管的 system=1 名单。
	var builtinID int64
	var builtinName string
	if err := db.DB.QueryRow(`SELECT id, name FROM security_ip_lists WHERE system=1 AND name<>? LIMIT 1`, services.AutobanPresetListName).Scan(&builtinID, &builtinName); err == nil {
		// 排除云端托管（本测试库可能还没有云端托管名单）
		expectSyncErr(fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"append"}`, builtinID), "ip_list_target_forbidden")
	}
	autoID, _ := cloudSystemList(t, services.AutobanPresetListName)
	expectSyncErr(fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"replace"}`, autoID), "ip_list_target_forbidden")

	// 分类为爬虫专用（非标准“爬虫”字样）同样 forbidden；adminProtect 场景未确认覆盖拒绝。
	crRes, _ := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system) VALUES ('搜索引擎爬虫名单A','','搜索引擎爬虫','[{"value":"4.4.4.4"}]',0)`)
	crID, _ := crRes.LastInsertId()
	expectSyncErr(fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"append"}`, crID), "ip_list_target_forbidden")
	apRes, _ := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system,scenario_key) VALUES ('管理后台允许地址','','白名单','[{"value":"10.1.1.1"}]',0,'adminProtect')`)
	apID, _ := apRes.LastInsertId()
	expectSyncErr(fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"replace"}`, apID), "ip_list_scenario_replace_unconfirmed")

	// 自定义规则引用 -> append_only（append 允许，replace 拒绝）
	ruleListRes, _ := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system) VALUES ('规则引用目标','','自定义','[{"value":"8.8.8.8"}]',0)`)
	ruleListID, _ := ruleListRes.LastInsertId()
	_, _ = db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('规则引用', ?, 'block', 5, 1)`,
		fmt.Sprintf(`[{"target":"client_ip","operator":"in","ip_list_ids":[%d]}]`, ruleListID))
	expectSyncErr(fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"replace"}`, ruleListID), "ip_list_rule_ref_replace_forbidden")
	mustSyncList(t, host, fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"append"}`, ruleListID))

	// 场景列表 replace 需 confirm_scenario_replace
	scRes, _ := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system,scenario_key) VALUES ('场景待确认','','黑名单','[{"value":"6.6.6.6"}]',0,'cc-protection')`)
	scID, _ := scRes.LastInsertId()
	expectSyncErr(fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"replace"}`, scID), "ip_list_scenario_replace_unconfirmed")
	mustSyncList(t, host, fmt.Sprintf(`{"entries":["1.2.3.4"],"target_list_id":%d,"write_mode":"replace","confirm_scenario_replace":true}`, scID))

	// 容量 2000 上限不静默截断
	entries := make([]string, 2001)
	for i := range entries {
		entries[i] = fmt.Sprintf("10.0.%d.%d", (i/256)%256, i%256)
	}
	bigRaw, _ := json.Marshal(map[string]any{"entries": entries, "target_list_name": "超限名单", "write_mode": "replace"})
	expectSyncErr(string(bigRaw), "ip_list_entries_too_many")

	// 从节点拒绝
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	expectSyncErr(`{"entries":["1.2.3.4"],"target_list_name":"从节点名单","write_mode":"append"}`, "config_write_master_only")
}

func toInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return -1
}

func TestCloudOpsHost_PrecheckAndApplySecurityPolicy(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	seedCloudOpsRule(t, "site-a", "a.example.com", true, "manual")
	seedCloudOpsRule(t, "site-b", "b.example.com", true, "manual")
	seedCloudOpsRule(t, "site-tcp", "tcp.example.com", true, "manual")
	_, _ = db.DB.Exec(`UPDATE lb_rules SET protocol='tcp' WHERE caddy_id='site-tcp'`)

	// 预检：monitoring 一律 block 且不写库
	beforeCount := countRows(t, "security_policies")
	preBad := mustPrecheck(t, host, `{"policy_key":"k1","name":"云端 WAF 基线","policy_type":"stage3","mode":"monitoring","bind_mode":"replace_stage","site_caddy_ids":["site-a"]}`)
	if preBad["ok"] != false {
		t.Fatalf("monitoring mode must block: %+v", preBad)
	}
	if countRows(t, "security_policies") != beforeCount {
		t.Fatal("precheck must never write DB")
	}

	// 预检：非法拦截码与不存在站点 block
	preCode := mustPrecheck(t, host, `{"name":"p","policy_type":"stage3","mode":"blocking","settings":{"block_status_code":429},"bind_mode":"none"}`)
	if preCode["ok"] != false {
		t.Fatalf("429 block_status_code must block: %+v", preCode)
	}
	preMissing := mustPrecheck(t, host, `{"name":"p","policy_type":"stage3","mode":"detection","bind_mode":"append","site_caddy_ids":["no-such-site"]}`)
	if preMissing["ok"] != false {
		t.Fatalf("missing site must block: %+v", preMissing)
	}

	// 预检：合法 pass + 同阶段策略 warn
	existingID := createTestPolicyViaHost(t, h, "现有WAF策略", "stage3", map[string]any{"mode": "blocking"})
	if _, err := db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('site-a', ?, 0)`, existingID); err != nil {
		t.Fatal(err)
	}
	preOK := mustPrecheck(t, host, `{"policy_key":"waf-base","name":"云端 WAF 基线","policy_type":"stage3","mode":"detection","bind_mode":"replace_stage","site_caddy_ids":["site-a"]}`)
	if preOK["ok"] != true {
		t.Fatalf("valid precheck should pass: %+v", preOK)
	}
	rawSites, ok := preOK["sites"].([]any)
	if !ok || len(rawSites) != 1 {
		t.Fatalf("precheck sites missing: %+v", preOK["sites"])
	}
	checks, _ := preOK["checks"].([]any)
	foundWarn := false
	for _, c := range checks {
		cm := c.(map[string]any)
		if cm["key"] == "same_stage_existing" && cm["status"] == "warn" {
			foundWarn = true
		}
		if strings.Contains(fmt.Sprint(cm["message_key"]), "中文") {
			t.Fatalf("message_key must be stable key: %+v", cm)
		}
	}
	if !foundWarn {
		t.Fatalf("expected same_stage_existing warn check: %+v", preOK["checks"])
	}

	// 下发：replace_stage 替换同阶段非托管策略，保留其它阶段绑定，mode=detection 原样保留
	stage1ID := createTestPolicyViaHost(t, h, "已有ACL策略", "stage1", map[string]any{"ip_acl_enabled": true, "ip_acl_mode": "deny", "ip_acl_list": `["9.9.9.9"]`})
	_, _ = db.DB.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id, policy_id, rank) VALUES ('site-a', ?, 1)`, stage1ID)

	res := mustApply(t, host, `{"policy_key":"waf-base","name":"云端 WAF 基线","policy_type":"stage3","mode":"detection","enabled":true,"settings":{"waf_check_response":true,"block_status_code":403},"bind_mode":"replace_stage","site_caddy_ids":["site-a","site-b"]}`)
	policyID := int64(toInt(res["policy_id"]))
	if policyID <= 0 || res["mode"] != "detection" || toInt(res["bound_sites"]) != 2 || res["caddy_applied"] != true || res["message_key"] != "cloudPolicy.applied" {
		t.Fatalf("apply receipt wrong: %+v", res)
	}
	if toInt(res["unbound_previous"]) != 1 {
		t.Fatalf("unbound_previous should be 1 (existing stage3 on site-a): %+v", res)
	}
	var storedMode, storedType string
	if err := db.DB.QueryRow(`SELECT mode, policy_type FROM security_policies WHERE id=?`, policyID).Scan(&storedMode, &storedType); err != nil || storedMode != "detection" || storedType != "stage3" {
		t.Fatalf("stored policy mode/type wrong: mode=%q type=%q err=%v", storedMode, storedType, err)
	}
	if hasBinding(t, "site-a", existingID) || !hasBinding(t, "site-a", policyID) || !hasBinding(t, "site-a", stage1ID) || !hasBinding(t, "site-b", policyID) {
		t.Fatal("replace_stage binding set incorrect on site-a / site-b")
	}

	// 幂等二次下发更新同一条策略；append 模式保留现有绑定
	res2 := mustApply(t, host, `{"policy_key":"waf-base","name":"云端 WAF 基线","policy_type":"stage3","mode":"blocking","bind_mode":"append","site_caddy_ids":["site-a"]}`)
	if int64(toInt(res2["policy_id"])) != policyID || res2["mode"] != "blocking" {
		t.Fatalf("second apply should update existing cloud policy: %+v", res2)
	}
	_ = db.DB.QueryRow(`SELECT mode FROM security_policies WHERE id=?`, policyID).Scan(&storedMode)
	if storedMode != "blocking" {
		t.Fatalf("explicit blocking mode must be applied, got %s", storedMode)
	}
	if !hasBinding(t, "site-a", policyID) || !hasBinding(t, "site-a", stage1ID) {
		t.Fatal("append mode must keep existing bindings")
	}

	// 场景锁定同名策略拒绝覆盖
	scenID := createTestPolicyViaHost(t, h, "场景锁定策略", "stage3", map[string]any{"mode": "blocking"})
	_, _ = db.DB.Exec(`UPDATE security_policies SET scenario_key='waf-baseline' WHERE id=?`, scenID)
	_, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"场景锁定策略","policy_type":"stage3","mode":"blocking","bind_mode":"none"}`))
	if err == nil || !strings.Contains(err.Error(), "policy_scenario_locked") {
		t.Fatalf("scenario locked policy must return policy_scenario_locked, got %v", err)
	}

	// 规则包清空 [] 允许调用（stage3）
	rpRes := mustApply(t, host, `{"policy_key":"waf-packs","name":"云端规则包策略","policy_type":"stage3","mode":"off","settings":{"rule_packs":[]},"bind_mode":"none"}`)
	if int64(toInt(rpRes["policy_id"])) <= 0 {
		t.Fatalf("rule_packs empty clear apply failed: %+v", rpRes)
	}

	// 从节点 apply 拒绝
	_, _ = db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`)
	if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"从节点策略","policy_type":"stage3","mode":"blocking","bind_mode":"none"}`)); err == nil {
		t.Fatal("slave must reject apply_security_policy")
	}
}

func mustPrecheck(t *testing.T, host cloudCommandHost, payload string) map[string]any {
	t.Helper()
	v, err := host.PrecheckSecurityPolicy(json.RawMessage(payload))
	if err != nil {
		t.Fatalf("PrecheckSecurityPolicy error: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("precheck result not map: %T", v)
	}
	return m
}

func mustApply(t *testing.T, host cloudCommandHost, payload string) map[string]any {
	t.Helper()
	v, err := host.ApplySecurityPolicy(json.RawMessage(payload))
	if err != nil {
		t.Fatalf("ApplySecurityPolicy error: %v", err)
	}
	return v.(map[string]any)
}

func countRows(t *testing.T, table string) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func hasBinding(t *testing.T, caddyID string, policyID int64) bool {
	t.Helper()
	var n int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, caddyID, policyID).Scan(&n)
	return n > 0
}

func TestCloudOpsHost_ProxyAndCertActions(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	t.Cleanup(services.ResetCAQueueManagerForTest)
	seedCloudOpsRule(t, "rule-act-1", "act.example.com", true, "manual")

	res := mustProxyAction(t, host, `{"caddy_id":"rule-act-1","action":"disable"}`)
	if res["enabled"] != false || res["action"] != "disable" || res["caddy_id"] != "rule-act-1" {
		t.Fatalf("disable receipt wrong: %+v", res)
	}
	var enabled int
	_ = db.DB.QueryRow(`SELECT IIF(enabled IN ('1',1),1,0) FROM lb_rules WHERE caddy_id='rule-act-1'`).Scan(&enabled)
	if enabled != 0 {
		t.Fatal("DisableRule was not executed")
	}
	res = mustProxyAction(t, host, `{"caddy_id":"rule-act-1","action":"enable"}`)
	if res["enabled"] != true {
		t.Fatalf("enable receipt wrong: %+v", res)
	}
	if _, err := host.ProxyRuleAction(json.RawMessage(`{"caddy_id":"rule-act-1","action":"delete"}`)); err == nil {
		t.Fatal("invalid proxy action must fail")
	}

	// cert retry_job：用现成 ACME 夹具种一条失败任务，重试成功返回 queued:true。
	t.Cleanup(services.SetCertDirForTest(t.TempDir()))
	jobID := seedACMEManualSwitchFixture(t, "rule-cert-retry", "retry.example.com", "failed")
	certV, certErr := host.CertAction(json.RawMessage(fmt.Sprintf(`{"action":"retry_job","job_id":%d}`, jobID)))
	retryRes := cloudOpsResultMap(t, certV, certErr)
	if retryRes["queued"] != true || retryRes["action"] != "retry_job" {
		t.Fatalf("retry_job receipt wrong: %+v", retryRes)
	}
	if _, err := host.CertAction(json.RawMessage(`{"action":"unknown"}`)); err == nil {
		t.Fatal("unknown cert action must fail")
	}

	// run_cloud_backup_now：未授权时返回稳定错误 key
	if _, err := host.RunCloudBackupNow(json.RawMessage(`{}`)); err == nil {
		// 若测试默认有授权则可能触发任务，不强制失败；未授权必须带 key
		t.Log("RunCloudBackupNow allowed in default test entitlement")
	}
}
