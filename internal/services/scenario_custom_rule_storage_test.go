package services

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 场景只是交互与模板入口：Apply 后自定义规则必须真实落入 security_custom_rules 表，
// 策略 custom_rules 存库表 ID 数组引用，规则集列表与 PanelGuard 读同一份事实。
func TestScenarioCustomRules_MaterializedToRuleTableOnApply(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "caddy-cr-hotlink", "http", "shop.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true

	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply hotlink+csrf: %v", err)
	}

	rows, err := db.DB.Query(`SELECT id, COALESCE(scenario_key,''), COALESCE(name,'') FROM security_custom_rules WHERE COALESCE(scenario_key,'') != '' ORDER BY id`)
	if err != nil {
		t.Fatalf("query materialized scenario custom rules: %v", err)
	}
	defer rows.Close()
	gotScenarios := map[string][]int64{}
	for rows.Next() {
		var id int64
		var sk, name string
		if err := rows.Scan(&id, &sk, &name); err != nil {
			t.Fatalf("scan custom rule: %v", err)
		}
		gotScenarios[sk] = append(gotScenarios[sk], id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows err: %v", err)
	}
	if len(gotScenarios[models.SecurityScenarioHotlink]) == 0 {
		t.Fatalf("expected hotlink custom rules in security_custom_rules table, got %+v", gotScenarios)
	}
	if len(gotScenarios[models.SecurityScenarioCSRF]) == 0 {
		t.Fatalf("expected csrf custom rules in security_custom_rules table, got %+v", gotScenarios)
	}

	// 托管策略行 custom_rules 必须是库表 ID 数组，且每个 ID 都在库表中真实存在（防盗链/CSRF 各 1 行跨站共用策略）。
	pRows, err := db.DB.Query(`SELECT id, custom_rules FROM security_policies WHERE COALESCE(scenario_key,'') IN ('hotlink','csrf')`)
	if err != nil {
		t.Fatalf("query siteRule policies: %v", err)
	}
	defer pRows.Close()
	checked := 0
	for pRows.Next() {
		var pid int64
		var raw string
		if err := pRows.Scan(&pid, &raw); err != nil {
			t.Fatalf("scan policy custom_rules: %v", err)
		}
		var ids []int
		if err := json.Unmarshal([]byte(raw), &ids); err != nil || len(ids) == 0 {
			t.Fatalf("siteRule policy #%d custom_rules must be non-empty DB ID array, got %s (err=%v)", pid, raw, err)
		}
		for _, id := range ids {
			var cnt int
			if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE id=?`, id).Scan(&cnt); err != nil || cnt != 1 {
				t.Fatalf("policy #%d references custom rule id=%d missing from table", pid, id)
			}
		}
		checked++
	}
	if checked != 2 {
		t.Fatalf("expected 2 shared hotlink/csrf policy rows created, got %d", checked)
	}

	// 幂等：重复 Apply 不得重复新增库表规则行。
	countBefore := 0
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE COALESCE(scenario_key,'') != ''`).Scan(&countBefore)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("re-apply: %v", err)
	}
	countAfter := 0
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE COALESCE(scenario_key,'') != ''`).Scan(&countAfter)
	if countAfter != countBefore {
		t.Fatalf("re-apply must be idempotent on security_custom_rules: before=%d after=%d", countBefore, countAfter)
	}
}

func TestScenarioCustomRules_CloseRemovesUnreferencedScenarioRules(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 2, "caddy-cr-close", "http", "close.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply on: %v", err)
	}

	// 关闭防盗链，保留 CSRF。
	intent.Enabled[models.SecurityScenarioHotlink] = false
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply hotlink off: %v", err)
	}

	var hotlinkLeft int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE COALESCE(scenario_key,'')='hotlink'`).Scan(&hotlinkLeft); err != nil {
		t.Fatalf("count hotlink rules: %v", err)
	}
	if hotlinkLeft != 0 {
		t.Fatalf("closing hotlink must remove its unreferenced scenario custom rules, got %d left", hotlinkLeft)
	}
	var csrfLeft int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE COALESCE(scenario_key,'')='csrf'`).Scan(&csrfLeft); err != nil {
		t.Fatalf("count csrf rules: %v", err)
	}
	if csrfLeft == 0 {
		t.Fatal("csrf scenario rule rows must remain while csrf is enabled")
	}
}

func TestScenarioCustomRules_PanelGuardAndScenarioKeysReadTable(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 3, "caddy-cr-guard", "http", "guard.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioAdminProtect] = true
	intent.Params[models.SecurityScenarioAdminProtect] = json.RawMessage(`{"allowed_addresses":["203.0.113.0/24"]}`)
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true

	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply adminProtect+hotlink+csrf: %v", err)
	}

	// PanelGuard 为平台原生守卫，直读意图 allowed_addresses：必须拿到允许地址且零网站策略行。
	snap := CurrentPanelGuardSnapshot()
	if !snap.Enabled {
		t.Fatal("panel guard must be enabled after adminProtect apply with allowed addresses")
	}
	found := false
	for _, e := range snap.Entries {
		if strings.TrimSpace(e) == "203.0.113.0/24" {
			found = true
		}
	}
	if !found {
		t.Fatalf("panel guard entries must include 203.0.113.0/24 from intent params, got %v", snap.Entries)
	}

	// 场景策略行 scenario_key 与库表自定义规则一致：防盗链行归属 hotlink、CSRF 行归属 csrf（各引用 1 个真实规则 ID）。
	for _, tc := range []struct{ policyKey, wantRuleSK string }{
		{models.SecurityScenarioHotlink, models.SecurityScenarioHotlink},
		{models.SecurityScenarioCSRF, models.SecurityScenarioCSRF},
	} {
		r := db.DB.QueryRow(`SELECT id, custom_rules FROM security_policies WHERE COALESCE(scenario_key,'')=? ORDER BY id LIMIT 1`, tc.policyKey)
		var pid int64
		var raw string
		if err := r.Scan(&pid, &raw); err != nil {
			t.Fatalf("scan %s policy row: %v", tc.policyKey, err)
		}
		var ids []int
		if err := json.Unmarshal([]byte(raw), &ids); err != nil || len(ids) != 1 {
			t.Fatalf("%s policy row should reference 1 shared DB custom rule id, got %s", tc.policyKey, raw)
		}
		row := scenarioPolicyRowByID(t, pid)
		keys := PolicyCarriedScenarioKeys(row)
		found := false
		for _, k := range keys {
			if k == tc.wantRuleSK {
				found = true
			}
		}
		if !found {
			t.Fatalf("PolicyCarriedScenarioKeys for %s row must include %s from table scenario_key, got %v", tc.policyKey, tc.wantRuleSK, keys)
		}
	}
}

func TestScenarioCustomRules_CloseAllSiteRulesRemovesRulesFromTable(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 31, "caddy-cr-allclose", "http", "allclose.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioHotlink] = true
	intent.Enabled[models.SecurityScenarioCSRF] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply on: %v", err)
	}
	var before int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE COALESCE(scenario_key,'') IN ('hotlink','csrf')`).Scan(&before)
	if before == 0 {
		t.Fatal("expected materialized hotlink/csrf rules after enabling")
	}

	// 全关防盗链与 CSRF：规则集里不得残留不可删的只读场景规则。
	intent.Enabled[models.SecurityScenarioHotlink] = false
	intent.Enabled[models.SecurityScenarioCSRF] = false
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply all off: %v", err)
	}
	var after int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules WHERE COALESCE(scenario_key,'') IN ('hotlink','csrf')`).Scan(&after); err != nil {
		t.Fatalf("count after close: %v", err)
	}
	if after != 0 {
		t.Fatalf("closing all site-rule scenarios must clean up scenario custom rule rows, got %d left", after)
	}
}

func TestScenarioCustomRules_CopyOnWriteProtectsDuplicatedPolicyRefs(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 32, "caddy-cr-cow", "http", "cow.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioSensitiveFiles] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply sensitiveFiles: %v", err)
	}
	var policyID int64
	var customRaw string
	if err := db.DB.QueryRow(`SELECT id, custom_rules FROM security_policies WHERE COALESCE(scenario_key,'')='sensitiveFiles' ORDER BY id LIMIT 1`).Scan(&policyID, &customRaw); err != nil {
		t.Fatalf("load sensitiveFiles policy: %v", err)
	}
	var ids []int
	if err := json.Unmarshal([]byte(customRaw), &ids); err != nil || len(ids) == 0 {
		t.Fatalf("expected DB id array custom_rules, got %s", customRaw)
	}
	ruleID := ids[0]
	var origCond string
	_ = db.DB.QueryRow(`SELECT conditions FROM security_custom_rules WHERE id=?`, ruleID).Scan(&origCond)

	// 用户「复制」托管策略为自建策略，引用同一个库表规则 ID。
	_, err = db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, custom_rules, scenario_key) VALUES ('用户复制的自建策略', 'custom_only', 'stage3', 1, ?, '')`, customRaw)
	if err != nil {
		t.Fatalf("seed copied custom policy: %v", err)
	}

	// 改变场景敏感文件类别参数使规则正则变化后重新 Apply。
	intent.Params[models.SecurityScenarioSensitiveFiles] = json.RawMessage(`{"categories":["env"]}`)
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("re-apply with changed categories: %v", err)
	}

	// 自建策略仍引用原规则 ID，且原规则行内容未被场景改写。
	var copiedRaw, nowCond string
	if err := db.DB.QueryRow(`SELECT custom_rules FROM security_policies WHERE name='用户复制的自建策略'`).Scan(&copiedRaw); err != nil {
		t.Fatalf("load copied policy: %v", err)
	}
	if copiedRaw != customRaw {
		t.Fatalf("copied custom policy custom_rules must stay unchanged %s, got %s", customRaw, copiedRaw)
	}
	if err := db.DB.QueryRow(`SELECT conditions FROM security_custom_rules WHERE id=?`, ruleID).Scan(&nowCond); err != nil {
		t.Fatalf("original rule row must still exist for copied policy: %v", err)
	}
	if nowCond != origCond {
		t.Fatalf("original rule content referenced by user policy must not be rewritten by scenario apply: before=%s after=%s", origCond, nowCond)
	}
}

func TestScenarioCustomRules_SameNameUserRuleNotConfusedAndBadRefFailsClosed(t *testing.T) {
	scenarioTestEnv(t)

	// 用户自建一条名字恰好叫 scenario.hotlink 的普通规则（scenario_key=''）。
	res, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled, scenario_key) VALUES (?, '[]', 'block', 5, 1, '')`, scenarioRuleNameHotlink)
	if err != nil {
		t.Fatalf("insert user rule: %v", err)
	}
	uid, _ := res.LastInsertId()
	p := &models.SecurityPolicy{ScenarioKey: "siteRule", CustomRules: json.RawMessage("[" + strconv.FormatInt(uid, 10) + "]")}
	if scenarioSiteRuleHasRule(p, scenarioRuleNameHotlink) {
		t.Fatal("user custom rule with identical name must not be treated as scenario hotlink rule")
	}

	// collectPolicyCustomRuleRefs 遇畸形 custom_rules 载荷必须返回 error（fail-closed），绝不返回残缺引用集。
	_, err = db.DB.Exec(`INSERT INTO security_policies (name, policy_type, enabled, custom_rules) VALUES ('坏引用策略', 'stage3', 1, '{"bad":1}')`)
	if err != nil {
		t.Fatalf("insert malformed policy: %v", err)
	}
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	if _, err := collectPolicyCustomRuleRefs(tx); err == nil {
		t.Fatal("collectPolicyCustomRuleRefs must fail closed on malformed custom_rules payload")
	}
}

func TestScenarioCustomRules_StartupMaterializeKeepsManagedHashConsistent(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 41, "caddy-cr-hash", "http", "hash.example.com")

	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	intent.Enabled[models.SecurityScenarioSensitiveFiles] = true
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply sensitiveFiles: %v", err)
	}
	tmpl, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioSensitiveFiles, intent)
	if err != nil || len(tmpl) == 0 {
		t.Fatalf("build template: %v", err)
	}
	mh := SecurityScenarioManagedHash(models.SecurityScenarioSensitiveFiles, tmpl[0])

	// 模拟升级前老库形态：策略 custom_rules 存内嵌对象数组，managed_hash 保持 Apply 真实写入值。
	var pid int64
	if err := db.DB.QueryRow(`SELECT id, managed_hash FROM security_policies WHERE COALESCE(scenario_key,'')='sensitiveFiles' ORDER BY id LIMIT 1`).Scan(&pid, &mh); err != nil {
		t.Fatalf("find sensitiveFiles policy: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE security_policies SET custom_rules=? WHERE id=?`, string(tmpl[0].CustomRules), pid); err != nil {
		t.Fatalf("restore inline object custom_rules: %v", err)
	}

	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := materializeInlineScenarioCustomRulesForExistingRows(tx); err != nil {
		tx.Rollback()
		t.Fatalf("materializeInlineScenarioCustomRulesForExistingRows: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}

	var gotRaw, gotHash string
	_ = db.DB.QueryRow(`SELECT custom_rules, managed_hash FROM security_policies WHERE id=?`, pid).Scan(&gotRaw, &gotHash)
	var ids []int
	if err := json.Unmarshal([]byte(gotRaw), &ids); err != nil || len(ids) == 0 {
		t.Fatalf("expected ID array after startup materialize, got %s", gotRaw)
	}
	row := scenarioPolicyRowByID(t, pid)
	if row == nil {
		t.Fatal("row not found after materialize")
	}
	if SecurityScenarioIsCustomized(models.SecurityScenarioSensitiveFiles, *row) {
		t.Fatalf("materialized row must not be flagged customized: stored hash=%s recomputed mismatch", gotHash)
	}
}
