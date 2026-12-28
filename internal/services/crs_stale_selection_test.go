package services

// CRS 更新后的策略对账（约定：库更新后已配置的策略仍正常生效，失效必须可见）。
// CRS 更新可能改名 / 剔除规则组或规则：策略仍引用时，该部分保护静默失效——
//   - 所选组号 / 规则 ID 已不存在 → 渲染侧跳过（不留空 Include）；
//   - 排除的规则已不存在     → 排除自然落空（行为回到「不排除」）；
// 两类都必须进「选择已失效」判定，供列表标记（crs_stale_selections）与更新后留痕。

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/taskengine"
)

// Given 索引里有组 20 / 42（夹具）
// When 判定选择与排除
// Then 只看形态可判定的条目（两位组号 / 六位规则 ID）；遗留文件名、区间等其它形态不判
// 失效（它们另有渲染侧的防御跳过，不属「库更新后消失」）。
func TestCRSStaleSelections_coversGroupsRuleIDsAndExclusions(t *testing.T) {
	scopedExclusionFixture(t)
	index := GetCRSRuleIndex()
	cases := []struct {
		name, groups, excluded string
		want                   bool
	}{
		{"全部仍在", `["20","942100"]`, `[{"target":"920100","scope":"all"}]`, false},
		{"所选组号已消失", `["99"]`, `[]`, true},
		{"所选规则 ID 已消失", `["999999"]`, `[]`, true},
		{"排除的规则 ID 已消失", `["20"]`, `[{"target":"999999","scope":"all"}]`, true},
		{"排除的组号已消失", `[]`, `[{"target":"99","scope":"all"}]`, true},
		{"旧格式排除条目已消失", `["20"]`, `["999999"]`, true},
		{"仅排除失效、未选任何组", `[]`, `[{"target":"99","scope":"ip","ips":"10.0.0.1"}]`, true},
		{"遗留文件名形态不判失效", `["20"]`, `[{"target":"REQUEST-942-APPLICATION-ATTACK-SQLI.conf","scope":"all"}]`, false},
		{"条目带空白", `[" 99 "]`, `[]`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := CRSStaleSelections(json.RawMessage(c.groups), json.RawMessage(c.excluded), index); got != c.want {
				t.Fatalf("CRSStaleSelections(groups=%s excluded=%s)=%v, want %v", c.groups, c.excluded, got, c.want)
			}
		})
	}
}

// Given 索引不可用、载荷畸形或为空
// When 判定
// Then 一律不判失效（存在性与畸形是两条正交防线；畸形由保存校验拦）。
func TestCRSStaleSelections_tolerantOfNilAndMalformed(t *testing.T) {
	index := &CRSRuleIndex{}
	for _, raw := range []json.RawMessage{nil, json.RawMessage(``), json.RawMessage(`not json`), json.RawMessage(`{}`)} {
		if CRSStaleSelections(raw, json.RawMessage(`[]`), index) || CRSStaleSelections(json.RawMessage(`[]`), raw, index) {
			t.Fatalf("畸形载荷 %q 不得判失效", raw)
		}
	}
	if CRSStaleSelections(json.RawMessage(`["99"]`), json.RawMessage(`[]`), nil) {
		t.Fatal("索引不可用（nil）不得判失效")
	}
}

// Given 原有的「只看选择」判定
// When 排除里有失效条目而选择全部有效
// Then 原函数仍为 false（它的口径不变，调用方按需选用）；统一判定为 true。
func TestCRSStaleSelections_legacyHelperKeepsGroupsOnlyScope(t *testing.T) {
	scopedExclusionFixture(t)
	index := GetCRSRuleIndex()
	if CRSStaleGroupSelections(json.RawMessage(`["20"]`), index) {
		t.Fatal("选择全部有效时原判定应为 false")
	}
	if !CRSStaleSelections(json.RawMessage(`["20"]`), json.RawMessage(`[{"target":"99","scope":"all"}]`), index) {
		t.Fatal("排除含失效条目时统一判定应为 true")
	}
}

// Given 策略所选的组号在当前规则库里已不存在
// When 渲染
// Then 不输出该组的 Include 行——与失效规则 ID 的跳过同口径。此前只写一行 WARN 然后照样
// 输出 Include，留下一条匹配零文件的空引用（该组保护静默失效）。
func TestBuildCorazaDirectives_staleGroupEmitsNoIncludeLine(t *testing.T) {
	scopedExclusionFixture(t)
	policy := &models.SecurityPolicy{AnomalyThreshold: 5, Mode: "blocking", CRSRuleGroups: json.RawMessage(`["99"]`)}
	directives := mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"))
	if strings.Contains(directives, "REQUEST-999-*.conf") {
		t.Fatalf("失效组号不得输出空 Include 行:\n%s", directives)
	}
	// 回归形状：仍存在的组照常输出。
	policy.CRSRuleGroups = json.RawMessage(`["20","99"]`)
	directives = mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"))
	if !strings.Contains(directives, "Include /app/waf/crs/rules/REQUEST-920-*.conf\n") {
		t.Fatalf("仍存在的组必须照常 Include:\n%s", directives)
	}
	if strings.Contains(directives, "REQUEST-999-*.conf") {
		t.Fatalf("混合选择里失效组号仍不得输出:\n%s", directives)
	}
}

// Given 两个启用的策略：一个选了已消失的组、另一个排除已消失的规则；第三个策略一切正常
// When CRS 更新成功后对账
// Then 更新日志按策略各留一行 WARN，点名失效条目；正常策略不产生日志行。
func TestLogStaleCRSSelectionsAfterUpdate_logsPerPolicy(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	scopedExclusionFixture(t)
	seedCRSPolicy(t, "选了已消失的组", "blocking", `["99","20"]`, `[]`)
	seedCRSPolicy(t, "排除了已消失的规则", "blocking", `["20"]`, `[{"target":"999999","scope":"all"}]`)
	seedCRSPolicy(t, "一切正常", "blocking", `["20"]`, `[{"target":"920100","scope":"all"}]`)

	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())

	data, err := os.ReadFile(taskengine.TaskLogPath("crs"))
	if err != nil {
		t.Fatalf("read crs update log: %v", err)
	}
	log := string(data)
	for _, want := range []string{"选了已消失的组", "99", "排除了已消失的规则", "999999"} {
		if !strings.Contains(log, want) {
			t.Fatalf("对账行缺 %q，log:\n%s", want, log)
		}
	}
	if strings.Contains(log, "一切正常") {
		t.Fatalf("正常的策略不应出现在对账行，log:\n%s", log)
	}
	// 仍存在的条目不点名（20 仍在，不应作为失效条目出现）。
	if strings.Contains(log, "失效条目：20、") || strings.Contains(log, "失效条目：20 ") {
		t.Fatalf("仍存在的条目不应被报为失效，log:\n%s", log)
	}
}

// Given 策略关闭 / 停用，或所有选择都仍有效
// When 对账
// Then 不写任何行——健康更新零噪音，关闭的策略不构成「规则失效」。
func TestLogStaleCRSSelectionsAfterUpdate_silentWhenNothingIsStale(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	scopedExclusionFixture(t)
	// 两个排除条件分开造，才能分别钉住「按 enabled 过滤」与「按 mode 过滤」：
	// 停用但模式仍是 blocking（只靠 enabled=0 被排除）；启用但 CRS 关闭（只靠 mode=off）。
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, enabled, mode, crs_rule_groups, crs_excluded_rules, policy_type) VALUES ('策略已停用', 0, 'blocking', '["99"]', '[]', '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, enabled, mode, crs_rule_groups, crs_excluded_rules, policy_type) VALUES ('CRS已关闭', 1, 'off', '["99"]', '[]', '')`); err != nil {
		t.Fatal(err)
	}
	seedCRSPolicy(t, "一切正常", "blocking", `["20"]`, `[]`)

	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())

	if data, err := os.ReadFile(taskengine.TaskLogPath("crs")); err == nil && len(data) > 0 {
		t.Fatalf("无失效时不应写对账行（停用 / 关闭的策略不构成规则失效），log:\n%s", data)
	}
}

func seedCRSPolicy(t *testing.T, name, mode, groups, excluded string) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, enabled, mode, crs_rule_groups, crs_excluded_rules, policy_type) VALUES (?, 1, ?, ?, ?, '')`, name, mode, groups, excluded); err != nil {
		t.Fatalf("seed policy %s: %v", name, err)
	}
}

// 接线守卫：CRS 更新成功（版本行落地 = 新库生效）后必须对账——写了函数忘了接线，
// 更新后策略失效仍是静默的。「已是最新」分支库未变化，不得调用（重复上报是噪音）。
func TestCRSUpdate_successPathCallsStaleSelectionReconcile(t *testing.T) {
	src, err := os.ReadFile("crsupdate.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), "reconcileCRSAfterUpdate()"); n != 1 {
		t.Fatalf("crsupdate.go 调用对账 %d 处, want 1（更新成功收口点）", n)
	}
	// 调用必须落在「CRS 已更新到」成功行之后（新库已生效）。
	successAt := strings.Index(string(src), `WriteCRSUpdateLog("INFO", string(CRSStatusSuccess)`)
	callAt := strings.Index(string(src), "reconcileCRSAfterUpdate()")
	if successAt < 0 || callAt < successAt {
		t.Fatalf("对账必须在更新成功行之后调用（successAt=%d callAt=%d）", successAt, callAt)
	}
	// 失败 / 取消 / 已是最新分支不得调用：成功行之后到函数结束只应出现一次。
	tail := string(src)[callAt:]
	if strings.Count(tail, "reconcileCRSAfterUpdate()") != 1 {
		t.Fatal("reconcileCRSAfterUpdate() 在成功点之后不得再被调用")
	}
}

// 列表标记必须用统一判定：排除的规则失效同样让该行显示「规则已失效」（否则用户
// 看不到「排除落空 → 规则恢复拦截」这一行为变化）。
func TestPolicySummary_staleFlagUsesUnifiedPredicate(t *testing.T) {
	src, err := os.ReadFile("../handlers/security.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "CRSStaleSelections(p.CRSRuleGroups, p.CRSExcludedRules, crsIndex)") {
		t.Fatal("策略列表的 crs_stale_selections 必须由 CRSStaleSelections（含排除规则）计算")
	}
	if strings.Contains(string(src), "CRSStaleGroupSelections(p.CRSRuleGroups, crsIndex)") {
		t.Fatal("策略列表不得再用只看选择的旧判定")
	}
}

// Given 场景意图：Web 攻击防护已启用并单条排除，其中一个规则 ID 已不在当前规则索引
// When CRS 更新成功后对账
// Then 更新日志留一行 WARN，点名场景与失效的规则 ID（补查场景意图——策略之外的第二类引用方）。
func TestLogStaleCRSSelectionsAfterUpdate_coversScenarioIntentExclusions(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	scopedExclusionFixture(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["999999","920100"]}`)
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save intent: %v", err)
	}

	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())

	data, err := os.ReadFile(taskengine.TaskLogPath("crs"))
	if err != nil {
		t.Fatalf("read crs update log: %v", err)
	}
	log := string(data)
	for _, want := range []string{models.SecurityScenarioWebAttack, "999999"} {
		if !strings.Contains(log, want) {
			t.Fatalf("对账行缺 %q，log:\n%s", want, log)
		}
	}
	if strings.Contains(log, "失效条目：920100") {
		t.Fatalf("仍存在的条目不应被报为失效，log:\n%s", log)
	}
}

// Given 场景未启用，或意图 JSON 损坏；或场景排除的规则全部仍存在
// When 对账
// Then 不写任何行——未启用的场景不构成「规则失效」；坏意图不得让对账 panic。
func TestLogStaleCRSSelectionsAfterUpdate_silentForDisabledOrBrokenIntent(t *testing.T) {
	newTaskLogDir(t)
	newWireTestEngine(t)
	scopedExclusionFixture(t)
	intent := models.DefaultSecurityScenarioIntent()
	// 显式置 false 才是「未启用」；Enabled 空 map 时目录 DefaultOn=true 的 webAttack 视为启用（与场景开关同源）。
	intent.Enabled[models.SecurityScenarioWebAttack] = false
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["999999"]}`)
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save intent: %v", err)
	}
	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())
	if data, _ := os.ReadFile(taskengine.TaskLogPath("crs")); strings.Contains(string(data), "999999") {
		t.Fatalf("未启用的场景不应出现在对账行，log:\n%s", string(data))
	}
	// 畸形：意图 state 不是合法 JSON。
	if _, err := db.DB.Exec(`UPDATE security_scenario_state SET state='{not json' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())
	// 全部仍存在 → 零行。
	intent.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"excluded_rule_ids":["920100"]}`)
	intent.Enabled[models.SecurityScenarioWebAttack] = true
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save intent: %v", err)
	}
	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())
	if data, _ := os.ReadFile(taskengine.TaskLogPath("crs")); strings.Contains(string(data), "920100") {
		t.Fatalf("仍存在的条目不应被报为失效，log:\n%s", string(data))
	}
}
