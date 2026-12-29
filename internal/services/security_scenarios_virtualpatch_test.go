package services

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// 虚拟补丁场景：一张卡片管理 Lazy 规则库里的全部商业规则。落地为一条
// custom_only 策略并带规则库选择——只跑规则库，不加载内置规则库。
func TestSecurityScenarioCatalog_virtualPatchEntry(t *testing.T) {
	entry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioVirtualPatch)
	if !ok {
		t.Fatalf("the virtual-patch scenario must be catalogued under key %q", models.SecurityScenarioVirtualPatch)
	}
	if entry.Tab != models.SecurityScenarioTabProtect || !entry.HasCard {
		t.Fatalf("virtual patch is a card on the protect tab: %+v", entry)
	}
	// 默认不推荐开启：本场景需要专业版授权，无授权时应用层拒绝新打开
	//（早期裁定「默认开」的前提是社区版静默空转，已被「无授权不允许开启」
	// 取代——两者不能同时成立，以最新裁定为准）。
	if entry.DefaultOn {
		t.Fatal("virtual patch must not be on by default: it requires a pro license")
	}
	if entry.SupportsTCP {
		t.Fatal("rule libraries need HTTP semantics; the scenario must not support TCP sites")
	}
	if len(entry.Produces) != 1 || entry.Produces[0] != SecurityScenarioProduceRulePacks {
		t.Fatalf("virtual patch produces exactly one rule-pack policy, got %v", entry.Produces)
	}
	// 设置项 = 拦截响应、拦截页、规则包仅检测开关与拦截状态码（规则选择归规则弹框）。
	if len(entry.Settings) != 4 || entry.Settings[0] != ScenarioSettingBlockResponseMode || entry.Settings[1] != ScenarioSettingBlockPage || entry.Settings[2] != ScenarioSettingDetectionOnly || entry.Settings[3] != ScenarioSettingBlockStatusCode {
		t.Fatalf("virtual patch settings should be [block_response_mode block_page detection_only block_status_code], got %v", entry.Settings)
	}
	if entry.SharesPolicyWith != "" {
		t.Fatalf("virtual patch has its own managed policy; it shares with nobody, got %q", entry.SharesPolicyWith)
	}
}

func virtualPackCatalog() []entitlement.RulePackInfo {
	return []entitlement.RulePackInfo{
		{PackID: "pack-cve-virtual-patches", NameZH: "Lazy 虚拟补丁库", NameEN: "Lazy Virtual Patch Library", Version: "1", Rules: []entitlement.RuleMeta{
			{RuleID: "98011", NameZH: "Log4j2", NameEN: "Log4j2", Severity: "critical", CVEIDs: []string{"CVE-2021-44228"}},
			{RuleID: "98031", NameZH: "Spring", NameEN: "Spring", Severity: "high"},
		}},
		{PackID: "pack-commercial-crs-pro", NameZH: "Lazy 商业 WAF 规则集", NameEN: "Lazy Commercial WAF", Version: "1", Rules: []entitlement.RuleMeta{
			{RuleID: "99001", NameZH: " scanners", NameEN: "scanners", Severity: "medium"},
		}},
	}
}

func decodePackSelections(t *testing.T, raw string) []entitlement.RulePackSelection {
	t.Helper()
	if raw == "" {
		t.Fatal("the managed policy must carry rule_pack_refs")
	}
	var out []entitlement.RulePackSelection
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("rule_pack_refs is not a selection array: %v (%s)", err, raw)
	}
	return out
}

// 默认：已安装的每个库一条选择、库内全部规则选中（只记关掉的，不记选中的）。
func TestSecurityScenarioTemplatesVirtualPatch_defaultSelectsEveryInstalledPack(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplatesForPacks(models.SecurityScenarioVirtualPatch, models.SecurityScenarioIntent{}, virtualPackCatalog())
	if err != nil {
		t.Fatalf("template: %v", err)
	}
	if len(policies) != 1 {
		t.Fatalf("virtual patch lands as exactly one policy, got %d", len(policies))
	}
	p := policies[0]
	if p.Name != db.SecurityScenarioPolicyNameVirtualPatch {
		t.Fatalf("policy name = %q, want %q", p.Name, db.SecurityScenarioPolicyNameVirtualPatch)
	}
	if p.Mode != "custom_only" {
		t.Fatalf("mode = %q, want custom_only (only rule libraries, no built-in rule set)", p.Mode)
	}
	if string(p.CRSRuleGroups) != "[]" && string(p.CRSRuleGroups) != "" {
		t.Fatalf("the policy must not carry built-in rule set groups, got %s", p.CRSRuleGroups)
	}
	if p.PolicyType != models.PolicyTypeStage3 {
		t.Fatalf("policy type = %q, want the WAF stage so the engine carries rule libraries", p.PolicyType)
	}
	sels := decodePackSelections(t, p.RulePackRefs)
	if len(sels) != 2 {
		t.Fatalf("one selection per installed library, got %d: %s", len(sels), p.RulePackRefs)
	}
	byID := map[string]entitlement.RulePackSelection{}
	for _, s := range sels {
		byID[s.PackID] = s
	}
	for _, packID := range []string{"pack-cve-virtual-patches", "pack-commercial-crs-pro"} {
		s, ok := byID[packID]
		if !ok {
			t.Fatalf("installed library %s must be selected: %+v", packID, sels)
		}
		if len(s.SelectedRules) != 0 || len(s.ExcludedRules) != 0 || len(s.SelectedGroups) != 0 {
			t.Fatalf("default is every rule on: selection must be empty (= all), got %+v", s)
		}
	}
}

// 关闭：整库关闭 = 不为它写选择；单条关闭 = 进该库的排除清单。
func TestSecurityScenarioTemplatesVirtualPatch_honoursDisabledPacksAndRules(t *testing.T) {
	intent := models.SecurityScenarioIntent{Params: map[string]json.RawMessage{
		models.SecurityScenarioVirtualPatch: json.RawMessage(`{"disabled_packs":["pack-commercial-crs-pro"],"excluded_rules":{"pack-cve-virtual-patches":["98031"]}}`),
	}}
	policies, err := SecurityScenarioPolicyTemplatesForPacks(models.SecurityScenarioVirtualPatch, intent, virtualPackCatalog())
	if err != nil {
		t.Fatalf("template: %v", err)
	}
	sels := decodePackSelections(t, policies[0].RulePackRefs)
	if len(sels) != 1 || sels[0].PackID != "pack-cve-virtual-patches" {
		t.Fatalf("a disabled library gets no selection: %+v", sels)
	}
	excl := sels[0].ExcludedRules
	if len(excl) != 1 || excl[0].RuleID != "98031" {
		t.Fatalf("a switched-off rule goes into that library's exclusion list: %+v", excl)
	}
}

// 未安装的库不出现在选择里（社区版或未同步时产零策略 = 场景不动作，不报错）。
func TestSecurityScenarioTemplatesVirtualPatch_nothingInstalledProducesNoPolicy(t *testing.T) {
	policies, err := SecurityScenarioPolicyTemplatesForPacks(models.SecurityScenarioVirtualPatch, models.SecurityScenarioIntent{}, nil)
	if err != nil {
		t.Fatalf("community edition must not error: %v", err)
	}
	if len(policies) != 0 {
		t.Fatalf("without an installed library the scenario produces no policy, got %d", len(policies))
	}
}

// 畸形：关闭清单里引用未安装的库可以忽略（库被卸载后意图仍合法）；规则 ID 不在该库里报参数无效。
func TestSecurityScenarioTemplatesVirtualPatch_unknownRuleIsRejected(t *testing.T) {
	intent := models.SecurityScenarioIntent{Params: map[string]json.RawMessage{
		models.SecurityScenarioVirtualPatch: json.RawMessage(`{"disabled_packs":["pack-not-installed"],"excluded_rules":{"pack-cve-virtual-patches":["99999"]}}`),
	}}
	_, err := SecurityScenarioPolicyTemplatesForPacks(models.SecurityScenarioVirtualPatch, intent, virtualPackCatalog())
	if err == nil {
		t.Fatal("excluding a rule id that is not in the library must be rejected")
	}
	verr, ok := err.(*ValidationError)
	if !ok || verr.Key != "security.scenarioParamInvalid" {
		t.Fatalf("want a validation error with key security.scenarioParamInvalid, got %#v", err)
	}
}

func virtualPatchOnIntent(excluded string) models.SecurityScenarioIntent {
	params := map[string]json.RawMessage{}
	if excluded != "" {
		params[models.SecurityScenarioVirtualPatch] = json.RawMessage(excluded)
	}
	return models.SecurityScenarioIntent{Enabled: map[string]bool{models.SecurityScenarioVirtualPatch: true}, Params: params}
}

// 应用必须把规则库选择落库：模板产出了选择，应用层不存就等于「看起来能选、应用后不生效」。
func TestSecurityScenarioApplyVirtualPatch_persistsRulePackSelection(t *testing.T) {
	scenarioTestEnv(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", catalog: virtualPackCatalog()})
	seedScenarioSite(t, 1, "lb_vp", "http", "vp.example.test")

	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(""), false, 1); err != nil {
		t.Fatalf("apply: %v", err)
	}
	ids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)
	if len(ids) != 1 {
		t.Fatalf("virtual patch must land as one managed policy, got %d", len(ids))
	}
	row := scenarioPolicyRowByID(t, ids[0])
	sels := decodePackSelections(t, row.RulePackRefs)
	if len(sels) != 2 {
		t.Fatalf("the stored policy must carry a selection per installed library, got %d (%q)", len(sels), row.RulePackRefs)
	}
	if row.Mode != "custom_only" {
		t.Fatalf("stored mode = %q, want custom_only", row.Mode)
	}
}

// 应用必须把拦截响应方式落库到策略行：开启 json 生效，回退 auto 也生效（不只改本地参数而策略行不变）。
func TestSecurityScenarioApplyVirtualPatch_blockResponseModePersistsAndReverts(t *testing.T) {
	scenarioTestEnv(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", catalog: virtualPackCatalog()})
	seedScenarioSite(t, 1, "lb_vp_bm", "http", "vp-bm.example.test")

	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(`{"block_response_mode":"json"}`), false, 1); err != nil {
		t.Fatalf("apply json: %v", err)
	}
	ids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)
	if len(ids) != 1 {
		t.Fatalf("virtual patch managed rows = %d, want 1", len(ids))
	}
	if got := scenarioPolicyRowByID(t, ids[0]).BlockResponseMode; got != "json" {
		t.Fatalf("落库 block_response_mode = %q, want json（改了拦截响应必须写进策略行）", got)
	}

	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(`{"block_response_mode":"auto"}`), false, 1); err != nil {
		t.Fatalf("apply auto: %v", err)
	}
	if got := scenarioPolicyRowByID(t, ids[0]).BlockResponseMode; got != "auto" {
		t.Fatalf("回退后 block_response_mode = %q, want auto", got)
	}
}

// 关掉一条规则再应用：托管哈希随选择变化，行被原地更新（不是「无变化」被跳过）。
func TestSecurityScenarioApplyVirtualPatch_switchingARuleOffUpdatesTheRow(t *testing.T) {
	scenarioTestEnv(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", catalog: virtualPackCatalog()})
	seedScenarioSite(t, 1, "lb_vp", "http", "vp.example.test")

	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(""), false, 1); err != nil {
		t.Fatalf("first apply: %v", err)
	}
	before := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)[0])

	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(`{"excluded_rules":{"pack-cve-virtual-patches":["98011"]}}`), false, 1); err != nil {
		t.Fatalf("second apply: %v", err)
	}
	ids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)
	if len(ids) != 1 {
		t.Fatalf("the row must be updated in place, not duplicated: %d rows", len(ids))
	}
	after := scenarioPolicyRowByID(t, ids[0])
	if after.ManagedHash == before.ManagedHash {
		t.Fatal("switching a rule off must change the managed hash, otherwise the change is treated as a no-op")
	}
	sels := decodePackSelections(t, after.RulePackRefs)
	for _, s := range sels {
		if s.PackID == "pack-cve-virtual-patches" && (len(s.ExcludedRules) != 1 || s.ExcludedRules[0].RuleID != "98011") {
			t.Fatalf("the excluded rule must be persisted: %+v", s.ExcludedRules)
		}
	}
}

// 关回去：排除清空后哈希回到默认值（排除按库记录，模板对选择顺序稳定）。
func TestSecurityScenarioApplyVirtualPatch_reenablingRestoresDefaultHash(t *testing.T) {
	scenarioTestEnv(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", catalog: virtualPackCatalog()})
	seedScenarioSite(t, 1, "lb_vp", "http", "vp.example.test")

	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(""), false, 1); err != nil {
		t.Fatalf("apply default: %v", err)
	}
	base := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)[0]).ManagedHash
	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(`{"excluded_rules":{"pack-cve-virtual-patches":["98031"]}}`), false, 1); err != nil {
		t.Fatalf("apply exclusion: %v", err)
	}
	if _, err := ApplySecurityScenarios(virtualPatchOnIntent(""), false, 1); err != nil {
		t.Fatalf("re-apply default: %v", err)
	}
	if got := scenarioPolicyRowByID(t, scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)[0]).ManagedHash; got != base {
		t.Fatalf("hash after re-enabling = %s, want the default hash %s", got, base)
	}
}

// 社区版：没有安装任何库时场景不产生任何策略行，应用不报错。
func TestSecurityScenarioApplyVirtualPatch_nothingInstalledIsANoOp(t *testing.T) {
	scenarioTestEnv(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	seedScenarioSite(t, 1, "lb_vp", "http", "vp.example.test")

	result, err := ApplySecurityScenarios(virtualPatchOnIntent(""), false, 1)
	if err != nil {
		t.Fatalf("community edition must not error: %v", err)
	}
	if len(scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)) != 0 {
		t.Fatal("without an installed library the scenario must not create a managed policy")
	}
	_ = result
}

// 授权门的对偶面（专业版路径）：门只在「无授权且本次新打开」时拒绝，专业版下必须能开、
// 能应用、产物正确。覆盖两格：① 专业版显式启用 → 策略行落地；② 社区版存量已开（到期前
// 开过）→ 拿到授权后照常应用，且不丢已选的规则。
func TestSecurityScenarioApplyVirtualPatch_proLicenseEnablesAndReactivates(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_vp_pro", "http", "vp-pro.example.test")
	intent := virtualPatchOnIntent("")
	intent.Params[models.SecurityScenarioVirtualPatch] = json.RawMessage(`{"disabled_packs":["pack-commercial-crs-pro"]}`)

	// ① 专业版显式启用：应用成功，策略行带规则库选择，且只选未关闭的库。
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-pro", catalog: virtualPackCatalog()})
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("pro license must allow enabling virtual patch: %v", err)
	}
	ids := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)
	if len(ids) != 1 {
		t.Fatalf("pro license: virtual patch must land as one managed policy, got %d", len(ids))
	}
	sels := decodePackSelections(t, scenarioPolicyRowByID(t, ids[0]).RulePackRefs)
	if len(sels) != 1 || sels[0].PackID != "pack-cve-virtual-patches" {
		t.Fatalf("pro license: selection must reflect the disabled pack, got %+v", sels)
	}

	// ② 拿到授权前（社区版）意图里已存「启用」：授权恢复后应用不得被拒，也不丢已选规则。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{inactive: true})
	stored, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	if !stored.Enabled[models.SecurityScenarioVirtualPatch] {
		t.Fatalf("precondition: stored intent must have virtualPatch on (legacy state)")
	}
	// 社区版原样提交不报错（不锁页面）；但不得把「关闭的库」悄悄改掉。
	if _, err := ApplySecurityScenarios(stored, true, 1); err != nil {
		t.Fatalf("community edition must accept already-enabled intent (no lock): %v", err)
	}
	// 授权恢复（专业版）：应用成功，已选规则原样生效。
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-pro2", catalog: virtualPackCatalog()})
	if _, err := ApplySecurityScenarios(stored, false, 1); err != nil {
		t.Fatalf("restored license must apply the already-enabled intent: %v", err)
	}
	ids = scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioVirtualPatch)
	sels = decodePackSelections(t, scenarioPolicyRowByID(t, ids[0]).RulePackRefs)
	if len(sels) != 1 || sels[0].PackID != "pack-cve-virtual-patches" {
		t.Fatalf("restored license: previously chosen rules must survive, got %+v", sels)
	}
}
