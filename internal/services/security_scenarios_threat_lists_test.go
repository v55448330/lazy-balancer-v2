package services

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 内置威胁名单选项：4 个社区源 + 2 个 Lazy 商业源，全部带数字 list_id 与稳定 name_key；
// Lazy 未授权时不可选并给出语言无关原因码（文案归前端）。
func TestScenarioThreatIntelListOptions(t *testing.T) {
	scenarioTestEnv(t)
	opts := ScenarioThreatIntelListOptions()
	if len(opts) != 6 {
		t.Fatalf("威胁名单选项数 = %d, want 6", len(opts))
	}
	wantSources := []string{"ustc", "firehol_l1", "et_compromised", "netapi_attackers", "lazysoft_tier1", "lazysoft_tier2"}
	wantKeys := []string{"default_preset.systemUstc", "default_preset.systemFirehol", "default_preset.systemEt", "default_preset.systemNetapi", "default_preset.lazyAddressTier1", "default_preset.lazyAddressTier2"}
	for i, o := range opts {
		if o.Source != wantSources[i] {
			t.Errorf("option[%d].Source = %q, want %q", i, o.Source, wantSources[i])
		}
		if o.NameKey != wantKeys[i] {
			t.Errorf("option[%d].NameKey = %q, want %q", i, o.NameKey, wantKeys[i])
		}
		if o.Lazy != (i >= 4) {
			t.Errorf("option[%d].Lazy = %v, want %v", i, o.Lazy, i >= 4)
		}
		if i < 4 {
			if o.ListID <= 0 || !o.Selectable || o.Reason != "" {
				t.Errorf("社区威胁名单 %s 应可选且有数字 id: %+v", o.Source, o)
			}
		} else {
			// 隔离测试库无专业版授权：Lazy 不可选、原因 unlicensed（即使行已存在也不可引用）。
			if o.Selectable || o.Reason != "unlicensed" {
				t.Errorf("未授权 Lazy 名单 %s 应不可选且 reason=unlicensed: %+v", o.Source, o)
			}
		}
	}
}

// 裁定 A：策略 refs 列只写数字 ID（渲染层 parseIPListRefsChecked 只认 []int64）。
// 威胁情报 / 手动黑名单 / 自动封禁联动三处自上线写字符串键 → 渲染解析失败按空集 → 名单联动从未生效。
func TestScenarioThreatAndLinkageRefsAreNumericIDs(t *testing.T) {
	scenarioTestEnv(t)
	res, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !res.Applied {
		t.Fatalf("预期有应用动作")
	}
	readRefs := func(name string) ([]int64, models.SecurityPolicy) {
		t.Helper()
		var p models.SecurityPolicy
		var raw string
		if err := db.DB.QueryRow(`SELECT id, name, scenario_key, COALESCE(ip_acl_list_refs,''), COALESCE(ip_acl_mode,'deny'), COALESCE(ip_acl_enabled,0), COALESCE(block_response_mode,'auto') FROM security_policies WHERE name=? ORDER BY id ASC LIMIT 1`, name).
			Scan(&p.ID, &p.Name, &p.ScenarioKey, &raw, &p.IPACLMode, &p.IPACLEnabled, &p.BlockResponseMode); err != nil {
			t.Fatalf("读取策略 %s: %v", name, err)
		}
		ids, err := parseIPListRefsChecked(raw)
		if err != nil {
			t.Fatalf("策略 %s refs %s 不是合法数字数组: %v", name, raw, err)
		}
		return ids, p
	}
	threatRefs, threatRow := readRefs("威胁情报拦截")
	// 默认 = 4 个社区威胁名单 + 共享黑名单（手动黑名单地址列表）。
	if len(threatRefs) != 5 || !threatRow.IPACLEnabled {
		t.Fatalf("威胁情报 refs = %v (want 4 个社区名单 + 共享黑名单 = 5 个 id), enabled=%v", threatRefs, threatRow.IPACLEnabled)
	}
	// 名单列表 id 必须与库里实际威胁名单行 id 一致（不是名字键）。
	var ustcID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.ThreatSystemLists()[0].Name).Scan(&ustcID); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range threatRefs {
		if id == ustcID {
			found = true
		}
	}
	if !found {
		t.Fatalf("威胁情报 refs %v 不含 USTC 名单 id %d", threatRefs, ustcID)
	}
	manualRefs, _ := readRefs("手动黑名单")
	var manualListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, "手动黑名单地址列表").Scan(&manualListID); err != nil || manualListID <= 0 {
		t.Fatalf("手动黑名单名单行应存在且 id>0: id=%d err=%v", manualListID, err)
	}
	var autobanListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.AutobanPresetListName).Scan(&autobanListID); err != nil {
		t.Fatal(err)
	}
	// 手动名单合并行只引用手动黑名单；自动封禁名单由 autoban 自有黑名单策略行引用，避免双行重复拦截。
	hasManual, hasAutoban := false, false
	for _, id := range manualRefs {
		if id == manualListID {
			hasManual = true
		}
		if id == autobanListID {
			hasAutoban = true
		}
	}
	if !hasManual || hasAutoban {
		t.Fatalf("手动名单行 refs = %v, 应只含手动名单 %d 而不含自动封禁名单 %d", manualRefs, manualListID, autobanListID)
	}
	// 默认组合下 autoban 未开启 → 无 autoban 策略行；显式开启后自有 stage1 行引用自动封禁名单。
	var abDefaultCount int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE COALESCE(scenario_key,'')='autoban'`).Scan(&abDefaultCount)
	if abDefaultCount != 0 {
		t.Fatalf("默认未开启 autoban 不应产生策略行，got %d", abDefaultCount)
	}
	onIntent := models.DefaultSecurityScenarioIntent()
	onIntent.Enabled[models.SecurityScenarioAutoban] = true
	if _, err := ApplySecurityScenarios(onIntent, false, 7); err != nil {
		t.Fatalf("enable autoban apply: %v", err)
	}
	var abRowRefs string
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_list_refs,'[]') FROM security_policies WHERE COALESCE(scenario_key,'')='autoban' ORDER BY id LIMIT 1`).Scan(&abRowRefs); err != nil {
		t.Fatalf("开启后 autoban 策略行应存在: %v", err)
	}
	var abIDs []int64
	_ = json.Unmarshal([]byte(abRowRefs), &abIDs)
	abHasList := false
	for _, id := range abIDs {
		if id == autobanListID {
			abHasList = true
		}
	}
	if !abHasList {
		t.Fatalf("autoban 自有策略行应引用自动封禁名单 %d, got %s", autobanListID, abRowRefs)
	}
	var legacyLinksBound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE p.name=?`, db.SecurityScenarioPolicyNameAutobanLinkage).Scan(&legacyLinksBound); err != nil {
		t.Fatal(err)
	}
	if legacyLinksBound != 0 {
		t.Fatalf("旧独立自动封禁联动策略应已解绑退役，仍有 %d 条绑定", legacyLinksBound)
	}
	// 幂等：第二次应用零策略更新（不反复改）。
	res2, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range res2.Actions {
		if a.Op == ScenarioActionUpdatePolicy || a.Op == ScenarioActionRetemplatePolicy {
			t.Fatalf("第二次应用仍更新策略（refs/哈希未收敛）: %+v", a)
		}
	}
}

// 威胁情报用户选择：子集引用、未授权 Lazy 过滤、额外地址名单、名单之外模式、拦截方式与观察档。
func TestScenarioThreatIntelParamsAndExtras(t *testing.T) {
	scenarioTestEnv(t)
	opts := ScenarioThreatIntelListOptions()
	id0, id1 := opts[0].ListID, opts[1].ListID
	lazyID := int64(424242)
	// 种一条 Lazy 名单行使「未授权过滤」真的走到 lazy 分支（而不是因行不存在）。
	if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system) VALUES (?, '', '恶意 IP', '[]', 1)`, "Lazy 地址库（一级）"); err != nil {
		t.Fatal(err)
	}
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name='Lazy 地址库（一级）'`).Scan(&lazyID); err != nil {
		t.Fatal(err)
	}

	// 目标：选 2 个社区名单 + 1 个未授权 Lazy → 生效社区 2 个 + 共享黑名单；acl_mode 固定 deny（传 allow 也强制 deny）、拦截方式=json。
	rawParams, _ := json.Marshal(map[string]any{
		"list_refs":           []int64{id0, id1, lazyID},
		"acl_mode":            "allow",
		"block_response_mode": "json",
	})
	// 先把额外地址写进固定名单（模拟用户在弹框条目编辑器里加过条目）——固定名单先建。
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 7); err != nil {
		t.Fatal(err)
	}
	extraID, err := ensureScenarioOwnedListForTest(t, "威胁情报额外地址列表")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries='[{"value":"203.0.113.0/24","remark":""}]' WHERE id=?`, extraID); err != nil {
		t.Fatal(err)
	}

	// 两个社区名单有真实同步条数（allow 判空读 entry_count，不读 .iplist 磁盘文件）。
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET entry_count=100 WHERE name IN ('ustc','firehol_l1')`); err != nil {
		t.Fatal(err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	intent.Params[models.SecurityScenarioThreatIntel] = rawParams
	if _, err := ApplySecurityScenarios(intent, false, 7); err != nil {
		t.Fatalf("apply threat params: %v", err)
	}
	var refsRaw, mode, respMode string
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_list_refs,''), COALESCE(ip_acl_mode,''), COALESCE(block_response_mode,'') FROM security_policies WHERE name='威胁情报拦截' AND COALESCE(enabled,1)=1 ORDER BY id DESC LIMIT 1`).Scan(&refsRaw, &mode, &respMode); err != nil {
		t.Fatal(err)
	}
	refs, err := parseIPListRefsChecked(refsRaw)
	if err != nil {
		t.Fatalf("refs 非数字数组 %s: %v", refsRaw, err)
	}
	if mode != "deny" || respMode != "json" {
		t.Fatalf("IPACLMode/BlockResponseMode = %s/%s, want deny/json", mode, respMode)
	}
	has := func(want int64) bool {
		for _, id := range refs {
			if id == want {
				return true
			}
		}
		return false
	}
	var manualListID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, db.DefaultManualBlacklistListSeedName).Scan(&manualListID); err != nil || manualListID <= 0 {
		t.Fatalf("共享黑名单行应存在: id=%d err=%v", manualListID, err)
	}
	if !has(id0) || !has(id1) || has(lazyID) || !has(manualListID) {
		t.Fatalf("refs=%v 应含 [%d %d] 与共享黑名单 %d，不含未授权 Lazy %d", refs, id0, id1, manualListID, lazyID)
	}
	// 原额外地址存量条目已幂等迁入共享黑名单
	var manualEntries string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?`, manualListID).Scan(&manualEntries); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(manualEntries, "203.0.113.0/24") {
		t.Fatalf("额外地址存量条目未迁入共享黑名单: %s", manualEntries)
	}

	// 原 allow + 空名单不再拒收且强制 deny（不会恒拒所有来源）
	okAllowEmpty := models.DefaultSecurityScenarioIntent()
	okAllowEmpty.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"list_refs":[],"acl_mode":"allow"}`)
	if _, err := ApplySecurityScenarios(okAllowEmpty, false, 7); err != nil {
		t.Fatalf("acl_mode=allow 空名单在强制 deny 下应可正常应用: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE security_threat_sources SET entry_count=0`); err != nil {
		t.Fatal(err)
	}
	// acl_mode 键已不再消费（固定 deny），即便残留任意值也忽略不报错且策略恒为 deny。
	legacyACL := models.DefaultSecurityScenarioIntent()
	legacyACL.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"acl_mode":"permit"}`)
	if _, err := ApplySecurityScenarios(legacyACL, true, 7); err != nil {
		t.Fatalf("残留 acl_mode 不应触发参数错误: %v", err)
	}
	for name, p := range map[string]map[string]any{
		"非法拦截方式":       {"block_response_mode": "xml"},
		"非法list_refs值": {"list_refs": []int64{-3}},
	} {
		raw, _ := json.Marshal(p)
		bad := models.DefaultSecurityScenarioIntent()
		if bad.Params == nil {
			bad.Params = map[string]json.RawMessage{}
		}
		bad.Params[models.SecurityScenarioThreatIntel] = raw
		if _, err := ApplySecurityScenarios(bad, true, 7); err == nil {
			t.Fatalf("%s 未被拒绝", name)
		}
	}

	// 观察档：名单引用保留数字形态，拦截开关关。
	obsRaw, _ := json.Marshal(map[string]any{"list_refs": []int64{id0}})
	obs := models.DefaultSecurityScenarioIntent()
	if obs.Params == nil {
		obs.Params = map[string]json.RawMessage{}
	}
	obs.Params[models.SecurityScenarioThreatIntel] = obsRaw
	obsMode := "detection"
	obs.ModeOverrides = map[string]string{models.SecurityScenarioThreatIntel: obsMode}
	if _, err := ApplySecurityScenarios(obs, false, 7); err != nil {
		t.Fatalf("观察档应用失败: %v", err)
	}
	var en int
	if err := db.DB.QueryRow(`SELECT COALESCE(ip_acl_enabled,0), COALESCE(ip_acl_list_refs,'') FROM security_policies WHERE name='威胁情报拦截' ORDER BY id DESC LIMIT 1`).Scan(&en, &refsRaw); err != nil {
		t.Fatal(err)
	}
	if en != 0 {
		t.Fatalf("观察档 IPACL 仍开启")
	}
}

func ensureScenarioOwnedListForTest(t *testing.T, name string) (int64, error) {
	t.Helper()
	tx, err := db.DB.Begin()
	if err != nil {
		return 0, err
	}
	id, err := ensureScenarioOwnedList(tx, name, "黑名单", 7, models.SecurityScenarioThreatIntel)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	return id, tx.Commit()
}
