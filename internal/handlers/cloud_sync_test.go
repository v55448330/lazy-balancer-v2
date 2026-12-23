package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

func cloudSystemList(t *testing.T, name string) (int64, string) {
	t.Helper()
	var id int64
	var entries string
	if err := db.DB.QueryRow(`SELECT id, COALESCE(entries,'[]') FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=1`, name).Scan(&id, &entries); err != nil {
		t.Fatalf("内置名单 %s 必须存在: %v", name, err)
	}
	return id, entries
}

// 云端下发的黑白名单走面板同一个写入口：落成两行只读的内置名单；非法网段整体拒绝且
// 不改动已有内容；省略的名单保持不变，空数组清空；没有任何名单的载荷不是一次同步。
func TestCloudCommandHost_syncIPLists(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}

	result, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["203.0.113.0/24","198.51.100.7"],"whitelist":["192.0.2.0/24"]}`))
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	synced, _ := result.(map[string]any)
	blackID, blackEntries := cloudSystemList(t, services.CloudBlacklistListName)
	whiteID, whiteEntries := cloudSystemList(t, services.CloudWhitelistListName)
	if synced["blacklist_id"] != blackID || synced["whitelist_id"] != whiteID || synced["blacklist_count"] != 2 || synced["whitelist_count"] != 1 {
		t.Fatalf("回执必须给出两份名单的本地 ID 与条数: %+v (ids %d/%d)", synced, blackID, whiteID)
	}
	for entries, want := range map[string]string{blackEntries: "203.0.113.0/24", whiteEntries: "192.0.2.0/24"} {
		if !strings.Contains(entries, want) {
			t.Fatalf("名单条目 %s 未落库: %s", want, entries)
		}
	}

	// 非法网段：整体拒绝，已有内容不变。
	if _, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["not-a-cidr"]}`)); err == nil || !strings.Contains(err.Error(), "not-a-cidr") {
		t.Fatalf("非法网段必须被拒绝并指明是哪一个，got %v", err)
	}
	if _, entries := cloudSystemList(t, services.CloudBlacklistListName); !strings.Contains(entries, "203.0.113.0/24") {
		t.Fatalf("被拒绝的同步不得改动名单: %s", entries)
	}

	// 省略的名单保持不变；空数组清空。
	if _, err := host.SyncIPLists(json.RawMessage(`{"whitelist":[]}`)); err != nil {
		t.Fatalf("clear whitelist: %v", err)
	}
	if _, entries := cloudSystemList(t, services.CloudWhitelistListName); strings.TrimSpace(entries) != "[]" {
		t.Fatalf("空数组必须清空名单，实际 %s", entries)
	}
	if _, entries := cloudSystemList(t, services.CloudBlacklistListName); !strings.Contains(entries, "198.51.100.7") {
		t.Fatalf("省略的名单不得被改动: %s", entries)
	}

	// 没有任何名单的载荷、不是对象的载荷：都不是一次同步。
	for _, payload := range []string{`{}`, `["203.0.113.0/24"]`} {
		if _, err := host.SyncIPLists(json.RawMessage(payload)); err == nil {
			t.Fatalf("载荷 %s 必须被拒绝", payload)
		}
	}
}

func cloudPolicyRow(t *testing.T, name string) (id int64, mode string, aclEnabled bool, aclRefs, wlRefs, policyType, crsGroups, rulePackRefs string, blockStatus int, enabled bool) {
	t.Helper()
	err := db.DB.QueryRow(`SELECT id, mode, COALESCE(ip_acl_enabled,0), COALESCE(ip_acl_list_refs,'[]'), COALESCE(ip_whitelist_refs,'[]'),
		policy_type, COALESCE(crs_rule_groups,'[]'), COALESCE(rule_pack_refs,'[]'), COALESCE(block_status_code,0), COALESCE(enabled,1)
		FROM security_policies WHERE name=?`, name).Scan(&id, &mode, &aclEnabled, &aclRefs, &wlRefs, &policyType, &crsGroups, &rulePackRefs, &blockStatus, &enabled)
	if err != nil {
		t.Fatalf("策略 %s 必须存在: %v", name, err)
	}
	return
}

// 云端下发的策略模板走面板同一个写入口：按名称新增或更新（同名不重复）；阶段 0（信任
// 名单）模板引用云端下发白名单，阶段 1（IP 访问控制）模板引用云端下发黑名单，阶段 3
// （WAF）模板可选用商业规则包；不属于该阶段的字段原样拒绝；bind_all_sites 把策略绑到
// 全部启用的 HTTP 站点；面板校验拒绝的值原样带回执；从节点不接受写操作。
func TestCloudCommandHost_syncPolicy(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	if _, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["203.0.113.0/24"],"whitelist":["192.0.2.0/24"]}`)); err != nil {
		t.Fatalf("seed cloud lists: %v", err)
	}
	blackID, _ := cloudSystemList(t, services.CloudBlacklistListName)
	whiteID, _ := cloudSystemList(t, services.CloudWhitelistListName)
	seedCommittedRuleForApplyTest(t, "lb_cloud_a", "a.example.test")
	seedCommittedRuleForApplyTest(t, "lb_cloud_b", "b.example.test")

	// 阶段 1 模板：引用云端下发黑名单，绑定全部站点。名单命中即生效，没有 WAF 检测模式。
	result, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-baseline","policy_type":"stage1","cloud_blacklist":true,"bind_all_sites":true}`))
	if err != nil {
		t.Fatalf("sync stage1: %v", err)
	}
	first, _ := result.(map[string]any)
	id, mode, aclEnabled, aclRefs, wlRefs, policyType, _, _, _, enabled := cloudPolicyRow(t, "cloud-baseline")
	if first["created"] != true || first["policy_id"] != id || first["bound_rules"] != 2 {
		t.Fatalf("回执必须说明新建、策略 ID 与绑定的站点数: %+v", first)
	}
	if mode != "off" || !aclEnabled || !strings.Contains(aclRefs, fmtInt(blackID)) || strings.Contains(wlRefs, fmtInt(whiteID)) || policyType != "stage1" || !enabled {
		t.Fatalf("阶段 1 模板落库不符: mode=%s acl=%v refs=%s wl=%s type=%s enabled=%v", mode, aclEnabled, aclRefs, wlRefs, policyType, enabled)
	}
	var bound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, id).Scan(&bound); err != nil || bound != 2 {
		t.Fatalf("bind_all_sites 必须绑定全部启用的 HTTP 站点，实际 %d err=%v", bound, err)
	}

	// 同名再次下发 = 更新，不新增；停用黑名单引用并禁用策略。
	result, err = host.SyncPolicy(json.RawMessage(`{"name":"cloud-baseline","policy_type":"stage1","cloud_blacklist":false,"enabled":false}`))
	if err != nil {
		t.Fatalf("sync stage1 update: %v", err)
	}
	second, _ := result.(map[string]any)
	id2, _, acl2, _, _, _, _, _, _, enabled2 := cloudPolicyRow(t, "cloud-baseline")
	if second["created"] != false || id2 != id || acl2 || enabled2 {
		t.Fatalf("同名下发必须更新既有策略: %+v id=%d/%d acl=%v enabled=%v", second, id2, id, acl2, enabled2)
	}

	// 面板的环境门同样生效：没有 IP 库时地域控制不允许启用，原因原样带回执。
	if _, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-baseline","policy_type":"stage1","cloud_blacklist":true,"geoip_mode":"deny","geoip_countries":["CN"]}`)); err == nil || !strings.Contains(err.Error(), "IP 库") {
		t.Fatalf("面板的环境门必须拦住地域控制并带回原因，got %v", err)
	}
	if _, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-baseline","policy_type":"stage1","cloud_blacklist":true,"enabled":true}`)); err != nil {
		t.Fatalf("restore baseline: %v", err)
	}
	var total int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE name='cloud-baseline'`).Scan(&total)
	if total != 1 {
		t.Fatalf("同名策略不得重复，实际 %d 条", total)
	}

	// 阶段 0（信任名单）模板：引用云端下发白名单。
	if _, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-trust","policy_type":"stage0","cloud_whitelist":true}`)); err != nil {
		t.Fatalf("sync stage0: %v", err)
	}
	trustID, _, _, _, trustWL, trustType, _, _, _, _ := cloudPolicyRow(t, "cloud-trust")
	if trustID == 0 || !strings.Contains(trustWL, fmtInt(whiteID)) || trustType != "stage0" {
		t.Fatalf("阶段 0 模板必须引用云端下发白名单: id=%d wl=%s type=%s", trustID, trustWL, trustType)
	}

	// 不属于该阶段的字段原样拒绝；面板校验拒绝的值原样带回执。
	for _, payload := range []string{
		`{"name":"cloud-bad","policy_type":"stage1","mode":"yolo"}`,
		`{"name":"cloud-bad","policy_type":"stage3","mode":"yolo"}`,
		`{"name":"cloud-bad","policy_type":"stage1","cloud_whitelist":true}`,
		`{"name":"cloud-bad","policy_type":"stage0","rule_packs":["pack-a"]}`,
		`{"name":"cloud-bad","policy_type":"stage9","mode":"blocking"}`,
	} {
		if _, err := host.SyncPolicy(json.RawMessage(payload)); err == nil {
			t.Fatalf("模板 %s 必须被拒绝", payload)
		}
	}
	if _, err := host.SyncPolicy(json.RawMessage(`{"policy_type":"stage1"}`)); err == nil {
		t.Fatal("缺少名称的模板必须被拒绝")
	}

	// 阶段 3 模板：选用商业规则包。
	entitlement.SetProvider(&recordingEntitlement{catalog: []entitlement.RulePackInfo{{PackID: "pack-a", Version: "2026.12.15.1"}}})
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	if _, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-waf","policy_type":"stage3","mode":"blocking","block_status_code":403,"rule_packs":["pack-a"]}`)); err != nil {
		t.Fatalf("sync stage3: %v", err)
	}
	wafID, _, _, _, _, _, crsGroups, rulePackRefs, blockStatus, _ := cloudPolicyRow(t, "cloud-waf")
	// 无拦截页的策略，拦截状态码由面板归一为默认 403（库内记 0），不保留不生效的值。
	if crsGroups != "[]" || !strings.Contains(rulePackRefs, "pack-a") || blockStatus != 0 {
		t.Fatalf("阶段 3 模板落库不符: crs=%s packs=%s status=%d", crsGroups, rulePackRefs, blockStatus)
	}
	var wafBound int
	_ = db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, wafID).Scan(&wafBound)
	if wafBound != 0 {
		t.Fatalf("未要求 bind_all_sites 的模板不得改动站点绑定，实际 %d", wafBound)
	}

	// 从节点不接受写操作（配置由主节点同步而来）。
	demoteNode(t)
	if _, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-slave","policy_type":"stage1","cloud_blacklist":true}`)); err == nil {
		t.Fatal("从节点必须拒绝云端下发的策略写入")
	}
	if _, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["203.0.113.1/32"]}`)); err == nil {
		t.Fatal("从节点必须拒绝云端下发的名单写入")
	}
}

// bind_all_sites 在站点数超过面板批量绑定单次上限时必须仍然全部绑定：云端适配层
// 分批调用，不把面板单请求上限变成云端指令的功能失败——策略此刻已创建/更新，
// 绑定必败会留下「云端收失败、本地已建未绑」的分叉。
func TestCloudCommandHost_syncPolicyBindAllSitesBatchesBeyondPanelBulkLimit(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	if _, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["203.0.113.0/24"]}`)); err != nil {
		t.Fatalf("seed cloud lists: %v", err)
	}
	for i := range 101 {
		seedCommittedRuleForApplyTest(t, fmt.Sprintf("lb_cloud_%03d", i), fmt.Sprintf("s%d.example.test", i))
	}

	result, err := host.SyncPolicy(json.RawMessage(`{"name":"cloud-wide","policy_type":"stage1","cloud_blacklist":true,"bind_all_sites":true}`))
	if err != nil {
		t.Fatalf("101 站点不得让 bind_all_sites 失败: %v", err)
	}
	first, _ := result.(map[string]any)
	if first["bound_rules"] != 101 {
		t.Fatalf("回执必须覆盖全部站点: %+v", first)
	}
	policyID := first["policy_id"].(int64)
	var bound int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, policyID).Scan(&bound); err != nil || bound != 101 {
		t.Fatalf("bind_all_sites 必须绑定全部 101 个站点，实际 %d err=%v", bound, err)
	}
}

func fmtInt(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
