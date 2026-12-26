package db

import (
	"strings"
	"testing"
)

// blockingSeedNames 是可拦截（stage1/stage3）的默认策略名——这些种子创建时
// 必须指向内置默认拦截页，否则「创建默认策略」后命中拦截只剩 Caddy 默认 403
// 空响应（向导新建策略默认页=1）。
var blockingSeedNames = []string{"威胁情报拦截", "手动黑名单", "自动封禁联动", "地域拦截", "WAF 请求防护", "WAF 响应防护"}

func seedByName(t *testing.T, name string) *defaultPolicySeed {
	t.Helper()
	for i := range defaultPolicySeeds {
		if defaultPolicySeeds[i].name == name {
			return &defaultPolicySeeds[i]
		}
	}
	t.Fatalf("默认策略种子缺少 %q", name)
	return nil
}

// 默认策略模板的初始值必须安全且直观：请求体记录默认关闭（向导自身警示
// 「请仅在排障期间开启」）、可拦截种子默认指向内置 403 页、名称与行为一致。
func TestDefaultPolicySeeds_safeDefaults(t *testing.T) {
	req := seedByName(t, "WAF 请求防护")
	if req.logReqBody != 0 {
		t.Fatalf("WAF 请求防护 logReqBody=%d want 0（请求体记录默认关闭）", req.logReqBody)
	}
	for _, text := range []string{req.content, req.desc} {
		if strings.Contains(text, "记录请求体") || strings.Contains(text, "开启请求体记录") {
			t.Fatalf("WAF 请求防护 文案仍宣称记录请求体: %q", text)
		}
	}
	if !strings.Contains(req.desc, "默认关闭") {
		t.Fatalf("WAF 请求防护 说明未披露请求体记录默认关闭: %q", req.desc)
	}
	cc := seedByName(t, "基础 CC 防护")
	if cc.blockPageID != 9005 {
		t.Fatalf("基础 CC 防护 blockPageID=%d want 9005（滑块页保持不变）", cc.blockPageID)
	}
	for _, name := range blockingSeedNames {
		if sd := seedByName(t, name); sd.blockPageID != 1 {
			t.Fatalf("%s blockPageID=%d want 1（内置默认拦截页）", name, sd.blockPageID)
		}
	}
	geo := seedByName(t, "地域拦截")
	if !strings.Contains(geo.desc, "IPv6") {
		t.Fatalf("地域拦截 说明未披露 IPv6 未启用时同样按海外拦截: %q", geo.desc)
	}
	resp := seedByName(t, "WAF 响应防护")
	if resp.mode != "blocking" {
		t.Fatalf("WAF 响应防护 mode=%q want blocking（名称须与阻断行为一致）", resp.mode)
	}
	for i := range defaultPolicySeeds {
		if defaultPolicySeeds[i].name == "WAF 响应检测" {
			t.Fatal("旧名 WAF 响应检测 不得再作为模板名（行为是阻断而非仅检测）")
		}
	}
}

// 身份补标谓词必须覆盖模板曾用名：旧版本创建、尚未带 is_default_policy 的
// 存量响应策略行仍应被识别为默认策略。
func TestBackfillDefaultPolicyMarkers_coversLegacyName(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	applyDefaultPoliciesFixture(t)
	if _, err := database.Exec(`INSERT INTO security_policies (name,description,mode,policy_type,is_default_policy,enabled)
		VALUES ('WAF 响应检测','[默认规则] CRS 阻断模式，全选响应方向规则组；开启响应体检查','blocking','stage3',0,1)`); err != nil {
		t.Fatalf("seed pre-marker row: %v", err)
	}
	if err := BackfillDefaultPolicyMarkers(); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	var marked int
	if err := database.QueryRow(`SELECT COALESCE(is_default_policy,0) FROM security_policies WHERE name='WAF 响应检测'`).Scan(&marked); err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if marked != 1 {
		t.Fatalf("存量旧名默认行 is_default_policy=%d want 1", marked)
	}
}
