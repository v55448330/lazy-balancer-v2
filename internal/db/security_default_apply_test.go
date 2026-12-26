package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// ── 默认策略种子与身份回填守卫 ──

// applyDefaultPoliciesFixture 建库并跑迁移，供回填/迁移类守卫取迁移后库态。
func applyDefaultPoliciesFixture(t *testing.T) {
	t.Helper()
	if _, err := DB.Exec("INSERT OR IGNORE INTO global_config (id,caddy_config) VALUES (1,'{}')"); err != nil {
		t.Fatalf("seed global config: %v", err)
	}
	if err := runMigrations(); err != nil {
		t.Fatalf("run migrations: %v", err)
	}
}

// 存量默认策略（is_default_policy 列引入前创建）按「[默认规则] 描述前缀 +
// 种子名 + policy_type 与种子一致」回填标记；用户同名但无前缀行不标记，
// 同名同前缀但阶段型不符的行同样不标记（收紧谓词）。
func TestBackfillDefaultPolicyMarkers_marksOnlySeedDescPrefix(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	applyDefaultPoliciesFixture(t)
	if _, err := database.Exec(`INSERT INTO security_policies (name,description,policy_type,is_default_policy) VALUES ('信任名单','[默认规则] 引用「信任名单地址列表」','stage0','0')`); err != nil {
		t.Fatalf("seed legacy default: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO security_policies (name,description,policy_type,is_default_policy) VALUES ('威胁情报拦截','用户自建','stage1','0')`); err != nil {
		t.Fatalf("seed user policy: %v", err)
	}
	// 同名 + 同前缀但阶段型与种子不符（种子 stage1）：收紧谓词后不得标记。
	if _, err := database.Exec(`INSERT INTO security_policies (name,description,policy_type,is_default_policy) VALUES ('手动黑名单','[默认规则] 伪造同名行','stage3','0')`); err != nil {
		t.Fatalf("seed mismatched policy: %v", err)
	}
	if err := BackfillDefaultPolicyMarkers(); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	var legacyMarked, userMarked, mismatchedMarked int
	if err := database.QueryRow(`SELECT is_default_policy FROM security_policies WHERE name='信任名单'`).Scan(&legacyMarked); err != nil {
		t.Fatalf("read legacy: %v", err)
	}
	if err := database.QueryRow(`SELECT is_default_policy FROM security_policies WHERE name='威胁情报拦截'`).Scan(&userMarked); err != nil {
		t.Fatalf("read user: %v", err)
	}
	if err := database.QueryRow(`SELECT is_default_policy FROM security_policies WHERE name='手动黑名单'`).Scan(&mismatchedMarked); err != nil {
		t.Fatalf("read mismatched: %v", err)
	}
	if legacyMarked != 1 || userMarked != 0 || mismatchedMarked != 0 {
		t.Fatalf("legacy=%d user=%d mismatched=%d want 1/0/0", legacyMarked, userMarked, mismatchedMarked)
	}
}

// 种子契约：CRS 组剔除基础设施组 49/59、组数文案与列表
// 一致；CC 种子启用会话异常检测；sys: 引用取单源名单名。
func TestDefaultPolicySeeds_contract(t *testing.T) {
	threatNames := ThreatSystemLists()
	threatRefs := ThreatSystemListRefKeys()
	if len(threatRefs) != len(threatNames) {
		t.Fatalf("threat refs=%d names=%d", len(threatRefs), len(threatNames))
	}
	for i, ref := range threatRefs {
		if want := "sys:" + threatNames[i].Name; ref != want {
			t.Fatalf("threat ref[%d]=%q want %q", i, ref, want)
		}
	}
	var threatSeed, ccSeed, reqCRS, respCRS *defaultPolicySeed
	for i := range defaultPolicySeeds {
		sd := &defaultPolicySeeds[i]
		switch sd.name {
		case "威胁情报拦截":
			threatSeed = sd
		case "基础 CC 防护":
			ccSeed = sd
		case "WAF 请求防护":
			reqCRS = sd
		case "WAF 响应防护":
			respCRS = sd
		}
	}
	if threatSeed == nil || ccSeed == nil || reqCRS == nil || respCRS == nil {
		t.Fatal("默认策略种子缺失")
	}
	if strings.Join(threatSeed.ipACLRefKeys, ",") != strings.Join(threatRefs, ",") {
		t.Fatalf("威胁情报策略 refs=%v want 单源 %v", threatSeed.ipACLRefKeys, threatRefs)
	}
	for _, ref := range threatSeed.ipACLRefKeys {
		if !strings.HasPrefix(ref, "sys:") {
			t.Fatalf("威胁情报引用缺 sys: 前缀: %q", ref)
		}
	}
	autobanRef := "sys:" + AutobanPresetListName
	foundAutoban := false
	for _, sd := range defaultPolicySeeds {
		for _, ref := range sd.ipACLRefKeys {
			if ref == autobanRef {
				foundAutoban = true
			}
		}
	}
	if !foundAutoban {
		t.Fatalf("自动封禁联动策略缺少单源引用 %q", autobanRef)
	}
	if ccSeed.ccSessionAnomaly != 1 {
		t.Fatalf("基础 CC 防护 ccSessionAnomaly=%d want 1（文案宣称多 UA 触发）", ccSeed.ccSessionAnomaly)
	}
	if ccSeed.ccSessionUAThreshold != DefaultCCSessionUAThreshold {
		t.Fatalf("CC UA threshold=%d want %d", ccSeed.ccSessionUAThreshold, DefaultCCSessionUAThreshold)
	}
	for _, sd := range []*defaultPolicySeed{reqCRS, respCRS} {
		var groups []string
		if err := json.Unmarshal([]byte(sd.crsGroups), &groups); err != nil {
			t.Fatalf("%s crs groups: %v", sd.name, err)
		}
		for _, g := range groups {
			if g == "49" || g == "59" {
				t.Fatalf("%s 选组含基础设施组 %s（渲染/写侧已剥离，种子不得再宣称）", sd.name, g)
			}
		}
	}
	var reqGroups, respGroups []string
	if err := json.Unmarshal([]byte(reqCRS.crsGroups), &reqGroups); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(respCRS.crsGroups), &respGroups); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("CRS 请求方向 %d 组", len(reqGroups)); !strings.Contains(reqCRS.content, want) {
		t.Fatalf("请求方向文案未与组数对齐: %q want 含 %q", reqCRS.content, want)
	}
	if want := fmt.Sprintf("响应方向 %d 组", len(respGroups)); !strings.Contains(respCRS.content, want) {
		t.Fatalf("响应方向文案未与组数对齐: %q want 含 %q", respCRS.content, want)
	}
}

// global_config.cc_* 五列是零消费退役列：fresh 库不得补建，存量库启动删除。
func TestGlobalConfigCCColumns_retired(t *testing.T) {
	database := openMigrationTestDB(t)
	if err := createTables(); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	applyDefaultPoliciesFixture(t)
	for _, column := range []string{"cc_detect_enabled", "cc_rps_limit", "cc_rps_window", "cc_4xx_ratio", "cc_session_anomaly"} {
		var n int
		if err := database.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name=?`, column).Scan(&n); err != nil {
			t.Fatalf("pragma %s: %v", column, err)
		}
		if n != 0 {
			t.Fatalf("退役列 global_config.%s 仍存在", column)
		}
	}
	// 存量库形态：人工补回列后启动迁移必须删除。
	if _, err := database.Exec(`ALTER TABLE global_config ADD COLUMN cc_rps_limit INTEGER NOT NULL DEFAULT 40`); err != nil {
		t.Fatalf("simulate legacy column: %v", err)
	}
	applyDefaultPoliciesFixture(t)
	var n int
	if err := database.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='cc_rps_limit'`).Scan(&n); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if n != 0 {
		t.Fatal("存量 global_config.cc_rps_limit 未按 deadColumnDrops 删除")
	}
}
