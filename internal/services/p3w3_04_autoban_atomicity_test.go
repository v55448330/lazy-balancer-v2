package services

// 自动封禁配置保存的两类契约：
// 1. SetAutobanConfig 两条 UPDATE（global_config 十列 + security_policies.enabled）同事务原子提交；
// 2. 停用态改阈值时清桶收尾优先于重算达标，用户说明只陈述终态（不再同时宣称重算与清空）。

import (
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func seedAutobanTwoTableBaseline(t *testing.T) (int64, AutobanConfig) {
	t.Helper()
	installAutobanFixture(t, "2026-11-15 10:00:00")
	setAutobanConfigRaw(t, false, 100, 5, "1h", "blocked,logged", true)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, custom_rules, enabled, scenario_key) VALUES ('p3w3-autoban-row', '[]', 1, ?)`, models.SecurityScenarioAutoban)
	if err != nil {
		t.Fatalf("seed autoban policy row: %v", err)
	}
	rowID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	before, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read baseline autoban config: %v", err)
	}
	return rowID, before
}

// Given 旧配置 enabled=false、阈值 100、窗口 5m、口径 blocked,logged，策略行 enabled=1；
// 策略表第二条 UPDATE 被临时触发器确定性拒绝。
// When 调用 SetAutobanConfig 改为阈值 50、窗口 10m、口径 blocked。
// Then 接口返回错误，且 global_config 十列与策略行 enabled 全部保持旧值（整体回滚，无部分提交）。
func TestP3W3SetAutobanConfigRollsBackWhenPolicyUpdateFails(t *testing.T) {
	rowID, before := seedAutobanTwoTableBaseline(t)
	triggerSQL := fmt.Sprintf(`CREATE TRIGGER p3w3_fail_policy_update
		BEFORE UPDATE ON security_policies
		WHEN OLD.id = %d AND NEW.enabled IS NOT OLD.enabled
		BEGIN SELECT RAISE(FAIL, 'injected security_policies write failure'); END`, rowID)
	if _, err := db.DB.Exec(triggerSQL); err != nil {
		t.Fatalf("install fault trigger: %v", err)
	}

	next := before
	next.Threshold = 50
	next.WindowMinutes = 10
	next.Scope = "blocked"
	err := SetAutobanConfig(next)
	if err == nil {
		t.Fatal("故障注入下 SetAutobanConfig 应返回错误，实际返回 nil")
	}

	after, err := GetAutobanConfig()
	if err != nil {
		t.Fatalf("read after failed save: %v", err)
	}
	if after.Threshold != before.Threshold || after.WindowMinutes != before.WindowMinutes ||
		after.Scope != before.Scope || after.Enabled != before.Enabled || after.DryRun != before.DryRun {
		t.Errorf("第二条 UPDATE 失败后 global_config 出现部分提交：after(threshold=%d,window=%d,scope=%q,enabled=%v,dryRun=%v), want 保持旧值(%+v)",
			after.Threshold, after.WindowMinutes, after.Scope, after.Enabled, after.DryRun, before)
	}
	var policyEnabled int
	if err := db.DB.QueryRow(`SELECT enabled FROM security_policies WHERE id=?`, rowID).Scan(&policyEnabled); err != nil {
		t.Fatal(err)
	}
	if policyEnabled != 1 {
		t.Errorf("失败后策略行 enabled=%d, want 保持 1", policyEnabled)
	}
}

// 正常对照：无第二条写入故障时，十列与策略行 enabled 都成功落库。
func TestP3W3SetAutobanConfigSavesBothTablesWithoutFault(t *testing.T) {
	rowID, before := seedAutobanTwoTableBaseline(t)
	next := before
	next.Threshold = 50
	next.WindowMinutes = 10
	next.Scope = "blocked"
	if err := SetAutobanConfig(next); err != nil {
		t.Fatalf("正常保存 SetAutobanConfig 失败: %v", err)
	}
	after, err := GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	if after.Threshold != 50 || after.WindowMinutes != 10 || after.Scope != "blocked" || after.Enabled {
		t.Fatalf("正常保存后 DB 未生效: %+v", after)
	}
	var policyEnabled int
	if err := db.DB.QueryRow(`SELECT enabled FROM security_policies WHERE id=?`, rowID).Scan(&policyEnabled); err != nil {
		t.Fatal(err)
	}
	if policyEnabled != 0 {
		t.Fatalf("正常保存 enabled=false 后策略行 enabled=%d, want 0", policyEnabled)
	}
}

func p3w3DisabledBaseCfg() AutobanConfig {
	return AutobanConfig{Enabled: false, Threshold: 100, WindowMinutes: 5, Duration: "1h",
		Scope: "blocked,logged", DryRun: false, CountingMode: "classic", SuspicionMultiplier: 4, ConfirmFloorRatio: "0.4"}
}

// Given 自动封禁已处于停用态（old.Enabled=false、new.Enabled=false）且仅阈值 100→50 变化。
// When 生成配置替换效果说明。
// Then 说明陈述终态「清空」统计计数，且不再宣称已被清桶覆盖掉的「重算统计达标标记」。
func TestP3W3DisabledThresholdNoticeOmitsWipedRecompute(t *testing.T) {
	oldCfg := p3w3DisabledBaseCfg()
	newCfg := oldCfg
	newCfg.Threshold = 50

	note := AutobanConfigReplaceEffectNote(oldCfg, newCfg)
	if strings.Contains(note, "重算统计达标标记") {
		t.Errorf("停用态改阈值说明宣称了会被清桶抹掉的重算结果（自相矛盾）: %q", note)
	}
	if !strings.Contains(note, "清空") {
		t.Errorf("停用态改阈值说明未陈述统计计数已清空的终态: %q", note)
	}
}

// 正常对照：启用态仅改阈值仍只重算达标、不清桶，文案保留重算且不宣称清空。
func TestP3W3EnabledThresholdNoticeKeepsRecomputeOnly(t *testing.T) {
	oldCfg := p3w3DisabledBaseCfg()
	oldCfg.Enabled = true
	newCfg := oldCfg
	newCfg.Threshold = 50

	note := AutobanConfigReplaceEffectNote(oldCfg, newCfg)
	if !strings.Contains(note, "重算统计达标标记") || strings.Contains(note, "清空") {
		t.Fatalf("启用态仅改阈值说明应只含重算达标: %q", note)
	}
}
