package services

// 规则集页面的「立即更新 <某库>」入口：四个库合并为一个排程任务后，这个入口必须仍然
// 只更新那一个库——不能因为合并就把四个库都跑一遍，也不能因为任务 id 变了而报
// 「任务未注册」。实现：把「这一次手动触发只跑哪个库」登记在任务上（任务体是单飞的，
// 同一时刻最多一个在途的手动触发），合并任务的 Run 读取并清掉它。

import (
	"errors"
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// 手动「只更新 crs」：这一轮的执行集必须恰好是 crs——其余库即便开启且到期也不跑。
func TestTriggerLibraryUpdate_onlyRunsTheRequestedLibrary(t *testing.T) {
	wireSecurityLibraryFamilies()
	setupIsolatedDB(t)
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	// 四个库全部开启，且 ip2region 已到期——若合并任务按「全部开启」跑，它会被一起执行。
	seedSecurityLibrarySwitches(t, []string{"crs", "threat", "ip2region", "crawlerbot-update"})
	writeSecurityLibrarySlots(t, map[string]time.Time{"crs": t0.Add(72 * time.Hour), "ip2region": t0.Add(-3 * time.Hour)})

	if err := RequestManualLibraryUpdate("crs"); err != nil {
		t.Fatalf("登记单库手动更新: %v", err)
	}
	if got := familyIDs(securityLibraryManualTargets()); len(got) != 1 || got[0] != "crs" {
		t.Fatalf("只更新 crs 时执行集 = %v, want [crs]", got)
	}
	// 登记只对这一次手动触发生效（读取即消费）：之后任务页的手动「运行」= 全部开启的库。
	if got := familyIDs(securityLibraryManualTargets()); len(got) != 4 {
		t.Fatalf("登记消费后的手动运行应覆盖全部开启的库: %v", got)
	}
}

// 登记只对下一次手动触发生效：跑过一次后清空；之后的手动「运行」回到「全部开启的库」。
func TestRequestManualLibraryUpdate_isConsumedByTheNextManualRun(t *testing.T) {
	wireSecurityLibraryFamilies()
	if err := RequestManualLibraryUpdate("ip2region"); err != nil {
		t.Fatal(err)
	}
	if got := takeManualLibraryTarget(); got != "ip2region" {
		t.Fatalf("首次读取 = %q, want ip2region", got)
	}
	if got := takeManualLibraryTarget(); got != "" {
		t.Fatalf("登记必须一次性消费，第二次读取 = %q, want 空", got)
	}
	if err := RequestManualLibraryUpdate("not-a-library"); err == nil {
		t.Fatal("未登记的库必须被拒绝")
	}
}

// 手动轮不过收敛门：各库管理器只在 auto 轮推进排程槽，手动更新成功后槽仍在过去——
// 此时若按收敛门判定，一次成功的手动更新会被记成失败（规则集页「立即更新」实测复现）。
// 自动轮则必须过：到期库执行了却没推进槽，不能以 success 收尾。
func TestSecurityLibraryRun_convergenceGateAppliesToAutoRunsOnly(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 4, 0, 0, 0, time.UTC)
	// 只留 crs：直接改登记表本身（Run 体读的就是它），执行体恒成功、槽停在 past
	//（= 执行了却没推进）。
	original := securityLibraryFamilies
	family := securityLibraryFamily{
		id: "crs", name: "CRS 规则库",
		enabled:      func() bool { return true },
		enabledState: func() (bool, bool) { return true, true },
		nextSlot:     func() time.Time { return t0.Add(-time.Hour) },
		run:          func(taskengine.RunContext) error { return nil },
	}
	registerSecurityLibraryFamilies([]securityLibraryFamily{family})
	if err := runSecurityLibraryUpdateTask(taskengine.RunContext{Trigger: "auto"}); err == nil {
		t.Fatal("自动轮：槽没推进必须按失败返回（否则引擎把本槽记入消费水位）")
	}
	for _, trigger := range []string{"manual", "caddy-restart"} {
		if err := runSecurityLibraryUpdateTask(taskengine.RunContext{Trigger: trigger}); err != nil {
			t.Fatalf("%s 轮：执行体成功就应成功收尾，不看槽（得到 %v）", trigger, err)
		}
	}
	// 执行体失败在手动轮同样必须失败（不过收敛门 ≠ 放宽失败）。
	family.run = func(taskengine.RunContext) error { return errors.New("boom") }
	registerSecurityLibraryFamilies([]securityLibraryFamily{family})
	if err := runSecurityLibraryUpdateTask(taskengine.RunContext{Trigger: "manual"}); err == nil {
		t.Fatal("手动轮执行体失败必须失败")
	}
	t.Cleanup(func() { registerSecurityLibraryFamilies(original) })
}
