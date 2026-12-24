package services

// 授权到期检查：按年授权到期前 30 天每天提醒一次；永久授权的更新服务到期当天
// 起每天提醒一次。续期或清除授权后不再提醒。社区版直接跳过。

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

func resetLicenseRuntimeObservationForTest(t *testing.T) {
	t.Helper()
	reset := func() {
		licenseRuntimeState.Lock()
		licenseRuntimeState.known = false
		licenseRuntimeState.seen = licenseRuntimeObservation{}
		licenseRuntimeState.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

func TestLicenseNoticeDecisions_annualWindowAndFrozenService(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	inDays := func(d int) *time.Time { v := now.Add(time.Duration(d) * 24 * time.Hour); return &v }
	cases := []struct {
		name     string
		status   entitlement.Status
		expiring bool
		frozen   bool
	}{
		{"按年授权 10 天后到期", entitlement.Status{Active: true, ExpiresAt: inDays(10)}, true, false},
		{"按年授权恰 30 天后到期", entitlement.Status{Active: true, ExpiresAt: inDays(30)}, true, false},
		{"按年授权 31 天后到期：不提醒", entitlement.Status{Active: true, ExpiresAt: inDays(31)}, false, false},
		{"按年授权已过期仍在宽限期", entitlement.Status{Active: true, InGrace: true, ExpiresAt: inDays(-1)}, true, false},
		{"永久授权更新服务未到期", entitlement.Status{Active: true, TermType: "perpetual", UpdateServiceUntil: inDays(40)}, false, false},
		{"永久授权更新服务已到期", entitlement.Status{Active: true, TermType: "perpetual", UpdateServiceUntil: inDays(-2), UpdateServiceExpired: true}, false, true},
		{"社区版", entitlement.Status{Edition: "community"}, false, false},
		{"专业版没有到期时刻", entitlement.Status{Active: true}, false, false},
	}
	for _, tc := range cases {
		expiring, frozen := licenseNoticeDecisions(tc.status, now)
		if expiring != tc.expiring || frozen != tc.frozen {
			t.Errorf("%s: expiring=%v frozen=%v, want %v %v", tc.name, expiring, frozen, tc.expiring, tc.frozen)
		}
	}
}

func TestRunLicenseExpiryCheckTask_skipsCommunity(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err == nil {
		t.Fatal("社区版应跳过")
	}
}

func TestRunLicenseExpiryCheckTask_freshAndRepeatedCommunityNeverReload(t *testing.T) {
	// Given 从未激活的 Community，且存在可用的 Caddy 重载回调。
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	reloads := 0
	SetLazySoftReloader(func() error { reloads++; return nil })
	t.Cleanup(func() { SetLazySoftReloader(nil) })

	// When 连续执行两次失权检查。
	for range 2 {
		if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "schedule"}); !errors.Is(err, taskengine.ErrTaskSkipped) {
			t.Fatalf("Community 检查应 skipped，实际 %v", err)
		}
	}

	// Then 没有 active→inactive 或内容收敛需求，零 Caddy 重载。
	if reloads != 0 {
		t.Fatalf("fresh/repeated Community 不得重载 Caddy，实际 %d 次", reloads)
	}
}

func TestLicenseRuntimeVerification_convergesHardExpiryWhenHousekeepingStopped(t *testing.T) {
	// Given 已激活授权已建立运行态，但用户停止了周期 housekeeping。
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	reloads := 0
	SetLazySoftReloader(func() error { reloads++; return nil })
	t.Cleanup(func() { SetLazySoftReloader(nil) })
	EntitlementChanged()
	TaskEngine().StopLoop(expiryCheckTaskID)

	// When 硬到期后走到任务监控业务摘要读取路径（proTaskBusinessDetail 的
	// 读取前置收敛，与退役的业务文本状态镜像同一 Provider 状态核验入口）。
	provider.inactive = true
	if got := proTaskBusinessDetail(expiryCheckTaskID); got != nil {
		t.Fatalf("硬到期后的业务摘要应为空，实际 %+v", got)
	}

	// Then 运行期校验主动完成一次收敛，周期任务保持停止。
	if reloads != 1 {
		t.Fatalf("housekeeping 停止时运行期校验仍须重载一次，实际 %d", reloads)
	}
	if meta, _ := TaskEngine().Lookup(expiryCheckTaskID); meta.LoopOn {
		t.Fatal("运行期收敛不得复活用户已停止的 housekeeping")
	}

	// 后续 inactive 检查与授权读取均已收敛，不得重复重载。
	// （授权子步骤的社区/失权跳过仍以 ErrTaskSkipped 哨兵直达调用方；整轮
	// 视角下该跳过属正常稳态，见 runExpiryCheckRound 的轮末汇总契约。）
	if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "schedule"}); !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatal(err)
	}
	if got := proTaskBusinessDetail(expiryCheckTaskID); got != nil {
		t.Fatalf("重复 inactive 业务摘要仍应为空，实际 %+v", got)
	}
	if reloads != 1 {
		t.Fatalf("重复 inactive 检查不得再次重载，实际总计 %d", reloads)
	}
}

func TestLicenseRuntimeVerification_failedReloadRetriesUntilSuccess(t *testing.T) {
	// Given 已建立 Pro 基线，硬到期后第一次 Caddy 应用失败。
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	newTaskLogDir(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	EntitlementChanged()
	provider.inactive = true
	reloads := 0
	SetLazySoftReloader(func() error {
		reloads++
		if reloads == 1 {
			return errors.New("injected transient reload failure")
		}
		return nil
	})
	t.Cleanup(func() { SetLazySoftReloader(nil) })

	// When 周期入口首次失败、状态核验路径第二次观察、随后显式对账。
	if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "schedule"}); !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatal(err)
	}
	if got := proTaskBusinessDetail(expiryCheckTaskID); got != nil {
		t.Fatalf("inactive 业务摘要应为空，实际 %+v", got)
	}
	EntitlementChanged()

	// Then 周期失败不得提交 inactive 基线；状态路径重试成功，显式调用不再重载。
	if reloads != 2 {
		t.Fatalf("失败重载必须重试一次并在成功后停止，实际 %d 次", reloads)
	}
}

func TestLicenseExpiryMandatoryTask_legacyStoppedPrefRunsWithoutStatusRead(t *testing.T) {
	// Given 数据库带有旧版本留下的 enabled=0 偏好，节点已有 Pro 基线。
	resetLicenseRuntimeObservationForTest(t)
	setupIsolatedDB(t)
	newTaskLogDir(t)
	if _, err := db.DB.Exec(`INSERT INTO task_loop_prefs (task_id,enabled) VALUES (?,0)`, expiryCheckTaskID); err != nil {
		t.Fatal(err)
	}
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	EntitlementChanged()
	reloads := 0
	SetLazySoftReloader(func() error { reloads++; return nil })
	t.Cleanup(func() { SetLazySoftReloader(nil) })
	SetConfigLoadRerun(func(string) error { return nil })
	t.Cleanup(func() { SetConfigLoadRerun(nil) })

	// When 走真实启动装配，随后硬到期并由注册任务以 auto 触发；全程不读 StatusFn。
	te := InitTaskEngine("", t.TempDir()+"/runtime.log")
	t.Cleanup(StopTaskEngine)
	if meta, _ := te.Lookup(expiryCheckTaskID); !meta.LoopOn {
		t.Fatal("强制安全任务不得继承 legacy disabled 偏好")
	}
	provider.inactive = true
	// 硬到期经真实注册表整轮触发（原授权任务行已并入 expiry-check）：失权
	// 子步骤照常越过授权门完成收敛；整轮哨兵不再表达单步跳过（其余子步骤
	// 真实执行，见 runExpiryCheckRound 轮末汇总契约），收敛由下方 reloads 断言。
	if err := te.Trigger(expiryCheckTaskID, "auto", ""); err != nil {
		t.Fatalf("失权轮不应失败（失权收敛仍须执行）: %v", err)
	}

	// Then 不依赖任务监控读取，也完成一次真实收敛。
	if reloads != 1 {
		t.Fatalf("legacy stopped pref + 无 StatusFn 读取仍须重载一次，实际 %d", reloads)
	}
}

func TestRunLicenseExpiryCheckTask_hardExpiryReloadsWithoutCommercialRules(t *testing.T) {
	// Given 一个已加载商业规则包引用的策略，以及尚在有效期内的授权。
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	database := db.DB
	newTaskLogDir(t)
	result, err := database.Exec(`INSERT INTO security_policies (name,mode,anomaly_threshold,crs_rule_groups,enabled,rule_pack_refs)
		VALUES ('expiry-pack','blocking',5,'[]',1,'[{"pack_id":"pack-a"}]')`)
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := result.LastInsertId()
	if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_expiry_pack',?)`, policyID); err != nil {
		t.Fatal(err)
	}
	provider := &lazysoftFakeProvider{token: "tok-1", includes: func(selection entitlement.RulePackSelection) ([]string, error) {
		return []string{"Include /lbpro/" + selection.PackID + "@2026.12.14/rules.conf"}, nil
	}}
	useLazySoftOnlineNode(t, provider)
	EntitlementChanged() // 建立在位 Pro 基线；此时尚未注册重载探针。
	policy := GetSecurityPolicyForRule("lb_expiry_pack")
	before := mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_expiry_pack"))
	if !strings.Contains(before, "Include /lbpro/pack-a@") {
		t.Fatalf("有效期内的配置必须含商业规则 Include:\n%s", before)
	}

	// When 时间跨过硬到期点，到期检查观察到 active→inactive。
	provider.inactive = true
	reloads := 0
	var reloaded string
	SetLazySoftReloader(func() error {
		reloads++
		reloaded = mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_expiry_pack"))
		return nil
	})
	t.Cleanup(func() { SetLazySoftReloader(nil) })
	// 经真实注册表整轮执行（原授权任务行已并入 expiry-check——触发打在合并
	// 轮上；授权子步骤的硬到期跳过属轮内稳态，不再以整轮哨兵呈现，收敛
	// 由下方 reload/配置断言承担）。
	err = TaskEngine().Trigger(expiryCheckTaskID, "schedule", "scheduler")

	// Then 整轮不失败（其余子步骤真实执行），且真实重渲染/重载已从运行配置
	// 移除商业规则。
	if err != nil {
		t.Fatalf("硬到期轮不应失败（授权子步骤跳过属稳态）: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("硬到期必须触发一次配置重载，实际 %d", reloads)
	}
	if strings.Contains(reloaded, "Include /lbpro/") {
		t.Fatalf("重载配置仍含已失权商业规则:\n%s", reloaded)
	}
}

func TestRunLicenseExpiryCheckTask_logsReminderForExpiringLicense(t *testing.T) {
	resetLicenseRuntimeObservationForTest(t)
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	expires := time.Now().UTC().Add(10 * 24 * time.Hour)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", expiresAt: &expires})
	if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(readTaskLog(t, expiryCheckTaskID), "授权将于") {
		t.Fatal("临期应在任务日志里写明到期日")
	}
}
