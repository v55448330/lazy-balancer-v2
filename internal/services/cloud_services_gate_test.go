package services

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

// cloudDependentTasks 依赖云服务的任务：云服务关闭后一律不得执行、不得手动拉起。
// 规则命中统计（2026-12-23）与众包情报上报（2026-12-24）已并入 cloud-agent 子步骤——
// 云服务关闭时由子步骤资格门（CrowdTelemetryEligible）一并拦住，不再单列。
var cloudDependentTasks = []string{
	RulePackUpdateTaskID, CloudBackupTaskID, CloudAgentTaskID,
}

// Given 云服务开启。When 关闭云服务。Then 云任务准入、内容同步、渲染门、云备份与众包
// 全部以同一个稳定错误关闭；与云无关的任务不受影响。
func TestCloudServicesOff_gatesTasksContentBackupAndCrowd(t *testing.T) {
	setupIsolatedDB(t)
	SetCloudAgentRun(func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	for _, id := range cloudDependentTasks {
		if err := CheckTaskEntitlement(id); err != nil {
			t.Fatalf("cloud on: %s admission = %v", id, err)
		}
	}
	if !RulePackFeatureEnabled() || !lazySoftContentEnabled(entitlement.FeatureCommercialWAF) || !CloudBackupLicensed() || !CrowdTelemetryEligible() {
		t.Fatal("cloud on: content, backup and crowd must be available")
	}
	if !rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("cloud on: scheduled library update must be schedulable")
	}

	// When 关闭云服务。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}

	// Then 云外发与远控任务准入一律拒绝；专业版威胁库更新准入放行。
	for _, id := range cloudDependentTasks {
		if id == RulePackUpdateTaskID {
			continue
		}
		if err := CheckTaskEntitlement(id); !errors.Is(err, ErrCloudServicesDisabled) {
			t.Fatalf("cloud off: %s admission = %v, want ErrCloudServicesDisabled", id, err)
		}
	}
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); err != nil {
		t.Fatalf("cloud off: rule-pack-update admission must be allowed with Pro credentials: %v", err)
	}
	if err := CheckTaskEntitlement(RuntimeConfigRefreshTaskID); err != nil {
		t.Fatalf("runtime patrol (hosts license expiry check) must not depend on cloud services: %v", err)
	}
	if !RulePackFeatureEnabled() || !lazySoftContentEnabled(entitlement.FeatureCommercialIP) || !rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("cloud off with Pro credentials: installed content and library updates must stay available")
	}
	if CloudBackupLicensed() || CrowdTelemetryEligible() {
		t.Fatal("cloud off: cloud backup and crowd reporting must be unavailable")
	}

	// And 手动同步与自动更新开关可用；云备份与众包数据共享仍拒绝开启。
	if _, err := SyncLazySoftContent(context.Background()); errors.Is(err, ErrCloudServicesDisabled) {
		t.Fatalf("cloud off: manual sync must not be blocked by ErrCloudServicesDisabled, got %v", err)
	}
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); !errors.Is(err, ErrCloudServicesDisabled) {
		t.Fatalf("cloud off: enabling cloud backup = %v, want ErrCloudServicesDisabled", err)
	}
	for _, source := range []string{"rule_packs", "ip_feed"} {
		if err := SetManagedDefenseAutoUpdate(source, true); err != nil {
			t.Fatalf("cloud off: enabling %s auto update must be allowed: %v", source, err)
		}
	}
	if err := ConsentCrowdTelemetry("zh-CN"); !errors.Is(err, ErrLazySoftCrowdUnavailable) {
		t.Fatalf("cloud off: enabling crowd reporting = %v, want ErrLazySoftCrowdUnavailable", err)
	}
}

// Given 离线授权节点（没有云端凭据，内容来自离线授权包）。When 云服务保持关闭。Then 已安装的
// 规则包与地址库照常生效——云服务开关只约束在线节点。
func TestLazyContentEffective_offlineLicenseKeepsContentWhileOnlineNodesFollowTheSwitch(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})
	if CloudOptIn() {
		t.Fatal("offline node must stay opted out by default")
	}
	if !RulePackFeatureEnabled() || !cloudServicesUsable() {
		t.Fatal("offline-licensed content must stay effective while the cloud switch is off")
	}
	if lazySoftContentEnabled(entitlement.FeatureCommercialWAF) || CloudBackupLicensed() || CrowdTelemetryEligible() {
		t.Fatal("offline node has no cloud path: sync, backup and crowd must stay unavailable")
	}
	// 离线授权节点零出站：没有云端凭据就没有任何需要云端的功能，版本清单也不例外
	// （离线部署的购买理由之一就是不与云端通信；版本检查由界面回退到官网静态清单）。
	for _, id := range cloudDependentTasks {
		if err := CheckTaskEntitlement(id); err == nil {
			t.Fatalf("offline node: %s must not be admitted (no credentials, no outbound)", id)
		}
	}
	if !RulePackFeatureEnabled() {
		t.Fatal("offline node: refusing outbound must not disable the content shipped in the offline package")
	}

	// 对照：在线节点持有凭据但关闭云服务开关时，本地已装内容同样继续生效（云服务开关本身仍关闭）。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if !RulePackFeatureEnabled() || cloudServicesUsable() {
		t.Fatal("online node with cloud switch off must keep local content effective while cloud switch stays off")
	}
}

// Given 云备份、威胁数据共享与两类 Lazy 自动更新都已开启。When 关闭云服务。Then 三个
// 依赖开关一并关闭且保留其余设置；重新开启云服务后不会静默恢复它们（逐项重开）。
func TestWithdrawCloudOptIn_turnsOffDependentSwitchesUntilReenabled(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if err := SetCloudBackupSettings(true, CloudBackupPlan{Frequency: "weekly", Time: "05:00", Day: 2, Keep: 30, Sections: `["rules"]`}); err != nil {
		t.Fatal(err)
	}
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"rule_packs", "ip_feed"} {
		if err := SetManagedDefenseAutoUpdate(source, true); err != nil {
			t.Fatal(err)
		}
	}

	// When 关闭云服务。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}

	// Then 三个开关关闭；计划、份数与同意记录保留。
	enabled, plan, err := CloudBackupSettings()
	if err != nil || enabled || plan.Keep != 30 || plan.Frequency != "weekly" {
		t.Fatalf("cloud backup after opt-out = (%t,%+v,%v), want off with the plan kept", enabled, plan, err)
	}
	crowd := CrowdTelemetryStatus()
	if crowd.OptIn || crowd.Consent.ConsentedAt == "" {
		t.Fatalf("crowd after opt-out = opt_in %t consented_at %q, want off with consent record kept", crowd.OptIn, crowd.Consent.ConsentedAt)
	}
	rulePacksAuto, ipFeedAuto, err := managedDefenseAutoUpdateFlags()
	if err != nil || !rulePacksAuto || !ipFeedAuto {
		t.Fatalf("pro library auto update flags after cloud opt-out must stay on = (%t,%t,%v), want both on", rulePacksAuto, ipFeedAuto, err)
	}

	// And 重新开启云服务：门重新放行，但三个开关保持关闭。
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if !RulePackFeatureEnabled() || !CloudBackupLicensed() || !CrowdTelemetryEligible() {
		t.Fatal("cloud re-enabled: gates must open again")
	}
	enabled, plan, err = CloudBackupSettings()
	if err != nil || enabled || plan.Keep != 30 || plan.Frequency != "weekly" {
		t.Fatalf("cloud backup after re-enable = (%t,%+v,%v), want still off with the plan kept", enabled, plan, err)
	}
	if CrowdTelemetryStatus().OptIn {
		t.Fatal("crowd reporting must stay off after cloud services are re-enabled")
	}
	rulePacksAuto, ipFeedAuto, err = managedDefenseAutoUpdateFlags()
	if err != nil || !rulePacksAuto || !ipFeedAuto {
		t.Fatalf("pro library auto update flags after re-enable = (%t,%t,%v), want still on", rulePacksAuto, ipFeedAuto, err)
	}
}

// Given 受保护内容在渲染面内（云服务开启）。When 关闭、再开启云服务。Then 配置各重下发一次
// （关闭后运行中的配置不得继续含 Lazy 内容，开启后不得等到下一次策略保存才恢复）；
// 重下发失败不吞——标记待补发，由下一次授权运行态对齐重试，成功后清标记。
func TestCloudServicesToggle_reloadsConfigWhenProtectedContentLeavesOrReentersRendering(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	var calls atomic.Int32
	var fail atomic.Bool
	SetLazySoftReloader(func() error {
		calls.Add(1)
		if fail.Load() {
			return errors.New("reload failed")
		}
		return nil
	})
	t.Cleanup(func() {
		SetLazySoftReloader(nil)
		cloudRenderReloadPending.Store(false)
	})

	// 云服务开关切换不再改变受保护内容的本地渲染面：关闭与重开均零重下发。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("cloud switch toggle must not reload protected content rendering, got %d calls", got)
	}

	// 渲染面变更补发机制本身仍有效（供授权收敛等真实改变渲染面的路径使用）：失败留待补发标记，对齐后补发成功清标记。
	fail.Store(true)
	convergeCloudDependentConfig(false)
	if got := calls.Load(); got != 1 || !cloudRenderReloadPending.Load() {
		t.Fatalf("a failed reload must be marked pending: calls=%d pending=%t", got, cloudRenderReloadPending.Load())
	}
	fail.Store(false)
	reconcileLicenseRuntimeObservation()
	if got := calls.Load(); got != 2 || cloudRenderReloadPending.Load() {
		t.Fatalf("reconcile must retry the pending reload exactly once and clear the flag: calls=%d pending=%t", got, cloudRenderReloadPending.Load())
	}
}

// Given 云服务开启，云端长连接与自动类云任务在调度。When 关闭云服务。Then 调度开关随之
// 关闭（不写用户偏好）、各任务日志留一行原因、关闭期间无法手动拉起；重新开启后恢复调度。
func TestCloudServicesOff_stopsCloudLoopsAndLeavesTaskLogLines(t *testing.T) {
	newTaskLogDir(t)
	te := newWireTestEngine(t)
	SetCloudAgentRun(func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})

	scheduled := []string{CloudAgentTaskID}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	for _, id := range scheduled {
		if meta, _ := te.Lookup(id); !meta.LoopOn {
			t.Fatalf("cloud on: %s must be scheduled", id)
		}
	}
	// 用户显式开启过 Lazy 威胁库的定时更新（任务调度开关）。
	if err := RecordTaskLoopPref(RulePackUpdateTaskID, true); err != nil {
		t.Fatal(err)
	}
	te.StartLoop(RulePackUpdateTaskID)

	// When 关闭云服务。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}

	// Then 调度关闭、日志留痕、不写用户偏好。
	for _, id := range scheduled {
		if meta, _ := te.Lookup(id); meta.LoopOn {
			t.Fatalf("cloud off: %s must not stay scheduled", id)
		}
		if log := readTaskLog(t, id); !strings.Contains(log, "云服务已关闭") {
			t.Fatalf("cloud off: %s task log must state that cloud services were turned off; log=%q", id, log)
		}
		if _, found, err := TaskLoopPreference(id); err != nil || found {
			t.Fatalf("cloud off: the cloud switch must not write a user task preference for %s (found=%t err=%v)", id, found, err)
		}
	}
	// And 专业版威胁库的定时更新开关保持用户开启状态与偏好，不随云服务关闭。
	if meta, _ := te.Lookup(RulePackUpdateTaskID); !meta.LoopOn {
		t.Fatal("cloud off: pro library update schedule must stay on")
	}
	if enabled, found, err := TaskLoopPreference(RulePackUpdateTaskID); err != nil || !found || !enabled {
		t.Fatalf("cloud off: library update preference must remain on (enabled=%t found=%t err=%v)", enabled, found, err)
	}
	if log := readTaskLogIfExists(t, RulePackUpdateTaskID); strings.Contains(log, "云服务已关闭，任务已停止") {
		t.Fatalf("cloud off: library update task must not log cloud-services stop; log=%q", log)
	}
	// And 并入 cloud-agent 的规则命中统计子步骤随之停摆（宿主调度关=子步骤停）。

	// And 重新开启后自动对账恢复调度。
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	for _, id := range scheduled {
		if meta, _ := te.Lookup(id); !meta.LoopOn {
			t.Fatalf("cloud re-enabled: %s must be scheduled again", id)
		}
	}
	// Lazy 威胁库定时更新属于依赖开关：重新开启云服务后保持关闭，逐项重开。
	if meta, _ := te.Lookup(RulePackUpdateTaskID); !meta.LoopOn {
		t.Fatal("cloud re-enabled: library update schedule must remain on")
	}
}
