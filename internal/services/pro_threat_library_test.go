package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// 排程保存后必须立即复位引擎 Scheduled 槽缓存：用户保存后下一次拉取任务列表即可看到新槽，
// 不受引擎 60 秒槽重评地板影响（缺陷：SetLazySoftSchedule 只写库未复位缓存，上层卡片显示旧 next_run_at）。
func TestSetLazySoftSchedule_ImmediatelyRefreshesEngineSlotCache(t *testing.T) {
	setupIsolatedDB(t)
	// 在线专业版有凭据且云服务开启，保证 NextSlotFn 业务门为真。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("consent cloud: %v", err)
	}
	if _, err := db.GetDB().Exec(`UPDATE global_config SET lazysoft_rule_packs_auto_update=1, lazysoft_ip_feed_auto_update=1 WHERE id=1`); err != nil {
		t.Fatalf("enable auto update: %v", err)
	}

	oldFloor := taskengine.SchedSlotEvalFloorForTest(time.Hour)
	t.Cleanup(func() { taskengine.SchedSlotEvalFloorForTest(oldFloor) })

	te := taskengine.NewEngine(taskengine.Options{StartPaused: true})
	t.Cleanup(func() { te.Stop() })
	prevEngine := TaskEngine()
	SetTaskEngineForTest(te)
	t.Cleanup(func() { SetTaskEngineForTest(prevEngine) })

	if err := te.Register(taskengine.Descriptor{
		ID:         RulePackUpdateTaskID,
		Family:     "cloud",
		Name:       "test pro threat library",
		Kind:       taskengine.KindScheduled,
		RunsOn:     taskengine.RoleMasterOnly,
		NextSlotFn: lazySoftNextUpdateSlot,
		EnabledFn:  rulePackUpdateAutoUpdateEnabled,
		Run:        func(taskengine.RunContext) error { return nil },
	}); err != nil {
		t.Fatalf("register scheduled task: %v", err)
	}
	// 先武装 loopOn 并求值一次槽缓存（floor=1h 保证后续不会自动过期重算）。
	te.StartLoop(RulePackUpdateTaskID)
	if err := SetLazySoftSchedule([]int{1, 2, 3, 4, 5}, "04:00"); err != nil {
		t.Fatalf("initial schedule: %v", err)
	}
	firstMeta, ok := te.Lookup(RulePackUpdateTaskID)
	if !ok || firstMeta.NextSlot == "" {
		t.Fatalf("expected initial armed next slot, got %+v", firstMeta)
	}

	// When 把排程改为每天（含周末）03:15 保存：保存路径必须立即刷新引擎槽缓存。
	if err := SetLazySoftSchedule([]int{1, 2, 3, 4, 5, 6, 7}, "03:15"); err != nil {
		t.Fatalf("save new schedule: %v", err)
	}
	afterMeta, _ := te.Lookup(RulePackUpdateTaskID)
	afterTime, perr := time.ParseInLocation("2006-01-02 15:04:05", afterMeta.NextSlot, CurrentLocation())
	if perr != nil {
		t.Fatalf("parse next slot %q: %v", afterMeta.NextSlot, perr)
	}
	now := time.Now().In(CurrentLocation())
	want := NextScheduledSlot(time.Now().UTC(), []int{1, 2, 3, 4, 5, 6, 7}, "03:15", CurrentLocation()).In(CurrentLocation())
	if afterTime.Format("2006-01-02 15:04") != want.Format("2006-01-02 15:04") || !afterTime.After(now) {
		t.Fatalf("next slot after schedule save must reflect new 03:15 slot immediately, got %v want %v (old cached %v)", afterTime, want, firstMeta.NextSlot)
	}
	// 保存排程不得改变任务启停状态，也不得消费/立即执行。
	if !afterMeta.LoopOn || afterMeta.Running {
		t.Fatalf("schedule save must not flip loop_on or run task: loopOn=%v running=%v", afterMeta.LoopOn, afterMeta.Running)
	}
}

// 用户裁定（2026-12-31）：有专业版授权但禁用云服务时，允许专业版规则库与地址库自动/手动更新，
// 且已安装内容继续在策略生效；但数据外发、云备份与云端纳管/远程控制仍随云服务严格关闭。
func TestCloudServicesOff_AllowsProLibraryUpdateAndLocalEffect(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("consent cloud: %v", err)
	}
	if err := SetManagedDefenseAutoUpdate("rule_packs", true); err != nil {
		t.Fatalf("enable waf auto before cloud off: %v", err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatalf("enable ip auto before cloud off: %v", err)
	}
	// 打开任务引擎 loop 偏好（模拟用户开启定时更新任务）。
	if te := TaskEngine(); te != nil {
		te.StartLoop(RulePackUpdateTaskID)
	}

	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatalf("withdraw cloud opt-in: %v", err)
	}
	if CloudOptIn() || CloudOutboundAllowed() {
		t.Fatal("precondition: cloud switch must be off and generic cloud outbound disabled")
	}

	// 1. 本地已安装规则包与地址库继续生效/可引用。
	if !RulePackFeatureEnabled() {
		t.Fatal("cloud off with Pro license: installed rule packs must stay effective")
	}
	if _, _, blocked := CommercialIPListAvailability(); blocked == CommercialAddressBlockedCloudServicesOff {
		t.Fatalf("cloud off: installed IP feed must not be blocked by cloud_services_off")
	}

	// 2. 自动更新开关保持用户选择（不被级联清零），且仍可手动开启。
	rpAuto, ipAuto, err := managedDefenseAutoUpdateFlags()
	if err != nil || !rpAuto || !ipAuto {
		t.Fatalf("cloud off must not wipe pro auto-update preferences: rp=%v ip=%v err=%v", rpAuto, ipAuto, err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", false); err != nil {
		t.Fatalf("cloud off: turning source auto-update off must be allowed: %v", err)
	}
	if err := SetManagedDefenseAutoUpdate("ip_feed", true); err != nil {
		t.Fatalf("cloud off: turning source auto-update back on must be allowed: %v", err)
	}

	// 3. 任务准入与排程资格放行（在线持凭据）。
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); err != nil {
		t.Fatalf("cloud off: rule-pack-update admission must pass with Pro license & credentials: %v", err)
	}
	if err := CheckTaskScheduleEntitlement(RulePackUpdateTaskID); err != nil {
		t.Fatalf("cloud off: rule-pack-update schedule entitlement must pass: %v", err)
	}
	if !rulePackUpdateAutoUpdateEnabled() {
		t.Fatal("cloud off with Pro license & credentials: scheduled library update must be enabled")
	}

	// 4. 手动立即同步不得再被「云服务已关闭」拒绝（有凭据走真实同步尝试，测试无云端至多返回不可达，不得是 ErrCloudServicesDisabled）。
	if _, syncErr := SyncLazySoftContent(context.Background()); errors.Is(syncErr, ErrCloudServicesDisabled) {
		t.Fatalf("cloud off: manual library sync must not be rejected with ErrCloudServicesDisabled, got %v", syncErr)
	}

	// 5. 数据外发、云备份与云端纳管/远程指令仍严格随云服务关闭。
	if CloudBackupLicensed() || CrowdTelemetryEligible() {
		t.Fatal("cloud off: cloud backup and crowd telemetry must remain disabled")
	}
	if err := CheckTaskEntitlement(CloudBackupTaskID); err == nil {
		t.Fatal("cloud off: cloud-backup admission must stay rejected")
	}
	if err := CheckTaskEntitlement(CloudAgentTaskID); err == nil {
		t.Fatal("cloud off: cloud-agent admission must stay rejected")
	}

}
