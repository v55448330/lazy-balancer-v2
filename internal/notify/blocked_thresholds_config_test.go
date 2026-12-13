package notify

// 拦截聚合三档阈值（notify.attack_info_at 新增 info 档）：info/warn/critical
// 严格递增（1 <= info < warn < critical），非法组合整体回落内置默认 10/50/200
// ——不做静默抬升（GET 回读与保存值必须一致）。拦截聚合窗末单发与挑战聚合
// 同源读三档。

import (
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestBlockedThresholds_configuredInfoInvalidComboFallsBack(t *testing.T) {
	newNotifySettingsDB(t)
	// 带 info 键的配置三档必须严格递增，任一违规整体回落内置默认，不静默抬升
	cases := []struct {
		name, info, warn, critical string
	}{
		{"warn 不高于 info", "5", "3", ""},
		{"info 等于 warn", "20", "20", "60"},
		{"warn 等于 critical", "5", "20", "20"},
	}
	for _, tc := range cases {
		kv := map[string]string{KeyAttackInfoAt: tc.info, KeyAttackWarnAt: tc.warn}
		if tc.critical != "" {
			kv[KeyAttackCriticalAt] = tc.critical
		}
		if err := SetSettings(kv); err != nil {
			t.Fatal(err)
		}
		infoAt, warnAt, criticalAt := BlockedThresholdsAll()
		if infoAt != 10 || warnAt != 50 || criticalAt != 200 {
			t.Fatalf("%s：生效值=%d/%d/%d, want 回落默认 10/50/200", tc.name, infoAt, warnAt, criticalAt)
		}
	}

	// 回归形状：合法三档透传（2 < 20 < 60），两档签名与之同值
	if err := SetSettings(map[string]string{KeyAttackInfoAt: "2", KeyAttackWarnAt: "20", KeyAttackCriticalAt: "60"}); err != nil {
		t.Fatal(err)
	}
	infoAt, warnAt, criticalAt := BlockedThresholdsAll()
	if infoAt != 2 || warnAt != 20 || criticalAt != 60 {
		t.Fatalf("合法三档生效值=%d/%d/%d, want 2/20/60（透传）", infoAt, warnAt, criticalAt)
	}
}

// 两档口径时代落库的配置（无 info 键；旧写侧允许 warn 等于 info 起点 10）
// 升级后必须保持原语义：info 档=内置起点，warn/critical 按存量值生效——
// 不得因新口径「严格递增」把 warn=10 判非法而整体回落 50/200（静默抬高阈值）。
func TestBlockedThresholds_legacyTwoTierConfigKeepsStoredValues(t *testing.T) {
	newNotifySettingsDB(t)
	if err := SetSettings(map[string]string{KeyAttackWarnAt: "10", KeyAttackCriticalAt: "20"}); err != nil {
		t.Fatal(err)
	}
	infoAt, warnAt, criticalAt := BlockedThresholdsAll()
	if infoAt != 10 || warnAt != 10 || criticalAt != 20 {
		t.Fatalf("存量两档配置生效值=%d/%d/%d, want 10/10/20（不得回落默认）", infoAt, warnAt, criticalAt)
	}

	// 回归形状：存量 warn 低于起点（旧读侧抬到起点）与倒挂（整体回落默认）不变
	if err := SetSettings(map[string]string{KeyAttackWarnAt: "5", KeyAttackCriticalAt: "20"}); err != nil {
		t.Fatal(err)
	}
	if infoAt, warnAt, criticalAt = BlockedThresholdsAll(); infoAt != 10 || warnAt != 10 || criticalAt != 20 {
		t.Fatalf("存量 warn 低于起点生效值=%d/%d/%d, want 10/10/20（抬到起点）", infoAt, warnAt, criticalAt)
	}
	if err := SetSettings(map[string]string{KeyAttackWarnAt: "30", KeyAttackCriticalAt: "20"}); err != nil {
		t.Fatal(err)
	}
	if infoAt, warnAt, criticalAt = BlockedThresholdsAll(); infoAt != 10 || warnAt != 50 || criticalAt != 200 {
		t.Fatalf("存量倒挂生效值=%d/%d/%d, want 10/50/200（整体回落默认）", infoAt, warnAt, criticalAt)
	}
}

func TestBlockedThresholds_infoBelowFloorFallsBack(t *testing.T) {
	newNotifySettingsDB(t)
	// info 低于下限 1（0/负数会让窗末判级永不触发）：整体回落内置默认
	for _, info := range []string{"0", "-1"} {
		if err := SetSettings(map[string]string{KeyAttackInfoAt: info, KeyAttackWarnAt: "20", KeyAttackCriticalAt: "50"}); err != nil {
			t.Fatal(err)
		}
		infoAt, warnAt, criticalAt := BlockedThresholdsAll()
		if infoAt != 10 || warnAt != 50 || criticalAt != 200 {
			t.Fatalf("info=%s：生效值=%d/%d/%d, want 回落默认 10/50/200", info, infoAt, warnAt, criticalAt)
		}
	}
}

// 拦截聚合窗末单发（无逐级中途补发）：窗内累计不发布，窗口结算时按累计数
// 判最高级别单发 1 条。自定义 info 档经 notify_settings 生效。
func TestBlockedWindowEnd_singleHighestEventWithConfiguredInfo(t *testing.T) {
	newNotifySettingsDB(t)
	if err := SetSettings(map[string]string{"notify.attack_info_at": "2", "notify.attack_warn_at": "20", "notify.attack_critical_at": "200"}); err != nil {
		t.Fatal(err)
	}
	resetBlockedStateForTest(t)
	t.Cleanup(func() { resetBlockedStateForTest(t) })

	// 窗内累计不发布（第 2 次已达 info 阈值也不发）
	for i := range 2 {
		if evs := recordBlocked("r", "203.0.113.9", "/x"); len(evs) != 0 {
			t.Fatalf("窗内第 %d 次拦截发布了 %v, want 0（窗末才结算）", i+1, levels(evs))
		}
	}
	evt := takeBlockedWindowEvent()
	if evt == nil || evt.Level != LevelInfo {
		t.Fatalf("窗末结算=%v, want 1 条 info（info=2 已达标）", evt)
	}
	// 窗口已结算取走：再次结算无第二条
	if evt := takeBlockedWindowEvent(); evt != nil {
		t.Fatalf("窗末结算后再次结算又发布 %+v", evt)
	}
}

// 跨窗结算：窗口到期而 flush 尚未跑时来了新拦截——旧窗必须先按窗末口径结算
// （不丢数据、每窗至多 1 条），新拦截落进新窗，旧窗不会被二次发布。
func TestBlockedAggregate_crossWindowSettlesOldWindowOnce(t *testing.T) {
	for _, tc := range []struct {
		count int
		want  Level
	}{{60, LevelWarn}, {250, LevelCritical}} {
		resetBlockedStateForTest(t)
		for range tc.count {
			recordBlocked("SQLi", "203.0.113.6", "/item?id=1")
		}
		// 旧窗到期（flush 尚未跑）
		blockedMu.Lock()
		blockedCurrent.start = blockedCurrent.start.Add(-blockedWindow)
		blockedMu.Unlock()

		evs := recordBlocked("xss", "203.0.113.7", "/x")
		if len(evs) != 1 || evs[0].Level != tc.want {
			t.Fatalf("旧窗累计 %d 次的跨窗结算=%v, want 恰好 1 条 %s", tc.count, levels(evs), tc.want)
		}
		body := renderBody(mustCatalog(t, EvtBlockedAggregate), evs[0])
		if !strings.Contains(body, fmt.Sprintf("拦截 %d 次", tc.count)) || !strings.Contains(body, "SQLi") {
			t.Fatalf("跨窗结算正文未带旧窗计数/TOP 规则: %q", body)
		}
		if strings.Contains(body, "xss") {
			t.Fatalf("跨窗结算正文混入了新窗事件: %q", body)
		}
		// 新拦截落进新窗：新窗只有这 1 条，旧窗计数不带入
		blockedMu.Lock()
		count := blockedCurrent.count
		blockedMu.Unlock()
		if count != 1 {
			t.Fatalf("新窗计数=%d, want 1（旧窗计数不得带入新窗）", count)
		}
		// 旧窗不会被再次发布：新窗（1 次 < info 阈值）结算不产生事件
		if ev := takeBlockedWindowEvent(); ev != nil {
			t.Fatalf("跨窗结算后旧窗被再次发布: %+v", ev)
		}
	}
	resetBlockedStateForTest(t)
}

// 跨窗结算的低于阈值形状：旧窗未达 info 阈值 → 不发布（与 flush 结算同口径）。
func TestBlockedAggregate_crossWindowBelowThresholdStaysSilent(t *testing.T) {
	resetBlockedStateForTest(t)
	t.Cleanup(func() { resetBlockedStateForTest(t) })
	for range 9 {
		recordBlocked("SQLi", "203.0.113.6", "/item?id=1")
	}
	blockedMu.Lock()
	blockedCurrent.start = blockedCurrent.start.Add(-blockedWindow)
	blockedMu.Unlock()
	if evs := recordBlocked("xss", "203.0.113.7", "/x"); len(evs) != 0 {
		t.Fatalf("未达阈值的旧窗跨窗发布了 %v, want 0", levels(evs))
	}
}

// 挑战聚合与拦截聚合同源读三档阈值：info 档配置生效（旧实现挑战窗 info 起点
// 固定 10，配置的 info 档不生效）。
func TestChallengeSummary_readsConfiguredInfoThreshold(t *testing.T) {
	newNotifySettingsDB(t)
	if err := SetSettings(map[string]string{"notify.attack_info_at": "2"}); err != nil {
		t.Fatal(err)
	}
	resetBlockedStateForTest(t)
	t.Cleanup(func() { resetBlockedStateForTest(t) })
	ensureBusStoppedForTest(t)
	recordChallengeSummary("cc_rate", "203.0.113.30", false)
	recordChallengeSummary("cc_rate", "203.0.113.30", false)
	evt := takeChallengeWindowEvent()
	if evt == nil || evt.Level != LevelInfo {
		t.Fatalf("挑战聚合（info=2）=%+v, want 窗末 1 条 info", evt)
	}
}

// 派发侧逐事件级别过滤（组规则 event_min_levels 写入的行被 subscribersFor
// 消费）：warn 门槛用户收不到 info 级聚合、critical 门槛用户连 warn 都收不到。
func TestSubscribersFor_respectsPerEventMinLevelRows(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (7,'u7','user',1),(8,'u8','user',1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'webhook', 'w7', '{"url":"http://127.0.0.1:1/7"}', 1),
		(8, 'webhook', 'w8', '{"url":"http://127.0.0.1:1/8"}', 1)`)
	mustExec(t, db.DB, `INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled) VALUES
		(7, 'sec.blocked_aggregate', 'warn', 1), (8, 'sec.blocked_aggregate', 'critical', 1)`)

	subs, err := subscribersFor(EvtBlockedAggregate, LevelInfo)
	if err != nil {
		t.Fatalf("subscribersFor: %v", err)
	}
	if len(subs) != 0 {
		t.Fatalf("info 级聚合订阅者=%v, want 空（warn/critical 门槛均过滤）", subs)
	}
	subs, err = subscribersFor(EvtBlockedAggregate, LevelWarn)
	if err != nil {
		t.Fatalf("subscribersFor: %v", err)
	}
	if len(subs) != 1 || subs[0] != 7 {
		t.Fatalf("warn 级聚合订阅者=%v, want [7]（critical 门槛过滤 u8）", subs)
	}
	subs, err = subscribersFor(EvtBlockedAggregate, LevelCritical)
	if err != nil {
		t.Fatalf("subscribersFor: %v", err)
	}
	if len(subs) != 2 || subs[0] != 7 || subs[1] != 8 {
		t.Fatalf("critical 级聚合订阅者=%v, want [7 8]", subs)
	}
}
