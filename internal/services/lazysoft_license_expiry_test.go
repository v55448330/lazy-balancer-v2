package services

// 授权到期检查：按年授权到期前 30 天每天提醒一次；永久授权的更新服务到期当天
// 起每天提醒一次。续期或清除授权后不再提醒。社区版直接跳过。

import (
	"context"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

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
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err == nil {
		t.Fatal("社区版应跳过")
	}
}

func TestRunLicenseExpiryCheckTask_logsReminderForExpiringLicense(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	expires := time.Now().UTC().Add(10 * 24 * time.Hour)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1", expiresAt: &expires})
	if err := runLicenseExpiryCheckTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(readTaskLog(t, LicenseExpiryCheckTaskID), "授权将于") {
		t.Fatal("临期应在任务日志里写明到期日")
	}
}
