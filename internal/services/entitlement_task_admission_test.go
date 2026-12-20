package services

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// 未获权任务即使绕过调度开关被直接手动触发，也必须在业务调用前跳过。
// release-check 配置了真实测试 HTTP 端点，因此请求计数能区分「记了 skipped」
// 与「根本没有发出未授权云端请求」；其余四族共用同一执行准入契约。
func TestEntitlementTasks_manualTriggerWithoutEntitlementSkipsBeforeCloud(t *testing.T) {
	te := newWireTestEngine(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	_, public := lazySoftSigningKeyForTest(t)
	cloud := &releaseCloud{status: 404}
	useReleaseCloud(t, cloud, public)

	for _, id := range []string{
		RulePackUpdateTaskID,
		RuleStatsReportTaskID,
		ReleaseCheckTaskID,
	} {
		t.Run(id, func(t *testing.T) {
			before := cloud.requests()
			err := te.Trigger(id, "manual", "tester")
			if !errors.Is(err, taskengine.ErrTaskSkipped) {
				t.Errorf("未获权手动触发 err=%v, want ErrTaskSkipped", err)
			}
			if got := cloud.requests(); got != before {
				t.Fatalf("未获权任务发出了 %d 个云端请求", got-before)
			}
			var status string
			if err := db.DB.QueryRow(`SELECT status FROM task_runs WHERE task_id=? ORDER BY id DESC LIMIT 1`, id).Scan(&status); err != nil {
				t.Fatalf("读取真实运行记录: %v", err)
			}
			if status != "skipped" {
				t.Fatalf("task_runs.status=%q, want skipped", status)
			}
			logData, err := os.ReadFile(taskengine.TaskLogPath(id))
			if err != nil {
				t.Fatalf("读取真实任务日志: %v", err)
			}
			if logText := string(logData); !strings.Contains(logText, "admission") || !strings.Contains(logText, "[done] skipped") {
				t.Fatalf("任务日志缺少授权跳过原因或 skipped 终态: %q", logText)
			}
		})
	}
}

// featureDeniedEntitlementProvider 模拟有效 Pro 授权只缺少指定能力，区别于
// Community/授权未激活形状。
type featureDeniedEntitlementProvider struct {
	entitlement.Provider
	denied       string
	deniedSecond string
}

func (p *featureDeniedEntitlementProvider) Status() entitlement.Status {
	return entitlement.Status{Edition: "pro", Active: true, Features: entitlement.AllFeatures}
}

func (p *featureDeniedEntitlementProvider) FeatureEnabled(feature string) bool {
	return feature != p.denied && feature != p.deniedSecond
}

func TestCheckTaskEntitlement_requiresEachDriversSpecificFeature(t *testing.T) {
	// 特性门只在在线节点上可测：离线授权节点零出站，会在特性门之前就被出站门拒绝。
	setupIsolatedDB(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	base := entitlement.Current()
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	for _, tc := range []struct {
		id            string
		feature       string
		secondFeature string
	}{
		{id: RulePackUpdateTaskID, feature: entitlement.FeatureCommercialWAF, secondFeature: entitlement.FeatureCommercialIP},
		{id: RuleStatsReportTaskID, feature: entitlement.FeatureCommercialWAF},
		{id: ReleaseCheckTaskID, feature: entitlement.FeatureAutoUpdate},
	} {
		t.Run(tc.id, func(t *testing.T) {
			entitlement.SetProvider(&featureDeniedEntitlementProvider{Provider: base, denied: tc.feature, deniedSecond: tc.secondFeature})
			if err := CheckTaskEntitlement(tc.id); !errors.Is(err, ErrTaskNotEntitled) {
				t.Fatalf("缺少 %s 时 err=%v, want ErrTaskNotEntitled", tc.feature, err)
			}
		})
	}
	// 托管防护更新只需任一内容能力：只有 WAF 或只有 IP 情报都可手动运行，
	// 工作体仍会分别跳过未获权内容。
	entitlement.SetProvider(&featureDeniedEntitlementProvider{Provider: base, denied: entitlement.FeatureCommercialWAF})
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); err != nil {
		t.Fatalf("仅含 commercial_ip 时必须允许统一更新任务: %v", err)
	}
	entitlement.SetProvider(&featureDeniedEntitlementProvider{Provider: base, denied: entitlement.FeatureCommercialIP})
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); err != nil {
		t.Fatalf("仅含 commercial_waf 时必须允许统一更新任务: %v", err)
	}
	// 到期检查是免费 housekeeping：有效 Pro 与已经失权的 Community 都必须放行，
	// 否则已失权状态会在准入层短路，永远到不了清理/重载工作体。
	entitlement.SetProvider(&featureDeniedEntitlementProvider{Provider: base, denied: entitlement.FeatureCommercialWAF})
	if err := CheckTaskEntitlement(LicenseExpiryCheckTaskID); err != nil {
		t.Fatalf("有效 Pro 的授权到期检查应放行: %v", err)
	}
	entitlement.SetProvider(nil)
	if err := CheckTaskEntitlement(LicenseExpiryCheckTaskID); err != nil {
		t.Fatalf("Community 的失权清理也必须放行: %v", err)
	}
}

// blockingStatusEntitlementProvider 把对账停在「初始偏好快照已读取、授权状态
// 尚未返回」的位置。FeatureEnabled 不阻塞，避免影响装配期的其他判定。
type blockingStatusEntitlementProvider struct {
	entitlement.Provider
	started chan struct{}
	proceed chan struct{}
	once    sync.Once
}

func (p *blockingStatusEntitlementProvider) Status() entitlement.Status {
	p.once.Do(func() { close(p.started) })
	<-p.proceed
	return entitlement.Status{Edition: "pro", Active: true, Features: entitlement.AllFeatures}
}

func (p *blockingStatusEntitlementProvider) FeatureEnabled(string) bool { return true }

// 精确复现 stale-snapshot 交错：对账先读到 enabled=1，用户随后落 enabled=0
// 并 StopLoop，最后对账才依据旧快照做启动决策。最终必须尊重用户停止。
func TestSyncEntitlementTaskDrivers_doesNotResurrectStopAfterPreferenceSnapshot(t *testing.T) {
	te := newWireTestEngine(t)
	if err := RecordTaskLoopPref(RulePackUpdateTaskID, true); err != nil {
		t.Fatal(err)
	}
	te.StartLoop(RulePackUpdateTaskID)
	provider := &blockingStatusEntitlementProvider{
		Provider: entitlement.Current(),
		started:  make(chan struct{}),
		proceed:  make(chan struct{}),
	}
	entitlement.SetProvider(provider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	reconciled := make(chan struct{})
	go func() {
		SyncEntitlementTaskDrivers()
		close(reconciled)
	}()
	select {
	case <-provider.started:
	case <-time.After(3 * time.Second):
		t.Fatal("对账未进入授权状态读取")
	}

	// 与 ToggleSystemTask(enabled=false) 相同的持久化→停调顺序。
	if err := RecordTaskLoopPref(RulePackUpdateTaskID, false); err != nil {
		t.Fatal(err)
	}
	te.StopLoop(RulePackUpdateTaskID)
	close(provider.proceed)
	select {
	case <-reconciled:
	case <-time.After(3 * time.Second):
		t.Fatal("对账未在授权状态放行后完成")
	}

	if meta, ok := te.Lookup(RulePackUpdateTaskID); !ok || meta.LoopOn {
		t.Fatalf("初始快照之后用户停止的任务不得复活: ok=%v meta=%+v", ok, meta)
	}
	if prefs := loadTaskLoopPrefs(); prefs[RulePackUpdateTaskID] {
		t.Fatal("对账不得改写用户 enabled=0 偏好")
	}
}
