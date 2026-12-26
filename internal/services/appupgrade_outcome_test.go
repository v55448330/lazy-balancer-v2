package services

// 应用升级结果观察的单元测试：临时升级根目录 + 未装配通知总线（Publish 计入
// DroppedCount，可用作发布条数观测面）。覆盖：终态只发一次、已通知不重发
// （含跨进程的标记文件与「job id 相同不读 status.json」的空闲路径）、非终态
// 不发、标记损坏重发、三种结论（成功/失败各因）的级别与原因。

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services/appupgrade"
	"lazy-balancer-v2/internal/taskengine"
)

// writeUpgradeFixture 在升级根目录落一个 job（status.json + current 指针）。
func writeUpgradeFixture(t *testing.T, root, jobID string, status appupgrade.Status) {
	t.Helper()
	if status.ID == "" {
		status.ID = jobID
	}
	if err := os.MkdirAll(filepath.Join(root, "jobs", jobID), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appupgrade.WriteStatus(filepath.Join(root, "jobs", jobID), status); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte(jobID), 0o600); err != nil {
		t.Fatal(err)
	}
}

func publishedDelta(t *testing.T) func() int64 {
	t.Helper()
	// 显式核验前提（同 handlers/users_events_test.go 形态）：总线未装配时
	// Publish 计入 DroppedCount，差值才等于发布条数；探针事件也计入差值，
	// 因此 before 必须在探针之后取。
	probe := notify.DroppedCount()
	notify.Publish(notify.Event{Type: notify.EvtUserUpdated})
	if got := notify.DroppedCount() - probe; got != 1 {
		t.Fatalf("测试前提失效：全局 notify 总线已被装配（Publish 未计入 DroppedCount）——本包用例依赖 Publish 在未装配总线下计数；检查是否有 notify.Start/Bootstrap 被测试调用")
	}
	// 增量基线：每次调用返回自上一次调用以来的发布条数（同一助手多次取数）。
	last := notify.DroppedCount()
	return func() int64 {
		now := notify.DroppedCount()
		delta := now - last
		last = now
		return delta
	}
}

func TestReconcileAppUpgradeOutcome_completedPublishesOnce(t *testing.T) {
	root := t.TempDir()
	writeUpgradeFixture(t, root, strings.Repeat("a", 32), appupgrade.Status{
		State: appupgrade.StateCompleted, Stage: appupgrade.StageCompleted,
		CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0",
	})
	delta := publishedDelta(t)

	ReconcileAppUpgradeOutcome(root, "v2.5.0")
	if got := delta(); got != 1 {
		t.Fatalf("首次对账发布 %d 条, want 1（completed=升级成功）", got)
	}
	marker := readAppUpgradeOutcomeMarkerForTest(t, root)
	if marker.JobID != strings.Repeat("a", 32) || marker.State != appupgrade.StateCompleted {
		t.Fatalf("已通知标记=%+v, want job=aaa… state=completed", marker)
	}

	ReconcileAppUpgradeOutcome(root, "v2.5.0")
	if got := delta(); got != 0 {
		t.Fatalf("同 job 已通知后再对账发布 %d 条, want 0", got)
	}
}

// Given 升级根目录里是一条很久以前完成的升级（升级到带结果观察的版本之前的存量记录）。
// When 观察器首次对账（「已通知」标记还不存在）。
// Then 只补标记、不发通知——历史升级不是刚发生的事；否则每个升级过来的部署都会
// 收到一条「已从 X 升级到 Y」的旧闻。
func TestReconcileAppUpgradeOutcome_staleTerminalOnlyMarksWithoutPublishing(t *testing.T) {
	root := t.TempDir()
	jobID := strings.Repeat("b", 32)
	writeUpgradeFixture(t, root, jobID, appupgrade.Status{
		State: appupgrade.StateCompleted, Stage: appupgrade.StageCompleted,
		CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0",
	})
	setStatusUpdatedAt(t, root, jobID, time.Now().Add(-48*time.Hour).UTC().Format(time.RFC3339))
	delta := publishedDelta(t)

	ReconcileAppUpgradeOutcome(root, "v2.5.0")
	if got := delta(); got != 0 {
		t.Fatalf("历史终态发布 %d 条, want 0", got)
	}
	if marker := readAppUpgradeOutcomeMarkerForTest(t, root); marker.JobID != jobID || marker.State != appupgrade.StateCompleted {
		t.Fatalf("历史终态应只补「已通知」标记: %+v", marker)
	}
}

// Given 终态时间无法解析。
// When 观察器对账。
// Then 同样按历史处理：不发通知，只补标记（宁可漏一条旧闻，不凭空造一条新闻）。
func TestReconcileAppUpgradeOutcome_unparseableUpdatedAtIsTreatedAsStale(t *testing.T) {
	root := t.TempDir()
	jobID := strings.Repeat("c", 32)
	writeUpgradeFixture(t, root, jobID, appupgrade.Status{
		State: appupgrade.StateFailed, Stage: appupgrade.StageFailed, ErrorKey: appupgrade.ErrorHealthGate,
		CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0",
	})
	setStatusUpdatedAt(t, root, jobID, "yesterday")
	delta := publishedDelta(t)

	ReconcileAppUpgradeOutcome(root, "v2.4.6")
	if got := delta(); got != 0 {
		t.Fatalf("终态时间无法解析时发布 %d 条, want 0", got)
	}
	if marker := readAppUpgradeOutcomeMarkerForTest(t, root); marker.JobID != jobID {
		t.Fatalf("应补「已通知」标记: %+v", marker)
	}
}

// 新鲜度窗口：带观察器的那次升级本身，终态距新进程启动只有几秒，必须照常发；
// 略在未来（节点间时钟偏差）也算新鲜；超过窗口、远在未来、无法解析都算历史。
func TestAppUpgradeOutcomeFreshWindow(t *testing.T) {
	previous := appUpgradeOutcomeNow
	appUpgradeOutcomeNow = func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { appUpgradeOutcomeNow = previous })
	cases := []struct {
		name string
		at   string
		want bool
	}{
		{"刚完成", "2026-12-26T11:59:50Z", true},
		{"窗口边缘内", "2026-12-26T11:00:01Z", true},
		{"略在未来（时钟偏差）", "2026-12-26T12:03:00Z", true},
		{"超过窗口", "2026-12-26T10:59:59Z", false},
		{"远在未来", "2026-12-26T13:00:00Z", false},
		{"无法解析", "yesterday", false},
		{"空", "", false},
	}
	for _, tc := range cases {
		if got := appUpgradeOutcomeFresh(tc.at); got != tc.want {
			t.Fatalf("%s: fresh=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// setStatusUpdatedAt 改写 job 的 status.json 里的终态时间（WriteStatus 恒打当前时间，
// 造「历史终态」只能改文件）。
func setStatusUpdatedAt(t *testing.T, root, jobID, value string) {
	t.Helper()
	path := filepath.Join(root, "jobs", jobID, "status.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["updated_at"] = value
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReconcileAppUpgradeOutcome_nonTerminalPublishesNothing(t *testing.T) {
	root := t.TempDir()
	writeUpgradeFixture(t, root, strings.Repeat("b", 32), appupgrade.Status{
		State: appupgrade.StateRunning, Stage: appupgrade.StagePulling,
		CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0",
	})
	delta := publishedDelta(t)

	ReconcileAppUpgradeOutcome(root, "v2.4.6")
	if got := delta(); got != 0 {
		t.Fatalf("非终态发布 %d 条, want 0", got)
	}
	if _, err := os.Stat(filepath.Join(root, outcomeNotifiedFile)); !os.IsNotExist(err) {
		t.Fatalf("非终态不得写已通知标记: err=%v", err)
	}
}

func TestReconcileAppUpgradeOutcome_preexistingMarkerSuppressesWithoutStatusRead(t *testing.T) {
	root := t.TempDir()
	writeUpgradeFixture(t, root, strings.Repeat("c", 32), appupgrade.Status{
		State: appupgrade.StateCompleted, Stage: appupgrade.StageCompleted,
		CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0",
	})
	// 既有标记（模拟升级后新进程启动前上一进程/旧观察已通知）。
	writeAppUpgradeOutcomeMarker(root, appUpgradeOutcomeMarker{JobID: strings.Repeat("c", 32), State: appupgrade.StateCompleted})
	delta := publishedDelta(t)

	var reads atomic.Int64
	restore := appUpgradeReadCurrentStatus
	appUpgradeReadCurrentStatus = func(root string) (appupgrade.Status, error) {
		reads.Add(1)
		return appupgrade.ReadCurrentStatus(root)
	}
	t.Cleanup(func() { appUpgradeReadCurrentStatus = restore })

	ReconcileAppUpgradeOutcome(root, "v2.5.0")
	if got := delta(); got != 0 {
		t.Fatalf("标记已含该 job 时发布 %d 条, want 0", got)
	}
	if got := reads.Load(); got != 0 {
		t.Fatalf("job id 与标记相同时仍读了 status.json %d 次, want 0（空闲成本）", got)
	}
}

func TestReconcileAppUpgradeOutcome_corruptMarkerRepublishes(t *testing.T) {
	root := t.TempDir()
	writeUpgradeFixture(t, root, strings.Repeat("d", 32), appupgrade.Status{
		State: appupgrade.StateRolledBack, Stage: appupgrade.StageRolledBack,
		CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0", ErrorKey: appupgrade.ErrorHealthGate,
	})
	if err := os.WriteFile(filepath.Join(root, outcomeNotifiedFile), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	delta := publishedDelta(t)

	ReconcileAppUpgradeOutcome(root, "v2.4.6")
	if got := delta(); got != 1 {
		t.Fatalf("标记损坏时发布 %d 条, want 1（按未通知处理）", got)
	}
}

// 三种结论的判定：completed 且运行版本不低于目标=成功；completed 但仍低于目标=失败；
// failed/rolled_back=失败，原因取 error_key 母本并写明后果。
func TestAppUpgradeOutcomeDecisionTable(t *testing.T) {
	base := appupgrade.Status{CurrentVersion: "v2.4.6", TargetVersion: "v2.5.0"}
	cases := []struct {
		name        string
		status      appupgrade.Status
		running     string
		succeeded   bool
		wantInBody  []string
		notInBody   []string
		wantPublish bool
	}{
		{
			name: "完成且运行版本等于目标", status: withState(base, appupgrade.StateCompleted, appupgrade.StageCompleted), running: "v2.5.0",
			succeeded: true, wantPublish: true,
		},
		{
			name: "完成但运行版本仍低于目标", status: withState(base, appupgrade.StateCompleted, appupgrade.StageCompleted), running: "v2.4.6",
			succeeded: false, wantInBody: []string{"升级后运行版本仍低于目标版本"}, wantPublish: true,
		},
		{
			name: "失败未回滚", status: withError(withState(base, appupgrade.StateFailed, appupgrade.StageFailed), appupgrade.ErrorDockerUnavailable), running: "v2.4.6",
			wantInBody: []string{i18nTForTest(t, appupgrade.ErrorDockerUnavailable), "未影响运行"}, wantPublish: true,
		},
		{
			name: "健康门禁失败已回滚", status: withError(withState(base, appupgrade.StateRolledBack, appupgrade.StageRolledBack), appupgrade.ErrorHealthGate), running: "v2.4.6",
			wantInBody: []string{i18nTForTest(t, appupgrade.ErrorHealthGate), "已回滚到原版本"}, wantPublish: true,
		},
		{
			name: "回滚本身失败", status: withError(withState(base, appupgrade.StateFailed, appupgrade.StageFailed), appupgrade.ErrorRollback), running: "v2.4.6",
			wantInBody: []string{i18nTForTest(t, appupgrade.ErrorRollback), "回滚失败需人工处理"}, wantPublish: true,
		},
		{
			name: "非终态不判", status: withState(base, appupgrade.StateRunning, appupgrade.StageHealthCheck), running: "v2.4.6",
			wantPublish: false,
		},
	}
	for _, tc := range cases {
		out, ok := appUpgradeOutcomeDecision(tc.status, tc.running)
		if ok != tc.wantPublish {
			t.Fatalf("%s: wantPublish=%v got ok=%v", tc.name, tc.wantPublish, ok)
		}
		if !tc.wantPublish {
			continue
		}
		if out.succeeded != tc.succeeded {
			t.Fatalf("%s: succeeded=%v, want %v", tc.name, out.succeeded, tc.succeeded)
		}
		if out.targetVersion != "v2.5.0" {
			t.Fatalf("%s: targetVersion=%q", tc.name, out.targetVersion)
		}
		if tc.succeeded && out.fromVersion != "v2.4.6" {
			t.Fatalf("%s: 成功结论的升级前版本=%q, want v2.4.6", tc.name, out.fromVersion)
		}
		for _, want := range tc.wantInBody {
			if !strings.Contains(out.reason, want) {
				t.Fatalf("%s: 原因 %q 缺 %q", tc.name, out.reason, want)
			}
		}
		for _, banned := range tc.notInBody {
			if strings.Contains(out.reason, banned) {
				t.Fatalf("%s: 原因 %q 不应含 %q", tc.name, out.reason, banned)
			}
		}
	}
}

func withState(status appupgrade.Status, state, stage string) appupgrade.Status {
	status.State, status.Stage = state, stage
	return status
}

func withError(status appupgrade.Status, key string) appupgrade.Status {
	status.ErrorKey = key
	return status
}

// i18nTForTest 测试里取稳定键中文母本（与生产同一取文案函数）。
func i18nTForTest(t *testing.T, key string) string {
	t.Helper()
	return appUpgradeErrorReasonText(key)
}

// TestTaskTerminalHookExcludesAppUpgrade 应用升级的终态由 upgrade.succeeded /
// upgrade.failed 承载（观察补发 + 交接失败即发），通用任务终态事件不再对它双发。
func TestTaskTerminalHookExcludesAppUpgrade(t *testing.T) {
	te := taskengine.NewEngine(taskengine.Options{StartPaused: true})
	t.Cleanup(te.Stop)
	previousHook := taskengine.TaskTerminalHook
	t.Cleanup(func() { taskengine.TaskTerminalHook = previousHook })
	registerNotificationTasks(te)
	if taskengine.TaskTerminalHook == nil {
		t.Fatal("registerNotificationTasks 未装配通用终态钩子")
	}
	hook := taskengine.TaskTerminalHook

	delta := publishedDelta(t)
	hook(AppUpgradeTaskID, "应用版本升级", "系统", "success", "")
	if got := delta(); got != 0 {
		t.Fatalf("app-upgrade 成功触发通用事件 %d 条, want 0", got)
	}
	hook(AppUpgradeTaskID, "应用版本升级", "系统", "failure", "boom")
	if got := delta(); got != 0 {
		t.Fatalf("app-upgrade 失败触发通用事件 %d 条, want 0", got)
	}
	hook("cert-expiry-check", "到期检查", "系统", "success", "")
	if got := delta(); got != 1 {
		t.Fatalf("其他任务成功应保留通用事件, got %d 条", got)
	}
	hook("cert-expiry-check", "到期检查", "系统", "failure", "boom")
	if got := delta(); got != 1 {
		t.Fatalf("其他任务失败应保留通用事件, got %d 条", got)
	}
}

// TestRunAppUpgradeTask_handoffFailurePublishesFailedEvent 交接失败在返回错误前
// 发 upgrade.failed（原因=稳定键中文母本），不再留给通用 task.failed。
func TestRunAppUpgradeTask_handoffFailurePublishesFailedEvent(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// 不建计划：service.Status() 返回无计划，Activate 前即失败。
	configureAppUpgradeForTest(t, private)
	delta := publishedDelta(t)
	err = RunAppUpgradeTask(taskengine.RunContext{Ctx: context.Background(), RunID: 1})
	if err == nil {
		t.Fatal("无计划交接必须失败")
	}
	if got := delta(); got != 1 {
		t.Fatalf("交接失败发布 %d 条 upgrade.failed, want 1", got)
	}
}

func readAppUpgradeOutcomeMarkerForTest(t *testing.T, root string) appUpgradeOutcomeMarker {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, outcomeNotifiedFile))
	if err != nil {
		t.Fatalf("读已通知标记: %v", err)
	}
	var marker appUpgradeOutcomeMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		t.Fatalf("已通知标记不是合法 JSON: %v", err)
	}
	return marker
}
