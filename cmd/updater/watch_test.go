package main

// 守护循环钉测（2026-12-20 用户裁定）：compose 形态下由一个只跑 cmd/updater 的
// 守护容器接手升级——每轮轮询升级服务根目录的 current，有「等更新器」的 job 就
// 执行一次 apply；每轮写心跳，主容器据心跳判定 compose 形态。
//
// 契约：
//   - 心跳每轮都写（没有 job 也写）：它是主节点判定「守护容器在」的唯一信号；
//   - 只接 StageAwaitingUpdater + StateQueued 的 job；completed/failed/rolled_back
//     的 current 不得重跑；
//   - 每轮只处理一个 job；处理失败不退出循环（写回失败状态由 execute 负责）；
//   - 退出随 ctx；循环退出前不留半截状态。

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/services/appupgrade"
)

// recordingDeps 把守护循环的每一次心跳 / apply 作为事件推到 beat / applied 两个
// 带缓冲 channel 上；测试从事件流里等它关心的信号。job 由测试经 jobs channel
// 逐轮投放——循环在 claimable 上阻塞等下一轮，这本身就是同步点，不需要锁轮询。
type recordingDeps struct {
	jobs     chan string // 每轮 claimable 从这里取一个：空串=本轮无 job
	beat     chan struct{}
	applied  chan string
	applyErr error
}

func newRecordingDeps() *recordingDeps {
	return &recordingDeps{jobs: make(chan string, 64), beat: make(chan struct{}, 64), applied: make(chan string, 16)}
}

func (r *recordingDeps) deps() watchDeps {
	return watchDeps{
		claimable: func(string) (string, bool) {
			job := <-r.jobs
			return job, job != ""
		},
		apply: func(_ context.Context, jobDir string) error {
			r.applied <- jobDir
			return r.applyErr
		},
		writeHeartbeat: func(string, time.Time) error {
			r.beat <- struct{}{}
			return nil
		},
		after: func(ctx context.Context) bool {
			return ctx.Err() == nil
		},
		persistAbandonedFailure: persistAbandonedFailure,
	}
}

// awaitBeats 等到第 n 次心跳事件（或超时）。
func awaitBeats(t *testing.T, r *recordingDeps, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-r.beat:
		case <-time.After(5 * time.Second):
			t.Fatalf("等待第 %d 次心跳超时", i+1)
		}
	}
}

// Given 守护循环在跑。
// When 三轮都没有 job。
// Then 每轮都写心跳（没有 job 也要让主容器知道守护容器在）。
func TestWatchLoop_writesHeartbeatEveryRound(t *testing.T) {
	r := newRecordingDeps()
	for range 3 {
		r.jobs <- ""
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, "/data/app-upgrades", r.deps()) }()
	awaitBeats(t, r, 3)
	cancel()
	// 循环此刻阻塞在下一次 claimable（等下一轮 job）；喂一个让它走完并看到 ctx 取消。
	r.jobs <- ""
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("循环未随 ctx 退出")
	}
}

// Given 循环在跑，某轮出现一个等更新器的 job。
// When claimable 返回该 job。
// Then apply 恰好被调一次、参数是那个 job 目录。
func TestWatchLoop_appliesClaimableJobOnce(t *testing.T) {
	r := newRecordingDeps()
	r.jobs <- ""
	r.jobs <- "/data/app-upgrades/jobs/upg_1"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, "/data/app-upgrades", r.deps()) }()
	var got string
	select {
	case got = <-r.applied:
	case <-time.After(5 * time.Second):
		t.Fatal("apply 未被调用")
	}
	if got != "/data/app-upgrades/jobs/upg_1" {
		t.Fatalf("apply 参数=%q, want /data/app-upgrades/jobs/upg_1", got)
	}
	cancel()
	r.jobs <- ""
	select {
	case extra := <-r.applied:
		t.Fatalf("同一 job 被重复执行: %q", extra)
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("循环未随 ctx 退出")
	}
}

// Given apply 返回错误（job 执行失败，状态已由 execute 写回）。
// When 循环继续。
// Then 循环不退出、心跳继续写——守护容器不能因为一个 job 失败就死掉。
func TestWatchLoop_survivesApplyError(t *testing.T) {
	r := newRecordingDeps()
	r.applyErr = errors.New("upgrade.healthGateFailed")
	r.jobs <- ""
	r.jobs <- "/data/app-upgrades/jobs/upg_2"
	r.jobs <- ""
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, "/data/app-upgrades", r.deps()) }()
	select {
	case <-r.applied:
	case <-time.After(5 * time.Second):
		t.Fatal("apply 未被调用")
	}
	// apply 失败后循环必须还活着：再等两次心跳（失败轮 + 下一轮）。
	awaitBeats(t, r, 2)
	cancel()
	r.jobs <- ""
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("循环未随 ctx 退出")
	}
}

// ---- 生产 claimable：读 current + status，只认等更新器的 job ----

// Given current 指向一个等更新器的 job。
// When claimableUpgrade。
// Then 返回它的 job 目录。
func TestClaimableUpgrade_awaitingUpdaterJob(t *testing.T) {
	root := t.TempDir()
	job := seedJob(t, root, "0123456789abcdef0123456789abcdef", appupgrade.StageAwaitingUpdater, appupgrade.StateQueued)
	got, ok := claimableUpgrade(root)
	if !ok || got != job {
		t.Fatalf("claimable=(%q,%v), want (%q,true)", got, ok, job)
	}
}

// Given current 指向已完成/失败/已回滚的 job。
// When claimableUpgrade。
// Then 不接：绝不能重跑终态 job。
func TestClaimableUpgrade_ignoresTerminalJobs(t *testing.T) {
	for _, tc := range [][2]string{
		{appupgrade.StageCompleted, appupgrade.StateCompleted},
		{appupgrade.StageFailed, appupgrade.StateFailed},
		{appupgrade.StageRolledBack, appupgrade.StateRolledBack},
		{appupgrade.StageVerifying, appupgrade.StateRunning}, // 另一个更新器已在跑
	} {
		root := t.TempDir()
		seedJob(t, root, "00000000000000000000000000000001", tc[0], tc[1])
		if got, ok := claimableUpgrade(root); ok {
			t.Fatalf("%s/%s: 终态或在途 job 不得被接手, got %q", tc[0], tc[1], got)
		}
	}
}

// Given current 不存在 / 内容损坏 / 指向不存在的 job 目录。
// When claimableUpgrade。
// Then 不接、不 panic。
func TestClaimableUpgrade_toleratesBrokenCurrent(t *testing.T) {
	root := t.TempDir()
	if got, ok := claimableUpgrade(root); ok {
		t.Fatalf("无 current 不得接手, got %q", got)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte("../../etc/passwd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := claimableUpgrade(root); ok {
		t.Fatalf("current 指向不存在/非法的 job 不得接手, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := claimableUpgrade(root); ok {
		t.Fatalf("空白 current 不得接手, got %q", got)
	}
}

// Given current 里的 id 含路径穿越片段。
// When claimableUpgrade。
// Then 拒绝：job 目录必须落在升级服务根目录内。
func TestClaimableUpgrade_rejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte("../../jobs/x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, ok := claimableUpgrade(root)
	if ok {
		t.Fatalf("含路径穿越的 id 不得接手, got %q", got)
	}
}

// Given current 里的 id 不是 CreatePlan 产出的十六进制形态（夹具/手改）。
// When claimableUpgrade。
// Then 不接：id 形状门与路径穿越门是同一道。
func TestClaimableUpgrade_rejectsNonHexJobID(t *testing.T) {
	root := t.TempDir()
	seedJob(t, root, "upg_not_hex", appupgrade.StageAwaitingUpdater, appupgrade.StateQueued)
	if got, ok := claimableUpgrade(root); ok {
		t.Fatalf("非十六进制 id 不得接手, got %q", got)
	}
}

// seedJob 在升级服务根目录下造一个 job 并让 current 指向它。
func seedJob(t *testing.T, root, id, stage, state string) string {
	t.Helper()
	jobDir := filepath.Join(root, "jobs", id)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{ID: id, Stage: stage, State: state, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "current"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return jobDir
}

// ---- CLI：watch 子命令 ----

// Given 守护容器启动，但没有配公钥（信任根为空；入口在没配 LAZYSOFT_RELEASE_PUBLIC_KEY 时会补内置专用公钥）。
// When 运行 watch。
// Then 立即以签名错误退出（退出码 1），不进入循环——没有信任根的守护容器不能接手任何 job。
func TestRun_watchRequiresTrustRoot(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runWatchArgs([]string{"--root", "/data/app-upgrades"}, "", updaterConfig{}, context.Background(), &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), appupgrade.ErrorManifestSignature) {
		t.Fatalf("code=%d stderr=%q, want 1 + %s", code, stderr.String(), appupgrade.ErrorManifestSignature)
	}
}

// Given watch 带了多余参数。
// When 运行。
// Then 用法错误退出（2），不进入循环。
func TestRun_watchRejectsExtraArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runWatchArgs([]string{"--root", "/data/app-upgrades", "--unexpected"}, "pubkey", updaterConfig{}, context.Background(), &stdout, &stderr); code != 2 {
		t.Fatalf("code=%d stderr=%q, want 2", code, stderr.String())
	}
}

// Given 某个 job 的 apply 在写出任何状态之前就失败了（请求不可读、宿主锁拿不到）。
// When 守护循环处理完这一轮。
// Then 该 job 的状态被写成 failed（带稳定错误键），而不是永远停在 awaiting_updater——
// 否则用户看到的是永远不动的进度条，守护容器每 10 秒静默重试同一个坏 job。
func TestWatchLoop_persistsFailureWhenApplyLeavesJobAwaiting(t *testing.T) {
	root := t.TempDir()
	job := seedJob(t, root, "000000000000000000000000000000aa", appupgrade.StageAwaitingUpdater, appupgrade.StateQueued)
	r := newRecordingDeps()
	r.applyErr = errors.New(appupgrade.ErrorRequestInvalid)
	r.jobs <- job
	r.jobs <- ""
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, root, r.deps()) }()
	awaitBeats(t, r, 2) // 处理轮 + 下一轮
	cancel()
	r.jobs <- ""
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("循环未随 ctx 退出")
	}
	status, err := appupgrade.ReadStatus(job)
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status.State != appupgrade.StateFailed || status.Stage != appupgrade.StageFailed || status.HelperRequired {
		t.Fatalf("apply 失败后 job 必须落为 failed（且不再等更新器），got %+v", status)
	}
	if status.ErrorKey == "" {
		t.Fatal("failed 状态必须带稳定错误键，前端才能说明原因")
	}
	// 落为 failed 之后，这个 job 不再可接：下一轮不会重试它。
	if _, ok := claimableUpgrade(root); ok {
		t.Fatal("已落为 failed 的 job 不得再被接手")
	}
}

// Given apply 自己已经把终态写回了（健康门失败 → rolled_back），然后才返回错误。
// When 守护循环处理完这一轮。
// Then 守护循环不得改写它——终态由 apply 负责，循环只补「apply 没留下任何状态」的缺口。
func TestWatchLoop_doesNotOverwriteTerminalStatusWrittenByApply(t *testing.T) {
	root := t.TempDir()
	const id = "000000000000000000000000000000bb"
	job := seedJob(t, root, id, appupgrade.StageAwaitingUpdater, appupgrade.StateQueued)
	r := newRecordingDeps()
	// apply 桩同步地先写终态、再返回错误——与 execute 的回滚分支同序，无跨 goroutine 竞争。
	deps := r.deps()
	inner := deps.apply
	deps.apply = func(ctx context.Context, jobDir string) error {
		if err := appupgrade.WriteStatus(jobDir, appupgrade.Status{ID: id, Stage: appupgrade.StageRolledBack, State: appupgrade.StateRolledBack, UpdatedAt: time.Now().UTC().Format(time.RFC3339)}); err != nil {
			t.Fatal(err)
		}
		return inner(ctx, jobDir)
	}
	r.applyErr = errors.New("upgrade.healthGateFailed")
	r.jobs <- job
	r.jobs <- ""
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); watchLoop(ctx, root, deps) }()
	awaitBeats(t, r, 2)
	cancel()
	r.jobs <- ""
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("循环未随 ctx 退出")
	}
	status, err := appstatus(job)
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status.State != appupgrade.StateRolledBack {
		t.Fatalf("apply 已写回的终态不得被守护循环改写, got %+v", status)
	}
}

func appstatus(jobDir string) (appupgrade.Status, error) { return appupgrade.ReadStatus(jobDir) }
