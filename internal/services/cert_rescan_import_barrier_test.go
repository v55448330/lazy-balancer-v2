package services

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 管理员导入配置备份时，已进入「候选已扫描、尚未落库」窗口的慢补扫批次不得
// 在导入事务提交后（屏障仍持有或屏障刚退出时）按旧快照改写导入后的 cert_jobs：
// requeueWaitingCAJobs 的孤儿分支会把已绑定新规则的 queued 行误置 disabled。
func TestCertRescanImportBarrier_rejectsStaleBatchWritesAcrossImport(t *testing.T) {
	newTaskLogDir(t)
	_, database := newClusterTestService(t)
	ResetCAQueueManagerForTest()
	InitCAQueueManager(func() error { return nil })
	GetCAQueueManager().Start()
	t.Cleanup(ResetCAQueueManagerForTest)
	ResetCertIssuanceRescanStateForTest()
	holdDepth := 0
	enterHold := func() {
		BeginConfigImportHold()
		holdDepth++
	}
	exitHold := func() {
		if holdDepth > 0 {
			EndConfigImportHold()
			holdDepth--
		}
	}
	t.Cleanup(exitHold)

	// 种子：无规则绑定的冷却到期任务（扫描时被判定为孤儿候选）。
	if _, err := database.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,ca_available_after,ca_provider_id)
		VALUES ('lb_import_bound','imported.example.com','failed',datetime('now','-1 minute'),1)`); err != nil {
		t.Fatalf("seed orphan cert job: %v", err)
	}
	resetCertificateServiceForTest(t)
	SetActiveCertificateService(NewCertificateService())
	t.Cleanup(func() { SetActiveCertificateService(nil) })

	// 在补扫扫描完候选、进入逐项写点时卡住（CertWaitingCATickOnce 第 1 次写门
	// 在扫描前，第 2 次才是候选快照之后的逐项写门——模拟慢批次快照窗口）。
	certReconcileRoleRecheckHook = nil
	atWriteGate := make(chan struct{})
	releaseWrite := make(chan struct{})
	oldHook := certReconcileRoleRecheckHook
	var gateCalls atomic.Int32
	certReconcileRoleRecheckHook = func() {
		if gateCalls.Add(1) == 2 {
			close(atWriteGate)
			<-releaseWrite
		}
	}
	t.Cleanup(func() { certReconcileRoleRecheckHook = oldHook })

	stubCertIssuanceRescan(t, CertWaitingCATickOnce)
	runCertIssuanceRescanAsync(context.Background())
	select {
	case <-atWriteGate:
	case <-time.After(5 * time.Second):
		t.Fatal("补扫未到达写前屏障")
	}

	// 与导入协调器同序：先建立导入屏障 hold，再有界等待在途补扫排空。
	enterHold()
	drained := WaitCertIssuanceRescanIdle(50 * time.Millisecond)
	t.Logf("pre-import rescan drain result=%v (false=超时继续由屏障写门兜底)", drained)

	// 导入事务提交：同一 id 的 cert_jobs 被新备份重写为已绑定有效 ACME 规则的 queued 行。
	tx, err := database.Begin()
	if err != nil {
		t.Fatalf("begin import tx: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source)
		VALUES ('lb_import_bound','imported','imported.example.com','http',8443,1,1,'acme_dns')`); err != nil {
		tx.Rollback()
		t.Fatalf("import rule: %v", err)
	}
	if _, err := tx.Exec(`UPDATE cert_jobs SET status='queued', ca_available_after=NULL WHERE rule_id='lb_import_bound'`); err != nil {
		tx.Rollback()
		t.Fatalf("import cert job: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit import tx: %v", err)
	}

	// 导入完成但仍处于导入屏障内：释放在途的旧补扫批次继续执行到落库。
	close(releaseWrite)
	waitForCond(t, 5*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
	exitHold()

	var status string
	if err := database.QueryRow(`SELECT status FROM cert_jobs WHERE rule_id='lb_import_bound'`).Scan(&status); err != nil {
		t.Fatalf("read imported job status: %v", err)
	}
	if status != "queued" {
		t.Fatalf("导入后旧补扫批次改写了已导入证书任务：status=%q, want queued（屏障期间旧批次写入必须被拒绝）", status)
	}

	// 屏障退出后正常补扫行为不变：无导入屏障时孤儿冷却任务仍按既有语义收敛 disabled。
	certReconcileRoleRecheckHook = oldHook
	if _, err := database.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,ca_available_after,ca_provider_id)
		VALUES ('lb_still_orphan','orphan.example.com','failed',datetime('now','-1 minute'),1)`); err != nil {
		t.Fatalf("seed post-import orphan job: %v", err)
	}
	if err := CertWaitingCATickOnce(context.Background()); err != nil {
		t.Fatalf("normal rescan after import: %v", err)
	}
	var orphanStatus string
	if err := database.QueryRow(`SELECT status FROM cert_jobs WHERE rule_id='lb_still_orphan'`).Scan(&orphanStatus); err != nil {
		t.Fatalf("read post-import orphan job: %v", err)
	}
	if orphanStatus != "disabled" {
		t.Fatalf("屏障解除后正常补扫未执行孤儿收敛：status=%q, want disabled", orphanStatus)
	}
}

// WaitCertIssuanceRescanIdle 超时不得只留痕放行：必须取消在途补扫的派生 ctx，
// 让消费 ctx 的补扫写循环真正退出，避免排空失败后旧轮继续写库。
func TestWaitCertIssuanceRescanIdle_timeoutCancelsInFlightRescan(t *testing.T) {
	newTaskLogDir(t)
	ResetCertIssuanceRescanStateForTest()
	t.Cleanup(func() { ResetCertIssuanceRescanStateForTest() })

	started := make(chan struct{})
	cancelObserved := make(chan struct{})
	var once sync.Once
	stubCertIssuanceRescan(t, func(ctx context.Context) error {
		close(started)
		<-ctx.Done()
		once.Do(func() { close(cancelObserved) })
		return ctx.Err()
	})

	runCertIssuanceRescanAsync(context.Background())
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("补扫未启动")
	}

	if WaitCertIssuanceRescanIdle(40 * time.Millisecond) {
		t.Fatal("在途补扫未退出时不应返回 idle")
	}
	select {
	case <-cancelObserved:
	case <-time.After(2 * time.Second):
		t.Fatal("排空超时后未取消在途补扫 ctx（旧轮可继续按旧快照写库）")
	}
	if !WaitCertIssuanceRescanIdle(2 * time.Second) {
		t.Fatal("补扫响应取消退出后应返回 idle")
	}
}

// 无导入屏障时，泵补扫子步骤正常启动并保留唤醒/单飞语义（不被写门误伤）。
func TestCertIssuanceRescan_runsNormallyWithoutImportHold(t *testing.T) {
	newTaskLogDir(t)
	ResetCertIssuanceRescanStateForTest()
	t.Cleanup(func() { ResetCertIssuanceRescanStateForTest() })
	stubCertJobsActiveFn(t, true)
	var ran atomic.Int32
	done := make(chan struct{})
	stubCertIssuanceRescan(t, func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			t.Errorf("无导入时补扫 ctx 被提前取消: %v", err)
		}
		ran.Add(1)
		close(done)
		return nil
	})
	certIssuanceRescanLastTick.Store(0)
	certIssuanceRescanRequested.Store(true)
	certIssuanceRescanStep(context.Background())
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("无导入屏障时补扫未执行")
	}
	if ran.Load() != 1 {
		t.Fatalf("补扫执行次数=%d, want 1", ran.Load())
	}
	waitForCond(t, 2*time.Second, func() bool { return !certIssuanceRescanRunning.Load() })
}
