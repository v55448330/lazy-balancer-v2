package taskengine

// 取消与失败终态登记的并发窗口：普通失败轮的终态计算与 runTerminalStatus 登记
// 必须在同一临界区内完成。若「已判 failed、尚未登记」的窗口内用户取消生效，
// consumeCancelledSlotLocked 会把当前到期槽标成已消费，随后失败槽被水位永久
// 压住——退避到期也不再重投。

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 终态窗口内取消先行完成：终态必须如实落 cancelled（用户取消赢了窗口），
// 而不是「failed 运行行 + 槽被取消消费」的混合态。
func TestEngine_CancelDuringTerminalWindowYieldsCancelledRound(t *testing.T) {
	e := newTestEngineWithOptions(t, Options{TickInterval: time.Hour})
	pastSlot := time.Now().Add(-time.Minute)
	started := make(chan struct{})
	gateEntered := make(chan struct{})
	releaseGate := make(chan struct{})
	runTerminalGateForTest = func(string) {
		close(gateEntered)
		<-releaseGate
	}
	t.Cleanup(func() { runTerminalGateForTest = nil })
	if err := e.Register(Descriptor{ID: "t-cancel-window", Family: "t", Name: "终态窗口取消", Kind: KindScheduled,
		RunsOn: RoleMasterOnly, Cancelable: true,
		NextSlotFn: func() time.Time { return pastSlot },
		Run: func(RunContext) error {
			close(started)
			return errors.New("boom")
		}}); err != nil {
		t.Fatal(err)
	}
	e.SetRole(true)
	e.StartLoop("t-cancel-window")
	e.tick()
	select {
	case <-started:
	case <-time.After(waitRunCeiling):
		t.Fatal("自动轮未启动")
	}
	select {
	case <-gateEntered:
	case <-time.After(waitRunCeiling):
		t.Fatal("终态窗口缝未进入")
	}
	// 取消在「Run 已返回、终态未登记」的窗口内完整生效（槽被取消语义消费）。
	if !e.Cancel("t-cancel-window") {
		t.Fatal("取消必须生效")
	}
	close(releaseGate)
	waitForEngine(t, "运行终态落库", 5*time.Second, func() bool {
		latest := e.LatestRun("t-cancel-window")
		return latest != nil && (latest.Status == "failed" || latest.Status == "cancelled")
	})
	latest := e.LatestRun("t-cancel-window")
	if latest.Status != "cancelled" {
		t.Fatalf("窗口内取消必须让终态如实落 cancelled（got %s）——failed 行加已消费槽会让该槽退避后也永不重投", latest.Status)
	}
	// 等在途轮彻底落定再返回：清理函数把测试缝置 nil 不得与仍在读缝的
	// executeRun goroutine 并发（-race 必红）。
	settleTaskRuns(t, e, "t-cancel-window")
}

// 失败登记先于取消完成（取消阻塞在 CancelHook）：失败槽不得被取消动作消费，
// 退避到期后同一槽必须重投。
func TestEngine_FailedTerminalRegisteredBeforeCancelKeepsRetrySlot(t *testing.T) {
	e := newTestEngineWithOptions(t, Options{TickInterval: time.Hour})
	pastSlot := time.Now().Add(-time.Minute)
	gateEntered := make(chan struct{})
	releaseGate := make(chan struct{})
	hookEntered := make(chan struct{})
	allowHook := make(chan struct{})
	var runs atomic.Int32
	var gateOnce sync.Once
	runTerminalGateForTest = func(string) {
		gateOnce.Do(func() { close(gateEntered) })
		<-releaseGate
	}
	t.Cleanup(func() { runTerminalGateForTest = nil })
	if err := e.Register(Descriptor{ID: "t-fail-cancel-order", Family: "t", Name: "失败登记先于取消", Kind: KindScheduled,
		RunsOn: RoleMasterOnly, Cancelable: true,
		NextSlotFn: func() time.Time { return pastSlot },
		CancelHook: func() bool {
			close(hookEntered)
			<-allowHook
			return true
		},
		Run: func(RunContext) error {
			runs.Add(1)
			return errors.New("boom")
		}}); err != nil {
		t.Fatal(err)
	}
	e.SetRole(true)
	e.StartLoop("t-fail-cancel-order")
	e.tick()
	select {
	case <-gateEntered:
	case <-time.After(waitRunCeiling):
		t.Fatal("终态窗口缝未进入")
	}
	cancelDone := make(chan bool, 1)
	go func() { cancelDone <- e.Cancel("t-fail-cancel-order") }()
	select {
	case <-hookEntered:
	case <-time.After(waitRunCeiling):
		t.Fatal("CancelHook 未进入")
	}
	// 放行终态登记（此刻 ctx 尚未取消）：失败终态先取得登记临界区。
	close(releaseGate)
	waitForEngine(t, "失败终态落库", 5*time.Second, func() bool {
		latest := e.LatestRun("t-fail-cancel-order")
		return latest != nil && latest.Status == "failed"
	})
	close(allowHook)
	if !<-cancelDone {
		t.Fatal("既有裁定保留：hook 成功时 Cancel 返回 true")
	}
	if _, done, _, _ := scheduleStateOf(t, e, "t-fail-cancel-order"); !done.IsZero() {
		t.Fatalf("失败槽不得被取消动作消费, schedDoneSlot=%v", done)
	}
	// 退避（1s）到期后同一槽必须重投：失败不再被水位永久压住。tick 节拍是
	// 1h——由本用例驱动：仅当退避已到期才 tick（未到期 tick 只是空转）。
	waitForEngine(t, "失败槽退避后重投", 5*time.Second, func() bool {
		if runs.Load() >= 2 {
			return true
		}
		if _, _, retry, _ := scheduleStateOf(t, e, "t-fail-cancel-order"); retry.IsZero() || !retry.After(time.Now()) {
			e.tick()
		}
		return false
	})
	// 重投达成即返回会让第二轮 executeRun 仍在线（缝读取未完），清理置 nil 与
	// 之并发是数据竞争——先等在途轮落定。
	settleTaskRuns(t, e, "t-fail-cancel-order")
}
