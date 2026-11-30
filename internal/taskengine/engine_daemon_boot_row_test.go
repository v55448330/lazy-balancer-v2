package taskengine

// 常驻任务「启动行」契约：StartLoop 落库的启动行（finishRun success）只是
// 「本代已拉起」的既成事实，不是一次执行的成功终态——不得经
// publishTaskTerminal 触发 TaskTerminalHook（否则每次引擎启动/换代都向
// 用户推送一轮「常驻任务成功」通知噪音）。真实运行失败（Run 返回错误、
// ctx 未取消）产生的 failed 行仍必须触发钩子。

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// hookCapture 捕获 TaskTerminalHook 调用（安装/复原单源）。
type hookCapture struct {
	mu    sync.Mutex
	calls []string // "taskID/status/kind"
}

func installHookCapture(t *testing.T) *hookCapture {
	t.Helper()
	old := TaskTerminalHook
	cap := &hookCapture{}
	TaskTerminalHook = func(id, name, kind, status, msg string) {
		cap.mu.Lock()
		cap.calls = append(cap.calls, id+"/"+status+"/"+kind)
		cap.mu.Unlock()
	}
	t.Cleanup(func() { TaskTerminalHook = old })
	return cap
}

func (h *hookCapture) snapshot() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.calls...)
}

// blockingDaemonRun 阻塞至信号或 ctx 取消（取消=正常停止，不落 failed）。
func blockingDaemonRun(release <-chan struct{}) func(RunContext) error {
	return func(rc RunContext) error {
		select {
		case <-release:
		case <-rc.Ctx.Done():
		}
		return rc.Ctx.Err()
	}
}

// Given 常驻任务（Run 阻塞至 ctx）经 StartLoop 拉起。
// When 启动行落库（LatestRun 终态、Run 存活）。
// Then TaskTerminalHook 零调用——启动行不是执行成功的终态事件。
func TestDaemonBootRow_doesNotPublishTerminalHook(t *testing.T) {
	e := newTestEngineWithOptions(t, Options{TickInterval: time.Hour})
	cap := installHookCapture(t)

	block := make(chan struct{})
	const id = "daemon-boot-plain"
	mustRegisterTaskForTest(t, e, Descriptor{ID: id, Family: "t", Name: "常驻" + id, Kind: KindDaemon, RunsOn: RoleAny, Run: blockingDaemonRun(block)})
	e.SetRole(true)
	e.StartLoop(id)

	waitForEngine(t, "启动行落库", 2*time.Second, func() bool {
		lr := e.LatestRun(id)
		return lr != nil && lr.Status != "running"
	})
	if m, _ := e.Lookup(id); !m.Running {
		t.Fatalf("前置失败：%s 的 Run 应仍存活（启动行落库≠Run 退出）", id)
	}
	if calls := cap.snapshot(); len(calls) != 0 {
		t.Fatalf("启动行触发了终态钩子（应静默落库）: %v", calls)
	}
}

// Given 常驻任务先 StartLoop、再显式 StopLoop→StartLoop 换代。
// When 两个代各自的启动行落库、旧代正常停止。
// Then 两处启动行与正常停止都不触发终态钩子（钩子恒零调用）。
func TestDaemonBootRow_generationSwap_doesNotPublishTerminalHook(t *testing.T) {
	e := newTestEngineWithOptions(t, Options{TickInterval: time.Hour})
	cap := installHookCapture(t)

	block := make(chan struct{})
	const id = "daemon-boot-swap"
	mustRegisterTaskForTest(t, e, Descriptor{ID: id, Family: "t", Name: "常驻" + id, Kind: KindDaemon, RunsOn: RoleAny, Run: blockingDaemonRun(block)})
	e.SetRole(true)

	e.StartLoop(id)
	waitForEngine(t, "第一代启动行落库", 2*time.Second, func() bool {
		lr := e.LatestRun(id)
		return lr != nil && lr.Status != "running"
	})
	if calls := cap.snapshot(); len(calls) != 0 {
		t.Fatalf("第一代启动行触发了终态钩子: %v", calls)
	}

	e.StopLoop(id)
	waitForEngine(t, "旧代退出", 2*time.Second, func() bool {
		m, _ := e.Lookup(id)
		return !m.Running
	})
	if calls := cap.snapshot(); len(calls) != 0 {
		t.Fatalf("正常停止触发了终态钩子: %v", calls)
	}

	e.StartLoop(id)
	waitForEngine(t, "换代启动行落库", 2*time.Second, func() bool {
		if m, _ := e.Lookup(id); !m.Running {
			return false
		}
		return countRuns(t, id) == 2
	})
	if calls := cap.snapshot(); len(calls) != 0 {
		t.Fatalf("换代启动行触发了终态钩子: %v", calls)
	}
}

// Given 常驻任务运行中真实失败（Run 返回错误且 ctx 未取消）。
// When 失败行落库（异常退出补记 failed）。
// Then 终态钩子被触发且载荷 status=failed；捕获到的全部钩子调用都是
// failed（启动行静默），失败行本身存在于 task_runs。
func TestDaemonRunFailure_stillPublishesTerminalHook(t *testing.T) {
	// 重拉退避拉长到 1h：失败只发生一次，测试窗口内无换代启动行干扰。
	e := newTestEngineWithOptions(t, Options{TickInterval: time.Hour, DaemonRestartDelays: []time.Duration{time.Hour}})
	cap := installHookCapture(t)

	block := make(chan struct{})
	const id = "daemon-real-failure"
	const taskName = "常驻真实失败"
	mustRegisterTaskForTest(t, e, Descriptor{ID: id, Family: "t", Name: taskName, Kind: KindDaemon, RunsOn: RoleAny, Run: func(rc RunContext) error {
		select {
		case <-block:
			return errors.New("simulated daemon run failure")
		case <-rc.Ctx.Done():
			return rc.Ctx.Err()
		}
	}})
	e.SetRole(true)
	e.StartLoop(id)
	waitForEngine(t, "启动行落库", 2*time.Second, func() bool {
		lr := e.LatestRun(id)
		return lr != nil && lr.Status != "running"
	})
	if calls := cap.snapshot(); len(calls) != 0 {
		t.Fatalf("启动行触发了终态钩子（失败用例前置）: %v", calls)
	}

	close(block) // 触发真实失败：Run 返回错误、ctx 未取消
	waitForEngine(t, "failed 行与终态钩子", 2*time.Second, func() bool {
		return len(cap.snapshot()) >= 1
	})
	if n := countRunsByStatus(t, id, "failed"); n < 1 {
		t.Fatalf("前置失败：真实失败未落 failed 行（count=%d）", n)
	}
	calls := cap.snapshot()
	for i, call := range calls {
		status := ""
		for _, part := range splitHookCall(call) {
			if part == "success" || part == "failed" {
				status = part
			}
		}
		if status != "failed" {
			t.Fatalf("钩子调用[%d]=%q 含非 failed 终态（启动行不得发布终态事件）", i, call)
		}
	}
	if len(calls) == 0 || !containsFailedForTask(calls, id) {
		t.Fatalf("真实失败未触发 failed 终态钩子: %v", calls)
	}
}

// splitHookCall / containsFailedForTest：钩子载荷 "id/status/kind" 的轻量
// 解析（字段本身不含 '/'，split 安全）。
func splitHookCall(call string) []string {
	out := make([]string, 0, 3)
	start := 0
	for i := 0; i <= len(call); i++ {
		if i == len(call) || call[i] == '/' {
			out = append(out, call[start:i])
			start = i + 1
		}
	}
	return out
}

func containsFailedForTask(calls []string, id string) bool {
	for _, call := range calls {
		parts := splitHookCall(call)
		if len(parts) == 3 && parts[0] == id && parts[1] == "failed" {
			return true
		}
	}
	return false
}
