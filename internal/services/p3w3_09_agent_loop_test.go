package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func p3w3_09_resetCloudAgentLogState(t *testing.T) {
	t.Helper()
	reset := func() {
		cloudAgentTaskEventMu.Lock()
		cloudAgentLastLoggedErrKey = ""
		cloudAgentTaskEventMu.Unlock()
		cloudConnectionRuntime.Lock()
		cloudConnectionRuntime.lastErrorKey = ""
		cloudConnectionRuntime.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

// 目标：本地关闭云服务导致资格看门狗取消子 ctx 属预期停止，任务日志不得写 connect_error 连接故障告警。
func TestP3W3_09_AgentOptOutNotLoggedAsFailure(t *testing.T) {
	setupIsolatedDB(t)
	newTaskLogDir(t)
	shortenAgentTicks(t)
	p3w3_09_resetCloudAgentLogState(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}

	started := make(chan struct{}, 1)
	SetCloudAgentRun(func(ctx context.Context) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	t.Cleanup(func() { SetCloudAgentRun(nil) })

	cancel, done := startAgentLoop()
	awaitSignal(t, started, "代理启动")
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatalf("关闭云服务失败: %v", err)
	}
	// 等待资格复核节拍触发 cancel，且循环完成本轮收尾进入空闲等待。
	time.Sleep(200 * time.Millisecond)
	cancel()
	awaitLoopExit(t, done)

	text := readTaskLogIfExists(t, CloudAgentTaskID)
	if strings.Contains(text, "connect_error") {
		t.Fatalf("正常关闭云服务被误记为连接失败 connect_error，任务日志：\n%s", text)
	}
}

// 正常对照：资格仍有效时真实连接错误退出，必须记录 connect_error 失败日志。
func TestP3W3_09_AgentRealErrorStillLogged(t *testing.T) {
	setupIsolatedDB(t)
	newTaskLogDir(t)
	shortenAgentTicks(t)
	p3w3_09_resetCloudAgentLogState(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}

	SetCloudAgentRun(func(ctx context.Context) error {
		return errors.New("dial tcp 127.0.0.1:1: connection refused")
	})
	t.Cleanup(func() { SetCloudAgentRun(nil) })

	cancel, done := startAgentLoop()
	deadline := time.Now().Add(2 * time.Second)
	var text string
	for time.Now().Before(deadline) {
		text = readTaskLogIfExists(t, CloudAgentTaskID)
		if strings.Contains(text, "connect_error") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	awaitLoopExit(t, done)
	if !strings.Contains(text, "connect_error") {
		t.Fatalf("真实连接错误应记录 connect_error 告警，实际日志：\n%s", text)
	}
}
