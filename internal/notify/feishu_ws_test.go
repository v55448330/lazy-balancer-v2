package notify

// 飞书连接监督回归：对账（配对会话/启用通道的凭据 → 每 app 一个 worker；凭据变化
// 重建；app 消失停止）、Start 返回非 ctx 错误后指数退避重建、ctx 取消后全部 worker
// 退出且 Run 返回 nil。

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// fakeFeishuWS 假长连接客户端：Start 阻塞到 ctx 取消（或立即返回注入错误）。
type fakeFeishuWS struct {
	app    feishuApp
	err    error // 非nil=Start 立即返回该错误（模拟连接失败）
	mu     sync.Mutex
	starts int
	done   chan struct{} // Start 返回后关闭（worker 循环收口观测）
}

func (f *fakeFeishuWS) Start(ctx context.Context) error {
	f.mu.Lock()
	f.starts++
	f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	<-ctx.Done()
	close(f.done)
	return ctx.Err()
}

func (f *fakeFeishuWS) startCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts
}

type feishuWSHarness struct {
	mu      sync.Mutex
	clients map[string]*fakeFeishuWS // 键=appID（测试内 app 唯一）
}

func (h *feishuWSHarness) factory(app feishuApp, onState func(bool)) feishuWSStarter {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := &fakeFeishuWS{app: app, done: make(chan struct{})}
	h.clients[app.AppID] = c
	return c
}

func (h *feishuWSHarness) get(appID string) *fakeFeishuWS {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.clients[appID]
}

func TestRunFeishuBotConnection_reconcilesApps(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	oldBase := feishuWSBackoff()
	setFeishuWSBackoffBase(10 * time.Millisecond)
	t.Cleanup(func() { setFeishuWSBackoffBase(oldBase) })
	h := &feishuWSHarness{clients: map[string]*fakeFeishuWS{}}
	oldFactory := feishuWSClientFactory
	setFeishuWSClientFactory(h.factory)
	t.Cleanup(func() { setFeishuWSClientFactory(oldFactory) })

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	go func() { runDone <- RunFeishuBotConnection(ctx) }()

	// Given 配对发起 → 唤醒对账 → 该 app 的 worker 出现
	startPair(t, 7, "cli_x", "sec_x")
	waitFor(t, "配对凭据的 worker 未启动", func() bool { c := h.get("cli_x"); return c != nil && c.startCount() > 0 })

	// When 保存通道（凭据相同）并消费配对会话 → 同凭据不重建
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'feishu', 'fs', '{"app_id":"cli_x","app_secret":"sec_x","receive_id_type":"open_id","receive_id":"ou_s"}', 1)`); err != nil {
		t.Fatal(err)
	}
	ClearFeishuPair(7)
	time.Sleep(200 * time.Millisecond)
	if c := h.get("cli_x"); c.startCount() != 1 {
		t.Fatalf("同凭据重建了 worker: starts=%d", c.startCount())
	}

	// When 通道删除 → app 消失 → worker 收口（删除后唤醒对账，生产同口径：
	// 保存路径唤醒、删除路径由周期对账兜底）
	if _, err := db.DB.Exec(`DELETE FROM notification_channels WHERE type='feishu'`); err != nil {
		t.Fatal(err)
	}
	wakeFeishuConnection()
	waitFor(t, "通道删除后 worker 未收口", func() bool {
		c := h.get("cli_x")
		return c != nil && c.startCount() > 0 && func() bool {
			select {
			case <-c.done:
				return true
			default:
				return false
			}
		}()
	})
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run 返回错误: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run 未在 ctx 取消后返回")
	}
}

func TestRunFeishuBotConnection_restartsAfterStartReturns(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	oldBase := feishuWSBackoff()
	setFeishuWSBackoffBase(10 * time.Millisecond)
	t.Cleanup(func() { setFeishuWSBackoffBase(oldBase) })
	h := &feishuWSHarness{clients: map[string]*fakeFeishuWS{}}
	oldFactory := feishuWSClientFactory
	setFeishuWSClientFactory(func(app feishuApp, onState func(bool)) feishuWSStarter {
		// 同一 app 跨重试复用同一假 client：startCount 累计所有重建尝试。
		h.mu.Lock()
		c := h.clients[app.AppID]
		if c == nil {
			c = &fakeFeishuWS{app: app, err: errors.New("连接失败"), done: make(chan struct{})}
			h.clients[app.AppID] = c
		}
		h.mu.Unlock()
		return c
	})
	t.Cleanup(func() { setFeishuWSClientFactory(oldFactory) })

	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = RunFeishuBotConnection(ctx) }()
	startPair(t, 7, "cli_r", "sec_r")
	waitFor(t, "Start 失败后未重建 client", func() bool { c := h.get("cli_r"); return c != nil && c.startCount() >= 2 })
	cancel()
}

func TestRunFeishuBotConnection_stopsCleanly(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	h := &feishuWSHarness{clients: map[string]*fakeFeishuWS{}}
	oldFactory := feishuWSClientFactory
	setFeishuWSClientFactory(h.factory)
	t.Cleanup(func() { setFeishuWSClientFactory(oldFactory) })

	ctx, cancel := context.WithCancel(context.Background())
	startPair(t, 7, "cli_s", "sec_s")
	runDone := make(chan error, 1)
	go func() { runDone <- RunFeishuBotConnection(ctx) }()
	waitFor(t, "worker 未启动", func() bool { c := h.get("cli_s"); return c != nil && c.startCount() > 0 })
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run 应返回 nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run 未在 ctx 取消后返回")
	}
	c := h.get("cli_s")
	select {
	case <-c.done:
	default:
		t.Fatal("worker 的 Start 未随 ctx 取消返回")
	}
	_ = strings.TrimSpace("")
}
