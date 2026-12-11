package notify

// 飞书连接监督回归：对账（配对会话/启用通道的凭据 → 每 app 一个 worker；凭据变化
// 重建；app 消失停止）、Start 返回非 ctx 错误后指数退避重建、ctx 取消后全部 worker
// 退出且 Run 返回 nil。

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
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

// 枚举读失败≠无应用：对账读到「读不了」时不得把在线长连接当「已移除」拆掉
// （入站断流+日志误报「飞书应用移除」），必须留痕并跳过本轮回收，等下一拍
// 重试。真实失败机制：枚举依赖的通道表整表删除（DROP TABLE）；拍驱动用唤醒
// 与周期到点触发的是同一个对账闭包（生产周期 15s，唤醒即对账）。对照腿：读
// 恢复且名单变化时回收照常（旧 app 下线、新 app 上线），恢复只记一条。
func TestRunFeishuBotConnection_keepsSessionsOnEnumerationFailure(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	h := &feishuWSHarness{clients: map[string]*fakeFeishuWS{}}
	oldFactory := feishuWSClientFactory
	setFeishuWSClientFactory(h.factory)
	t.Cleanup(func() { setFeishuWSClientFactory(oldFactory) })
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'feishu', 'fsA', '{"app_id":"cli_a","app_secret":"sec_a","receive_id_type":"open_id","receive_id":"ou_a"}', 1)`); err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()
	oldLogDir := taskengine.LogDir()
	taskengine.SetLogDir(logDir)
	t.Cleanup(func() { taskengine.SetLogDir(oldLogDir) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- RunFeishuBotConnection(ctx) }()
	// Given cli_a 长连接 worker 已启动
	waitFor(t, "cli_a 的 worker 未启动", func() bool { c := h.get("cli_a"); return c != nil && c.startCount() > 0 })

	// When 目标形状（真实读失败）：枚举依赖的通道表整表删除，连续两拍读失败
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatal(err)
	}
	wakeFeishuConnection()
	time.Sleep(300 * time.Millisecond) // 第一拍对账完成（读失败路径快速返回）
	wakeFeishuConnection()
	time.Sleep(300 * time.Millisecond) // 第二拍
	// Then 既有 worker 未被拆：Start 未返回（done 未关闭），也没有重建
	a := h.get("cli_a")
	if a == nil || a.startCount() == 0 {
		t.Fatal("cli_a 的 worker 丢失")
	}
	select {
	case <-a.done:
		t.Error("枚举读失败后 cli_a 会话不得被拆（对账必须跳过本轮回收）")
	default:
	}
	// Then 留痕：任务日志必须有「枚举读失败」告警，且只在进入失败时记一条——
	// 读失败期间每拍都重试，按拍记录会让同一条告警刷满任务日志。
	logRaw, err := os.ReadFile(filepath.Join(logDir, "feishu-bot-connection.log"))
	if err != nil {
		t.Fatalf("任务日志未落盘: %v", err)
	}
	if n := strings.Count(string(logRaw), "枚举读失败"); n != 1 {
		t.Errorf("枚举读失败应留痕且只记一条（持续失败不按拍重复）: n=%d\n%s", n, logRaw)
	}
	// 读失败时对账被跳过：任务日志不能记成「已对账」
	if n := strings.Count(string(logRaw), "已对账长连接"); n != 0 {
		t.Errorf("枚举读失败时对账被跳过，不应记成已对账: n=%d\n%s", n, logRaw)
	}

	// 对照腿（读恢复+名单变化）：重建通道表只带 cli_b——回收照常，cli_a 下线。
	if _, err := db.DB.Exec(`CREATE TABLE notification_channels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL,
			target TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
			last_test_at DATETIME, last_test_ok INTEGER,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(user_id, type, target))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'feishu', 'fsB', '{"app_id":"cli_b","app_secret":"sec_b","receive_id_type":"open_id","receive_id":"ou_b"}', 1)`); err != nil {
		t.Fatal(err)
	}
	wakeFeishuConnection()
	waitFor(t, "cli_b 的 worker 未启动", func() bool { c := h.get("cli_b"); return c != nil && c.startCount() > 0 })
	waitFor(t, "cli_a 的旧会话未收口", func() bool {
		select {
		case <-a.done:
			return true
		default:
			return false
		}
	})
	logRaw, err = os.ReadFile(filepath.Join(logDir, "feishu-bot-connection.log"))
	if err != nil {
		t.Fatalf("任务日志未落盘: %v", err)
	}
	if n := strings.Count(string(logRaw), "枚举读恢复"); n != 1 {
		t.Errorf("枚举读恢复应记一条: n=%d\n%s", n, logRaw)
	}

	// When 清洁停止
	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("清洁停止应返回 nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("停止后 Run 未收口")
	}
}

// 启动即读失败：按空集启动（0 app 不退出任务），等待对账重试补建——与 QQ 侧
// 启动形态同口径（早退会使后续绑定的 app 永远无法上线）。
func TestRunFeishuBotConnection_startupEnumerationFailureStartsEmpty(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	h := &feishuWSHarness{clients: map[string]*fakeFeishuWS{}}
	oldFactory := feishuWSClientFactory
	setFeishuWSClientFactory(h.factory)
	t.Cleanup(func() { setFeishuWSClientFactory(oldFactory) })
	logDir := t.TempDir()
	oldLogDir := taskengine.LogDir()
	taskengine.SetLogDir(logDir)
	t.Cleanup(func() { taskengine.SetLogDir(oldLogDir) })

	// Given 启动前通道表就不存在（首轮对账即读失败）
	if _, err := db.DB.Exec(`DROP TABLE notification_channels`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- RunFeishuBotConnection(ctx) }()
	// Then 不退出任务：首轮+两拍读失败后 Run 仍在运行
	wakeFeishuConnection()
	time.Sleep(300 * time.Millisecond)
	wakeFeishuConnection()
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-runDone:
		t.Fatalf("启动读失败不退出任务, got %v", err)
	default:
	}
	logRaw, err := os.ReadFile(filepath.Join(logDir, "feishu-bot-connection.log"))
	if err != nil {
		t.Fatalf("任务日志未落盘: %v", err)
	}
	if n := strings.Count(string(logRaw), "枚举读失败"); n != 1 {
		t.Errorf("启动读失败应留痕一条: n=%d\n%s", n, logRaw)
	}

	// When 读恢复：重建通道表带 cli_c → 对账补建
	if _, err := db.DB.Exec(`CREATE TABLE notification_channels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL,
			target TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
			last_test_at DATETIME, last_test_ok INTEGER,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(user_id, type, target))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'feishu', 'fsC', '{"app_id":"cli_c","app_secret":"sec_c","receive_id_type":"open_id","receive_id":"ou_c"}', 1)`); err != nil {
		t.Fatal(err)
	}
	wakeFeishuConnection()
	waitFor(t, "读恢复后 cli_c 的 worker 未补建", func() bool { c := h.get("cli_c"); return c != nil && c.startCount() > 0 })
	logRaw, err = os.ReadFile(filepath.Join(logDir, "feishu-bot-connection.log"))
	if err != nil {
		t.Fatalf("任务日志未落盘: %v", err)
	}
	if n := strings.Count(string(logRaw), "枚举读恢复"); n != 1 {
		t.Errorf("枚举读恢复应记一条: n=%d\n%s", n, logRaw)
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Errorf("清洁停止应返回 nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("停止后 Run 未收口")
	}
}
