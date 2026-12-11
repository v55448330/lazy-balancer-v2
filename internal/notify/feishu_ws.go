package notify

// 飞书应用机器人事件长连接监督（配对码接收 + 免公网；照 qqbot.go 的对账范式）。
// 每个应用凭据（AppID+Secret）一个 worker goroutine：larkws 长连接断线按指数退避
// 重连（5s 起、60s 封顶），凭据变更重建、应用消失收口；主循环等待 唤醒/周期对账。
// 发送不依赖长连接在线（feishubot.go 的发送器走 REST），长连接只承载入站绑定指令。

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	dispatcher "github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"
)

// feishuWakeCh 配对发起/凭据变更唤醒（非阻塞投递，合并唤醒）。
var feishuWakeCh = make(chan struct{}, 1)

// wakeFeishuConnection 唤醒连接监督立即对账（不等周期）。
func wakeFeishuConnection() {
	select {
	case feishuWakeCh <- struct{}{}:
	default:
	}
}

// feishuReconcileInterval 对账周期：新配对/新通道凭据在此窗口内接入。
const feishuReconcileInterval = 15 * time.Second

// feishuWSBackoffBase 断线重连退避基准（5s 起 ×2 增长到 60s 封顶；测试可调小，
// 经 setter 换——与在跑 worker 的读取并发安全）。
var (
	feishuWSBackoffMu   sync.RWMutex
	feishuWSBackoffBase = 5 * time.Second
)

func setFeishuWSBackoffBase(d time.Duration) {
	feishuWSBackoffMu.Lock()
	feishuWSBackoffBase = d
	feishuWSBackoffMu.Unlock()
}

func feishuWSBackoff() time.Duration {
	feishuWSBackoffMu.RLock()
	defer feishuWSBackoffMu.RUnlock()
	return feishuWSBackoffBase
}

// feishuWSStarter 长连接客户端接缝（测试用假 starter 替换）。
type feishuWSStarter interface {
	Start(ctx context.Context) error
}

// feishuWSClientFactory 生产实现（mutex 保护：测试替换接缝与在跑 worker 的读取
// 并发安全——Run 收口与 Cleanup 换接缝不构成数据竞争）。
var (
	feishuWSClientMu      sync.RWMutex
	feishuWSClientFactory = func(app feishuApp, onState func(online bool)) feishuWSStarter {
		return newLarkWSClient(app, onState)
	}
)

// setFeishuWSClientFactory 替换接缝（测试用；用完经 Cleanup 还原）。
func setFeishuWSClientFactory(f func(app feishuApp, onState func(online bool)) feishuWSStarter) {
	feishuWSClientMu.Lock()
	feishuWSClientFactory = f
	feishuWSClientMu.Unlock()
}

// newFeishuWSClient 取当前接缝并构造长连接客户端。
func newFeishuWSClient(app feishuApp, onState func(online bool)) feishuWSStarter {
	feishuWSClientMu.RLock()
	f := feishuWSClientFactory
	feishuWSClientMu.RUnlock()
	return f(app, onState)
}

// larkWSStarter 生产实现：larkws.Client.Start 阻塞至 ctx 取消或连接终止。
type larkWSStarter struct {
	client *larkws.Client
	appID  string
}

func (s *larkWSStarter) Start(ctx context.Context) error {
	return s.client.Start(ctx)
}

// newLarkWSClient 生产实现：事件分发器 + 任务日志适配 + 在线沿回调。
func newLarkWSClient(app feishuApp, onState func(online bool)) feishuWSStarter {
	taskCtx := withTaskID(context.Background(), "feishu-bot-connection")
	client := larkws.NewClient(app.AppID, app.AppSecret,
		larkws.WithEventHandler(feishuDispatcher(app.AppID)),
		larkws.WithLogLevel(larkcore.LogLevelInfo),
		larkws.WithLogger(feishuTaskLogger{ctx: taskCtx, appID: app.AppID}),
		larkws.WithOnReady(func() { onState(true) }),
		larkws.WithOnDisconnected(func() { onState(false) }),
	)
	return &larkWSStarter{client: client, appID: app.AppID}
}

// feishuTaskLogger larkcore.Logger 适配到任务日志（SDK 内部日志进
// tasks/feishu-bot-connection.log，不刷运行日志）。
type feishuTaskLogger struct {
	ctx   context.Context
	appID string
}

func (l feishuTaskLogger) log(level, stage string, args ...any) {
	taskLogf(l.ctx, stage, "feishu[%s] "+level+": %s", l.appID, fmt.Sprint(args...))
}

func (l feishuTaskLogger) Debug(_ context.Context, args ...any) { l.log("debug", "connect", args...) }
func (l feishuTaskLogger) Info(_ context.Context, args ...any)  { l.log("info", "connect", args...) }
func (l feishuTaskLogger) Warn(_ context.Context, args ...any)  { l.log("warn", "connect", args...) }
func (l feishuTaskLogger) Error(_ context.Context, args ...any) { l.log("error", "connect", args...) }

// feishuDispatcher 入站事件分发：只处理 text 消息，解析 Content 的 {"text":…}，
// 取 ChatType/ChatId 与发送者 open_id 交给配对处理；任何解析失败 return nil
// （不向飞书报错——普通消息与其它类型都到这里）。
func feishuDispatcher(appID string) *dispatcher.EventDispatcher {
	return dispatcher.NewEventDispatcher("", "").OnP2MessageReceiveV1(func(ctx context.Context, event *larkim.P2MessageReceiveV1) error {
		defer func() { _ = recover() }() // 事件解析缺陷不得击穿长连接 worker
		if event == nil || event.Event == nil || event.Event.Message == nil {
			return nil
		}
		msg := event.Event.Message
		if msg.MessageType == nil || *msg.MessageType != "text" || msg.Content == nil {
			return nil
		}
		var content struct {
			Text string `json:"text"`
		}
		if json.Unmarshal([]byte(*msg.Content), &content) != nil {
			return nil
		}
		var chatType, chatID, senderOpenID string
		if msg.ChatType != nil {
			chatType = *msg.ChatType
		}
		if msg.ChatId != nil {
			chatID = *msg.ChatId
		}
		if event.Event.Sender != nil && event.Event.Sender.SenderId != nil && event.Event.Sender.SenderId.OpenId != nil {
			senderOpenID = *event.Event.Sender.SenderId.OpenId
		}
		HandleFeishuInbound(appID, chatType, chatID, senderOpenID, content.Text)
		return nil
	})
}

// feishuWSWorker 一个应用凭据的长连接会话（对账表条目）。
type feishuWSWorker struct {
	app    feishuApp
	cancel context.CancelFunc
	done   chan struct{}
}

// RunFeishuBotConnection 连接监督主循环（Daemon Run 体）：reconcile 对账
// feishuApps() 与在跑 worker（按 AppID+Secret 比对；凭据变了取消旧 worker、等
// 收口、起新的），唤醒与周期到点都触发对账；枚举读失败跳过本轮回收并保留现有
// 会话（只在进入失败/恢复时各记一条日志）。ctx 取消取消全部 worker 并返回 nil。
func RunFeishuBotConnection(ctx context.Context) error { //scope-exempt: daemon-run-body-loop
	ctx = withTaskID(ctx, "feishu-bot-connection")
	var wg sync.WaitGroup
	defer wg.Wait() // Run 同步等待全部 worker 收口（引擎形态②子协程）
	workers := map[string]*feishuWSWorker{}
	// enumFailing：上一拍枚举是否读失败（只在状态变化时记日志）。reconcile 的
	// 三个调用点（首轮+循环两分支）都在本 goroutine，无并发读写。返回本轮有没有
	// 真的对账（枚举读失败时跳过）。
	enumFailing := false
	reconcile := func() bool {
		apps, enumErr := feishuApps()
		if enumErr != nil {
			// 读失败≠无应用：按上次枚举保留现有会话，等下一拍重试——否则瞬时
			// 读失败会把全部在线长连接拆掉（入站断流、日志误报「移除」）。
			// 读失败期间每拍都重试：只在进入失败时记一条，免得同一条告警刷满任务日志。
			if !enumFailing {
				taskLogWarn(ctx, "connect", "飞书应用凭据枚举读失败，对账跳过并保留现有长连接（读恢复前每拍重试）: %v", enumErr)
				enumFailing = true
			}
			return false
		}
		if enumFailing {
			taskLogf(ctx, "connect", "飞书应用凭据枚举读恢复，对账继续")
			enumFailing = false
		}
		desired := map[string]feishuApp{}
		for _, a := range apps {
			desired[appKey(a.AppID, a.AppSecret)] = a
		}
		// 回收：不再枚举到的 app / 凭据变更（取消+等待收口）。
		for key, w := range workers {
			a, ok := desired[key]
			if ok && a == w.app {
				continue
			}
			w.cancel()
			<-w.done
			delete(workers, key)
			if ok {
				taskLogf(ctx, "connect", "飞书应用凭据更新（app=%s），重建长连接", w.app.AppID)
			} else {
				taskLogf(ctx, "connect", "飞书应用移除（app=%s），关闭长连接", w.app.AppID)
			}
		}
		// 新增 app：独立长连接 goroutine（各自断线退避重连，互不干扰）。
		for key, a := range desired {
			if _, ok := workers[key]; ok {
				continue
			}
			wctx, cancel := context.WithCancel(ctx)
			w := &feishuWSWorker{app: a, cancel: cancel, done: make(chan struct{})}
			workers[key] = w
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer close(w.done)
				feishuWSWorkerRun(wctx, a)
			}()
			taskLogf(ctx, "connect", "飞书应用长连接启动（app=%s，开始建连）", a.AppID)
		}
		return true
	}
	reconcile()
	for {
		select {
		case <-ctx.Done():
			for _, w := range workers {
				w.cancel()
			}
			return nil
		case <-feishuWakeCh:
			if reconcile() {
				taskLogf(ctx, "connect", "飞书凭据变更，已对账长连接")
			}
		case <-time.After(feishuReconcileInterval):
			reconcile()
		}
	}
}

// feishuWSWorkerRun 单应用长连接循环：Start 阻塞至 ctx 取消或连接终止；返回时若
// wctx 已取消则退出，否则记日志并按指数退避（5s 起、60s 封顶）重建 client 重试。
func feishuWSWorkerRun(wctx context.Context, app feishuApp) {
	attempt := 0
	for {
		onState := func(online bool) {
			if online {
				attempt = 0
				taskLogf(wctx, "connect", "飞书应用长连接已建立（app=%s）", app.AppID)
				return
			}
			taskLogWarn(wctx, "connect", "飞书应用长连接断开（app=%s），自动重连", app.AppID)
		}
		err := newFeishuWSClient(app, onState).Start(wctx)
		if wctx.Err() != nil {
			return
		}
		attempt++
		backoff := feishuWSBackoff()
		for i := 1; i < attempt && backoff < 60*time.Second; i++ {
			backoff *= 2
		}
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
		taskLogWarn(wctx, "connect", "飞书应用长连接启动失败（app=%s）: %v；%v 后重试", app.AppID, err, backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-wctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// feishuBotConfigured 飞书凭据是否齐备（仅供测试与状态展示）。枚举读失败按
// 未配置处理（与 QQAnyBotConfigured 同口径），不报错。
func feishuBotConfigured() bool {
	apps, err := feishuApps()
	if err != nil {
		return false
	}
	return len(apps) > 0
}
