package notify

// 发布总线：Publish 仅入缓冲通道（满则丢弃+计数，绝不阻塞事件源）；
// dispatcher 单消费者把事件按订阅矩阵落 notification_deliveries(pending)。
// 投递 Daemon（taskengine notification-delivery）扫描 pending 按通道发送。
// 从节点转发同样是异步的（有界队列+单 worker，见 cluster_forward.go）：
// 网络外呼永不在事件源 goroutine 上执行。

import (
	"context"
	"log"

	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
)

var (
	queue        chan Event
	started      atomic.Bool
	droppedCount atomic.Int64
	stopCh       chan struct{}
	stopOnce     sync.Once
	stopMu       sync.Mutex    // 守护 stopCh 的关闭与置空（Stop 与测试夹具会并发调用）
	loopDone     chan struct{} // 分发循环退出信号（Stop 后等待排空面；Start 置新）
)

// Start 启动分发循环（进程生命周期一次；重复调用为 no-op）。
func Start() {
	if !started.CompareAndSwap(false, true) {
		return
	}
	queue = make(chan Event, 1024)
	stopCh = make(chan struct{})
	loopDone = make(chan struct{})
	// 循环持有本轮通道的本地引用：Stop 关停后把全局 stopCh 置空，循环不再读全局。
	go dispatchLoop(queue, stopCh)
}

// Stop 停止分发循环（进程关停兜底；在途事件随进程回收——事实已在库）。
// 集群转发队列不同：事件未落库，关停时把队列剩余条目全部落 spool，下次启动
// 重传（不静默丢）。
// 幂等且可早于 Start 调用：stopCh 未装配（启动失败早退路径）时只做队列落盘。
// 关停通道的关闭不靠 stopOnce：Once 只保证「只排空一次」。先 Stop 后 Start 的形态下
// Once 已被前一次 Stop 消耗，之后的 Stop 关不掉新起的循环（循环泄漏、永不停表）。
func Stop() {
	stopMu.Lock()
	if stopCh != nil {
		close(stopCh)
		stopCh = nil
	}
	stopMu.Unlock()
	stopOnce.Do(drainClusterForwardQueueOnStop)
}

// Bootstrap 进程启动挂接（cmd/server 启动链 DB 装配后调用一次）：启动分发
// 循环并做一次 pending 重投兜底（超龄判 dead、近期 pending 留队交投递
// Daemon 重扫）。库未装配时 requeue 为 no-op；此前的 Publish 按无队列丢弃。
func Bootstrap() {
	// 凭据静态加密存量迁移（先于连接器读取凭据）：遗留明文敏感键原地重加密，
	// 幂等。失败留痕不阻断启动（读路径兼容遗留明文，写路径恒加密）。
	if err := MigrateSecretSettings(); err != nil {
		log.Printf("WARN: notify 凭据静态加密迁移失败: %v", err)
	}
	// 机器人发送不再回退全局（QQ 2026-12-07 约定）：把靠回退发送的存量通道钉上当前
	// 全局凭据（幂等），并把通道里的密文凭据解开写回。挂在启动期而不是投递循环里：
	// 投递任务停用时通道测试同样走得到发送路径，存量行不能因为任务没跑就一直是
	// 「未绑定机器人」。
	if _, err := pinLegacyQQChannels(context.Background()); err != nil {
		// 迁移没完成就不能删全局键（删了存量通道再也钉不上）；留在下一次启动重试。
		log.Printf("WARN: 存量 QQ 通道凭据迁移未完成（本次启动不删除全局凭据键）: %v", err)
	} else {
		// 全局 QQ 凭据退役（2026-12-08 约定：没有全局概念）：存量通道钉入完成
		// 后删除全局两键；后续启动读不到键为 no-op（无日志噪音）。
		retireQQGlobalCredentials()
	}
	// 微信机器人已整体下线（feishu 替代）：删除存量 wx_clawbot 通道并清理规则/日报
	// 对它们的引用；投递历史行保留。
	retireWxChannels(context.Background())
	Start()
	requeueStalePending()
}

// publishedCounts 按事件类型的发布计数（目录校验通过即计 1，含随后入队、转发与
// 丢弃的）。与 DroppedCount 同属总线只读观测计数，不改变发布流程；产品文件不带
// 可注入的测试钩子。
var publishedCounts sync.Map // map[string]*atomic.Int64

// PublishedCount 某事件类型自进程启动以来的发布次数（监控/测试用）——DroppedCount
// 只能证明条数，分不出类型。
func PublishedCount(eventType string) int64 {
	if v, ok := publishedCounts.Load(eventType); ok {
		return v.(*atomic.Int64).Load()
	}
	return 0
}

// notePublished 发布计数自增（类型来自目录，条目数有界）。
func notePublished(eventType string) {
	actual, _ := publishedCounts.LoadOrStore(eventType, &atomic.Int64{})
	actual.(*atomic.Int64).Add(1)
}

// DroppedCount 已丢弃事件计数（监控/测试用）。
// testseam: 导出只读计数供用例观测「是否发布」（队列未装配时 Publish 计入此处）。
func DroppedCount() int64 { return droppedCount.Load() }

// Publish 发布事件（目录外事件拒绝——订阅矩阵与模板均以目录为唯一事实源）。
// 集群从节点（约定 2026-11-22 主节点集中汇聚）：不入本地队列，交给转发
// 队列异步推送主节点（有界队列+单 worker，队列满或推送失败即落 spool 兜底）；
// 订阅匹配/投递全部在主节点完成。本函数恒非阻塞。
func Publish(evt Event) {
	if _, ok := catalogByID(evt.Type); !ok {
		log.Printf("WARN: notify.Publish 事件 %q 不在目录中，已丢弃", evt.Type)
		return
	}
	notePublished(evt.Type) // 先于转发 / 入队 / 丢弃：三种去向都算已发布
	noteAuthEvent(evt.Type) // 日报认证日计数（集群合计：主+全从——从节点事件经转发入主节点总线同样累加）
	if evt.Time.IsZero() {
		evt.Time = time.Now()
	}
	if forward, role := shouldForwardClusterEvent(evt); forward {
		// 防回荡（两从节点互指 master_url 时若无标记会无限转圈）：已转过一次
		// 的事件（Hop>=1）与起源为本机的事件在本节点不再外发。
		if evt.Hop >= 1 || (evt.Origin != "" && evt.Origin == LocalNodeName()) {
			log.Printf("INFO: notify 集群转发终止事件 %s（hop=%d origin=%q 已到达转发终点），本地丢弃", evt.Type, evt.Hop, evt.Origin)
			return
		}
		enqueueClusterForward(evt, role) // 异步：绝不阻塞事件源
		return
	}
	// 主节点/单机本地事件补节点标识（2026-11-22 约定：通知里只有从节点
	// 事件带节点信息，主节点事件 Node 恒空不可辨识）——非转发路径才会走到
	// 这里，转发事件由主端以认证节点名落 Node。
	if evt.Node == "" {
		evt.Node = MasterNodeLabel()
	}
	select {
	case queue <- evt:
	default:
		droppedCount.Add(1)
		log.Printf("WARN: notify 队列已满（容量 1024），事件 %s 丢弃（累计 %d）", evt.Type, droppedCount.Load())
	}
}

func dispatchLoop(events <-chan Event, stop <-chan struct{}) {
	defer close(loopDone)
	for {
		// 关停优先：Stop 之后不再消费队列里积压的事件（在途事件随进程回收——事实已在库）。
		select {
		case <-stop:
			return
		default:
		}
		select {
		case <-stop:
			return
		case evt := <-events:
			dispatch(evt)
		}
	}
}

// dispatch 单事件分发：按目录模板兜底渲染 → 找订阅者 → 落 pending 投递行。
func dispatch(evt Event) {
	entry, ok := catalogByID(evt.Type)
	if !ok {
		return
	}
	if evt.Level == "" {
		evt.Level = entry.Level
	}
	if evt.Title == "" {
		evt.Title = renderTitle(entry, evt)
	}
	if evt.Body == "" {
		evt.Body = renderBody(entry, evt)
	}
	if db.DB == nil {
		// 库未装配（启动早期失败路径/测试剥离）时事件无处落库：丢弃并留痕，
		// 绝不让分发 goroutine 在 nil 句柄上 panic 拖垮进程。
		log.Printf("WARN: notify 库未装配，事件 %s 丢弃", evt.Type)
		return
	}
	// 通道投递与 MCP 推送候选分开取：通道 pending 行要求用户至少有一条启用
	// 通道（subscribersFor）；显式订阅用户的 MCP 推送不要求启用通道行
	// （subscribersForPush，停用账号与显式空选仍排除）。
	channelUserIDs, err := subscribersFor(evt.Type, evt.Level)
	if err != nil {
		log.Printf("WARN: notify 查询订阅者失败（事件 %s 本轮未投递）: %v", evt.Type, err)
		return
	}
	pushUserIDs, err := subscribersForPush(evt.Type, evt.Level)
	if err != nil {
		log.Printf("WARN: notify 查询推送订阅者失败（事件 %s 本轮未投递）: %v", evt.Type, err)
		return
	}
	// 订阅通道选择批查（取两者并集）：读失败 fail-closed（本轮未投递，与
	// subscribersFor 失败同口径）——吞掉返回空 map 会把显式 '[]'（不投递）
	// 与部分选定用户 fail-open 放大成「全部通道投递 + MCP 推送」。
	selQueryIDs := make([]int64, 0, len(channelUserIDs)+len(pushUserIDs))
	selQueryIDs = append(selQueryIDs, channelUserIDs...)
	selQueryIDs = append(selQueryIDs, pushUserIDs...)
	selections, err := subscriptionChannelSelectionsFor(evt.Type, selQueryIDs)
	if err != nil {
		log.Printf("WARN: notify 查询订阅通道选择失败（事件 %s 本轮未投递）: %v", evt.Type, err)
		return
	}
	for _, uid := range channelUserIDs {
		// 显式 '[]'=不投递：不得先落 pending 再由投递 Daemon 判 dead——那些
		// 注定失败的行会稀释概览成功率分母（约定「全不选=不订阅」）。
		if selections[uid].explicitEmpty {
			continue
		}
		insertDeliveryPending(uid, evt)
	}
	// MCP 实时推送过滤模型：显式空选接收通道（channel_ids='[]'，约定「全不选
	// =不订阅」）的用户不收推送。MCP 不是 notification_channels 通道行，选择
	// 面与订阅语义边界如下：
	//   ① 订阅行的 channel_ids 为空串/未设置 = 「未选择=全部通道」，MCP 视同
	//      在列（MCP 会话本身不落 notification_channels，无法逐通道核对）；
	//   ② 显式订阅用户（enabled=1、级别达标）名下无通道或所有通道被停用
	//      （enabled=0）时仍收 MCP 推送；仅按 DefaultSub 默认兜底（无显式行）
	//      且名下无启用通道的用户按 §8.5 裁定不推送；
	//   ③ 订阅 min_level 对推送候选生效（仅订阅达标用户进入本循环）；模板
	//      定制只影响通道投递（推送载荷即目录标题/正文）。
	// 需要「完全不收」时用显式空选（channel_ids='[]'）或关闭 MCP 实时推送开关
	// （notify.mcp_enabled，mcpserver 侧整体短路）。
	for _, uid := range pushUserIDs {
		if selections[uid].explicitEmpty {
			continue
		}
		firePushHooks(uid, Message{EventType: evt.Type, Level: string(evt.Level), Title: evt.Title, Body: evt.Body})
	}
}

// insertDeliveryPending 落一条 pending 投递行（每用户一行；投递 Daemon 按用户
// 的启用通道展开为多通道投递并更新状态）。
func insertDeliveryPending(userID int64, evt Event) {
	_, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, created_at, node)
		VALUES (?,?,?,?,?, 'pending', 0, ?, ?)`,
		userID, evt.Type, string(evt.Level), evt.Title, evt.Body,
		evt.Time.UTC().Format("2006-01-02 15:04:05"), evt.Node)
	if err != nil {
		log.Printf("WARN: notify 投递行落库失败（user=%d event=%s）: %v", userID, evt.Type, err)
	}
}
