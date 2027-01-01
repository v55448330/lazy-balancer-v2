package notify

// 投递 Daemon 主循环（taskengine notification-delivery Run 体）。
// 每个 tick：①扫描 pending 批次→按用户启用通道展开→逐通道发送（重试 1 次）
// ②MCP 会话超时清理。（无通道健康探测：本循环不含 ping 端点逻辑。）

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
)

const (
	deliveryTickInterval = 10 * time.Second
	deliveryBatchSize    = 50
)

// MCPSessionCleanupInterval MCP 会话过期清理节拍（投递主循环每拍执行；
// 从节点投递分支按本值时间门控节流——与主循环同节拍）。
const MCPSessionCleanupInterval = deliveryTickInterval

// RunDeliveryLoop 投递主循环（rc.Ctx 取消=引擎停止/角色门停）。
func RunDeliveryLoop(ctx context.Context) error { //scope-exempt: daemon-run-body-loop
	ctx = withTaskID(ctx, "notification-delivery")
	taskLogf(ctx, "delivery", "通知投递任务启动（pending 扫描+失败重试+MCP 会话清理）")
	requeueStalePending()
	t := time.NewTicker(deliveryTickInterval) //scope-exempt: daemon-run-body-loop
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			processPendingBatch(ctx)
			CleanupExpiredMCPSessions(ctx)
		case <-deliveryWakeCh:
			// 重发唤醒：立即补扫 pending（tick 兜底仍保留）。
			processPendingBatch(ctx)
		}
	}
}

// processPendingBatch 一批 pending：逐行取用户启用通道并发送。
// 单行多通道：全部成功 sent；有成功有失败 partial；全部失败重试 1 次后
// failed；无启用通道的行直接 dead（无处投递，留痕可见）。
func processPendingBatch(ctx context.Context) {
	batch, err := pendingDeliveries(deliveryBatchSize)
	if err != nil {
		taskLogWarn(ctx, "delivery", "notify pending 扫描失败: %v", err)
		return
	}
	for _, d := range batch {
		if ctx.Err() != nil {
			return
		}
		deliverOne(ctx, d.ID, d.UserID, Message{
			EventType: d.EventType, Level: d.Level, Title: d.Title, Body: d.Body, Node: d.Node,
		})
	}
}

// deliverOne 单行投递：展开订阅选定通道→failed_only 重发过滤（retry_channel_ids
// 非空时仅发指定通道，消费后清空）→逐通道发送（失败重试 1 次；分片发送
// 部分送达不整条重发）→每通道结果落 notification_delivery_channels（概览分布
// 统计事实源）→主表状态收口（全成功 sent / 部分失败 partial / 全失败 failed）。
// 通道/订阅/重发过滤读失败不吞错：经 markDeliveryReadFailure 推进状态（attempts+1、
// 错误留痕，连续失败转 dead 可手工重发）——旧行为直接 return，行永驻 pending
// 且无法重发；订阅读失败吞成零值会把显式 '[]'（不
// 投递）与部分选定用户 fail-open 放大成「全部启用通道」。
func deliverOne(ctx context.Context, id, userID int64, msg Message) {
	retryIDs, err := deliveryRetryChannelIDs(id)
	if err != nil {
		// 过滤读失败吞成「无过滤」= 把「仅重发失败通道」放大成全通道重发（已成功的
		// 通道重复收到）：与通道/订阅读失败同处置——推进状态后返回，不发送。
		taskLogWarn(ctx, "delivery", "notify 重发通道过滤查询失败（delivery=%d）: %v", id, err)
		markDeliveryReadFailure(id, lookupFailureRetryFilter, err)
		return
	}
	// 日报模板变量：把载荷 values 注入 msg.Fields，供内容模板 {{requests}} 等替换。
	if msg.EventType == EvtDailyReport {
		msg.Fields = DailyFieldsFromBody(msg.Body)
	}
	channels, err := channelsForUser(userID)
	if err != nil {
		if errors.Is(err, ErrAccountDisabled) {
			// 停用前已入队的行：发送时刻不再外发，原因写账号停用（不是「无启用的通知通道」）。
			clearDeliveryRetryChannels(id)
			markDeliveryReason(id, "dead", true, keyedDeliveryReason(ReasonKeyAccountDisabled))
			return
		}
		taskLogWarn(ctx, "delivery", "notify 通道查询失败（delivery=%d）: %v", id, err)
		markDeliveryReadFailure(id, lookupFailureChannels, err)
		return
	}
	// 订阅通道选择三态：缺行/缺省=全部启用通道（默认订阅语义）；
	// '[]' 显式空选=不投递任何通道（约定：全不选=不订阅）；
	// 非空数组=仅发选定通道；坏 JSON=零值兜底（既有约定：配置损坏不得中断
	// 投递，零值等价「全部启用通道+无模板」）。读错误（表缺失/锁冲突等）≠
	// 上述任何一态：吞掉即 fail-open（见函数注释），必须 fail-closed。
	sel, err := subscriptionChannelSelectionFor(userID, msg.EventType)
	if err != nil {
		taskLogWarn(ctx, "delivery", "notify 订阅查询失败（delivery=%d）: %v", id, err)
		markDeliveryReadFailure(id, lookupFailureSubscription, err)
		return
	}
	// 事件级模板同在发送前读取（原在 sendToChannels 循环外读且吞错）：读失败
	// 与 selection 同处置，不再吞成「无模板」继续发送。
	eventTpl, err := subscriptionTemplateFor(userID, msg.EventType)
	if err != nil {
		taskLogWarn(ctx, "delivery", "notify 订阅模板查询失败（delivery=%d）: %v", id, err)
		markDeliveryReadFailure(id, lookupFailureSubscription, err)
		return
	}
	if sel.subDisabled {
		// 规则「测试」发送（is_test=1）允许测已停用规则，仅拦真实订阅投递。
		var isTest int
		if err := db.DB.QueryRow(`SELECT COALESCE(is_test,0) FROM notification_deliveries WHERE id=?`, id).Scan(&isTest); err != nil {
			taskLogWarn(ctx, "delivery", "notify 投递测试标记查询失败（delivery=%d）: %v", id, err)
			markDeliveryReadFailure(id, lookupFailureSubscription, err)
			return
		}
		if isTest == 0 {
			clearDeliveryRetryChannels(id)
			markDeliveryReason(id, "dead", true, keyedDeliveryReason(reasonKeySubscriptionDisabled))
			taskLogf(ctx, "delivery", "投递 %d 终止：订阅已停用（user=%d event=%s）", id, userID, msg.EventType)
			return
		}
	}
	if sel.explicitEmpty {
		clearDeliveryRetryChannels(id)
		markDeliveryReason(id, "dead", true, keyedDeliveryReason(reasonKeyRuleNoChannels))
		return
	}
	if len(sel.ids) > 0 {
		filtered := channels[:0]
		for _, ch := range channels {
			if sel.ids[ch.ChannelID] {
				filtered = append(filtered, ch)
			}
		}
		channels = filtered
	}
	if len(retryIDs) > 0 {
		filtered := channels[:0]
		for _, ch := range channels {
			if retryIDs[ch.ChannelID] {
				filtered = append(filtered, ch)
			}
		}
		channels = filtered
		clearDeliveryRetryChannels(id)
	}
	if len(channels) == 0 {
		if len(retryIDs) > 0 {
			markDeliveryReason(id, "dead", true, keyedDeliveryReason(reasonKeyRetryChannelsUnavailable))
			return
		}
		markDeliveryReason(id, "dead", true, keyedDeliveryReason(reasonKeyNoEnabledChannels))
		return
	}
	failures, sentAny := sendToChannels(ctx, id, userID, channels, sel.templates, eventTpl, msg)
	if sentAny {
		if len(failures) > 0 {
			reason := "部分通道失败: " + strings.Join(failureMessages(failures), "; ")
			markDelivery(id, "partial", true, reason)
			taskLogf(ctx, "delivery", "投递 %d 部分成功（user=%d event=%s）%s", id, userID, msg.EventType, reason)
			return
		}
		markDelivery(id, "sent", true, "")
		taskLogf(ctx, "delivery", "投递 %d 已发送（user=%d event=%s）", id, userID, msg.EventType)
		return
	}
	// failed_only 重发只发此前失败的通道：重发仍全败但已有通道送达过时，整体仍为
	// partial（已成功通道不退化、sent_at 保留），不得按本轮子集全败降级 failed。
	if len(retryIDs) > 0 && deliveryHadSentChannel(id) {
		reason := "部分通道失败: " + strings.Join(failureMessages(failures), "; ")
		markDelivery(id, "partial", true, reason)
		taskLogWarn(ctx, "delivery", "投递 %d 仅重发失败通道仍失败（user=%d event=%s），保持 partial: %s", id, userID, msg.EventType, reason)
		return
	}
	markDeliveryReason(id, "failed", true, allFailedReason(failures))
	taskLogWarn(ctx, "delivery", "投递 %d 失败（user=%d event=%s）: %s", id, userID, msg.EventType, strings.Join(failureMessages(failures), "; "))
}

// deliveryHadSentChannel 该投递是否已有送达成功的通道结果（供 failed_only 重发
// 仍全败时区分「原 partial」与「全失败投递」）。
func deliveryHadSentChannel(id int64) bool {
	var exists int
	if err := db.DB.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_delivery_channels WHERE delivery_id=? AND status='sent')`, id).Scan(&exists); err != nil {
		return false
	}
	return exists != 0
}

// sendToChannelConcurrency 逐通道发送的有界并发度：单条投递行的通道数通常
// 个位数，串行会让一个慢通道（SMTP 握手/远端超时）拖住整批；上限 3 防止
// 突发批量把出站连接打爆。
const sendToChannelConcurrency = 3

// sendToChannels 逐通道渲染+发送（失败重试 1 次）+结果落行。deliverOne 与规则测试
// 共用：模板优先级链=事件×通道模板 > 事件级模板 > 通道样式 > 默认。事件级模板
// （同一 user×event 对所有通道相同）由调用方读好传入 eventTpl——deliverOne 在发送前
// 统一读，读失败统一走读失败处置（不再在本函数内吞错）。
// deliveryID=0 时不落结果行（测试发送不污染投递统计）。
// 并发：≤sendToChannelConcurrency 个通道并行发送（慢通道不阻塞其余通道），
// 结果按通道序收集后统一落行——落库仍在单 goroutine，保持既有语义与顺序。

type channelSendResult struct {
	errMsg string // 非空=该通道失败（含跳过原因）
	key    string // 带稳定键的发送前终止原因（SendFailureKey）；普通发送器错误为空
	sent   bool
	durMs  int64
}

// sendOneChannel 单通道发送（含整信重试 1 次与就绪门），不落库。
func sendOneChannel(ctx context.Context, ch deliveryTarget, channelTpl, eventTpl string, msg Message) channelSendResult {
	if ch.Restricted {
		ctx = withRestrictedOutbound(ctx)
	}
	chMsg := msg
	if msg.EventType != EvtDailyReport {
		// 通道名后缀只服务事件消息（同事件多通道时区分来源）；日报标题固定
		// 「每日日报」，追加通道名对用户无意义。
		chName := ch.Name
		if chName == "" {
			chName = ch.Type
		}
		chMsg.Title = msg.Title + "（" + chName + "）"
	}
	isChannelTemplate := channelTpl != ""
	if channelTpl == "" {
		channelTpl = eventTpl
	}
	if channelTpl != "" && msg.EventType != EvtDailyReport {
		now := time.Now()
		switch {
		case isChannelTemplate && ch.Type == "webhook":
			// 规则级 webhook 模板=用户声明的 JSON 载荷：按 JSON 口径渲染占位符
			//（值 JSON 编码；兼容裹引号的旧预置），TemplateFormat 让 sender 直接
			// 把它作为 POST 体。
			chMsg.Body = renderStyleTemplateJSON(channelTpl, msg, now)
			chMsg.TemplateApplied, chMsg.TemplateFormat = true, "json"
		case isChannelTemplate && ch.Type == "email":
			// 规则级邮件模板的格式由内容决定（后端无规则级格式字段）：含 HTML 标签
			// → 值 HTML 转义后按 text/html 发送；纯文本模板 → 文本渲染后按
			// text/plain 原文发送（换行保留，保存门前落库的纯文本模板不变形）。
			chMsg.Body = renderStyleTemplate(channelTpl, msg, now)
			chMsg.TemplateApplied = true
			if ruleTemplateIsHTML(channelTpl) {
				chMsg.Body = renderStyleTemplateHTML(channelTpl, msg, now)
				chMsg.TemplateFormat = "html"
			}
		default:
			// 事件级模板（所有通道共用的文本版式）与机器人模板：文本渲染。
			// 全量布局已渲染：通道样式模板不得再套（双渲染根因修复）。
			chMsg.Body = renderStyleTemplate(channelTpl, msg, now)
			chMsg.TemplateApplied = true
		}
	}
	// 传 chMsg 保留事件模板渲染结果（非日报原样透传 chMsg.Body）；
	// 此前传 msg 会把事件模板渲染覆盖回目录原始正文（事件模板不生效根因）。
	// ContentFormat=实际渲染格式：邮件通道据此决定 Content-Type。
	chStyle := ParseChannelStyle(ch.StyleConfig)
	// 日报渲染模式显式开关（2026-11-22）：模块拼装=该通道正文模板保留
	// 但不生效（dailyTemplatesSuppressed），走 items 分节渲染。
	if msg.EventType == EvtDailyReport && chStyle.DailyModuleModeEffective() {
		chMsg.DailyModuleMode = true
	}
	chMsg.Body, chMsg.ContentFormat = renderDailyForChannelFormat(chMsg, ch.Type, chStyle.DailyFormat)
	styledTarget := MergeStyleIntoTarget(ch.Target, ch.StyleConfig)
	sendStart := time.Now()
	sendErr := sendToChannel(ctx, ch.Type, styledTarget, chMsg)
	// 整信重试 1 次（既有语义）。
	if sendErr != nil {
		sendErr = sendToChannel(ctx, ch.Type, styledTarget, chMsg)
	}
	durMs := time.Since(sendStart).Milliseconds()
	if sendErr != nil {
		return channelSendResult{errMsg: sendErr.Error(), key: SendFailureKey(sendErr), durMs: durMs}
	}
	return channelSendResult{sent: true, durMs: durMs}
}

func sendToChannels(ctx context.Context, deliveryID, userID int64, channels []deliveryTarget, channelTpls map[int64]string, eventTpl string, msg Message) ([]channelFailure, bool) {
	results := make([]channelSendResult, len(channels))
	sem := make(chan struct{}, sendToChannelConcurrency)
	var wg sync.WaitGroup
	for i := range channels {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = sendOneChannel(ctx, channels[i], channelTpls[channels[i].ChannelID], eventTpl, msg)
		}(i)
	}
	wg.Wait()

	var errs []channelFailure
	sentAny := false
	for i, ch := range channels {
		// 落库在收集阶段串行完成：SQLite 单写者，避免并发写锁竞争。
		r := results[i]
		if r.errMsg != "" {
			errs = append(errs, channelFailure{msg: ch.Type + ": " + r.errMsg, key: r.key})
			if deliveryID > 0 {
				recordChannelResult(ctx, deliveryID, userID, ch, msg.EventType, "failed", r.errMsg, r.durMs)
			}
			continue
		}
		sentAny = true
		if deliveryID > 0 {
			recordChannelResult(ctx, deliveryID, userID, ch, msg.EventType, "sent", "", r.durMs)
		}
	}
	return errs, sentAny
}

// channelFailure 一个通道的发送失败：拼接原文（类型 + 原因）与稳定键——带键的发送前
// 终止原因才有键，普通发送器错误为空。
type channelFailure struct {
	msg string
	key string
}

// failureMessages 各通道失败的拼接原文。
func failureMessages(failures []channelFailure) []string {
	msgs := make([]string, len(failures))
	for i, f := range failures {
		msgs[i] = f.msg
	}
	return msgs
}

// allFailedReason 全部通道失败的原因：每个通道的失败带同一个稳定键（如通道都没带
// 机器人凭据）→ 投递行落键，前端按界面语言渲染；否则落拼接原文。
func allFailedReason(failures []channelFailure) deliveryReason {
	if len(failures) > 0 && failures[0].key != "" {
		sameKey := true
		for _, f := range failures[1:] {
			sameKey = sameKey && f.key == failures[0].key
		}
		if sameKey {
			return keyedDeliveryReason(failures[0].key)
		}
	}
	return rawDeliveryReason(strings.Join(failureMessages(failures), "; "))
}

// ErrNotifyStoreRead 规则测试入队时通知存储读失败的哨兵：调用方据此改走稳定键
// 500（原始 DB 错误只进运行日志），不经 %s 参数把表名/错误码直送客户端。
var ErrNotifyStoreRead = errors.New("notify store read failed")

// EnqueueTestDelivery 规则测试发送（导出：handlers 通知规则「测试」按钮）：
// 以目录模板+样例参数渲染真实事件形态消息，落 pending 投递行（标题带
// 【测试】标记、is_test=1）并唤醒投递循环——与真实投递同管线：订阅通道选择、
// 每通道模板渲染、每通道结果落行、投递记录可见（约定：测试消息必须留痕）。
func EnqueueTestDelivery(userID int64, eventType string) error {
	entry, ok := catalogByID(eventType)
	if !ok {
		return errors.New("事件不在目录: " + eventType)
	}
	sel, err := subscriptionChannelSelectionFor(userID, eventType)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotifyStoreRead, err)
	}
	if sel.explicitEmpty {
		return errors.New("规则未选择接收通道")
	}
	channels, err := channelsForUser(userID)
	if err != nil {
		if errors.Is(err, ErrAccountDisabled) {
			return err
		}
		return fmt.Errorf("%w: %v", ErrNotifyStoreRead, err)
	}
	if len(sel.ids) > 0 {
		n := 0
		for _, ch := range channels {
			if sel.ids[ch.ChannelID] {
				n++
			}
		}
		if n == 0 {
			return errors.New("选定的接收通道均未启用")
		}
	} else if len(channels) == 0 {
		return errors.New("无启用的通知通道")
	}
	// 样例参数：目录模板参数序契约的通用占位（真实形态可读）
	// Node 必须带（约定 2026-11-22）：模板来源区「所属节点」行在测试
	// 消息里此前恒空——与真实事件形态分叉，测试失真。
	// 参数序契约最多 7 位（sec.blocked_aggregate 的 TOP 路径）：少填第 7 位
	// 会让测试消息渲染成 %!s(MISSING)，与真实事件形态失真。
	sample := Event{Type: eventType, Level: entry.Level, Node: MasterNodeLabel(), Fields: map[string]string{
		"1": "example.com", "2": "示例详情", "3": "样例来源", "4": "3", "5": "样例", "6": "样例", "7": "样例",
	}}
	title := "【测试】" + renderTitle(entry, sample)
	body := renderBody(entry, sample)
	_, err = db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, is_test, created_at, node)
		VALUES (?,?,?,?,?, 'pending', 0, 1, ?, ?)`,
		userID, eventType, string(entry.Level), title, body,
		time.Now().UTC().Format("2006-01-02 15:04:05"), sample.Node)
	if err != nil {
		return err
	}
	select {
	case deliveryWakeCh <- struct{}{}:
	default:
	}
	return nil
}

// RecordChannelTestDelivery 通道「测试」留痕（约定：投递记录须记录所有
// 外发消息，含通道测试）。同步落 delivery 行（is_test=1，status=sent/failed）
// + 每通道结果行，与真实投递同表同口径，投递记录可见。失败带稳定键时
// （reasonKey 非空，如通道没带机器人凭据）主行一并落原因与 error_key——列表接口
// 据此把键带给分通道结果，前端按界面语言渲染；不带键的失败主行不写原因。
func RecordChannelTestDelivery(userID, channelID int64, typ, name string, ok bool, errMsg, reasonKey string) error {
	status := "sent"
	if !ok {
		status = "failed"
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	// sent_at 只在成功时写（与 markDelivery 同口径）：失败测试行不得带
	// 「已发送时刻」，否则投递记录把失败通道显示成已发送。
	var sentAt any
	if ok {
		sentAt = now
	}
	var rowErr, rowKey any
	if reasonKey != "" {
		rowErr, rowKey = errMsg, reasonKey
	}
	res, err := db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, is_test, created_at, sent_at, error, error_key)
		VALUES (?,?,?,?,?,?,1,1,?,?,?,?)`,
		userID, "channel.test", "info", "【测试】通道「"+name+"」",
		"通道连通性测试消息", status, now, sentAt, rowErr, rowKey)
	if err != nil {
		return err
	}
	deliveryID, _ := res.LastInsertId()
	_, err = db.DB.Exec(`INSERT INTO notification_delivery_channels
		(delivery_id, user_id, channel_id, channel_name, channel_type, event_type, status, error, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		deliveryID, userID, channelID, name, typ, "channel.test", status, errMsg, now)
	return err
}

// DeliverDailyForUser 单用户日报测试发送（导出：每日摘要卡「测试发送」）：
// 与定时日报同管线（数据载荷落 pending → 派发侧按通道格式渲染），is_test=1
// 区分定时全员日报（is_test=0）。
func DeliverDailyForUser(userID int64, now time.Time) error {
	// 入队前先判账号可收件：停用账号不收通知——与规则测试同口径即时回拒
	// （ErrAccountDisabled），不落一条注定 dead 的投递行再报「已加入队列」。
	// 代管视角下目标是管理员指定的账号，停用账号经界面可达。
	deliverable, err := accountDeliverable(userID)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotifyStoreRead, err)
	}
	if !deliverable {
		return ErrAccountDisabled
	}
	cfg, err := GetDailyConfig(userID)
	if err != nil {
		return err
	}
	data, err := CollectDailyData(context.Background(), now)
	if err != nil {
		return err
	}
	if err := deliverDaily(userID, cfg, data, now, true); err != nil {
		return err
	}
	select {
	case deliveryWakeCh <- struct{}{}:
	default:
	}
	return nil
}

// recordChannelResult 每通道投递结果落行（统计事实源；落库失败仅告警不阻断投递）。
// channel_name 快照落行——通道删除后投递记录仍显示通道名（不回退「通道 #id」）。
func recordChannelResult(ctx context.Context, deliveryID, userID int64, ch deliveryTarget, eventType, status, errMsg string, durMs int64) {
	_, err := db.DB.Exec(`INSERT INTO notification_delivery_channels
		(delivery_id, user_id, channel_id, channel_name, channel_type, event_type, status, error, duration_ms, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		deliveryID, userID, ch.ChannelID, ch.Name, ch.Type, eventType, status, errMsg, durMs,
		time.Now().UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		taskLogWarn(ctx, "delivery", "notify 通道结果落库失败（delivery=%d channel=%d）: %v", deliveryID, ch.ChannelID, err)
	}
}

// CleanupExpiredMCPSessions 30 分钟无活动的 MCP 会话标记离线（删除行——
// 在线 Agent 页=表内即在线）。导出供投递 daemon 从节点分支共用：从节点 /mcp
// 网关同样落 mcp_sessions 行（session_registry 不分角色），过期清理不得只挂
// 主节点投递主循环，否则从节点长期运行积累幽灵会话行。
func CleanupExpiredMCPSessions(ctx context.Context) {
	if _, err := db.DB.Exec(`DELETE FROM mcp_sessions WHERE last_seen < datetime('now', '-30 minutes')`); err != nil {
		taskLogWarn(ctx, "delivery", "notify MCP 会话清理失败: %v", err)
	}
}

// subscriptionTemplateFor 事件级消息模板（notification_subscriptions.body_template；
// 优先于通道模板——投递 Daemon 的 renderStyleTemplate 同占位符集）。
// 返回三态口径：缺行（sql.ErrNoRows）=空模板 + nil（默认订阅语义：无事件级
// 模板）；行存在=模板值（空串即无模板）；其它读错误上抛——调用方（deliverOne）
// 统一走读失败处置，吞掉会把读失败伪装成「无模板」继续发送。
func subscriptionTemplateFor(userID int64, eventType string) (string, error) {
	var tpl string
	err := db.DB.QueryRow(`SELECT COALESCE(body_template,'') FROM notification_subscriptions
		WHERE user_id=? AND event_type=?`, userID, eventType).Scan(&tpl)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return tpl, nil
}

// subscriptionChannelSelectionsFor 批量版本（dispatch 热路径）：一次
// `event_type=? AND user_id IN (…)` 查询替代逐用户单查（N+1）。缺行用户
// 不出现在返回 map 中，调用方按零值（=默认订阅语义）处理。查询失败或行内
// Scan 失败上抛——dispatch 侧 fail-closed（本轮未投递、WARN 留痕，与
// subscribersFor 失败同口径）：吞掉会把显式 '[]'（不投递）与部分选定用户
// fail-open 放大成「全部启用通道」。坏 JSON 仍按行内零值兜底（既有约定）。
func subscriptionChannelSelectionsFor(eventType string, userIDs []int64) (map[int64]channelSelection, error) {
	out := make(map[int64]channelSelection, len(userIDs))
	if len(userIDs) == 0 || db.DB == nil {
		return out, nil
	}
	ph := make([]string, len(userIDs))
	args := make([]any, 0, len(userIDs)+1)
	args = append(args, eventType)
	for i, uid := range userIDs {
		ph[i] = "?"
		args = append(args, uid)
	}
	rows, err := db.DB.Query(`SELECT user_id, COALESCE(channel_ids,''), COALESCE(channel_templates,'')
		FROM notification_subscriptions WHERE event_type=? AND user_id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var uid int64
		var idsRaw, tplRaw string
		if err := rows.Scan(&uid, &idsRaw, &tplRaw); err != nil {
			return nil, err
		}
		sel := channelSelection{ids: map[int64]bool{}, templates: map[int64]string{}}
		if idsRaw != "" {
			var ids []int64
			if json.Unmarshal([]byte(idsRaw), &ids) == nil {
				if len(ids) == 0 {
					sel.explicitEmpty = true
				}
				for _, id := range ids {
					sel.ids[id] = true
				}
			}
		}
		if tplRaw != "" {
			var m map[string]string
			if json.Unmarshal([]byte(tplRaw), &m) == nil {
				if conflicts := applyChannelTemplateAliases(sel.templates, m); conflicts > 0 {
					log.Printf("WARN: notify 订阅通道模板存在同数值别名键（user=%d event=%s，冲突通道 %d 个）——确定性放弃该批通道模板，回默认链", uid, eventType, conflicts)
				}
			}
		}
		out[uid] = sel
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// channelSelection 订阅的通道选择三态：explicitEmpty=显式 '[]'（不投递）；
// ids 非空=仅选定通道；两者皆否=全部启用通道（默认订阅语义）。
// subDisabled=显式订阅行 enabled=0（独立于 explicitEmpty，供 deliverOne 发送前拦截存量队列；
// EnqueueTestDelivery 不检查本字段，允许测试已停用规则）。
type channelSelection struct {
	ids           map[int64]bool
	templates     map[int64]string
	explicitEmpty bool
	subDisabled   bool
}

// applyChannelTemplateAliases 把 channel_templates 的原始键值对按数值归一进
// 模板表（与保存侧 strconv.ParseInt 同口径），返回同数值别名冲突的通道数。
// 冲突处置（确定性，不依赖 JSON map 遍历序）：同一数值通道 ID 出现多个键
// （"1"/"01"/"001"）时放弃该通道的全部模板——回事件模板/通道样式/默认链，
// 并由调用方 WARN 留痕。随机保留一份会让「通过校验的值」与「实际派发的值」
// 分叉（保存侧已拒绝新写入的重复键，这里只兜存量行）。空值与不可解析键
// 不入表（既有口径：无法解析的键派发侧永不命中）。
func applyChannelTemplateAliases(templates map[int64]string, raw map[string]string) int {
	conflicts := map[int64]bool{}
	for k, v := range raw {
		id, err := strconv.ParseInt(k, 10, 64)
		if err != nil || v == "" {
			continue
		}
		if _, dup := templates[id]; dup {
			conflicts[id] = true
		}
		templates[id] = v
	}
	for id := range conflicts {
		delete(templates, id)
	}
	return len(conflicts)
}

// subscriptionChannelSelectionFor 读订阅通道选择+每通道模板。返回三态口径：
//   - 缺行（sql.ErrNoRows）=零值 + nil（默认订阅语义：全部启用通道+无模板）；
//   - 行存在但 channel_ids/channel_templates 为坏 JSON=对应字段零值兜底
//     （既有约定：配置损坏不中断投递——但坏 JSON 兜的是「该字段按默认」，
//     与读错误不同）；
//   - 行存在且 JSON 合法=显式选择。
//
// 除缺行外的读错误（表缺失/锁冲突等）上抛——调用方（deliverOne /
// EnqueueTestDelivery）统一走读失败处置；吞掉会把显式 '[]'（不投递）与部分
// 选定用户 fail-open 放大成「全部启用通道」。
func subscriptionChannelSelectionFor(userID int64, eventType string) (channelSelection, error) {
	out := channelSelection{ids: map[int64]bool{}, templates: map[int64]string{}}
	var idsRaw, tplRaw string
	var enabled int
	err := db.DB.QueryRow(`SELECT COALESCE(channel_ids,''), COALESCE(channel_templates,''), COALESCE(enabled,1) FROM notification_subscriptions
		WHERE user_id=? AND event_type=?`, userID, eventType).Scan(&idsRaw, &tplRaw, &enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.subDisabled = enabled == 0
	if idsRaw != "" {
		var ids []int64
		if json.Unmarshal([]byte(idsRaw), &ids) == nil {
			if len(ids) == 0 {
				out.explicitEmpty = true // 显式空数组=不投递（区别于缺省空串=全部）
			}
			for _, id := range ids {
				out.ids[id] = true
			}
		}
	}
	if tplRaw != "" {
		var m map[string]string
		if json.Unmarshal([]byte(tplRaw), &m) == nil {
			if conflicts := applyChannelTemplateAliases(out.templates, m); conflicts > 0 {
				log.Printf("WARN: notify 订阅通道模板存在同数值别名键（user=%d event=%s，冲突通道 %d 个）——确定性放弃该批通道模板，回默认链", userID, eventType, conflicts)
			}
		}
	}
	return out, nil
}
