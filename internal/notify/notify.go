// Package notify 通知中心核心：事件目录、发布总线、订阅过滤、投递留痕与
// 通道适配器注册点。
//
// 形态（2026-11-18 用户裁定方案）：
//   - 事件源埋点直调 Publish；Publish 仅入进程内缓冲队列（满则丢弃+计数，
//     绝不阻塞事件源）——事实已在库，通知丢失不丢数据。
//   - dispatcher 单消费者：查订阅矩阵 → 写 notification_deliveries(pending)
//     （不主动唤醒投递 Daemon——循环每 10s tick 自扫 pending；测试/重发端点
//     才经 deliveryWakeCh 加速）。
//   - 投递 Daemon（taskengine notification-delivery）取 pending 按通道发送、
//     失败重试、MCP 会话清理。
//   - 通道：webhook / email / qq(官方 WebSocket) / wx_clawbot(iLink) / mcp。
//     QQ 与微信为长连出站（各自 Daemon 维护连接），发送经连接管理器下发；
//     webhook/email/MCP 为按需短连，由投递 Daemon 直接调用。
package notify

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
)

// Level 通知级别（订阅矩阵的最低级别过滤口径）。
type Level string

const (
	LevelInfo     Level = "info"
	LevelWarn     Level = "warn"
	LevelCritical Level = "critical"
)

// levelRank 级别序：事件级别 ≥ 订阅下限才投递。
var levelRank = map[Level]int{LevelInfo: 0, LevelWarn: 1, LevelCritical: 2}

// unknownLevelWarned 未知下限留痕去重（同一脏值只告警一次）。
var unknownLevelWarned sync.Map

// AtLeast 报告 evt 级别是否达到订阅下限。未知下限（历史遗留/备份导入的脏值，
// 写侧两道门拦不住存量）按最严格合法级别处理——fail-closed：info/warn 不放行、
// critical 放行；不得退化为 info 全放行（显式下限是用户收紧投递的意志表达）。
// 空下限=未设门槛（停用行的级别形态；界面组开关重新打开时启用行沿用空级别），
// 按最低下限放行全部级别——不是未知脏值，不走 fail-closed。
// 未知事件级别按 info 处理（目录外事件不抬高权重）。
func AtLeast(evt, min Level) bool {
	if min == "" {
		return true
	}
	minRank, ok := levelRank[min]
	if !ok {
		minRank = len(levelRank) - 1
		if _, loaded := unknownLevelWarned.LoadOrStore(min, true); !loaded {
			log.Printf("WARN: notify 订阅下限 %q 不是合法级别，按最严格级别（critical）评估", string(min))
		}
	}
	evtRank, ok := levelRank[evt]
	if !ok {
		evtRank = 0
	}
	return evtRank >= minRank
}

// AccountDeliverableSQL 返回「账号可收件」SQL 谓词（accountExpr=账号 id 列表达式）：
// 停用账号（users.is_enabled=0）不收任何通知，重新启用即恢复。订阅行不改写；停用前
// 已入队的投递行在发送时刻标 dead（终态，不自动重发；重新启用后可手工重发）。
// users 行缺失（测试夹具/已级联删除的账号）不视为停用，沿用既有投递行为。事件
// 订阅面、发送前通道面、日报候选集与日报槽集合共用——改口径只改这里。内部别名取
// 不常见名：外层查询常自带 u（users 表），撞名会让子查询的 u.id=… 退化成恒真、
// 取到表里第一行的状态。
func AccountDeliverableSQL(accountExpr string) string {
	return "COALESCE((SELECT lb_acc.is_enabled FROM users lb_acc WHERE lb_acc.id=" + accountExpr + "),1)=1"
}

// ErrAccountDisabled 发送路径的可投递通道为空、且原因是账号被停用（users.is_enabled=0）。
// 停用前已入队的投递行据此标 dead 并把原因写准——不是「无启用的通知通道」（通道
// 其实启用着）；规则「测试」同口径回执。文案与投递行落库的词条同源
// （ReasonKeyAccountDisabled），不留第二份编码。
var ErrAccountDisabled = errors.New(i18n.T(ReasonKeyAccountDisabled))

// accountDeliverable 报告账号当前是否可收件：直接求值 AccountDeliverableSQL（同一份
// 规则，不留第二份编码——改谓词这里自动跟随）。只在需要区分「账号停用」与「没有
// 启用通道」时查询（channelsForUser 的零通道分支），不在发送热路径上。
func accountDeliverable(userID int64) (bool, error) {
	var deliverable bool
	if err := db.DB.QueryRow(`SELECT `+AccountDeliverableSQL("?"), userID).Scan(&deliverable); err != nil {
		return false, fmt.Errorf("query account deliverable (user=%d): %w", userID, err)
	}
	return deliverable, nil
}

// Event 一条待分发通知事件。
type Event struct {
	Type   string // 事件 ID（catalog.go 常量，如 CertFailed）
	Level  Level
	Time   time.Time
	Node   string // 发生节点标识（空=本机）
	Title  string
	Body   string
	Fields map[string]string // 结构化附加字段（通道可格式化呈现）
	// Origin/Hop 集群转发防回荡标记（主节点集中汇聚）：Origin=事件起源节点名，
	// Hop=已经历的转发跳数。从节点 Publish 只在 Hop==0 且 Origin≠本机时才
	// 转发；主端接收后复制这两个字段入总线（主节点本地路径零语义）。
	Origin string
	Hop    int
	// BatchID 集群上报客户端幂等键（内容寻址，仅在转发路径填充）：同一事件
	// live 上报与 spool 重传必须携带同键，主节点按 batch_id 去重。
	BatchID string
}
