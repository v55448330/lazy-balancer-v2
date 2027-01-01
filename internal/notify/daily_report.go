package notify

// 日报配置与三格式渲染（html/json/markdown）。
// 配置落 notification_daily（user_id 主键）；发送时间 per-user（Scheduled
// NextSlotFn 取全部用户时间集的最早槽，投递时按各用户配置分桶）。

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"lazy-balancer-v2/internal/db"
)

// dailyReportTaskID 日报定时任务 ID（services 注册的 notification-daily-report；
// 任务日志落 tasks/notification-daily-report.log 的落点键）。
const dailyReportTaskID = "notification-daily-report"

// dailyTimeLayout 库内墙钟串布局（各库统一秒级、无时区后缀）。
const dailyTimeLayout = "2006-01-02 15:04:05"

// DailySlotGrace 用户 send_time 槽的到期宽限：引擎 tick 抖动/启动补跑允许迟到
// 数分钟仍按该槽投递；超出宽限不追溯（昨日摘要跨天已无意义）。排程侧
// （services.nextDailyReportSlot）与投递侧（dailySlotDue）共用本单源。
const DailySlotGrace = 5 * time.Minute

// DailyLocation 日报「本地日历日」时区单源（services 启动装配注入
// CurrentLocation——与全站配置时区/task_runs 墙钟同源；未注入=进程 TZ）。
var DailyLocation func() *time.Location

// dailySlotScopeKey 定时分槽标记（引擎自动 tick 注入）：只有它存在时才按
// 各用户 send_time 分桶；管理端「立即全员发送」与任务页手动执行保持强发。
type dailySlotScopeKey struct{}

func withDailySlotScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, dailySlotScopeKey{}, true)
}

func dailySlotScoped(ctx context.Context) bool {
	v, _ := ctx.Value(dailySlotScopeKey{}).(bool)
	return v
}

// dailyDataCollector 日报数据采集入口：采集结果与用户无关（同一轮全员共享
// 一份），DeliverDailyForAll 惰性采集一次复用。命名独立于 CollectDailyData
// 是为了给「只采集一次」留可替换观测点。
// testseam: 用例替换后计数，验证多用户单轮只采集一次。
var dailyDataCollector = func(ctx context.Context, now time.Time) (DailyData, error) {
	return CollectDailyData(ctx, now)
}

func dailyLocation() *time.Location {
	if DailyLocation != nil {
		if loc := DailyLocation(); loc != nil {
			return loc
		}
	}
	return time.Local
}

// dailyDayBounds 昨日本地日历日半开区间 [day0, day1)（配置时区墙钟）。
// 不用 Truncate(24h)：那是「自 UTC 零点起算的整日」，在 +08:00 会得到本地
// 08:00→08:00 的窗口（历史缺陷）。
func dailyDayBounds(now time.Time) (day0, day1 time.Time) {
	loc := dailyLocation()
	n := now.In(loc)
	day0 = time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc).AddDate(0, 0, -1)
	day1 = day0.AddDate(0, 0, 1)
	return day0, day1
}

// DailyConfig 单用户日报配置。
type DailyConfig struct {
	UserID   int64             `json:"user_id"`
	Enabled  bool              `json:"enabled"`
	SendTime string            `json:"send_time"` // "09:00"
	Items    []string          `json:"items"`     // 勾选项目（见 DailyItemIDs）
	Formats  map[string]string `json:"formats"`   // 通道类型→渲染格式（缺省=自动映射：webhook=json/email=html/qq·feishu=markdown）
}

// DailyFormats 渲染格式白名单。
var DailyFormats = []string{"text", "markdown", "html", "json"}

// DailyFormatChannels 格式可配通道白名单（与通知通道类型一致）。
var DailyFormatChannels = []string{"webhook", "email", "qq", ChannelTypeFeishu}

// dailyFormatValid 格式白名单校验；空值=用自动映射默认。
func dailyFormatValid(f string) bool {
	for _, ok := range DailyFormats {
		if f == ok {
			return true
		}
	}
	return false
}

// DefaultFormatForChannel 通道缺省格式（自动映射单源；派发与预览共用）。
func DefaultFormatForChannel(channelType string) string {
	switch channelType {
	case "webhook":
		return "json"
	case "email":
		return "html"
	case "qq":
		return "markdown"
	case ChannelTypeFeishu:
		return "markdown"
	}
	return "text"
}

// DailyItemIDs 日报可定制项目（勾选清单契约）。
var DailyItemIDs = []string{
	"requests", "allowed", "logged", "distinct_ips", "bandwidth", "peak_qps",
	"blocked", "attack_top", "top_ips", "top_paths", "cc_triggered", "autoban",
	"cert_status", "cert_expiring", "cluster_status", "nodes_summary", "uptime", "threat_db", "app_version",
	"api_calls", "mcp_calls", "task_status", "backup_status", "login_status",
}

// legacyDailyItemIDs 已从清单移除的历史项目（2026-11-21 约定：top_ip 与
// top_ips 同源同值的重复项，保留 top_ips）。存量配置读到这些键即丢弃——
// 渲染层本就按分节项目裁剪，丢弃是为了让配置/预览/导出三面不再出现幽灵项。
var legacyDailyItemIDs = []string{"top_ip"}

// normalizeDailyItems 过滤已移除的历史项目（未知键保留：可能是更新版本写入
// 的配置，跨版本回滚时不该被静默清空）。
func normalizeDailyItems(items []string) []string {
	if len(items) == 0 {
		return items
	}
	drop := make(map[string]bool, len(legacyDailyItemIDs))
	for _, id := range legacyDailyItemIDs {
		drop[id] = true
	}
	out := make([]string, 0, len(items)+1)
	hasCluster, hasNodes := false, false
	for _, id := range items {
		if drop[id] {
			continue
		}
		if id == "cluster_status" {
			hasCluster = true
		}
		if id == "nodes_summary" {
			hasNodes = true
		}
		out = append(out, id)
	}
	// 存量配置升级（2026-11-22）：集群模块老配置只含 cluster_status——
	// 自动补「各节点摘要」，避免升级后集群视角静默缺失。UI 模块勾选会整组
	// 增删（取消集群模块连 cluster_status 一起去掉），不会出现「反复复活」。
	if hasCluster && !hasNodes {
		out = append(out, "nodes_summary")
	}
	return out
}

// DailyItemLabels 项目中文标签（前端渲染+正文模板共用）。
var DailyItemLabels = map[string]string{
	"requests":       "请求数",
	"allowed":        "放行次数",
	"logged":         "观察次数",
	"distinct_ips":   "独立 IP 数",
	"bandwidth":      "总带宽",
	"peak_qps":       "峰值请求/窗",
	"blocked":        "拦截次数",
	"attack_top":     "攻击 TOP 规则",
	"top_ips":        "TOP 攻击源 IP",
	"top_paths":      "TOP 攻击路径",
	"cc_triggered":   "CC 触发次数",
	"autoban":        "自动封禁次数",
	"cert_status":    "证书状态",
	"cert_expiring":  "临期证书明细",
	"cluster_status": "集群状态",
	"nodes_summary":  "各节点摘要",
	"uptime":         "运行时长",
	"threat_db":      "威胁库版本",
	"app_version":    "应用版本",
	"api_calls":      "API 调用(今日)",
	"mcp_calls":      "MCP 调用",
	"task_status":    "定时任务",
	"backup_status":  "自动备份",
	"login_status":   "登录认证",
}

// GetDailyConfig 读单用户配置（无行=默认：启用+全项目+09:00+markdown）。
// 查询失败必须上抛：把「库坏了」伪装成「无配置」会让日报静默改回默认项目/时间，
// 用户看到的覆盖范围变化与真实故障无法区分。
func GetDailyConfig(userID int64) (DailyConfig, error) {
	cfg := DailyConfig{UserID: userID, Enabled: true, SendTime: "09:00",
		Items: append([]string{}, DailyItemIDs...), Formats: map[string]string{}}
	var raw string
	err := db.DB.QueryRow(`SELECT COALESCE(config,'') FROM notification_daily WHERE user_id=?`, userID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil // 无行=默认
	}
	if err != nil {
		return cfg, fmt.Errorf("读取日报配置失败: %w", err)
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("日报配置解析失败: %w", err)
	}
	if cfg.Items == nil {
		cfg.Items = append([]string{}, DailyItemIDs...)
	}
	cfg.Items = normalizeDailyItems(cfg.Items)
	return cfg, nil
}

// dailyConfigJSON 日报配置归一 + 序列化（保存与事务变体共用单源；
// formats 键=通道白名单、值=格式白名单，非法键值丢弃）。
func dailyConfigJSON(cfg DailyConfig) (string, error) {
	validChannels := map[string]bool{}
	for _, ch := range DailyFormatChannels {
		validChannels[ch] = true
	}
	formats := map[string]string{}
	for ch, f := range cfg.Formats {
		if validChannels[ch] && dailyFormatValid(f) {
			formats[ch] = f
		}
	}
	raw, err := json.Marshal(map[string]any{
		"enabled": cfg.Enabled, "send_time": cfg.SendTime,
		"items": cfg.Items, "formats": formats,
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// SaveDailyConfig 独立写入（自提交）。与订阅行需要原子写时用 SaveDailyConfigTx。
func SaveDailyConfig(cfg DailyConfig) error {
	raw, err := dailyConfigJSON(cfg)
	if err != nil {
		return err
	}
	_, err = db.DB.Exec(`INSERT INTO notification_daily (user_id, config, updated_at) VALUES (?,?,datetime('now'))
		ON CONFLICT(user_id) DO UPDATE SET config=excluded.config, updated_at=excluded.updated_at`,
		cfg.UserID, raw)
	return err
}

// SaveDailyConfigTx 事务内写入日报配置：与订阅行（日报目标通道）同事务提交，
// 任一失败整体回滚——避免「保存失败但时间/项目已改」的半写状态。
func SaveDailyConfigTx(ctx context.Context, tx *sql.Tx, cfg DailyConfig) error {
	raw, err := dailyConfigJSON(cfg)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO notification_daily (user_id, config, updated_at) VALUES (?,?,datetime('now'))
		ON CONFLICT(user_id) DO UPDATE SET config=excluded.config, updated_at=excluded.updated_at`,
		cfg.UserID, raw)
	return err
}

// DeliverDailyForAll 遍历启用日报的用户：按各自配置渲染昨日摘要并直接落
// pending 投递（不经事件订阅面——日报是独立区块，不走订阅矩阵过滤）。
// 分槽：引擎自动 tick 路径（ctx 带 dailySlotScope 标记）只投递各自 send_time
// 槽到期的用户（槽取全部用户时间集，见 AllDailySendTimes）；管理端手动触发
// 与任务页「立即执行」不带标记=立即全员强发，不受槽约束。
// 返回渲染成功的用户数。
func DeliverDailyForAll(ctx context.Context, now time.Time) (int, error) {
	// 无 notification_daily 行=GetDailyConfig 默认「启用+09:00」：调度候选必须
	// 与读侧默认一致，否则界面显示启用而定时日报永不发送。有显式行的用户
	// 仍按其 enabled 过滤；无行用户按默认启用纳入。
	// 候选再过两道门（与事件订阅面同口径）：停用账号不收；没有启用通道的用户
	// 不落行——否则每个槽都落一条「无启用的通知通道」的 dead 行并拉低概览成功率。
	rows, err := db.DB.QueryContext(ctx, `SELECT c.uid FROM (
		SELECT nd.user_id AS uid FROM notification_daily nd
		WHERE COALESCE(json_extract(nd.config,'$.enabled'),1)=1
		UNION
		SELECT u.id FROM users u
		WHERE NOT EXISTS (SELECT 1 FROM notification_daily nd2 WHERE nd2.user_id=u.id)
	) c
	WHERE `+AccountDeliverableSQL("c.uid")+`
		AND EXISTS (SELECT 1 FROM notification_channels ch WHERE ch.user_id=c.uid AND ch.enabled=1)
	ORDER BY 1`)
	if err != nil {
		return 0, err
	}
	var users []int64
	for rows.Next() {
		var u int64
		if rows.Scan(&u) == nil {
			users = append(users, u)
		}
	}
	rows.Close()
	// 枚举中断（读失败/连接断开）：Next 直接停、Scan 的错被吞——只查 Rows.Err()
	// 才能区分「无人启用日报」与「名单读到一半断了」。截断名单继续消费（与既有
	// 行为一致，漏发次日自愈），但必须留痕，与「各节点统计读取中断」同口径。
	if err := rows.Err(); err != nil {
		taskLogWarn(ctx, "daily", "日报用户枚举读取中断: %v", err)
	}
	scheduled := dailySlotScoped(ctx)
	loc := dailyLocation()
	rendered, skipped := 0, 0
	var data DailyData
	var dataErr error
	collected := false
	for _, u := range users {
		cfg, err := GetDailyConfig(u)
		if err != nil {
			taskLogWarn(ctx, "daily", "日报配置读取失败（user=%d）: %v", u, err)
			continue
		}
		if !cfg.Enabled {
			continue
		}
		if scheduled && !dailySlotDue(u, cfg, now, loc) {
			skipped++
			continue
		}
		// 日报接收通道显式空选（'[]'）或选定通道全部停用时直接跳过，不落投递行
		//（否则派发侧只能标 dead，污染投递记录与成功率）。
		hasChannel, chErr := dailyDeliveryChannelsAvailable(u)
		if chErr != nil {
			taskLogWarn(ctx, "daily", "日报接收通道查询失败（user=%d）: %v", u, chErr)
			continue
		}
		if !hasChannel {
			continue
		}
		if !collected {
			data, dataErr = dailyDataCollector(ctx, now)
			collected = true
			if dataErr != nil {
				taskLogWarn(ctx, "daily", "日报数据采集失败（本轮全员共用，后续用户同跳过）: %v", dataErr)
			}
		}
		if dataErr != nil {
			continue
		}
		if err := deliverDaily(u, cfg, data, now, false); err != nil {
			taskLogWarn(ctx, "daily", "日报投递失败（user=%d）: %v", u, err)
			continue
		}
		rendered++
	}
	taskLogf(ctx, "daily", "日报轮完成：启用用户 %d · 渲染投递 %d · 非本槽跳过 %d（定时=%v）", len(users), rendered, skipped, scheduled)
	return rendered, nil
}

// dailyDeliveryChannelsAvailable 判定日报订阅通道选择下是否仍有可投递的启用通道：
// explicitEmpty（'[]'）=不投递；选定非空集合=至少一个选定通道仍启用；缺省/坏 JSON=
// 全部启用通道（候选 SQL 已保证有启用通道）。精简夹具缺 notification_subscriptions
// 表时按缺省语义放行；其它读错误上抛由调用方 fail-closed 跳过。
func dailyDeliveryChannelsAvailable(userID int64) (bool, error) {
	sel, err := subscriptionChannelSelectionFor(userID, EvtDailyReport)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return true, nil
		}
		return false, err
	}
	if sel.explicitEmpty {
		return false, nil
	}
	if len(sel.ids) == 0 {
		return true, nil
	}
	rows, err := db.DB.Query(`SELECT id FROM notification_channels WHERE user_id=? AND enabled=1`, userID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return false, err
		}
		if sel.ids[id] {
			return true, nil
		}
	}
	return false, rows.Err()
}

// dailySlotDue 定时路径判定：该用户 send_time 槽已到期且在宽限窗内，
// 且本槽尚未投递过（同槽重入/重复 tick 不重复发）。槽语义与排程侧
// （services.dailyReportSlotAt）共用 DailySlotCandidate 单源——23:5x 槽的
// 宽限窗跨零点时，排程按昨日槽触发，投递侧也必须认昨日槽。
func dailySlotDue(userID int64, cfg DailyConfig, now time.Time, loc *time.Location) bool {
	slot, ok := DailySlotCandidate(now, cfg.SendTime, loc)
	if !ok {
		return false
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries
		WHERE user_id=? AND event_type=? AND is_test=0 AND created_at>=?`,
		userID, EvtDailyReport, slot.UTC().Format(dailyTimeLayout)).Scan(&n); err != nil {
		// 读失败按「未投递」继续：宁可重复一份日报，也不让故障吞掉当天日报。
		taskLogWarn(context.Background(), "daily", "日报槽水位查询失败（user=%d）: %v", userID, err)
		return true
	}
	return n == 0
}

// DailySlotCandidate 用户 send_time 在 now 时刻的「到期槽」与是否到期：
// 槽 ≤ now 且落在 DailySlotGrace 宽限内，含昨日同一时刻（宽限窗跨零点）。
// 排程侧（services.dailyReportSlotAt）与投递侧（dailySlotDue）共用本单源，
// 两处判定不允许各自实现（23:58 槽在次日 00:02 排程触发而投递侧按今日
// 23:58 判未到期 → 0 投递 + 宽限窗内重复空跑）。
func DailySlotCandidate(now time.Time, sendTime string, loc *time.Location) (time.Time, bool) {
	if loc == nil {
		loc = time.Local
	}
	today := dailySlotAt(now, sendTime, loc)
	// 昨日同刻先查：跨零点宽限窗内最多只有一个候选在窗内。
	if prev := today.AddDate(0, 0, -1); !prev.After(now) && now.Sub(prev) <= DailySlotGrace {
		return prev, true
	}
	if !today.After(now) && now.Sub(today) <= DailySlotGrace {
		return today, true
	}
	return time.Time{}, false
}

// DailySlotAt 当日 send_time 槽时刻（配置时区；非法 send_time 按 09:00
// 兜底，与 DailySlotCandidate 同源）。排程侧推算「下一个未来槽」用。
func DailySlotAt(now time.Time, sendTime string, loc *time.Location) time.Time {
	if loc == nil {
		loc = time.Local
	}
	return dailySlotAt(now, sendTime, loc)
}

// dailySlotAt 当日 send_time 槽时刻（配置时区）。
func dailySlotAt(now time.Time, sendTime string, loc *time.Location) time.Time {
	n := now.In(loc)
	hh, mm := 9, 0
	if t, err := time.ParseInLocation("15:04", sendTime, loc); err == nil {
		hh, mm = t.Hour(), t.Minute()
	}
	return time.Date(n.Year(), n.Month(), n.Day(), hh, mm, 0, 0, loc)
}

// deliverDaily 日报落 pending 投递：body 存**数据载荷 JSON**（非成品正文）
// ——投递 Daemon 派发时按通道格式渲染（约定「不同通道用不同样式」；
// renderDailyForChannel 单源）。事件键 sys.daily_report 仅作投递记录展示
// （不在事件目录）。isTest=单用户测试发送标记（定时全员日报=false）。
func deliverDaily(userID int64, cfg DailyConfig, data DailyData, now time.Time, isTest bool) error {
	values := dailyValues(data)
	payload, err := json.Marshal(map[string]any{
		"date": data.Date, "items": cfg.Items, "values": values, "formats": cfg.Formats,
	})
	if err != nil {
		return err
	}
	testFlag := 0
	if isTest {
		testFlag = 1
	}
	_, err = db.DB.Exec(`INSERT INTO notification_deliveries
		(user_id, event_type, level, title, body, status, attempts, is_test, created_at)
		VALUES (?,?,?,?,?, 'pending', 0, ?, ?)`,
		userID, EvtDailyReport, LevelInfo, "每日日报", string(payload), testFlag,
		now.UTC().Format("2006-01-02 15:04:05"))
	return err
}

// dailyValues 数据→值映射（渲染共用底座）。
func dailyValues(data DailyData) map[string]string {
	return map[string]string{
		"requests":       fmt.Sprintf("%d", data.Requests),
		"allowed":        fmt.Sprintf("%d", data.Allowed),
		"logged":         fmt.Sprintf("%d", data.Logged),
		"distinct_ips":   fmt.Sprintf("%d", data.DistinctIPs),
		"bandwidth":      data.Bandwidth,
		"peak_qps":       fmt.Sprintf("%d", data.PeakQPS),
		"blocked":        fmt.Sprintf("%d", data.Blocked),
		"attack_top":     data.TopRule,
		"top_ips":        data.TopIPs,
		"top_paths":      data.TopPaths,
		"cc_triggered":   fmt.Sprintf("%d", data.CCTriggered),
		"autoban":        fmt.Sprintf("%d", data.Autobans),
		"cert_status":    fmt.Sprintf("活跃 %d / 失败 %d", data.CertsActive, data.CertsFailed),
		"cert_expiring":  data.CertExpiring,
		"cluster_status": data.ClusterNote,
		"nodes_summary":  data.NodesSummary,
		"uptime":         data.Uptime,
		"threat_db":      data.ThreatDB,
		"app_version":    data.AppVersion,
		"api_calls":      fmt.Sprintf("%d", data.APICalls),
		"mcp_calls":      fmt.Sprintf("%d", data.MCPCalls),
		"task_status":    fmt.Sprintf("成功 %d / 失败 %d", data.TaskOK, data.TaskFailed),
		"backup_status":  fmt.Sprintf("成功 %d / 失败 %d", data.BackupOK, data.BackupFailed),
		"login_status":   fmt.Sprintf("成功 %d / 失败 %d / MFA失败 %d", data.LoginOK, data.LoginFailed, data.MFAFailed),
	}
}

// AllDailySendTimes 全部启用日报的用户发送时间集（去重升序）——Scheduled
// NextSlotFn 的槽集合来源。停用账号的槽不进调度（与候选集同口径）。
func AllDailySendTimes() ([]string, error) {
	rows, err := db.DB.Query(`SELECT DISTINCT t.send_time FROM (
		SELECT COALESCE(json_extract(nd.config,'$.send_time'),'09:00') AS send_time, nd.user_id AS uid
		FROM notification_daily nd WHERE COALESCE(json_extract(nd.config,'$.enabled'),1)=1
		UNION
		SELECT '09:00', u.id FROM users u
		WHERE NOT EXISTS (SELECT 1 FROM notification_daily nd WHERE nd.user_id=u.id)
	) t
	WHERE ` + AccountDeliverableSQL("t.uid") + `
	ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DailyData 昨日摘要数据（渲染输入）。
type DailyData struct {
	Date         string
	Requests     int64
	Allowed      int64
	Logged       int64
	DistinctIPs  int64
	Bandwidth    string
	PeakQPS      int64
	Blocked      int64
	TopRule      string
	TopIPs       string
	TopPaths     string
	CCTriggered  int64
	Autobans     int64
	CertsActive  int64
	CertsFailed  int64
	CertExpiring string
	ClusterOK    bool
	ClusterNote  string
	NodesSummary string // 各从节点昨日统计摘要（多行；主节点本地表聚合）
	Uptime       string
	ThreatDB     string
	AppVersion   string
	APICalls     int64
	MCPCalls     int64
	TaskOK       int64
	TaskFailed   int64
	BackupOK     int64
	BackupFailed int64
	LoginOK      int64
	LoginFailed  int64
	MFAFailed    int64
}

// scanDailyCount 采集单个计数指标：失败留痕（值保持零值）。采集是日报的
// 数据面，静默吞错会让「昨日全是 0」与「查询坏了」无法区分。
func scanDailyCount(ctx context.Context, conn *sql.DB, dest *int64, what, query string, args ...any) {
	if conn == nil {
		taskLogWarn(ctx, "daily", "日报采集失败（%s）: 数据库未装配", what)
		return
	}
	if err := conn.QueryRowContext(ctx, query, args...).Scan(dest); err != nil {
		taskLogWarn(ctx, "daily", "日报采集失败（%s）: %v", what, err)
	}
}

// CollectDailyData 采集昨日摘要（全项目数据一次查询；未勾选项目由渲染层裁剪）。
//
// 时间口径（三库混存，必须按各自口径派生窗口，否则时区偏移会把昨日事件切出窗口）：
//   - security_events.event_time / metrics_history.timestamp / audit_log.created_at /
//     auto_backups.created_at：UTC 墙钟串 → 窗口用 UTC 串；
//   - task_runs.started_at：配置时区墙钟串 → 窗口用本地串；
//   - mcp_tool_stats.date：本地日历日 → 直接比日期标签。
func CollectDailyData(ctx context.Context, now time.Time) (DailyData, error) {
	day0, day1 := dailyDayBounds(now)
	d := DailyData{Date: day0.Format("2006-01-02")}
	u0, u1 := day0.UTC().Format(dailyTimeLayout), day1.UTC().Format(dailyTimeLayout)
	l0, l1 := day0.Format(dailyTimeLayout), day1.Format(dailyTimeLayout)
	scanDailyCount(ctx, db.MetricsDB, &d.Requests, "请求数", `SELECT COUNT(*) FROM security_events WHERE event_time>=? AND event_time<?`, u0, u1)
	scanDailyCount(ctx, db.MetricsDB, &d.Blocked, "拦截次数", `SELECT COUNT(*) FROM security_events WHERE event_time>=? AND event_time<? AND action='blocked'`, u0, u1)
	scanDailyCount(ctx, db.MetricsDB, &d.Allowed, "放行次数", `SELECT COUNT(*) FROM security_events WHERE event_time>=? AND event_time<? AND action='allowed'`, u0, u1)
	scanDailyCount(ctx, db.MetricsDB, &d.Logged, "观察次数", `SELECT COUNT(*) FROM security_events WHERE event_time>=? AND event_time<? AND action='logged'`, u0, u1)
	scanDailyCount(ctx, db.MetricsDB, &d.DistinctIPs, "独立 IP 数", `SELECT COUNT(DISTINCT client_ip) FROM security_events WHERE event_time>=? AND event_time<?`, u0, u1)
	// 攻击 TOP 规则逐字镜像全仓攻击口径单源 services.SecurityEventCountsAsAttack
	// 的 SQL 形态（2026-11-12 约定：信任记录与人机挑战不是攻击证据，
	// action != logged 即计入攻击——blocked/allowed 与 logged 同为攻击证据）：
	//   - 维度：优先攻击规则标识 rule_triggered（WAF/CRS/自定义规则 ID），
	//     无归属才回退负载规则名——rule_name 是 lb_rules 身份（「电商站点」），
	//     直接拿它当攻击规则名会张冠李戴；
	//   - 过滤：信任（trust）与人机挑战（challenged）不计；logged 中保留检测
	//     （固定 id:12）与爬虫豁免族（6 位数字且落在豁免段 [810016,850000)）
	//     是可见性记录而非攻击。爬虫豁免段界与 services 的 SQL 谓词单源
	//     （CrawlerExemptRuleIDSQLPredicate，BETWEEN 段起+引擎槽位数 与 伪装段基-1）
	//     同数值——notify 反向依赖 services 会成环，段界改动须两处同步。
	if e := db.MetricsDB.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(rule_triggered,''), rule_name) FROM security_events
		WHERE event_time>=? AND event_time<?
			AND action IN ('blocked','allowed','logged')
			AND COALESCE(NULLIF(rule_triggered,''), rule_name)<>''
			AND NOT (action='logged' AND (rule_triggered='12'
				OR (rule_triggered GLOB '[0-9][0-9][0-9][0-9][0-9][0-9]' AND CAST(rule_triggered AS INTEGER) BETWEEN 810016 AND 849999)))
		GROUP BY COALESCE(NULLIF(rule_triggered,''), rule_name) ORDER BY COUNT(*) DESC LIMIT 1`, u0, u1).Scan(&d.TopRule); e != nil {
		d.TopRule = "无"
	}
	// 自动封禁次数：audit_log 的「自动封禁」系统动作行（与 UI 状态卡
	// services.AutobanBannedToday 同源：逐 IP 行各计 1 + 单轮上限的省略量取
	// 汇总行携带数），窗口 [u0,u1) 上下界都有——旧口径查累犯表 last_ban_at>=f0
	// 既无上界、也不含升级关闭（Escalation=off 不写累犯表）时的封禁。
	d.Autobans = countAutobanBans(ctx, u0, u1)
	scanDailyCount(ctx, db.DB, &d.CertsActive, "活跃证书数", `SELECT COUNT(*) FROM cert_jobs WHERE status IN ('issued','wait_reschedule','downloading')`)
	scanDailyCount(ctx, db.DB, &d.CertsFailed, "失败证书数", `SELECT COUNT(*) FROM cert_jobs WHERE status='failed'`)
	var master int
	if err := db.DB.QueryRowContext(ctx, `SELECT COALESCE(is_master,1) FROM global_config WHERE id=1`).Scan(&master); err != nil {
		taskLogWarn(ctx, "daily", "日报采集失败（主从角色）: %v", err)
	}
	d.ClusterOK = master == 1
	d.ClusterNote = map[bool]string{true: "正常（主节点）", false: "从节点/未启用"}[d.ClusterOK && master == 1]
	// 流量：带宽（入+出）与峰值请求/采样窗。
	var bw int64
	scanDailyCount(ctx, db.MetricsDB, &bw, "总带宽", `SELECT COALESCE(SUM(bytes_in+bytes_out),0) FROM metrics_history WHERE timestamp>=? AND timestamp<?`, u0, u1)
	d.Bandwidth = formatBytes(bw)
	d.PeakQPS = peakWindowRequests(ctx, u0, u1)
	// 安全明细：TOP 攻击源 IP / TOP 路径（各 5）/ CC 触发。
	d.TopIPs = joinLimitRows(topPairs(ctx, `SELECT client_ip, COUNT(*) FROM security_events WHERE event_time>=? AND event_time<? AND action='blocked' GROUP BY client_ip ORDER BY COUNT(*) DESC LIMIT 5`, u0, u1))
	d.TopPaths = joinLimitRows(topPairs(ctx, `SELECT uri, COUNT(*) FROM security_events WHERE event_time>=? AND event_time<? AND action='blocked' GROUP BY uri ORDER BY COUNT(*) DESC LIMIT 5`, u0, u1))
	scanDailyCount(ctx, db.MetricsDB, &d.CCTriggered, "CC 触发次数", `SELECT COUNT(*) FROM security_events WHERE event_time>=? AND event_time<? AND event_type='cc'`, u0, u1)
	// 证书临期明细：30 天内到期的已签发证书（域名+到期日）。
	d.CertExpiring = certExpiringList(ctx, now)
	// 系统运行：时长/威胁库版本/应用版本。
	d.Uptime = formatUptime(time.Since(processStartedAt))
	d.ThreatDB = threatDBVersion(ctx)
	d.AppVersion = AppVersion
	// 接入与任务：REST 当日调用/MCP 昨日调用/任务/备份。
	if DailyRESTCalls != nil {
		d.APICalls = DailyRESTCalls()
	}
	scanDailyCount(ctx, db.DB, &d.MCPCalls, "MCP 调用", `SELECT COALESCE(SUM(calls),0) FROM mcp_tool_stats WHERE date=?`, d.Date)
	scanDailyCount(ctx, db.DB, &d.TaskOK, "任务成功数", `SELECT COUNT(*) FROM task_runs WHERE started_at>=? AND started_at<? AND status='success'`, l0, l1)
	scanDailyCount(ctx, db.DB, &d.TaskFailed, "任务失败数", `SELECT COUNT(*) FROM task_runs WHERE started_at>=? AND started_at<? AND status='failed'`, l0, l1)
	scanDailyCount(ctx, db.DB, &d.BackupOK, "备份成功数", `SELECT COUNT(*) FROM auto_backups WHERE created_at>=? AND created_at<? AND status='success'`, u0, u1)
	scanDailyCount(ctx, db.DB, &d.BackupFailed, "备份失败数", `SELECT COUNT(*) FROM auto_backups WHERE created_at>=? AND created_at<? AND status='failed'`, u0, u1)
	// 用户认证：昨日（日期标签同源）登录成功/失败/MFA 失败（Publish 累加）。
	d.LoginOK, d.LoginFailed, d.MFAFailed = readAuthCounters(d.Date)
	// 集群从节点昨日统计（2026-11-22 主节点集中汇聚；已批准从节点逐行列出，
	// 当日未上报的标「未上报」——数据缺失可见，不静默).
	d.NodesSummary = collectNodesSummary(ctx, d.Date, d)
	return d, nil
}

// collectNodesSummary 主节点本地表聚合各从节点昨日统计摘要（多行文本）。
// nodes 表左连当日统计：已批准从节点逐行列出，当日未上报的标「未上报」
// （数据缺失可见，不静默）；单机/未声明集群（无已批准从节点行）返回空串=
// 该行整项在渲染层省略。孤儿统计行（节点已删除/未批准）不渲染——nodes 是
// 集群声明的唯一事实源。查询失败返回可见降级文案并留痕，不伪装成「无节点」。
func collectNodesSummary(ctx context.Context, date string, master ...DailyData) string {
	if db.DB == nil {
		return ""
	}
	// 读侧键必须与写侧同形：cluster_node_daily_stats 的归属键是
	// SlaveNodeLabel(name, ip, port)（services.RecordNodeDailyStats 的
	// NodeIdentity），nodes.name 裸名只出现在历史迁移前的行。按裸名 JOIN 会让
	// 每一条生产统计都落成「未上报」——先取当日全部统计入 map，再按节点标签查。
	statRows, err := db.DB.QueryContext(ctx, `SELECT node, stats_json FROM cluster_node_daily_stats WHERE date=?`, date)
	if err != nil {
		taskLogWarn(ctx, "daily", "各节点统计查询失败（date=%s）: %v", date, err)
		return "节点统计读取失败（详见任务日志）"
	}
	statsByKey := map[string]string{}
	for statRows.Next() {
		var key, raw string
		if err := statRows.Scan(&key, &raw); err != nil {
			continue
		}
		statsByKey[key] = raw
	}
	statErr := statRows.Err()
	statRows.Close()
	if statErr != nil {
		taskLogWarn(ctx, "daily", "各节点统计读取中断（date=%s）: %v", date, statErr)
		return "节点统计读取失败（详见任务日志）"
	}
	rows, err := db.DB.QueryContext(ctx, `SELECT name, COALESCE(ip_address,''), COALESCE(port,0)
		FROM nodes
		WHERE COALESCE(mode,'slave')='slave' AND COALESCE(is_approved,0)=1
		ORDER BY name, ip_address, port`)
	if err != nil {
		taskLogWarn(ctx, "daily", "各节点统计查询失败（date=%s）: %v", date, err)
		return "节点统计读取失败（详见任务日志）"
	}
	defer rows.Close()
	// 节点名无 UNIQUE 约束（写侧统计键就是 name(ip:port)）：同名从节点必须
	// 各占一行，标签用可区分的身份标签；唯一名称节点保持裸名展示不变。
	type slaveNodeRow struct {
		name, ip string
		port     int
	}
	var slaves []slaveNodeRow
	nameCount := map[string]int{}
	for rows.Next() {
		var node, ip string
		var port int
		if err := rows.Scan(&node, &ip, &port); err != nil {
			continue
		}
		slaves = append(slaves, slaveNodeRow{name: node, ip: ip, port: port})
		nameCount[node]++
	}
	if err := rows.Err(); err != nil {
		taskLogWarn(ctx, "daily", "各节点统计读取中断（date=%s）: %v", date, err)
		return "节点统计读取失败（详见任务日志）"
	}
	var lines []string
	for _, s := range slaves {
		label := s.name
		if nameCount[s.name] > 1 {
			label = SlaveNodeLabel(s.name, s.ip, s.port)
		}
		raw := strings.TrimSpace(statsByKey[SlaveNodeLabel(s.name, s.ip, s.port)])
		if raw == "" {
			lines = append(lines, label+"：未上报")
			continue
		}
		var st ClusterNodeStats
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			lines = append(lines, fmt.Sprintf("%s：数据损坏", label))
			continue
		}
		lines = append(lines, formatNodeStatsLine(label, st))
	}
	if len(lines) == 0 {
		return ""
	}
	// 集群有从节点时把主节点作为第一行：主节点本地统计不在 nodes 表/上报
	// 快照里，旧实现只列从节点，阅读者会误以为主节点没有流量。单机（无
	// 已批准从节点）仍返回空，避免「各节点摘要」与全局概览重复。
	if len(master) > 0 {
		m := master[0]
		lines = append([]string{formatNodeStatsLine(MasterNodeLabel(), ClusterNodeStats{
			Requests: m.Requests, Blocked: m.Blocked, DistinctIPs: m.DistinctIPs,
			TopRule: m.TopRule, CCTriggered: m.CCTriggered, Autobans: m.Autobans,
		})}, lines...)
	}
	return strings.Join(lines, "\n")
}

// formatNodeStatsLine 节点统计单行格式（节点摘要四格式共用；空 TOP 规则不输出）。
func formatNodeStatsLine(node string, st ClusterNodeStats) string {
	line := fmt.Sprintf("%s：请求 %d · 拦截 %d · 独立IP %d", node, st.Requests, st.Blocked, st.DistinctIPs)
	if st.TopRule != "" && st.TopRule != "无" {
		line += " · TOP 规则 " + st.TopRule
	}
	if st.CCTriggered > 0 {
		line += fmt.Sprintf(" · CC %d", st.CCTriggered)
	}
	if st.Autobans > 0 {
		line += fmt.Sprintf(" · 自动封禁 %d", st.Autobans)
	}
	return line
}

// peakWindowRequests 昨日采样窗峰值请求数（相邻全局累计采样的最大增量）。
// metrics_history.requests_total 是**累计快照**：MAX(requests_total) 得到的是
// 窗口末尾的累计总量（旧实现把「当日总量」当日峰值报出）。口径：
//   - 只取全局行（rule_id IS NULL）——规则级行是同一流量的明细拆分，重复计入会翻倍；
//   - 增量 = 当前 − 上一样本；负值（/load/重启归零）取当前值，与
//     metrics_counter_checkpoint 的重置钳制同源；
//   - 窗口首样本的上一样本取窗口前最后一条（无基线则首样本不产增量）。
func peakWindowRequests(ctx context.Context, u0, u1 string) int64 {
	if db.MetricsDB == nil {
		return 0
	}
	var prev int64
	hasPrev := false
	if err := db.MetricsDB.QueryRowContext(ctx, `SELECT requests_total FROM metrics_history
		WHERE rule_id IS NULL AND timestamp<? ORDER BY timestamp DESC LIMIT 1`, u0).Scan(&prev); err == nil {
		hasPrev = true
	}
	rows, err := db.MetricsDB.QueryContext(ctx, `SELECT requests_total FROM metrics_history
		WHERE rule_id IS NULL AND timestamp>=? AND timestamp<? ORDER BY timestamp`, u0, u1)
	if err != nil {
		return 0
	}
	defer rows.Close()
	var peak int64
	for rows.Next() {
		var cur int64
		if rows.Scan(&cur) != nil {
			continue
		}
		if hasPrev {
			delta := cur - prev
			if delta < 0 {
				delta = cur
			}
			if delta > peak {
				peak = delta
			}
		}
		prev, hasPrev = cur, true
	}
	return peak
}

// autobanAuditSummaryPrefix 单轮逐 IP 审计行超限时的汇总行前缀。与
// services.autobanAuditSummaryPrefix 必须一字一致（notify 不可反向 import
// services；两处同源契约，改动时同步）。
const autobanAuditSummaryPrefix = "汇总：其余 "

// countAutobanBans 窗口内自动封禁次数。折算公式与 services.AutobanBannedToday
// 的 SQL 同口径：前缀命中行取前缀后的省略数（解析不出按 1 保守计），其余
// 「自动封禁」行各计 1——行数上限不会让洪峰轮次的封禁数被截断或重复计。
func countAutobanBans(ctx context.Context, u0, u1 string) int64 {
	if db.AuditDB == nil {
		return 0
	}
	prefixRunes := utf8.RuneCountInString(autobanAuditSummaryPrefix)
	var n int64
	err := db.AuditDB.QueryRowContext(ctx, `SELECT COALESCE(SUM(
		CASE WHEN substr(COALESCE(detail,''),1,?) = ?
		THEN MAX(CAST(substr(COALESCE(detail,''),?) AS INTEGER), 1)
		ELSE 1 END), 0)
		FROM audit_log WHERE action=? AND created_at>=? AND created_at<?`,
		prefixRunes, autobanAuditSummaryPrefix, prefixRunes+1, "自动封禁", u0, u1).Scan(&n)
	if err != nil {
		return 0
	}
	return n
}

// RenderDaily 按格式渲染日报（items 裁剪；html 转义；text/markdown/json 纯文本）。
func RenderDaily(data DailyData, items []string, format string) string {
	return renderDailyFromValues(data.Date, dailyValues(data), items, format)
}

// renderDailyForChannelFormat 按通道格式渲染日报正文，并返回正文实际采用的
// 渲染格式（"html"/"markdown"/"text"/"json"；非日报/载荷损坏回空串=未知）。
// 派发侧把它写入 Message.ContentFormat，邮件通道据此决定 Content-Type
// （只有 html 渲染可按 text/html 发送；text/markdown/json 必须
// text/plain，否则日报值里的 '<script>' 会被邮件客户端当 HTML 执行）。
func renderDailyForChannelFormat(msg Message, channelType, styleFormat string) (string, string) {
	if msg.EventType != EvtDailyReport {
		return msg.Body, ""
	}
	var payload struct {
		Date    string            `json:"date"`
		Items   []string          `json:"items"`
		Values  map[string]string `json:"values"`
		Formats map[string]string `json:"formats"`
	}
	if uerr := json.Unmarshal([]byte(msg.Body), &payload); uerr != nil || payload.Date == "" {
		// 载荷损坏（库内 body 不是日报载荷 JSON）：回退可见占位而不是把坏数据
		// 原文发给用户——原文只对排查有意义，任务日志留痕即足。
		if uerr == nil {
			uerr = errors.New("载荷缺少 date")
		}
		taskLogWarn(context.Background(), "daily", "日报载荷解析失败（channel=%s，按可见占位投递）: %v", channelType, uerr)
		return "日报数据解析失败（详见任务日志）", ""
	}
	// 机器人日报格式协议固定（QQ/飞书=markdown 表格），不受用户/通道配置覆盖
	// （§14）；非机器人按 日报页配置 > 通道样式 > 自动映射。
	format := dailyChannelFormat(payload.Formats, channelType, styleFormat)
	if channelType == ChannelTypeFeishu && format == "markdown" {
		// 飞书卡片单卡表格上限 3 张（11310），专用布局恒 ≤2 张指标表。
		return renderDailyMarkdownFeishu(payload.Date, payload.Values, payload.Items), format
	}
	return renderDailyFromValues(payload.Date, payload.Values, payload.Items, format), format
}

// dailyChannelFormat 日报格式决序单源（渲染与邮件 Content-Type 共用）：
// 机器人协议固定；其余 日报页配置 > 通道样式 > 自动映射。
func dailyChannelFormat(payloadFormats map[string]string, channelType, styleFormat string) string {
	if channelType == "qq" || channelType == ChannelTypeFeishu {
		return "markdown"
	}
	if format := payloadFormats[channelType]; format != "" {
		return format
	}
	if styleFormat != "" {
		return styleFormat
	}
	return DefaultFormatForChannel(channelType)
}

// DailyFieldsFromBody 解析日报载荷→模板变量映射（含 date），供内容模板
// {{requests}} 等日报变量替换；非日报/解析失败返回 nil（不替换）。
func DailyFieldsFromBody(body string) map[string]string {
	var payload struct {
		Date   string            `json:"date"`
		Values map[string]string `json:"values"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil || payload.Date == "" {
		return nil
	}
	fields := make(map[string]string, len(payload.Values)+1)
	for k, v := range payload.Values {
		fields[k] = v
	}
	fields["date"] = payload.Date
	return fields
}

// dailySection 日报分节（emoji+标题+所属项目），渲染按节聚合出表格/列表，
// 对齐运营日报视觉（图标+分节+指标表）；items 裁剪仍生效（空节省略）。
var dailySections = []struct {
	emoji string
	title string
	items []string
}{
	// 顺序（2026-11-22 约定）：先答「服务是否正常」再看统计——
	// 服务状态（集群节点/运行时长/应用版本）→ 流量概览 → 安全风险（含威胁库）→ 证书 →
	// 接入任务 → 用户认证。四格式与 DailyModules 共用本单源。
	{"🖥", "服务状态", []string{"cluster_status", "nodes_summary", "uptime", "app_version"}},
	{"🌐", "全局概览", []string{"requests", "allowed", "distinct_ips", "bandwidth", "peak_qps"}},
	{"🛡", "安全风险", []string{"blocked", "logged", "attack_top", "top_ips", "top_paths", "cc_triggered", "autoban", "threat_db"}},
	{"🔒", "证书状态", []string{"cert_status", "cert_expiring"}},
	{"🔌", "接入与任务", []string{"api_calls", "mcp_calls", "task_status", "backup_status"}},
	{"👤", "用户认证", []string{"login_status"}},
}

// DailyModuleExport 日报大模块（配置 UI 按模块勾选的契约形状）。
type DailyModuleExport struct {
	ID    string   `json:"id"`
	Label string   `json:"label"`
	Emoji string   `json:"emoji"`
	Items []string `json:"items"`
}

// DailyModules 模块全集导出（2026-11-21 约定：配置按大模块选择，
// 项目级勾选粒度太细；items 存储与渲染契约不变——模块=项目的稳定分组）。
func DailyModules() []DailyModuleExport {
	out := make([]DailyModuleExport, 0, len(dailySections))
	for i, sec := range dailySections {
		out = append(out, DailyModuleExport{
			ID:    fmt.Sprintf("mod%d", i+1),
			Label: sec.title,
			Emoji: sec.emoji,
			Items: append([]string{}, sec.items...),
		})
	}
	return out
}

// renderDailyFromValues 渲染底座（值映射→分节格式化文本；html 转义）。
func renderDailyFromValues(date string, values map[string]string, items []string, format string) string {
	enabled := map[string]bool{}
	for _, it := range items {
		enabled[it] = true
	}
	label := func(id string) string {
		if l, ok := DailyItemLabels[id]; ok {
			return l
		}
		return id
	}
	val := func(id string) string { return values[id] }
	brand := BrandName()
	now := time.Now().Format("2006-01-02 15:04")
	switch format {
	case "json":
		obj := map[string]any{"date": date, "brand": brand, "generated_at": now}
		for _, it := range DailyItemIDs {
			// 空值整项省略（与 html/markdown/text 的 secRows 同口径）：
			// nodes_summary 单机恒空、top_ips 无攻击时为空——渲染空键会让
			// 接收端误以为「有该项目但值为空」。
			if enabled[it] && val(it) != "" {
				obj[it] = val(it)
			}
		}
		raw, _ := json.MarshalIndent(obj, "", "  ")
		return string(raw)
	case "html":
		// 信函版式（2026-12-08 约定，取代 2026-11-22 的色条分区+指标卡网格）：
		// 外框见 emailLetterFrame（品牌行+品牌色横线）；正文=大标题、称呼与概述、
		// 关键指标汇总行（标签列右侧竖线）、各分节小号灰标题+「标签|数值」行、
		// 结尾提示。直角：全程无圆角。全部分节共用同一 40px 内容列。
		var letter strings.Builder
		brandEsc, dateEsc := html.EscapeString(brand), html.EscapeString(date)
		// 大标题 + 称呼与概述
		fmt.Fprintf(&letter, `<div style="font-size:24px;font-weight:700;line-height:1.3;">%s 每日报告</div>`, dateEsc)
		fmt.Fprintf(&letter, `<p style="margin:18px 0 0;font-size:14px;line-height:1.8;color:#334155;">您好！</p>`)
		fmt.Fprintf(&letter, `<p style="margin:4px 0 0;font-size:14px;line-height:1.8;color:#334155;">以下是 %s 在 %s 的运行情况概览：</p>`, brandEsc, dateEsc)
		// 关键指标汇总行（与分节互斥：进汇总的指标不在分节里重复）
		letterKV := map[string]string{}
		for _, r := range secRows(dailySummaryItems, enabled, label, val) {
			letterKV[r[2]] = r[1]
		}
		if len(letterKV) > 0 {
			letter.WriteString(`<table role="presentation" style="border-collapse:collapse;margin-top:20px;">`)
			for _, r := range secRows(dailySummaryItems, enabled, label, val) {
				fmt.Fprintf(&letter, `<tr><td style="padding:7px 28px 7px 0;border-right:1px solid #e5e7eb;font-size:14px;font-weight:600;white-space:nowrap;">%s</td><td style="padding:7px 0 7px 28px;font-size:14px;">%s</td></tr>`, html.EscapeString(r[0]), html.EscapeString(groupDigits(r[1])))
			}
			letter.WriteString(`</table>`)
		}
		hr := `<div style="margin-top:24px;border-top:1px solid #e5e7eb;font-size:0;line-height:0;">&nbsp;</div>`
		// 分节：小号灰标题 + 行
		for _, sec := range dailySections {
			rows := secRows(sec.items, enabled, label, val)
			filtered := rows[:0:0]
			for _, r := range rows {
				if _, done := letterKV[r[2]]; done {
					continue
				}
				filtered = append(filtered, r)
			}
			if len(filtered) == 0 {
				continue
			}
			letter.WriteString(hr)
			fmt.Fprintf(&letter, `<div style="margin-top:22px;font-size:13px;color:#64748b;">%s</div>`, html.EscapeString(sec.title))
			letter.WriteString(renderDailyHTMLSection(sec.title, filtered))
		}
		// 结尾提示
		letter.WriteString(hr)
		fmt.Fprintf(&letter, `<p style="margin:20px 0 0;font-size:12px;line-height:1.8;color:#94a3b8;">此报告由 %s 通知中心自动发送，可在 通知中心 › 日报 调整内容与发送时间。</p>`, brandEsc)
		return emailLetterFrame(brand, "#3b82f6", letter.String())
	case "markdown":
		// QQ 原生 markdown 支持 #/## 标题、**加粗**、> 引用、- 列表（官方文档），
		// 表格经实测可渲染。标量入指标表，多值用加粗标签+无序列表拆行。
		var b strings.Builder
		fmt.Fprintf(&b, "# 📊 %s 每日报告\n> 数据周期 %s · 生成于 %s\n\n", brand, date, now)
		for _, sec := range dailySections {
			rows := secRows(sec.items, enabled, label, val)
			if len(rows) == 0 {
				continue
			}
			fmt.Fprintf(&b, "## %s %s\n\n", sec.emoji, sec.title)
			var tbl, lists strings.Builder
			for _, r := range rows {
				if strings.Contains(r[1], "\n") {
					if md, ok := mdMultiValueTable(r[2], r[1]); ok {
						// 标签与表格间、相邻块间必须空行：粘连时 markdown 解析器把
						// 下一块的标签行/表头/分隔行吞成上一表的正文行（2026-11-22
						// 实测攻击路径表头变数据行）。
						fmt.Fprintf(&lists, "**%s**\n\n%s\n", r[0], md)
					} else {
						// 解析失败（未知形态/数据损坏行）：整项回退加粗标签+列表。
						// 块间空行与表格分支同口径——粘连时下一块标签会被
						// markdown 解析器吞成上一块的列表项/表行。
						fmt.Fprintf(&lists, "**%s**\n\n", r[0])
						for _, ln := range strings.Split(r[1], "\n") {
							fmt.Fprintf(&lists, "- %s\n", ln)
						}
						lists.WriteString("\n")
					}
				} else {
					fmt.Fprintf(&tbl, "| %s | %s |\n", r[0], r[1])
				}
			}
			if tbl.Len() > 0 {
				b.WriteString("| 指标 | 数值 |\n| :--- | ---: |\n" + tbl.String() + "\n")
			}
			if lists.Len() > 0 {
				b.WriteString(lists.String() + "\n")
			}
		}
		fmt.Fprintf(&b, "---\n> %s\n", brand)
		return b.String()
	default: // text（纯文本协议；无 markdown 标记，多值独立行）
		var b strings.Builder
		fmt.Fprintf(&b, "📊 %s 每日报告\n%s · 生成于 %s\n────────────\n", brand, date, now)
		for _, sec := range dailySections {
			rows := secRows(sec.items, enabled, label, val)
			if len(rows) == 0 {
				continue
			}
			fmt.Fprintf(&b, "\n%s %s\n", sec.emoji, sec.title)
			for _, r := range rows {
				if strings.Contains(r[1], "\n") {
					fmt.Fprintf(&b, "%s：\n", r[0])
					for _, ln := range strings.Split(r[1], "\n") {
						fmt.Fprintf(&b, "  · %s\n", ln)
					}
				} else {
					fmt.Fprintf(&b, "%s：%s\n", r[0], r[1])
				}
			}
		}
		fmt.Fprintf(&b, "\n—— %s · %s\n", brand, now)
		return b.String()
	}
}

// mdMultiValueTable 多值项按内容语义出 markdown 表格（2026-11-22 约定
// 的日报样式设计）：节点摘要=节点/请求/拦截/独立IP/备注；TOP 攻击源/路径=
// 名目/次数（右对齐）；临期证书=域名/到期日。任何行解析失败整项回退 ok=false
// （fail-safe，不半表半列表）。转义：单元格内管道符会破坏表格，替换为全角。
func mdMultiValueTable(item, value string) (string, bool) {
	cell := func(x string) string { return strings.ReplaceAll(x, "|", "｜") }
	lines := strings.Split(value, "\n")
	switch item {
	case "nodes_summary":
		type nodeRow struct{ node, req, blocked, ips, note string }
		var out []nodeRow
		for _, ln := range lines {
			m := nodesSummaryLine.FindStringSubmatch(ln)
			if m == nil {
				return "", false
			}
			note := "—"
			if strings.TrimSpace(m[5]) != "" {
				note = strings.TrimPrefix(strings.TrimSpace(m[5]), "· ")
			}
			out = append(out, nodeRow{m[1], m[2], m[3], m[4], cell(note)})
		}
		var b strings.Builder
		b.WriteString("| 节点 | 请求 | 拦截 | 独立IP | 备注 |\n| --- | ---: | ---: | ---: | --- |\n")
		for _, r := range out {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cell(r.node), r.req, r.blocked, r.ips, r.note)
		}
		return b.String(), true
	case "top_ips", "top_paths":
		head := "| 攻击源 IP | 次数 |"
		if item == "top_paths" {
			head = "| 攻击路径 | 次数 |"
		}
		var b strings.Builder
		b.WriteString(head + "\n| --- | ---: |\n")
		for _, ln := range lines {
			i := strings.LastIndex(ln, "×")
			if i < 0 {
				return "", false
			}
			fmt.Fprintf(&b, "| %s | %s |\n", cell(strings.TrimSpace(ln[:i])), strings.TrimSpace(ln[i+len("×"):]))
		}
		return b.String(), true
	case "cert_expiring":
		var b strings.Builder
		b.WriteString("| 域名 | 到期日 |\n| --- | ---: |\n")
		for _, ln := range lines {
			i := strings.LastIndex(ln, "·")
			if i < 0 {
				return "", false
			}
			fmt.Fprintf(&b, "| %s | %s |\n", cell(strings.TrimSpace(ln[:i])), strings.TrimSpace(ln[i+len("·"):]))
		}
		return b.String(), true
	}
	return "", false
}

// renderDailyHTMLSection 分节内容（信函版式）：状态行/「标签|数值」行/明细表，
// 全部单栏细线、直角、无底色块。邮件客户端只支持内联样式与 table 布局，故不
// 复用前端卡片组件。
func renderDailyHTMLSection(title string, rows [][3]string) string {
	esc := html.EscapeString
	kv := map[string]string{}
	for _, r := range rows {
		kv[r[2]] = r[1]
	}
	has := func(id string) bool { return kv[id] != "" }
	labelOf := func(id string) string {
		for _, r := range rows {
			if r[2] == id {
				return r[0]
			}
		}
		return id
	}
	const cellBorder = `border-bottom:1px solid #f1f5f9;`
	metaTable := func(ids []string) string {
		var b strings.Builder
		b.WriteString(`<table style="width:100%;border-collapse:collapse;font-size:14px;margin-top:6px;">`)
		for _, id := range ids {
			if !has(id) {
				continue
			}
			fmt.Fprintf(&b, `<tr><td style="padding:8px 16px 8px 0;%scolor:#334155;">%s</td><td align="right" style="padding:8px 0;%s">%s</td></tr>`, cellBorder, esc(labelOf(id)), cellBorder, esc(groupDigits(kv[id])))
		}
		b.WriteString(`</table>`)
		return b.String()
	}
	// 明细表：表头无底色、细线下边线；数值列右对齐。
	detailTable := func(head []string, body [][]string) string {
		var b strings.Builder
		b.WriteString(`<table style="width:100%;border-collapse:collapse;font-size:13px;margin-top:8px;"><tr>`)
		for i, h := range head {
			al := "left"
			if i > 0 && i < len(head)-1 {
				al = "right"
			}
			fmt.Fprintf(&b, `<th align="%s" style="padding:7px 6px;border-bottom:1px solid #e5e7eb;color:#64748b;font-weight:600;">%s</th>`, al, esc(h))
		}
		b.WriteString(`</tr>`)
		for _, r := range body {
			b.WriteString(`<tr>`)
			for i, c := range r {
				al, color := "left", "#0f172a"
				if i > 0 && i < len(r)-1 {
					al = "right"
				}
				if i == len(r)-1 && len(r) > 2 {
					color = "#64748b"
				}
				fmt.Fprintf(&b, `<td align="%s" style="padding:7px 6px;border-bottom:1px solid #f1f5f9;color:%s;">%s</td>`, al, color, esc(c))
			}
			b.WriteString(`</tr>`)
		}
		b.WriteString(`</table>`)
		return b.String()
	}
	multiTable := func(id string, head []string, cols func(string) []string) string {
		var body [][]string
		for _, ln := range strings.Split(kv[id], "\n") {
			if c := cols(ln); c != nil {
				body = append(body, c)
			} else {
				return metaTable([]string{id})
			}
		}
		return detailTable(head, body)
	}
	lastSplit := func(sep string) func(string) []string {
		return func(ln string) []string {
			i := strings.LastIndex(ln, sep)
			if i < 0 {
				return nil
			}
			return []string{strings.TrimSpace(ln[:i]), strings.TrimSpace(ln[i+len(sep):])}
		}
	}
	switch title {
	case "服务状态":
		var b strings.Builder
		if has("cluster_status") {
			marker := "#16a34a"
			if !strings.Contains(kv["cluster_status"], "正常") {
				marker = "#d97706"
			}
			fmt.Fprintf(&b, `<table role="presentation" style="width:100%%;border-collapse:collapse;font-size:14px;margin-top:6px;"><tr><td style="width:9px;padding:8px 0;"><div style="width:8px;height:8px;background:%s;font-size:0;line-height:0;">&nbsp;</div></td><td style="padding:8px 0;color:#334155;">%s</td><td align="right" style="padding:8px 0;font-weight:600;">%s</td></tr></table>`, marker, esc(labelOf("cluster_status")), esc(kv["cluster_status"]))
		}
		if has("nodes_summary") {
			b.WriteString(multiTable("nodes_summary", []string{"节点", "请求", "拦截", "独立IP", "备注"}, func(ln string) []string {
				m := nodesSummaryLine.FindStringSubmatch(ln)
				if m == nil {
					return nil
				}
				note := strings.TrimSpace(m[5])
				if note != "" {
					note = strings.TrimPrefix(note, "· ")
				}
				return []string{m[1], groupDigits(m[2]), groupDigits(m[3]), groupDigits(m[4]), note}
			}))
		}
		b.WriteString(metaTable([]string{"uptime", "app_version"}))
		return b.String()
	case "安全风险":
		var b strings.Builder
		b.WriteString(metaTable([]string{"logged", "cc_triggered", "autoban", "attack_top", "threat_db"}))
		if has("top_ips") {
			b.WriteString(multiTable("top_ips", []string{labelOf("top_ips"), "次数"}, lastSplit("×")))
		}
		if has("top_paths") {
			b.WriteString(multiTable("top_paths", []string{labelOf("top_paths"), "次数"}, lastSplit("×")))
		}
		return b.String()
	case "证书状态":
		var b strings.Builder
		b.WriteString(metaTable([]string{"cert_status"}))
		if has("cert_expiring") {
			b.WriteString(multiTable("cert_expiring", []string{labelOf("cert_expiring"), "到期日"}, lastSplit("·")))
		}
		return b.String()
	}
	return metaTable(func() []string {
		var ids []string
		for _, r := range rows {
			ids = append(ids, r[2])
		}
		return ids
	}())
}

// groupDigits 纯十进制整数按千位分组（224641 → 224,641）；其它形态（带单位、
// 文字、空串）原样返回。只用于邮件信函版式的展示层，值映射与其它格式不变。
func groupDigits(v string) string {
	if v == "" || strings.ContainsAny(v, "+-.,") {
		return v
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return v
		}
	}
	return humanGroups(v)
}

// humanGroups 给纯数字串插入千位逗号。
func humanGroups(v string) string {
	var b strings.Builder
	pre := len(v) % 3
	if pre > 0 {
		b.WriteString(v[:pre])
	}
	for i := pre; i < len(v); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(v[i : i+3])
	}
	return b.String()
}

// dailySummaryItems 信函版式「关键指标汇总行」的指标与顺序（请求→放行→拦截→
// 独立 IP）；启用且非空的才出行。
var dailySummaryItems = []string{"requests", "allowed", "blocked", "distinct_ips"}

// nodesSummaryLine 节点摘要行契约：`节点：请求 N · 拦截 N · 独立IP N[ · 附加]`
var nodesSummaryLine = regexp.MustCompile(`^([^：]+)：请求 (\d+) · 拦截 (\d+) · 独立IP (\d+)(.*)$`)

// secRows 节内启用项目→[label,value] 行（空节省略）。空值项目整项省略：
// 单机默认配置的 nodes_summary、无攻击时的 top_ips 等不得渲染空行
// （注释一直承诺渲染层省略，实现此前仍出空标签行）。
func secRows(items []string, enabled map[string]bool, label, val func(string) string) [][3]string {
	var rows [][3]string
	for _, it := range items {
		if !enabled[it] {
			continue
		}
		v := val(it)
		if v == "" {
			continue
		}
		rows = append(rows, [3]string{label(it), v, it})
	}
	return rows
}

// renderDailyMarkdownFeishu 飞书日报专用布局（2026-12-08 多轮实测约定：飞书卡片
// 单卡表格上限 3 张——11310 card table number over limit，日报 11 张表整卡拒收）：
// 仅「服务状态/全局概览」两张指标表；其余分节「## 分节 + 加粗标签列表」；多值
// （top_ips/top_paths/cert_expiring/nodes_summary）不注入 md 表格，以原始多行
// 列表呈现。版式与前端 defaultDailyTplFor('feishu') 预置镜像。
func renderDailyMarkdownFeishu(date string, values map[string]string, items []string) string {
	enabled := map[string]bool{}
	for _, it := range items {
		enabled[it] = true
	}
	label := func(id string) string {
		if l, ok := DailyItemLabels[id]; ok {
			return l
		}
		return id
	}
	val := func(id string) string { return values[id] }
	brand := BrandName()
	now := time.Now().Format("2006-01-02 15:04")
	var b strings.Builder
	fmt.Fprintf(&b, "# 📊 %s 每日报告\n> 数据周期 %s · 生成于 %s\n\n", brand, date, now)
	// 前两个分节（服务状态/全局概览）出指标表；nodes_summary（多值）也走列表
	// ——保证整卡表格数恒 ≤2，多值表与分节表叠加不再触发 11310。
	tableSections := map[string]bool{"服务状态": true, "全局概览": true}
	for _, sec := range dailySections {
		rows := secRows(sec.items, enabled, label, val)
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s %s\n\n", sec.emoji, sec.title)
		var tbl strings.Builder
		for _, r := range rows {
			if tableSections[sec.title] && !strings.Contains(r[1], "\n") {
				fmt.Fprintf(&tbl, "| %s | %s |\n", r[0], r[1])
				continue
			}
			if strings.Contains(r[1], "\n") {
				fmt.Fprintf(&b, "**%s**\n", r[0])
				for _, ln := range strings.Split(r[1], "\n") {
					fmt.Fprintf(&b, "- %s\n", ln)
				}
				b.WriteString("\n")
				continue
			}
			fmt.Fprintf(&b, "- **%s**：%s\n", r[0], r[1])
		}
		if tbl.Len() > 0 {
			b.WriteString("| 指标 | 数值 |\n| :--- | ---: |\n" + tbl.String() + "\n")
		}
	}
	fmt.Fprintf(&b, "> %s 通知中心\n", brand)
	return b.String()
}
