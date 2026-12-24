package services

// 规则命中统计（专业版）：把商业规则的拦截命中按规则号按天汇总，经云端代理心跳
// 带给云端做规则评审（试点是否命中、是否误报多）。统计里只有日期、规则号与计数——
// 不含来源 IP、域名、URI；面板上的「误报」也只累计到规则号。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

// ruleHitRetentionDays 心跳携带的统计天数：云端幂等入库，多带几天补漏。
const ruleHitRetentionDays = 3

// CloudRuleHit 一条「日期 × 规则号」的命中统计。
type CloudRuleHit struct {
	Day            string `json:"day"`
	RuleID         string `json:"rule_id"`
	Hits           int64  `json:"hits"`
	FalsePositives int64  `json:"false_positives"`
	Action         string `json:"action"` // deny | log（试点规则为仅记录）
}

// commercialRuleIDs 已安装商业规则包的规则号 → 规则元数据（动作与状态）。
func commercialRuleMeta() map[string]entitlement.RuleMeta {
	meta := map[string]entitlement.RuleMeta{}
	for _, pack := range entitlement.RulePackCatalog() {
		for _, rule := range pack.Rules {
			if id := strings.TrimSpace(rule.RuleID); id != "" {
				meta[id] = rule
			}
		}
	}
	return meta
}

// ruleHitAction 规则在节点上的实际动作：试点规则只记日志，其余按默认动作。
func ruleHitAction(meta entitlement.RuleMeta) string {
	if meta.Status == "canary" || strings.EqualFold(strings.TrimSpace(meta.DefaultAction), "log") {
		return "log"
	}
	return "deny"
}

// aggregateRuleHits 汇总某一天（UTC，YYYY-MM-DD）被拦截的商业规则命中并落库；
// 返回当天的统计行。没有安装任何商业规则包时什么都不统计。
func aggregateRuleHits(ctx context.Context, day string) ([]CloudRuleHit, error) {
	if db.MetricsDB == nil {
		return nil, errors.New("指标库未初始化")
	}
	meta := commercialRuleMeta()
	if len(meta) == 0 {
		return []CloudRuleHit{}, nil
	}
	ids := make([]string, 0, len(meta))
	for id := range meta {
		ids = append(ids, id)
	}
	start, err := time.Parse("2006-01-02", day)
	if err != nil {
		return nil, fmt.Errorf("统计日期无效: %w", err)
	}
	// 统计口径按规则动作取数：canary / default_action=log 的试点规则只产生
	// logged 事件，deny 规则只产生 blocked 事件——固定 WHERE action='blocked'
	// 会让试点规则命中永远进不了统计与心跳。规则号先按实际动作分两组，
	// 两组分别限定各自的事件动作（试点规则即便带外出现 blocked 也不冒充拦截数）。
	var denyIDs, logIDs []string
	for _, id := range ids {
		if ruleHitAction(meta[id]) == "log" {
			logIDs = append(logIDs, id)
		} else {
			denyIDs = append(denyIDs, id)
		}
	}
	conditions := make([]string, 0, 2)
	args := make([]any, 0, len(ids)+3)
	args = append(args, day, start.Format("2006-01-02 15:04:05"), start.AddDate(0, 0, 1).Format("2006-01-02 15:04:05"))
	for _, group := range []struct {
		action string
		ids    []string
	}{{"blocked", denyIDs}, {"logged", logIDs}} {
		if len(group.ids) == 0 {
			continue
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(group.ids)), ",")
		conditions = append(conditions, "(action='"+group.action+"' AND COALESCE(rule_triggered,'') IN ("+placeholders+"))")
		for _, id := range group.ids {
			args = append(args, id)
		}
	}
	if len(conditions) == 0 {
		return ruleHitsForDay(ctx, day)
	}
	if _, err := db.MetricsDB.ExecContext(ctx, `INSERT INTO lazysoft_rule_hit_stats (day, rule_id, hits, false_positives)
		SELECT ?, COALESCE(rule_triggered,''), COUNT(*), 0 FROM security_events
		WHERE event_time >= ? AND event_time < ? AND (`+strings.Join(conditions, " OR ")+`)
		GROUP BY rule_triggered
		ON CONFLICT(day, rule_id) DO UPDATE SET hits=excluded.hits`, args...); err != nil {
		return nil, fmt.Errorf("汇总规则命中失败: %w", err)
	}
	return ruleHitsForDay(ctx, day)
}

// ruleHitsForDay 读取某天已落库的统计行（只含当前目录里的规则号）。
func ruleHitsForDay(ctx context.Context, day string) ([]CloudRuleHit, error) {
	meta := commercialRuleMeta()
	rows, err := db.MetricsDB.QueryContext(ctx, `SELECT day, rule_id, hits, false_positives FROM lazysoft_rule_hit_stats WHERE day=? ORDER BY rule_id`, day)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CloudRuleHit{}
	for rows.Next() {
		var hit CloudRuleHit
		if err := rows.Scan(&hit.Day, &hit.RuleID, &hit.Hits, &hit.FalsePositives); err != nil {
			return nil, err
		}
		if m, ok := meta[hit.RuleID]; ok {
			hit.Action = ruleHitAction(m)
			out = append(out, hit)
		}
	}
	return out, rows.Err()
}

// recentRuleHits 最近几天的统计行（随心跳上报）。
func recentRuleHits(days int) []CloudRuleHit {
	if db.MetricsDB == nil {
		return nil
	}
	meta := commercialRuleMeta()
	if len(meta) == 0 {
		return nil
	}
	since := time.Now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	// 截断方向必须最新优先：三天合计超过 4000 行时升序截断会用旧日期占满
	// 额度，最新一天整日落出心跳（云端据此评审试点效果与误报，最新数据
	// 才是评审对象）。取出后保持（day, rule_id）升序——线格式稳定，云端
	// 幂等入库不依赖顺序，但既有载荷顺序不因截断方向翻新而改变。
	rows, err := db.MetricsDB.Query(`SELECT day, rule_id, hits, false_positives FROM lazysoft_rule_hit_stats WHERE day >= ? ORDER BY day DESC, rule_id LIMIT 4000`, since)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []CloudRuleHit{}
	for rows.Next() {
		var hit CloudRuleHit
		if err := rows.Scan(&hit.Day, &hit.RuleID, &hit.Hits, &hit.FalsePositives); err != nil {
			return out
		}
		if m, ok := meta[hit.RuleID]; ok {
			hit.Action = ruleHitAction(m)
			out = append(out, hit)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// RecordRuleFalsePositive 用户在安全事件上标记「误报」：只按规则号累计到当天，
// 随下一次规则命中统计带给云端；不记录也不外发任何请求内容。
func RecordRuleFalsePositive(ruleID string) error {
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		return errors.New("规则号不能为空")
	}
	if db.MetricsDB == nil {
		return errors.New("指标库未初始化")
	}
	day := time.Now().UTC().Format("2006-01-02")
	_, err := db.MetricsDB.Exec(`INSERT INTO lazysoft_rule_hit_stats (day, rule_id, hits, false_positives) VALUES (?,?,0,1)
		ON CONFLICT(day, rule_id) DO UPDATE SET false_positives=false_positives+1`, day, ruleID)
	return err
}

// SecurityEventRuleID 一条安全事件命中的规则号（指标库里没有该行时返回空）。
func SecurityEventRuleID(id int64) (string, error) {
	if db.MetricsDB == nil {
		return "", errors.New("指标库未初始化")
	}
	var ruleID string
	err := db.MetricsDB.QueryRow(`SELECT COALESCE(rule_triggered,'') FROM security_events WHERE id=?`, id).Scan(&ruleID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return ruleID, err
}

// runRuleStatsAggregation 每日汇总工作体：汇总昨天的商业规则命中并按动作分列
// 写结论行（结论行归属宿主任务 cloud-agent——原任务日志随任务退役）。社区版
// （没有商业 WAF 能力）由 cloudAgentRuleStatsStep 的授权门拦截，到不了这里。
func runRuleStatsAggregation(ctx context.Context) error {
	day := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	rows, err := aggregateRuleHits(ctx, day)
	if err != nil {
		TaskLogfWarnContext(ctx, CloudAgentTaskID, "rule-stats", "汇总规则命中失败: %v", err)
		return err
	}
	// 命中按规则动作分列：试点（仅记录）规则的 logged 命中不是拦截，
	// 不得在任务日志里表述成拦截数。
	var hits, blocked, logged int64
	for _, row := range rows {
		hits += row.Hits
		if row.Action == "log" {
			logged += row.Hits
		} else {
			blocked += row.Hits
		}
	}
	TaskLogfContext(ctx, CloudAgentTaskID, "rule-stats", "已汇总 %s 的规则命中：%d 条规则，共 %d 次命中（拦截 %d / 仅记录 %d）", day, len(rows), hits, blocked, logged)
	return nil
}

// —— 每日规则命中汇总子步骤（原 rule-stats-report 任务，2026-12-23 用户裁定任务聚合）——
// 挂 cloud-agent 常驻循环（循环顶部 + 连接期资格复核节拍两个调用点）：墙钟 24h
// 门控（daemon 启动后首轮即做）+ 独立超时 + 单飞；汇总与上传解耦——上传本身已随
// 心跳（CloudHeartbeatMetrics.RuleHits）。失败的汇总只向 tasks/cloud-agent.log 留
// WARN，永不致命到连接循环。

var (
	// cloudAgentRuleStatsInterval 汇总节奏（原任务 Periodic 24h）。var 仅为同包测试可压缩；生产恒 24h。
	cloudAgentRuleStatsInterval = 24 * time.Hour
	// cloudAgentRuleStatsTimeout 在途汇总的 watchdog 留痕阈值：超过即向 cloud-agent
	// 任务日志留一行说明（汇总停摆可见）；单飞标记不强制清除（清除会让卡住的
	// 汇总与下一拍叠加并发写统计表）。
	cloudAgentRuleStatsTimeout = 5 * time.Minute
	// cloudAgentRuleStatsLastTick 上次汇总节拍（unix nano；0=daemon 启动后尚未对齐
	// ——首拍即汇总一轮，与原任务「默认启动即首轮」同口径）。
	cloudAgentRuleStatsLastTick atomic.Int64
	// cloudAgentRuleStatsRunning 在途汇总单飞标记：循环顶部与资格复核节拍两个
	// 调用点可能并发到达，CAS 保证不叠加并发汇总。
	cloudAgentRuleStatsRunning atomic.Bool
	// cloudAgentRuleStatsAggregate 汇总工作体（包级函数变量，便于替换；生产=runRuleStatsAggregation）。
	cloudAgentRuleStatsAggregate = runRuleStatsAggregation
)

// cloudAgentRuleStatsStep cloud-agent 循环节拍的每日汇总子步骤（墙钟 24h 门控）。
// 异步收尾——卡住的汇总（指标库长忙）不得拖住连接/资格复核/唤醒处理；ctx 取消
// （daemon 停止/换代）后不再开新汇总，在途轮随自身超时上下文收尾。
func cloudAgentRuleStatsStep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	// 授权门与原任务体同源：仅 commercial_waf；社区版静默跳过（原 ErrTaskSkipped
	// 语义收窄为子步骤静默门——子步骤不落 task_runs）。
	if !entitlement.FeatureEnabled(entitlement.FeatureCommercialWAF) {
		return
	}
	last := cloudAgentRuleStatsLastTick.Load()
	if last != 0 && time.Since(time.Unix(0, last)) < cloudAgentRuleStatsInterval {
		return
	}
	if !cloudAgentRuleStatsRunning.CompareAndSwap(false, true) {
		return // 上一轮汇总仍在途（异步收尾中）——不叠加并发汇总
	}
	cloudAgentRuleStatsLastTick.Store(time.Now().UnixNano())
	warned := &atomic.Bool{}
	//scope-exempt: one-shot-deadline-callback —— 汇总 watchdog 单次延迟留痕（Stop 收口，不跨调用自续）
	watchdog := time.AfterFunc(cloudAgentRuleStatsTimeout, func() {
		if cloudAgentRuleStatsRunning.Load() && warned.CompareAndSwap(false, true) {
			TaskLogfWarn(CloudAgentTaskID, "rule-stats", "规则命中汇总子步骤超过 %s 未结束（在途自行收尾；单飞标记保持——清除会让卡住的汇总与下一拍叠加）", cloudAgentRuleStatsTimeout)
		}
	})
	go func() {
		defer func() {
			watchdog.Stop()
			// 汇总子步骤 panic 必须留痕后隔离（与超时留痕同口径）：静默吞掉会让
			// 每日汇总停摆无信号；连接循环不倒（证书泵子步骤同款兜底）。
			if r := recover(); r != nil {
				TaskLogfWarn(CloudAgentTaskID, "rule-stats", "规则命中汇总子步骤 panic（已隔离，连接循环继续）: %v\n%s", r, debug.Stack())
			}
			cloudAgentRuleStatsRunning.Store(false)
		}()
		aggCtx, cancel := context.WithTimeout(ctx, cloudAgentRuleStatsTimeout)
		defer cancel()
		if err := cloudAgentRuleStatsAggregate(aggCtx); err != nil && !errors.Is(err, context.Canceled) && ctx.Err() == nil {
			// 失败不致命：只留任务日志 WARN（runRuleStatsAggregation 已写失败行，
			// 这里按停摆口径再留一行可见性提示；daemon 停止导致的取消不刷屏）。
			TaskLogfWarn(CloudAgentTaskID, "rule-stats", "规则命中汇总未完成（次日节拍自动重试）: %v", err)
		}
	}()
}
