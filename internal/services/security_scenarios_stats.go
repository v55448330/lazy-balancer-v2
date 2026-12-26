package services

// 场景防护站点流量统计（计划第 7 节）：规模自动估计的「近 7 天请求数」读取。
//
// 数据源 = 指标库 metrics_daily_agg（规则级 × 本地日历日的差分增量，独立保留
// 90 天，不受 metrics_history 7 天清理影响；internal/db/metrics.go 建表注释）。
// 代价口径：采集任务未激活（新装/升级后首个采样轮之前）窗口内无行 → 视为零
// 流量，规模自动估计回落 personal 档；不回落 metrics_history 累计锚点差分
// （那是累计计数器快照，求和会成倍虚高，总览页的锚点通道依赖 /metrics 在线
// 抓取，不适合规模估计的读路径）。

import (
	"log"
	"time"

	"lazy-balancer-v2/internal/db"
)

// scenarioStatsWindowDays 规模估计窗口：近 7 天（含今日，按本地日历日）。
const scenarioStatsWindowDays = 7

// securityScenarioRequests7D 读取各规则近 7 天请求总数（rule_id=lb_rules.caddy_id
// 与采集侧同键）。指标库未装配或查询失败时降级为空表并记 WARN（规模估计是
// 展示与估计用途，不因统计通道故障阻塞视图），错误不上抛。
func securityScenarioRequests7D() map[string]float64 {
	out := map[string]float64{}
	if db.MetricsDB == nil {
		return out
	}
	fromDate := time.Now().AddDate(0, 0, -(scenarioStatsWindowDays - 1)).Format("2006-01-02")
	rows, err := db.MetricsDB.Query(`SELECT rule_id, SUM(requests_delta) FROM metrics_daily_agg
		WHERE local_date >= ? AND rule_id <> '' GROUP BY rule_id`, fromDate)
	if err != nil {
		log.Printf("WARN: 场景防护读取近 %d 天站点请求统计失败，规模估计回落零流量: %v", scenarioStatsWindowDays, err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var ruleID string
		var total int64
		if err := rows.Scan(&ruleID, &total); err != nil {
			log.Printf("WARN: 场景防护读取站点请求统计扫描失败: %v", err)
			return out
		}
		if ruleID == "" {
			continue
		}
		out[ruleID] = float64(total)
	}
	if err := rows.Err(); err != nil {
		log.Printf("WARN: 场景防护读取站点请求统计迭代失败: %v", err)
		return map[string]float64{}
	}
	return out
}

// securityScenarioNodeCount 规模均摊的节点数：1（本机）+ 已审批从节点数
// （nodes 表；与集群指标口径一致）。查询失败按单节点计。
func securityScenarioNodeCount() int {
	if db.DB == nil {
		return 1
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM nodes
		WHERE COALESCE(mode,'slave')='slave' AND COALESCE(is_approved,0)=1`).Scan(&n); err != nil {
		log.Printf("WARN: 场景防护统计从节点数失败，按单节点均摊: %v", err)
		return 1
	}
	return 1 + n
}
