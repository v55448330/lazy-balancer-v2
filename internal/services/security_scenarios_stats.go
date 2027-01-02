package services

// 场景防护站点流量统计与自动预估口径（用户 2026-12-29 裁定「产品侧优化包全做」）：
//   - 主口径：指标库 metrics_history 累计计数器快照差分 → 本地小时桶速率 → P95
//     （代表业务繁忙时段水位，不被夜间低谷稀释）；归零经 DeltaUint64 钳制，跨长停机
//     段（>1h 无采样）不累计差分，小时覆盖不足 600 秒不计入样本；
//   - 回退口径：metrics_daily_agg 近 7 天增量 SUM ÷ 实际覆盖秒数（起点取窗口首日与
//     该站最早有数据日期较晚者，不按固定 7 天除，不除以集群节点数）；
//   - 指标库未装配或 metrics_daily_agg 查询失败：statsAvailable=false（Available=false），
//     由视图下发 stats_available=false，前端显示「流量统计暂不可用」，不伪装零流量。

import (
	"log"
	"sort"
	"strings"
	"time"

	"lazy-balancer-v2/internal/db"
)

// scenarioStatsWindowDays 规模估计窗口：近 7 天（含今日，按本地日历日）。
const scenarioStatsWindowDays = 7

const (
	scenarioEstimateMethodP95Hourly = "p95_hourly"
	scenarioEstimateMethodDailyAvg  = "daily_avg"
)

// scenarioMetricSample 单规则累计请求计数器的一条采样快照（metrics_history 行）。
type scenarioMetricSample struct {
	Timestamp     time.Time
	RequestsTotal uint64
	BlockedTotal  uint64
}

// scenarioTrafficEstimate 一个站点近 7 天流量统计与规模预估结果。
type scenarioTrafficEstimate struct {
	Requests7D int64
	RPS        float64
	Scale      string
	Available  bool
	Method     string
}

// scenarioHourlyP95RPS 由累计快照差分计算本地小时桶速率分布的 P95。
// 返回 ok=false 表示没有任何一个覆盖 ≥600 秒的有效小时桶。
func scenarioHourlyP95RPS(samples []scenarioMetricSample, loc *time.Location) (float64, bool) {
	if loc == nil {
		loc = time.Local
	}
	type hourAcc struct {
		reqs float64
		sec  float64
	}
	buckets := map[time.Time]*hourAcc{}
	for i := 1; i < len(samples); i++ {
		prev, cur := samples[i-1], samples[i]
		dt := cur.Timestamp.Sub(prev.Timestamp).Seconds()
		if dt <= 0 || dt > 3600 {
			continue
		}
		// 只计净业务请求（总请求差分减去被拦截差分，与净流量预估同口径），避免攻击洪峰抬高规模档位。
		net := float64(DeltaUint64(cur.RequestsTotal, prev.RequestsTotal)) - float64(DeltaUint64(cur.BlockedTotal, prev.BlockedTotal))
		if net < 0 {
			net = 0
		}
		delta := net
		p := prev.Timestamp.In(loc)
		bucketStart := time.Date(p.Year(), p.Month(), p.Day(), p.Hour(), 0, 0, 0, loc)
		acc := buckets[bucketStart]
		if acc == nil {
			acc = &hourAcc{}
			buckets[bucketStart] = acc
		}
		acc.reqs += delta
		acc.sec += dt
	}
	rates := make([]float64, 0, len(buckets))
	for _, acc := range buckets {
		if acc.sec >= 600 {
			rates = append(rates, acc.reqs/acc.sec)
		}
	}
	if len(rates) == 0 {
		return 0, false
	}
	sort.Float64s(rates)
	if len(rates) == 1 {
		return rates[0], true
	}
	pos := 0.95 * float64(len(rates)-1)
	lo := int(pos)
	hi := lo + 1
	if hi >= len(rates) {
		return rates[lo], true
	}
	frac := pos - float64(lo)
	return rates[lo]*(1-frac) + rates[hi]*frac, true
}

// securityScenarioTrafficEstimates 汇总各站点近 7 天流量与预估规模（不过滤规则白名单的
// 直接调用入口；场景现状装载走 securityScenarioTrafficEstimatesForSites）。
func securityScenarioTrafficEstimates(now time.Time) (map[string]scenarioTrafficEstimate, bool) {
	return securityScenarioTrafficEstimatesForSites(now, nil)
}

// securityScenarioTrafficEstimatesForSites 汇总站点白名单近 7 天流量与预估规模。
// siteRuleIDs 非 nil 时把 rule_id 白名单下推 SQL（metrics_daily_agg 与 metrics_history 都只读
// 站点 caddy_id 对应行，不再把全库规则分钟快照拉进内存）；非 nil 空切片=无站点，零查询返回空集。
// 返回第二个值表示统计通道整体可用（false 时调用方不得把站点流量当 0）。
func securityScenarioTrafficEstimatesForSites(now time.Time, siteRuleIDs []string) (map[string]scenarioTrafficEstimate, bool) {
	out := map[string]scenarioTrafficEstimate{}
	if db.MetricsDB == nil {
		return out, false
	}
	var filterSQL string
	var filterArgs []any
	if siteRuleIDs != nil {
		if len(siteRuleIDs) == 0 {
			return out, true
		}
		filterSQL = " AND rule_id IN (" + strings.TrimSuffix(strings.Repeat("?,", len(siteRuleIDs)), ",") + ")"
		for _, id := range siteRuleIDs {
			filterArgs = append(filterArgs, id)
		}
	}
	loc := CurrentLocation()
	nowInLoc := now.In(loc)
	fromDate := nowInLoc.AddDate(0, 0, -(scenarioStatsWindowDays - 1)).Format("2006-01-02")
	winStart, _ := time.ParseInLocation("2006-01-02", fromDate, loc)

	rows, err := db.MetricsDB.Query(`SELECT rule_id, SUM(CASE WHEN COALESCE(requests_delta,0) > COALESCE(blocked_delta,0)
		THEN requests_delta - COALESCE(blocked_delta,0) ELSE 0 END), MIN(local_date) FROM metrics_daily_agg
		WHERE local_date >= ? AND rule_id <> ''`+filterSQL+` GROUP BY rule_id`, append([]any{fromDate}, filterArgs...)...)
	if err != nil {
		log.Printf("WARN: 场景防护读取近 %d 天站点请求统计失败，标记统计不可用: %v", scenarioStatsWindowDays, err)
		return out, false
	}
	defer rows.Close()
	for rows.Next() {
		var ruleID, minDateStr string
		var total int64
		if err := rows.Scan(&ruleID, &total, &minDateStr); err != nil {
			log.Printf("WARN: 场景防护读取站点请求统计扫描失败: %v", err)
			return map[string]scenarioTrafficEstimate{}, false
		}
		if ruleID == "" {
			continue
		}
		if total < 0 {
			total = 0
		}
		start := winStart
		if minDay, err := time.ParseInLocation("2006-01-02", minDateStr, loc); err == nil && minDay.After(start) {
			start = minDay
		}
		coveredSec := nowInLoc.Sub(start).Seconds()
		if coveredSec < 60 {
			coveredSec = 60
		}
		avgRPS := float64(total) / coveredSec
		out[ruleID] = scenarioTrafficEstimate{
			Requests7D: total,
			RPS:        avgRPS,
			Scale:      SecurityScenarioScaleForRPS(avgRPS),
			Available:  true,
			Method:     scenarioEstimateMethodDailyAvg,
		}
	}
	if err := rows.Err(); err != nil {
		log.Printf("WARN: 场景防护读取站点请求统计迭代失败: %v", err)
		return map[string]scenarioTrafficEstimate{}, false
	}

	if len(out) == 0 {
		return out, true
	}
	// 小时 P95 增强：metrics_history 不可读时保留日均结果，不影响整体可用性。
	cutoffUnix := now.UTC().Add(-time.Duration(scenarioStatsWindowDays) * 24 * time.Hour).Unix()
	hRows, err := db.MetricsDB.Query(`SELECT rule_id, CAST(strftime('%s', timestamp) AS INTEGER) AS ts_unix, COALESCE(requests_total,0), COALESCE(requests_blocked,0) FROM metrics_history
		WHERE timestamp >= datetime(?, 'unixepoch') AND rule_id <> ''`+filterSQL+` ORDER BY rule_id ASC, ts_unix ASC`, append([]any{cutoffUnix}, filterArgs...)...)
	if err != nil {
		log.Printf("WARN: 场景防护读取分钟级指标快照失败，回退日均速率口径: %v", err)
		return out, true
	}
	defer hRows.Close()
	byRule := map[string][]scenarioMetricSample{}
	for hRows.Next() {
		var ruleID string
		var tsUnix int64
		var total, blocked uint64
		if err := hRows.Scan(&ruleID, &tsUnix, &total, &blocked); err != nil {
			log.Printf("WARN: 场景防护扫描分钟级指标快照失败，回退日均速率口径: %v", err)
			return out, true
		}
		byRule[ruleID] = append(byRule[ruleID], scenarioMetricSample{Timestamp: time.Unix(tsUnix, 0).UTC(), RequestsTotal: total, BlockedTotal: blocked})
	}
	if err := hRows.Err(); err != nil {
		log.Printf("WARN: 场景防护迭代分钟级指标快照失败，回退日均速率口径: %v", err)
		return out, true
	}
	for ruleID, samples := range byRule {
		est, exists := out[ruleID]
		if !exists {
			continue
		}
		if p95, ok := scenarioHourlyP95RPS(samples, loc); ok {
			est.RPS = p95
			est.Scale = SecurityScenarioScaleForRPS(p95)
			est.Method = scenarioEstimateMethodP95Hourly
			out[ruleID] = est
		}
	}
	return out, true
}
