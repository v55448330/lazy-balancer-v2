package services

import (
	"database/sql"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
)

// 智能流量预估（feature: traffic_autotune，支持纯离线授权）：
//   - 净业务流量口径：区间净请求 = max(0, Δrequests_total − Δrequests_blocked)，
//     被拦截的攻击洪峰不进入业务基线，避免遭攻击时把阈值越抬越高；
//   - 主口径 P85 小时净速率（本地时区小时桶、每桶覆盖 ≥600s）× 1.5 安全余量 → 映射
//     personal/business/heavy 保守档位；小时桶不足回退近 7 天日均净速率；
//   - 防抖：±20% 滞回带、升档连续 2 周期/降档连续 6 周期、00:00–06:00 禁降档、
//     覆盖 <24h 冷启动只升不降、手动指定 scale 的站点视为锁定不参与自动切档；
//   - 自动同步只改写运行态 AppliedScale（经既有场景 apply 通道切换规模行），
//     用户在 sites 里手动设置的 scale 保持最高优先级；每次自动/手动切档记录前快照供回退。

const (
	TrafficAutotuneModeOff    = "off"
	TrafficAutotuneModeAdvise = "advise"
	TrafficAutotuneModeAuto   = "auto"

	TrafficAutotuneMethodP85   = "p85_hourly"
	TrafficAutotuneMethodDaily = "daily_avg"

	autotuneColdStartHours   = 24.0
	autotuneHysteresisFactor = 0.20
	autotuneSafetyMargin     = 1.5
	autotuneUpgradePeriods   = 2
	autotuneDowngradePeriods = 6
	autotuneStateFileName    = "security-traffic-autotune-state.json"
	autotuneHistoryKeep      = 3
)

// scenarioScaleEstimateInterval 流量预估与档位评估子步骤墙钟周期（5 分钟）。
const scenarioScaleEstimateInterval = 5 * time.Minute

// 测试缝：状态文件目录（生产 = db.DataDir()）。
var scenarioAutotuneStateDir = func() string { return db.DataDir() }

type scenarioRatePoint struct {
	TS  int64   `json:"ts"`
	RPS float64 `json:"rps"`
}

type scenarioCleanEstimate struct {
	RuleID         string              `json:"rule_id"`
	Available      bool                `json:"available"`
	Method         string              `json:"method"`
	P85RPS         float64             `json:"p85_rps"`
	DailyAvgRPS    float64             `json:"daily_avg_rps"`
	CoveredHours   float64             `json:"covered_hours"`
	SampleEnough   bool                `json:"sample_enough"`
	SuggestedRPS   float64             `json:"suggested_rps"`
	SuggestedScale string              `json:"suggested_scale"`
	Points         []scenarioRatePoint `json:"points"`
}

type hourCleanBucket struct {
	start time.Time
	net   float64
	sec   float64
}

// computeSiteCleanTrafficEstimate 计算站点近 7 天净业务速率与建议规模档（纯只读，不写库）。
func computeSiteCleanTrafficEstimate(ruleID string, now time.Time) scenarioCleanEstimate {
	out := scenarioCleanEstimate{RuleID: ruleID, Points: []scenarioRatePoint{}}
	if db.MetricsDB == nil || strings.TrimSpace(ruleID) == "" {
		return out
	}
	loc := CurrentLocation()
	nowInLoc := now.In(loc)
	cutoffUnix := now.UTC().Add(-time.Duration(scenarioStatsWindowDays) * 24 * time.Hour).Unix()

	rows, hErr := db.MetricsDB.Query(`SELECT CAST(strftime('%s', timestamp) AS INTEGER) AS ts_unix,
		COALESCE(requests_total,0), COALESCE(requests_blocked,0) FROM metrics_history
		WHERE rule_id = ? AND timestamp >= datetime(?, 'unixepoch')
		ORDER BY ts_unix ASC`, ruleID, cutoffUnix)
	historyOK := hErr == nil
	type samplePoint struct {
		ts  int64
		tot uint64
		blk uint64
	}
	var samples []samplePoint
	if historyOK {
		for rows.Next() {
			var s samplePoint
			if err := rows.Scan(&s.ts, &s.tot, &s.blk); err != nil {
				historyOK = false
				break
			}
			samples = append(samples, s)
		}
		rows.Close()
	}

	buckets := map[time.Time]*hourCleanBucket{}
	if historyOK {
		for i := 1; i < len(samples); i++ {
			prev, cur := samples[i-1], samples[i]
			dt := cur.ts - prev.ts
			if dt < 60 || dt > 3600 {
				continue
			}
			dTot := float64(DeltaUint64(cur.tot, prev.tot))
			dBlk := float64(DeltaUint64(cur.blk, prev.blk))
			net := dTot - dBlk
			if net < 0 {
				net = 0
			}
			p := time.Unix(prev.ts, 0).In(loc)
			bs := time.Date(p.Year(), p.Month(), p.Day(), p.Hour(), 0, 0, 0, loc)
			acc := buckets[bs]
			if acc == nil {
				acc = &hourCleanBucket{start: bs}
				buckets[bs] = acc
			}
			acc.net += net
			acc.sec += float64(dt)
		}
	}

	valid := make([]*hourCleanBucket, 0, len(buckets))
	coveredSec := 0.0
	for _, b := range buckets {
		if b.sec >= 600 {
			valid = append(valid, b)
			coveredSec += b.sec
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].start.Before(valid[j].start) })
	out.CoveredHours = math.Round(coveredSec/36.0) / 100.0
	out.SampleEnough = out.CoveredHours >= autotuneColdStartHours

	// 日均净速率（回退口径与参考展示）。
	fromDate := nowInLoc.AddDate(0, 0, -(scenarioStatsWindowDays - 1)).Format("2006-01-02")
	winStart, _ := time.ParseInLocation("2006-01-02", fromDate, loc)
	dailyOK := false
	var sumNet sql.NullFloat64
	var minDateStr sql.NullString
	dErr := db.MetricsDB.QueryRow(`SELECT SUM(CASE WHEN COALESCE(requests_delta,0) > COALESCE(blocked_delta,0)
		THEN requests_delta - COALESCE(blocked_delta,0) ELSE 0 END), MIN(local_date)
		FROM metrics_daily_agg WHERE rule_id = ? AND local_date >= ?`, ruleID, fromDate).Scan(&sumNet, &minDateStr)
	if dErr == nil && sumNet.Valid {
		dailyOK = true
		start := winStart
		if minDateStr.Valid && minDateStr.String != "" {
			if md, perr := time.ParseInLocation("2006-01-02", minDateStr.String, loc); perr == nil && md.After(start) {
				start = md
			}
		}
		dSec := nowInLoc.Sub(start).Seconds()
		if dSec < 60 {
			dSec = 60
		}
		out.DailyAvgRPS = round2(sumNet.Float64 / dSec)
	}

	rates := make([]float64, 0, len(valid))
	for _, b := range valid {
		r := b.net / b.sec
		rates = append(rates, r)
		out.Points = append(out.Points, scenarioRatePoint{TS: b.start.Unix(), RPS: round2(r)})
	}
	if len(rates) > 0 && historyOK {
		sort.Float64s(rates)
		out.Method = TrafficAutotuneMethodP85
		out.P85RPS = round2(percentileLinear(rates, 0.85))
		out.Available = true
	} else if dailyOK {
		out.Method = TrafficAutotuneMethodDaily
		out.P85RPS = out.DailyAvgRPS
		out.Available = true
	} else if historyOK {
		// 指标通道正常但该站点近 7 天尚无流量记录：按 0 参考速率给初始低档建议，不伪装统计故障。
		out.Method = TrafficAutotuneMethodDaily
		out.Available = true
	} else {
		return out
	}

	out.SuggestedRPS = round2(out.P85RPS * autotuneSafetyMargin)
	out.SuggestedScale = SecurityScenarioScaleForRPS(out.SuggestedRPS)
	if out.SuggestedScale != models.SecurityScenarioScalePersonal &&
		out.SuggestedScale != models.SecurityScenarioScaleBusiness &&
		out.SuggestedScale != models.SecurityScenarioScaleHeavy {
		out.SuggestedScale = models.SecurityScenarioScaleBusiness
	}
	return out
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func percentileLinear(sortedVals []float64, q float64) float64 {
	if len(sortedVals) == 0 {
		return 0
	}
	if len(sortedVals) == 1 {
		return sortedVals[0]
	}
	pos := q * float64(len(sortedVals)-1)
	lo := int(pos)
	hi := lo + 1
	if hi >= len(sortedVals) {
		return sortedVals[lo]
	}
	frac := pos - float64(lo)
	return sortedVals[lo]*(1-frac) + sortedVals[hi]*frac
}

type scaleDecisionInput struct {
	CurrentScale   string
	SuggestedScale string
	SuggestedRPS   float64
	SampleEnough   bool
	LocalHour      int
	Locked         bool
	UpStreak       int
	DownStreak     int
}

type scaleDecision struct {
	Switch         bool
	TargetScale    string
	Reason         string
	NextUpStreak   int
	NextDownStreak int
}

func autotuneScaleRank(scale string) int {
	switch scale {
	case models.SecurityScenarioScalePersonal:
		return 0
	case models.SecurityScenarioScaleBusiness:
		return 1
	case models.SecurityScenarioScaleHeavy:
		return 2
	default:
		return -1
	}
}

// evaluateScaleTransition 纯防抖状态机：相邻档位参考线 20 / 60 RPS 按 ±20% 滞回，非对称确认周期。
func evaluateScaleTransition(in scaleDecisionInput) scaleDecision {
	curRank := autotuneScaleRank(in.CurrentScale)
	sugRank := autotuneScaleRank(in.SuggestedScale)
	if in.Locked {
		return scaleDecision{Reason: "locked"}
	}
	if curRank < 0 || sugRank < 0 {
		return scaleDecision{Reason: "hold_scale"}
	}
	if curRank == sugRank {
		return scaleDecision{TargetScale: in.CurrentScale, Reason: "consistent"}
	}
	if sugRank > curRank {
		// 升档：目标档下边界参考线（business=20 / heavy=60）+20% 才脱离滞回带。
		boundary := 20.0
		if in.SuggestedScale == models.SecurityScenarioScaleHeavy {
			boundary = 60.0
		}
		if in.SuggestedRPS < boundary*(1+autotuneHysteresisFactor) {
			return scaleDecision{Reason: "hysteresis"}
		}
		nextUp := in.UpStreak + 1
		if nextUp >= autotuneUpgradePeriods {
			return scaleDecision{Switch: true, TargetScale: in.SuggestedScale, Reason: "switch"}
		}
		return scaleDecision{Reason: "counting", NextUpStreak: nextUp}
	}
	// 降档：先查夜间禁降与冷启动禁降，再查 -20% 滞回（当前档下边界 20/60 的 0.8 倍以下才脱离滞回带）。
	if in.LocalHour >= 0 && in.LocalHour < 6 {
		return scaleDecision{Reason: "night"}
	}
	if !in.SampleEnough {
		return scaleDecision{Reason: "cold_start"}
	}
	curBoundary := 20.0
	if in.CurrentScale == models.SecurityScenarioScaleHeavy {
		curBoundary = 60.0
	}
	if in.SuggestedRPS >= curBoundary*(1-autotuneHysteresisFactor) {
		return scaleDecision{Reason: "hysteresis"}
	}
	nextDown := in.DownStreak + 1
	if nextDown >= autotuneDowngradePeriods {
		return scaleDecision{Switch: true, TargetScale: in.SuggestedScale, Reason: "switch"}
	}
	return scaleDecision{Reason: "counting", NextDownStreak: nextDown}
}

// ---- 运行态与回退历史持久化（原子文件写入，仅主节点写） ----

type trafficAutotuneSiteRuntime struct {
	UpStreak     int    `json:"up_streak"`
	DownStreak   int    `json:"down_streak"`
	AppliedScale string `json:"applied_scale,omitempty"`
	LastSwitchAt string `json:"last_switch_at,omitempty"`
}

type trafficAutotuneHistoryEntry struct {
	Time         string            `json:"time"`
	Source       string            `json:"source"` // auto | manual | revert
	ChangedSites int               `json:"changed_sites"`
	Reason       string            `json:"reason,omitempty"`
	BeforeScales map[string]string `json:"before_scales"`
}

type trafficAutotuneState struct {
	LastEvalAt string                                `json:"last_eval_at,omitempty"`
	Sites      map[string]trafficAutotuneSiteRuntime `json:"sites"`
	History    []trafficAutotuneHistoryEntry         `json:"history,omitempty"`
}

func scenarioAutotuneStatePath() string {
	dir := strings.TrimSpace(scenarioAutotuneStateDir())
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, autotuneStateFileName)
}

func loadTrafficAutotuneState() trafficAutotuneState {
	st := trafficAutotuneState{Sites: map[string]trafficAutotuneSiteRuntime{}}
	path := scenarioAutotuneStatePath()
	if path == "" {
		return st
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	var loaded trafficAutotuneState
	if json.Unmarshal(data, &loaded) != nil {
		return st
	}
	if loaded.Sites == nil {
		loaded.Sites = map[string]trafficAutotuneSiteRuntime{}
	}
	if len(loaded.History) > autotuneHistoryKeep {
		loaded.History = loaded.History[len(loaded.History)-autotuneHistoryKeep:]
	}
	return loaded
}

func saveTrafficAutotuneState(st trafficAutotuneState) error {
	path := scenarioAutotuneStatePath()
	if path == "" {
		return nil
	}
	if st.Sites == nil {
		st.Sites = map[string]trafficAutotuneSiteRuntime{}
	}
	if len(st.History) > autotuneHistoryKeep {
		st.History = st.History[len(st.History)-autotuneHistoryKeep:]
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomicSynced(path, data, 0o600)
}

func pushTrafficAutotuneHistory(st *trafficAutotuneState, entry trafficAutotuneHistoryEntry) {
	if st.Sites == nil {
		st.Sites = map[string]trafficAutotuneSiteRuntime{}
	}
	st.History = append(st.History, entry)
	if len(st.History) > autotuneHistoryKeep {
		st.History = append([]trafficAutotuneHistoryEntry(nil), st.History[len(st.History)-autotuneHistoryKeep:]...)
	}
}

func popTrafficAutotuneRevert(st *trafficAutotuneState) trafficAutotuneHistoryEntry {
	if st == nil || len(st.History) == 0 {
		return trafficAutotuneHistoryEntry{}
	}
	idx := len(st.History) - 1
	entry := st.History[idx]
	st.History = st.History[:idx]
	return entry
}

// ---- 意图参数中的预估模式与对外服务接口 ----

func scenarioTrafficAutotuneMode(intent models.SecurityScenarioIntent) string {
	raw, ok := intent.Params[models.SecurityScenarioCC]
	if !ok || len(raw) == 0 {
		return TrafficAutotuneModeOff
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return TrafficAutotuneModeOff
	}
	var mode string
	if b, ok := m["traffic_autotune_mode"]; ok {
		_ = json.Unmarshal(b, &mode)
	}
	switch mode {
	case TrafficAutotuneModeAdvise, TrafficAutotuneModeAuto:
		return mode
	default:
		return TrafficAutotuneModeOff
	}
}

// trafficAutotuneLicensed 本地授权位门控：只读 entitlement.FeatureEnabled（纯本地验签结果），
// 不检查 CloudOptIn / AgentToken，离线授权包同样生效。
func trafficAutotuneLicensed() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureTrafficAutotune)
}

func writeSiteManualScale(sites map[string]json.RawMessage, caddyID, scale string) {
	entryMap := map[string]any{}
	if raw, ok := sites[caddyID]; ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &entryMap)
	}
	if scale == "" {
		delete(entryMap, "scale")
	} else {
		entryMap["scale"] = scale
	}
	if len(entryMap) == 0 {
		delete(sites, caddyID)
		return
	}
	b, _ := json.Marshal(entryMap)
	sites[caddyID] = b
}

func siteManualScale(sites map[string]json.RawMessage, caddyID string) string {
	raw, ok := sites[caddyID]
	if !ok || len(raw) == 0 {
		return ""
	}
	var m struct {
		Scale string `json:"scale"`
	}
	_ = json.Unmarshal(raw, &m)
	return m.Scale
}

// GetTrafficAutotuneView 组装智能流量预估面板视图（只读，零写库、零重载）。
func GetTrafficAutotuneView(caddyID string, now time.Time) (map[string]any, error) {
	state, err := loadScenarioCurrentState()
	if err != nil {
		return nil, err
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return nil, err
	}
	intent = intent.Normalized()
	storedMode := scenarioTrafficAutotuneMode(intent)
	licensed := trafficAutotuneLicensed()
	mode := storedMode
	licenseFallback := storedMode != TrafficAutotuneModeOff && !licensed
	if licenseFallback {
		// 无授权时不按预估自动调参，视图如实展示回落标记与固定档位运行。
		mode = TrafficAutotuneModeOff
	}

	st := loadTrafficAutotuneState()
	strength, _ := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
	mult := strength.CCMultiplier
	if mult <= 0 {
		mult = 1
	}

	sitesOut := make([]map[string]any, 0)
	tierSites := map[string][]string{
		models.SecurityScenarioScalePersonal: {},
		models.SecurityScenarioScaleBusiness: {},
		models.SecurityScenarioScaleHeavy:    {},
	}
	summary := map[string]int{"personal": 0, "business": 0, "heavy": 0, "pending": 0}
	var selectedPoints []scenarioRatePoint
	var selectedTimeline map[string]any

	for i := range state.sites {
		site := state.sites[i]
		if site.Protocol != "http" || !state.inScope(site, intent) {
			continue
		}
		est := computeSiteCleanTrafficEstimate(site.CaddyID, now)
		curScale, source, _, err := scenarioSiteScale(site, intent, state.siteEstimate(site.CaddyID))
		if err != nil {
			curScale = models.SecurityScenarioScalePersonal
		}
		// 当前引擎实际运行阈值：按站点实际绑定的托管策略行读取 cc_rps_limit。
		curRPSThreshold := 0
		pols := GetSecurityPoliciesForRule(site.CaddyID)
		managedRow := false
		for _, p := range pols {
			if p == nil || !p.CCDetectEnabled {
				continue
			}
			// 托管 CC 行优先于其它自建行（共享行绑定在站点上）。
			if curRPSThreshold == 0 || p.CCRPSLimit > 0 {
				curRPSThreshold = p.CCRPSLimit
			}
			managedRow = true
		}
		if !managedRow {
			prof, _ := SecurityScenarioScaleProfileFor(curScale, 1)
			curRPSThreshold = int(math.Round(float64(prof.RPSLimit) * mult))
		}
		suggestedBaseProf, _ := SecurityScenarioScaleProfileFor(est.SuggestedScale, 1)
		suggestedThreshold := int(math.Round(float64(suggestedBaseProf.RPSLimit) * mult))

		locked := siteManualScale(intent.Sites, site.CaddyID) != "" || source == ScenarioScaleSourceManual
		status := "consistent"
		switch {
		case !est.SampleEnough && est.Available:
			status = "warming_up"
			if curScale != est.SuggestedScale {
				status = "warming_up"
			}
		case curScale != est.SuggestedScale:
			if locked {
				status = "locked"
			} else {
				status = "pending"
			}
		case locked:
			status = "locked"
		}
		if status == "pending" {
			summary["pending"]++
		}
		switch curScale {
		case models.SecurityScenarioScaleBusiness:
			summary["business"]++
			tierSites[models.SecurityScenarioScaleBusiness] = append(tierSites[models.SecurityScenarioScaleBusiness], scenarioSiteDisplayName(site))
		case models.SecurityScenarioScaleHeavy:
			summary["heavy"]++
			tierSites[models.SecurityScenarioScaleHeavy] = append(tierSites[models.SecurityScenarioScaleHeavy], scenarioSiteDisplayName(site))
		default:
			summary["personal"]++
			tierSites[models.SecurityScenarioScalePersonal] = append(tierSites[models.SecurityScenarioScalePersonal], scenarioSiteDisplayName(site))
		}

		item := map[string]any{
			"site_id":             site.ID,
			"caddy_id":            site.CaddyID,
			"name":                scenarioSiteDisplayName(site),
			"domain":              site.Domain,
			"current_scale":       curScale,
			"scale_source":        source,
			"locked":              locked,
			"current_rps_limit":   curRPSThreshold,
			"suggested_scale":     est.SuggestedScale,
			"suggested_rps":       est.SuggestedRPS,
			"suggested_rps_limit": suggestedThreshold,
			"p85_rps":             est.P85RPS,
			"daily_avg_rps":       est.DailyAvgRPS,
			"covered_hours":       est.CoveredHours,
			"sample_enough":       est.SampleEnough,
			"method":              est.Method,
			"stats_available":     est.Available,
			"status":              status,
		}
		sitesOut = append(sitesOut, item)
		if caddyID != "" && site.CaddyID == caddyID {
			selectedPoints = est.Points
			selectedTimeline = map[string]any{
				"caddy_id":            site.CaddyID,
				"points":              est.Points,
				"current_rps_limit":   curRPSThreshold,
				"suggested_rps_limit": suggestedThreshold,
			}
		}
	}
	if selectedPoints == nil {
		selectedPoints = []scenarioRatePoint{}
	}
	history := st.History
	if history == nil {
		history = []trafficAutotuneHistoryEntry{}
	}
	out := map[string]any{
		"licensed":         licensed,
		"mode":             mode,
		"stored_mode":      storedMode,
		"license_fallback": licenseFallback,
		"last_eval_at":     st.LastEvalAt,
		"stats_available":  state.statsAvailable,
		"summary":          summary,
		"tier_sites":       tierSites,
		"sites":            sitesOut,
		"history":          history,
	}
	if selectedTimeline != nil {
		out["timeline"] = selectedTimeline
	} else {
		out["timeline"] = map[string]any{"points": selectedPoints, "current_rps_limit": 0, "suggested_rps_limit": 0}
	}
	return out, nil
}

func scenarioSiteDisplayName(site scenarioSite) string {
	if strings.TrimSpace(site.Name) != "" {
		return site.Name
	}
	if strings.TrimSpace(site.Domain) != "" {
		return site.Domain
	}
	return site.CaddyID
}

// UpdateTrafficAutotuneMode 保存智能流量预估模式（off/advise/auto），无授权拒绝开启非 off 模式。
func UpdateTrafficAutotuneMode(mode string, userID int64) (map[string]any, error) {
	if mode != TrafficAutotuneModeOff && mode != TrafficAutotuneModeAdvise && mode != TrafficAutotuneModeAuto {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"traffic_autotune_mode"}}
	}
	if mode != TrafficAutotuneModeOff && !trafficAutotuneLicensed() {
		return nil, &ValidationError{Key: "security.trafficAutotuneLicenseRequired"}
	}
	// 基于 resolveIntent 补齐后的完整开关意图改 params，避免缺键按 DefaultOn 误动其它场景开关。
	curState, err := loadScenarioCurrentState()
	if err != nil {
		return nil, err
	}
	intent := curState.intent.Normalized()
	ccParams := map[string]json.RawMessage{}
	if raw, ok := intent.Params[models.SecurityScenarioCC]; ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &ccParams)
	}
	if mode == TrafficAutotuneModeOff {
		delete(ccParams, "traffic_autotune_mode")
	} else {
		mb, _ := json.Marshal(mode)
		ccParams["traffic_autotune_mode"] = mb
	}
	// 参数校验器允许本扩展键；写入前走场景统一应用通道持久化与下发。
	cb, err := json.Marshal(ccParams)
	if err != nil {
		return nil, err
	}
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	intent.Params[models.SecurityScenarioCC] = cb
	if _, err := ApplySecurityScenarios(intent, false, userID); err != nil {
		return nil, err
	}
	return GetTrafficAutotuneView("", time.Now())
}

// ApplyTrafficAutotuneAction 执行预估建议应用（单站或全部非锁定站）、解锁单站或回退上次切档。
func ApplyTrafficAutotuneAction(action, targetCaddyID string, userID int64) (map[string]any, error) {
	if action != "apply_suggested" && action != "unlock_site" && action != "revert" {
		return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"action"}}
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return nil, err
	}
	intent = intent.Normalized()
	if intent.Sites == nil {
		intent.Sites = map[string]json.RawMessage{}
	}
	st := loadTrafficAutotuneState()
	now := time.Now()

	switch action {
	case "unlock_site":
		if strings.TrimSpace(targetCaddyID) == "" {
			return nil, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"caddy_id"}}
		}
		before := siteManualScale(intent.Sites, targetCaddyID)
		writeSiteManualScale(intent.Sites, targetCaddyID, "")
		st.Sites[targetCaddyID] = trafficAutotuneSiteRuntime{}
		if _, err := ApplySecurityScenarios(intent, false, userID); err != nil {
			return nil, err
		}
		pushTrafficAutotuneHistory(&st, trafficAutotuneHistoryEntry{
			Time: now.Format(time.RFC3339), Source: "manual", ChangedSites: 1, Reason: "unlock",
			BeforeScales: map[string]string{targetCaddyID: before},
		})
		_ = saveTrafficAutotuneState(st)
	case "revert":
		stBefore := loadTrafficAutotuneState()
		last := popTrafficAutotuneRevert(&st)
		if last.Time == "" {
			return GetTrafficAutotuneView("", now)
		}
		appliedCount := 0
		for cid, prevScale := range last.BeforeScales {
			if strings.TrimSpace(prevScale) == "" {
				continue // 兼容旧状态文件中误记的空串快照：不把空串写回档位
			}
			rt := st.Sites[cid]
			rt.AppliedScale = prevScale
			rt.UpStreak = 0
			rt.DownStreak = 0
			st.Sites[cid] = rt
			if last.Source == "auto" {
				// auto 切档回退：恢复运行态 AppliedScale 并去掉手动档锁定，
				// 让 applyTrafficAutotuneRuntimeEstimates 能把恢复档覆盖到估算 Scale。
				writeSiteManualScale(intent.Sites, cid, "")
			} else {
				writeSiteManualScale(intent.Sites, cid, prevScale)
			}
			appliedCount++
		}
		if appliedCount == 0 {
			_ = saveTrafficAutotuneState(st)
			return GetTrafficAutotuneView("", now)
		}
		// 先持久化运行态状态（Apply 内部 loadScenarioCurrentState 从磁盘重读它切绑规模行）。
		if err := saveTrafficAutotuneState(st); err != nil {
			return nil, err
		}
		if _, err := ApplySecurityScenarios(intent, false, userID); err != nil {
			// 应用失败回滚运行态文件（stBefore 含未弹出的完整历史），避免丢历史或半提交档位。
			_ = saveTrafficAutotuneState(stBefore)
			return nil, err
		}
	default: // apply_suggested
		if !trafficAutotuneLicensed() {
			return nil, &ValidationError{Key: "security.trafficAutotuneLicenseRequired"}
		}
		state, err := loadScenarioCurrentState()
		if err != nil {
			return nil, err
		}
		before := map[string]string{}
		for i := range state.sites {
			site := state.sites[i]
			if site.Protocol != "http" || !state.inScope(site, intent) {
				continue
			}
			if targetCaddyID != "" && site.CaddyID != targetCaddyID {
				continue
			}
			if targetCaddyID == "" && siteManualScale(intent.Sites, site.CaddyID) != "" {
				continue // 全部应用跳过手动锁定站点；单站显式应用允许覆盖
			}
			est := computeSiteCleanTrafficEstimate(site.CaddyID, now)
			if !est.Available {
				continue
			}
			before[site.CaddyID] = siteManualScale(intent.Sites, site.CaddyID)
			writeSiteManualScale(intent.Sites, site.CaddyID, est.SuggestedScale)
			rt := st.Sites[site.CaddyID]
			rt.UpStreak = 0
			rt.DownStreak = 0
			rt.AppliedScale = est.SuggestedScale
			rt.LastSwitchAt = now.Format(time.RFC3339)
			st.Sites[site.CaddyID] = rt
		}
		if len(before) == 0 {
			return GetTrafficAutotuneView("", now)
		}
		if _, err := ApplySecurityScenarios(intent, false, userID); err != nil {
			return nil, err
		}
		pushTrafficAutotuneHistory(&st, trafficAutotuneHistoryEntry{
			Time: now.Format(time.RFC3339), Source: "manual", ChangedSites: len(before), Reason: "apply_suggested",
			BeforeScales: before,
		})
		_ = saveTrafficAutotuneState(st)
	}
	return GetTrafficAutotuneView("", now)
}

// evaluateTrafficAutotunePatrol 巡检子步骤核心（主节点调用）：
// 每轮更新 LastEvalAt；auto 模式下且具备离线 traffic_autotune 授权时运行防抖状态机，
// 到切档条件时改写 AppliedScale 并经 ApplySecurityScenarios 下发；无授权但存着非 off 模式时
// 自动安全降级回 off（固定档位模板，防护不中断）。返回本轮自动切档站点数。
func evaluateTrafficAutotunePatrol(now time.Time) (int, error) {
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return 0, err
	}
	intent = intent.Normalized()
	storedMode := scenarioTrafficAutotuneMode(intent)
	licensed := trafficAutotuneLicensed()

	st := loadTrafficAutotuneState()

	if storedMode != TrafficAutotuneModeOff && !licensed {
		// 授权失效自动降级：关闭自动预估并固定当前运行档位（防护不中断）。
		if _, err := UpdateTrafficAutotuneMode(TrafficAutotuneModeOff, 0); err != nil {
			return 0, err
		}
		_ = saveTrafficAutotuneState(st)
		return 0, nil
	}
	if storedMode == TrafficAutotuneModeOff {
		// 关闭预估时不写运行态文件、不改配置。
		return 0, nil
	}
	st.LastEvalAt = now.In(CurrentLocation()).Format(time.RFC3339)

	switched := 0
	if storedMode == TrafficAutotuneModeAuto && licensed {
		// scale_mode=off/manual 时规模档位不交给自动调优，巡检不切档、不告警、不写切档历史。
		if sm := scenarioCCScaleMode(intent); sm == "off" || sm == "manual" {
			return 0, saveTrafficAutotuneState(st)
		}
		state, err := loadScenarioCurrentState()
		if err != nil {
			return 0, err
		}
		localHour := now.In(CurrentLocation()).Hour()
		before := map[string]string{}
		changedSites := 0
		evaluatedCount := 0
		switchItems := make([]autotuneScaleSwitchItem, 0, 4)
		for i := range state.sites {
			site := state.sites[i]
			if site.Protocol != "http" || !state.inScope(site, intent) {
				continue
			}
			est := computeSiteCleanTrafficEstimate(site.CaddyID, now)
			if !est.Available {
				continue
			}
			evaluatedCount++
			// 当前实际运行规模档：按站点当前绑定的托管规模行或解析档位对比。
			curScale, source, _, err := scenarioSiteScale(site, intent, state.siteEstimate(site.CaddyID))
			if err != nil {
				continue
			}
			rt := st.Sites[site.CaddyID]
			if curEff := rt.AppliedScale; curEff != "" && source != ScenarioScaleSourceManual {
				curScale = curEff
			}
			manualScale := siteManualScale(intent.Sites, site.CaddyID)
			dec := evaluateScaleTransition(scaleDecisionInput{
				CurrentScale:   curScale,
				SuggestedScale: est.SuggestedScale,
				SuggestedRPS:   est.SuggestedRPS,
				SampleEnough:   est.SampleEnough,
				LocalHour:      localHour,
				Locked:         manualScale != "",
				UpStreak:       rt.UpStreak,
				DownStreak:     rt.DownStreak,
			})
			rt.UpStreak = dec.NextUpStreak
			rt.DownStreak = dec.NextDownStreak
			if dec.Switch {
				if _, exists := before[site.CaddyID]; !exists {
					// 记录切档前实际生效规模档（能进切档的站点 manualScale 恒为空串）。
					before[site.CaddyID] = curScale
				}
				switchItems = append(switchItems, autotuneScaleSwitchItem{
					SiteLabel:    scenarioSiteDisplayName(site),
					FromScale:    curScale,
					ToScale:      dec.TargetScale,
					SuggestedRPS: est.SuggestedRPS,
				})
				rt.AppliedScale = dec.TargetScale
				rt.LastSwitchAt = now.In(CurrentLocation()).Format(time.RFC3339)
				changedSites++
			}
			st.Sites[site.CaddyID] = rt
		}
		if changedSites > 0 {
			pushTrafficAutotuneHistory(&st, trafficAutotuneHistoryEntry{
				Time: now.In(CurrentLocation()).Format(time.RFC3339), Source: "auto",
				ChangedSites: changedSites, Reason: "auto_switch", BeforeScales: before,
			})
		}
		// 先持久化 AppliedScale 状态，再走统一场景应用（内部 loadScenarioCurrentState 读取它切绑规模行）。
		if err := saveTrafficAutotuneState(st); err != nil {
			return 0, err
		}
		if changedSites > 0 {
			appliedRes, applyErr := ApplySecurityScenarios(intent, false, 0)
			if applyErr != nil {
				return 0, applyErr
			}
			// 自动切档落完整操作审计：评估站点数、逐站升降级档位与参考速率、策略重绑定计数与目标。
			recordTrafficAutotuneSwitchAudit(evaluatedCount, switchItems, appliedRes)
			publishTrafficAutotuneSwitchNotification(switchItems)
			switched = changedSites
		}
		return switched, nil
	}
	return 0, saveTrafficAutotuneState(st)
}

type autotuneScaleSwitchItem struct {
	SiteLabel    string
	FromScale    string
	ToScale      string
	SuggestedRPS float64
}

// autotuneNotifyPublish 通知总线发布入口（测试可注入捕获以验证字段契约而不触发真实外部投递）。
var autotuneNotifyPublish = notify.Publish

// publishTrafficAutotuneSwitchNotification 自动切档下发成功后发布「站点规模评估变动」合并通知：
// 每轮巡检最多一条，明细复用已登记的审计档位中文母本键渲染，不在代码里写硬编码中文标签。
func publishTrafficAutotuneSwitchNotification(items []autotuneScaleSwitchItem) {
	if len(items) == 0 {
		return
	}
	limit := len(items)
	if limit > 10 {
		limit = 10
	}
	parts := make([]string, 0, limit)
	for _, it := range items[:limit] {
		parts = append(parts, FormatAuditDetail(AuditTextPart("audit.autotuneSwitchItem", AuditRawPart(it.SiteLabel),
			scenarioScaleAuditLabelPart(it.FromScale), scenarioScaleAuditLabelPart(it.ToScale), int(math.Round(it.SuggestedRPS)))).Text())
	}
	summary := strings.Join(parts, "；")
	autotuneNotifyPublish(notify.Event{
		Type:  notify.EvtSiteScaleEvalChanged,
		Level: notify.LevelWarn,
		Fields: map[string]string{
			"1": strconv.Itoa(len(items)),
			"2": summary,
		},
	})
}

// recordTrafficAutotuneSwitchAudit 由自动流量预估巡检在发生切档应用后调用，把评估规模与站点升降级
// 明细写入操作审计（键 + 参数存储，前端按语言渲染）；Caddy 重载审计另由重载方法自动落盘。
func recordTrafficAutotuneSwitchAudit(evaluated int, items []autotuneScaleSwitchItem, res *SecurityScenarioApplyResult) {
	parts := []AuditPart{AuditTextPart("audit.autotuneSwitchSummary", evaluated, len(items))}
	limit := len(items)
	if limit > 10 {
		limit = 10
	}
	for i := range limit {
		it := items[i]
		parts = append(parts, AuditTextPart("audit.autotuneSwitchItem", AuditRawPart(it.SiteLabel),
			scenarioScaleAuditLabelPart(it.FromScale), scenarioScaleAuditLabelPart(it.ToScale), int(math.Round(it.SuggestedRPS))))
	}
	detail := FormatAuditDetail(parts...)
	if res != nil {
		nBind, nUnbind := 0, 0
		bindNames := []string{}
		seen := map[string]bool{}
		for _, a := range res.Actions {
			if a.Op == ScenarioActionBind {
				nBind++
				if a.Name != "" && !seen[a.Name] {
					seen[a.Name] = true
					bindNames = append(bindNames, a.Name)
				}
			} else if a.Op == ScenarioActionUnbind {
				nUnbind++
			}
		}
		detail = AppendAuditDetail(detail, AuditTextPart("audit.scenarioBindDelta", nBind, nUnbind))
		if len(bindNames) > 0 {
			sort.Strings(bindNames)
			detail = AppendAuditDetail(detail, AuditTextPart("audit.scenarioRebindTargets", strings.Join(bindNames, "、")))
		}
	}
	RecordAuditLog("system", "更新", "场景防护", detail, "")
}

// applyTrafficAutotuneRuntimeEstimates 在场景组装现状估算后，把 auto 模式下非手动锁定站点
// 的 AppliedScale 覆盖到估算 Scale 上，保证任何手动 apply 都保持自动切档结果不跳变。
func applyTrafficAutotuneRuntimeEstimates(state *scenarioCurrentState) {
	if state == nil {
		return
	}
	intent := state.intent
	mode := scenarioTrafficAutotuneMode(intent)
	if mode != TrafficAutotuneModeAuto || !trafficAutotuneLicensed() {
		return
	}
	st := loadTrafficAutotuneState()
	for cid, rt := range st.Sites {
		if rt.AppliedScale == "" || siteManualScale(intent.Sites, cid) != "" {
			continue
		}
		est, ok := state.estimates[cid]
		if !ok {
			est = scenarioTrafficEstimate{Available: true, RPS: 0}
		}
		est.Scale = rt.AppliedScale
		state.estimates[cid] = est
	}
}
