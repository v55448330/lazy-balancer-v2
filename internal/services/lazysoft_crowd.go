package services

// LazySoft 众包情报上报：把本节点观察到的「已拦截」公网来源 IP 脱敏后报给云端，
// 参与跨租户交叉印证。三条不变量：
//   - 默认关闭，只有用户在本节点上明确自愿、且授权含该特性时才工作；
//   - 只报自愿之后发生的观测（水位落在自愿时刻的最后一条事件上，不追溯）；
//   - 上报体只有来源 IP、攻击类别、规则号、命中数与观测时间——域名、URI、
//     请求头/体永不离开节点；IPv6 归一为 /64 网络地址。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// crowdReportBatchLimit 单轮读取的事件行数上限：积压再多也分批上报，每批
// 处理完把水位推进到本批最后一条，下一轮接着报，不丢不重。
const crowdReportBatchLimit = 2000

// ErrLazySoftCrowdUnavailable 当前节点不能参与众包：授权不含该特性或未激活。
var ErrLazySoftCrowdUnavailable = errors.New("当前授权不支持众包情报上报")

// CrowdTelemetryState 众包上报的开关与进度（节点本地）。
type CrowdTelemetryState struct {
	OptIn        bool   `json:"opt_in"`
	Licensed     bool   `json:"licensed"`
	Eligible     bool   `json:"eligible"`
	LastReportAt string `json:"last_report_at"`
	LastAccepted int    `json:"last_accepted"`
	LastSkipped  int    `json:"last_skipped"`
	Watermark    int64  `json:"-"`
}

func crowdTelemetryLicensed() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureCrowdTelemetry)
}

// crowdTelemetryEligible 授权含该特性、节点有云端凭据、机器指纹可取（上报者
// 身份由指纹散列得到）。
func crowdTelemetryEligible() bool {
	return crowdTelemetryLicensed() &&
		strings.TrimSpace(entitlement.AgentToken()) != "" &&
		strings.TrimSpace(entitlement.Fingerprint()) != ""
}

// CrowdTelemetryStatus 读取开关与进度。
func CrowdTelemetryStatus() CrowdTelemetryState {
	state := CrowdTelemetryState{Licensed: crowdTelemetryLicensed(), Eligible: crowdTelemetryEligible()}
	database := db.GetDB()
	if database == nil {
		return state
	}
	var optIn int
	err := database.QueryRow(`SELECT COALESCE(opt_in,0), COALESCE(watermark,0), COALESCE(last_report_at,''), COALESCE(last_accepted,0), COALESCE(last_skipped,0) FROM lazysoft_crowd_state WHERE id=1`).
		Scan(&optIn, &state.Watermark, &state.LastReportAt, &state.LastAccepted, &state.LastSkipped)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		Logf("warn", "读取众包上报状态失败: %v", err)
	}
	state.OptIn = optIn == 1
	return state
}

// SetCrowdTelemetryOptIn 用户自愿开关。开启需要节点具备资格；开启时水位落在
// 此刻最后一条事件上——同意之前的观测不上报。
func SetCrowdTelemetryOptIn(optIn bool) error {
	if optIn && !crowdTelemetryEligible() {
		return ErrLazySoftCrowdUnavailable
	}
	if err := setCrowdOptInRaw(optIn); err != nil {
		return err
	}
	// 业务开关与调度开关同源：写入后立即对齐任务调度（读库值，不信任入参）。
	applyBusinessTaskLoop(CrowdTelemetryTaskID, optIn)
	return nil
}

// setCrowdOptInRaw 不看资格直接写开关（供开关本身与测试缝使用）。
func setCrowdOptInRaw(optIn bool) error {
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	if !optIn {
		_, err := database.Exec(`UPDATE lazysoft_crowd_state SET opt_in=0 WHERE id=1`)
		return err
	}
	_, err := database.Exec(`UPDATE lazysoft_crowd_state SET opt_in=1, watermark=? WHERE id=1`, latestSecurityEventID())
	return err
}

// latestSecurityEventID 指标库里最后一条安全事件的 id（指标库未装配时为 0）。
func latestSecurityEventID() int64 {
	if db.MetricsDB == nil {
		return 0
	}
	var id int64
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_events`).Scan(&id); err != nil {
		Logf("warn", "读取安全事件水位失败: %v", err)
	}
	return id
}

// crowdTelemetryScheduleState 众包任务的调度门：用户已自愿且节点具备资格。
// 读库失败返回 known=false（调度面保持上一次生效态，不得把读失败固化成关闭）。
func crowdTelemetryScheduleState() (enabled, known bool) {
	database := db.GetDB()
	if database == nil {
		return false, false
	}
	var optIn int
	if err := database.QueryRow(`SELECT COALESCE(opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, true
		}
		logScheduleReadFailure("schedule-read-crowd-opt-in", err)
		return false, false
	}
	logScheduleReadRecovered("schedule-read-crowd-opt-in")
	return optIn == 1 && crowdTelemetryEligible(), true
}

// crowdObservation 一条待归组的拦截观测。
type crowdObservation struct {
	id        int64
	clientIP  string
	eventType string
	ruleID    string
	eventTime string
}

// runCrowdTelemetryReport 众包上报任务体：读水位之后已拦截的事件 → 过滤脱敏
// → 归组 → 上报 → 推进水位。云端失败时水位不动，下一轮补报。
func runCrowdTelemetryReport(ctx context.Context) error {
	if err := updateRunWriteGate(ctx); err != nil {
		return err
	}
	state := CrowdTelemetryStatus()
	if !state.OptIn || !state.Eligible {
		return taskengine.ErrTaskSkipped
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return err
	}
	observations, err := loadCrowdObservations(state.Watermark, crowdReportBatchLimit)
	if err != nil {
		return err
	}
	maxID := state.Watermark
	for _, observation := range observations {
		if observation.id > maxID {
			maxID = observation.id
		}
	}
	items, _ := groupCrowdObservations(observations)
	if len(items) == 0 {
		if maxID != state.Watermark {
			// 读到的都是不该上报的（内网/畸形来源）：水位照常前进，不反复扫描。
			if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET watermark=? WHERE id=1`, maxID); err != nil {
				return err
			}
		}
		TaskLogf("crowd-telemetry-report", "report", "没有可上报的新增拦截观测")
		return nil
	}
	summary, err := client.ReportCrowd(ctx, crowdReporterHash(entitlement.Fingerprint()), items)
	if err != nil {
		return fmt.Errorf("上报众包情报失败: %w", err)
	}
	if db.DB == nil {
		return errors.New("数据库未初始化")
	}
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET watermark=?, last_report_at=?, last_accepted=?, last_skipped=? WHERE id=1`,
		maxID, time.Now().UTC().Format(crsTimeLayout), summary.Accepted, summary.Skipped); err != nil {
		return err
	}
	TaskLogf("crowd-telemetry-report", "report", "已上报 %d 组拦截观测（云端接收 %d，跳过 %d）", len(items), summary.Accepted, summary.Skipped)
	return nil
}

// loadCrowdObservations 读取水位之后已拦截的事件（按 id 升序，至多 limit 行）。
func loadCrowdObservations(afterID int64, limit int) ([]crowdObservation, error) {
	if db.MetricsDB == nil {
		return nil, nil
	}
	rows, err := db.MetricsDB.Query(`SELECT id, COALESCE(client_ip,''), COALESCE(event_type,''), COALESCE(rule_triggered,''), COALESCE(event_time,'')
		FROM security_events WHERE id > ? AND action='blocked' AND client_ip <> '' ORDER BY id LIMIT ?`, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("读取安全事件失败: %w", err)
	}
	defer rows.Close()
	var observations []crowdObservation
	for rows.Next() {
		var observation crowdObservation
		if err := rows.Scan(&observation.id, &observation.clientIP, &observation.eventType, &observation.ruleID, &observation.eventTime); err != nil {
			return nil, fmt.Errorf("读取安全事件失败: %w", err)
		}
		observations = append(observations, observation)
	}
	return observations, rows.Err()
}

// groupCrowdObservations 过滤并归组：内网、回环、链路本地、组播与畸形来源
// 不上报；IPv6 归一为 /64；同（来源 IP、类别、规则号）合并命中数。
func groupCrowdObservations(observations []crowdObservation) ([]LazySoftCrowdReportItem, int) {
	groups := map[string]*LazySoftCrowdReportItem{}
	skipped := 0
	for _, observation := range observations {
		source, ok := crowdSourceIP(observation.clientIP)
		if !ok {
			skipped++
			continue
		}
		item := LazySoftCrowdReportItem{SourceIP: source, Category: crowdCategory(observation.eventType), RuleID: strings.TrimSpace(observation.ruleID), HitCount: 1}
		if observed, err := time.ParseInLocation(crsTimeLayout, observation.eventTime, time.UTC); err == nil {
			item.ObservedAt = observed.Format(time.RFC3339)
		}
		key := source + "\x00" + item.Category + "\x00" + item.RuleID
		if group := groups[key]; group != nil {
			group.HitCount++
			continue
		}
		groups[key] = &item
	}
	items := make([]LazySoftCrowdReportItem, 0, len(groups))
	for _, group := range groups {
		items = append(items, *group)
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].SourceIP != items[j].SourceIP {
			return items[i].SourceIP < items[j].SourceIP
		}
		if items[i].Category != items[j].Category {
			return items[i].Category < items[j].Category
		}
		return items[i].RuleID < items[j].RuleID
	})
	return items, skipped
}

// crowdSourceIP 来源 IP 的可上报形态：公网单播地址原样（IPv4），IPv6 取 /64
// 网络地址；其余来源返回 false。
func crowdSourceIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return "", false
	}
	if addr.Is4() {
		return addr.String(), true
	}
	return netip.PrefixFrom(addr, 64).Masked().Addr().String(), true
}

// crowdCategory 安全事件类型 → 上报类别（与云端默认词表同形：<类型>-block）。
func crowdCategory(eventType string) string {
	switch eventType {
	case "", "waf":
		return "waf-block"
	case "tcp":
		return "tcp-block"
	case "cc":
		return "cc-block"
	}
	return eventType + "-block"
}

// crowdReporterHash 上报者身份：机器指纹的 SHA-256 散列——云端据此区分独立
// 上报者，原始指纹不出节点。
func crowdReporterHash(fingerprint string) string {
	sum := sha256.Sum256([]byte("lazysoft-node:" + strings.TrimSpace(fingerprint)))
	return hex.EncodeToString(sum[:])
}
