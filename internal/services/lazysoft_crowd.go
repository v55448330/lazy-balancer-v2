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
	"sync"
	"sync/atomic"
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

// CrowdConsentTextVersion 当前众包隐私授权文本的版本：前端中英文案与它一一对应，
// 文案实质性变更时递增，节点据此要求用户重新确认。
const CrowdConsentTextVersion = "v1"

// CrowdConsentRecord 一次同意的记录：文本版本、时间与界面语言。
type CrowdConsentRecord struct {
	Version     string `json:"version"`
	ConsentedAt string `json:"consented_at"`
	Locale      string `json:"locale"`
}

// CrowdConsentView 面板读取的同意状态：当前要求的文本版本与本机最近一次同意。
type CrowdConsentView struct {
	TextVersion string              `json:"text_version"`
	Consented   *CrowdConsentRecord `json:"consented"`
}

// CrowdTelemetryState 众包上报的开关与进度（节点本地）。
type CrowdTelemetryState struct {
	OptIn        bool               `json:"opt_in"`
	Licensed     bool               `json:"licensed"`
	Eligible     bool               `json:"eligible"`
	LastReportAt string             `json:"last_report_at"`
	LastAccepted int                `json:"last_accepted"`
	LastSkipped  int                `json:"last_skipped"`
	Consent      CrowdConsentRecord `json:"consent"`
	Region       string             `json:"region,omitempty"`
	ConsentStale bool               `json:"consent_stale"`
	Watermark    int64              `json:"-"`
}

func crowdTelemetryLicensed() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureCrowdTelemetry)
}

// crowdTelemetryEligible 云服务已开启、授权含该特性、节点有云端凭据、机器指纹可取
// （上报者身份由指纹散列得到）。
func crowdTelemetryEligible() bool {
	return CloudOptIn() && crowdTelemetryLicensed() &&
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
	err := database.QueryRow(`SELECT COALESCE(opt_in,0), COALESCE(watermark,0), COALESCE(last_report_at,''), COALESCE(last_accepted,0), COALESCE(last_skipped,0),
		COALESCE(consent_version,''), COALESCE(consented_at,''), COALESCE(consent_locale,''), COALESCE(region,'') FROM lazysoft_crowd_state WHERE id=1`).
		Scan(&optIn, &state.Watermark, &state.LastReportAt, &state.LastAccepted, &state.LastSkipped,
			&state.Consent.Version, &state.Consent.ConsentedAt, &state.Consent.Locale, &state.Region)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		Logf("warn", "读取众包上报状态失败: %v", err)
	}
	state.OptIn = optIn == 1
	// 开关开着但同意记录不是当前文本版本（含完全没有同意记录）：文本已实质变更，
	// 旧同意不能继续消费新文本时代的观测——界面据此引导重新确认。
	state.ConsentStale = state.OptIn && state.Consent.Version != CrowdConsentTextVersion
	return state
}

// CrowdTelemetryEligible 当前节点是否具备参与众包的资格（授权含该特性且已激活）。
func CrowdTelemetryEligible() bool { return crowdTelemetryEligible() }

// CrowdConsentStatus 当前要求的授权文本版本与本机最近一次同意（没有则为 nil）。
func CrowdConsentStatus() CrowdConsentView {
	status := CrowdConsentView{TextVersion: CrowdConsentTextVersion}
	record := CrowdTelemetryStatus().Consent
	if record.Version != "" || record.ConsentedAt != "" {
		status.Consented = &record
	}
	return status
}

// ConsentCrowdTelemetry 用户在授权弹框里同意后开启众包上报：记录文本版本、时间与
// 界面语言，再把开关打开（水位落在同意时刻）。
func ConsentCrowdTelemetry(locale string) error {
	if !crowdTelemetryEligible() {
		return ErrLazySoftCrowdUnavailable
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	var optIn int
	if err := database.QueryRow(`SELECT COALESCE(opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// 只有首次开启（0→1）才把水位落在同意时刻——「只报自愿之后的观测」锚定在
	// 第一次自愿那一刻。文本升版后的重新确认不是新的自愿起点：暂停外发期间的
	// 观测仍属已同意范围，重算水位会把它们永久丢弃。
	if optIn != 1 {
		if err := setCrowdOptInRaw(true); err != nil {
			return err
		}
	}
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET consent_version=?, consented_at=?, consent_locale=? WHERE id=1`,
		CrowdConsentTextVersion, time.Now().UTC().Format(time.RFC3339Nano), strings.TrimSpace(locale)); err != nil {
		return err
	}
	crowdTelemetryOptInChanged(true)
	return nil
}

// WithdrawCrowdTelemetry 用户撤回同意：先停止上报，再按需请求云端删除已上报的观测。
// 删除请求失败时开关保持关闭，错误原样返回给调用方。
func WithdrawCrowdTelemetry(deleteReported bool) (int, error) {
	if err := SetCrowdTelemetryOptIn(false); err != nil {
		return 0, err
	}
	if !deleteReported {
		return 0, nil
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return 0, err
	}
	return client.RequestCrowdDeletion(context.Background(), crowdReporterHash(entitlement.Fingerprint()))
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
	// 业务开关与子步骤同源：写入后立即对齐 cloud-agent 的上报子步骤（读库值的资格门
	// 在每个节拍重新判定，不信任入参）。
	crowdTelemetryOptInChanged(optIn)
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
	// 水位必须先读成功才能开启：读取失败时落库开启（水位 0）会让下一轮按 id>0
	// 把同意之前的历史拦截全部外发，违反「只报自愿之后的观测」——fail-closed，
	// 不写任何状态，错误原样返回给调用方，恢复后重试即可。
	watermark, err := latestSecurityEventID()
	if err != nil {
		return err
	}
	_, err = database.Exec(`UPDATE lazysoft_crowd_state SET opt_in=1, watermark=? WHERE id=1`, watermark)
	return err
}

// latestSecurityEventID 指标库里最后一条安全事件的 id。读取失败必须能被感知：
// 水位未知就不能证明「只报同意之后的观测」，调用方据此放弃开启而不是写 0。
func latestSecurityEventID() (int64, error) {
	if db.MetricsDB == nil {
		return 0, errors.New("指标库未装配，无法确定安全事件水位")
	}
	var id int64
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_events`).Scan(&id); err != nil {
		return 0, fmt.Errorf("读取安全事件水位失败: %w", err)
	}
	return id, nil
}

// crowdTelemetryScheduleState 众包子步骤的资格门：用户已自愿且节点具备资格。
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

// ---- cloud-agent 子步骤（原 crowd-telemetry-report 任务，2026-12-24 约定任务聚合）----
// 挂 cloud-agent 常驻循环（循环顶部 + 连接期资格复核节拍两个调用点，与每日规则命中汇总
// 同形）：墙钟 10min 门控 + 独立超时 + 单飞。异步收尾——卡住的上报不得拖住连接 / 资格
// 复核 / 唤醒处理；cloud-agent 停止（ctx 取消）后不再开新轮。

var (
	// crowdTelemetryInterval 上报节奏（原任务 Periodic 10min）。var 仅为同包测试可压缩。
	crowdTelemetryInterval = 10 * time.Minute
	// crowdTelemetryTimeout 在途上报的独立超时与 watchdog 留痕阈值：超过即向 cloud-agent
	// 任务日志留一行说明（上报停摆可见）；单飞标记不强制清除（清除会让卡住的上报与
	// 下一拍叠加并发外发同一批观测）。
	crowdTelemetryTimeout = 5 * time.Minute
	// crowdTelemetryNextDue 下次到期 UnixNano（0=未对齐：cloud-agent 首个节拍即到期）。
	crowdTelemetryNextDue atomic.Int64
	// crowdTelemetryRunning 在途上报单飞标记（两个调用点可能并发到达）。
	crowdTelemetryRunning atomic.Bool
	// crowdTelemetryFailStreak 连续失败轮数（指数退避计算；成功清零）。
	crowdTelemetryFailStreak atomic.Int64
	// crowdTelemetryAdmitted 资格门（生产=主节点 ∧ 用户已自愿 ∧ 节点具备资格——与原任务
	// RunsOn=MasterOnly + 业务驱动调度门同源；读库失败保持上一生效态，本拍不报）。
	crowdTelemetryAdmitted = func() bool {
		te := TaskEngine()
		if te == nil || !te.IsMaster() {
			return false
		}
		enabled, known := crowdTelemetryScheduleState()
		return known && enabled
	}
	// crowdTelemetryReport 上报工作体（生产=runCrowdTelemetryReport；测试可替换）。
	crowdTelemetryReport = runCrowdTelemetryReport

	crowdTelemetryRunMu     sync.Mutex
	crowdTelemetryRunCancel context.CancelFunc
)

// cloudAgentCrowdTelemetryStep cloud-agent 循环节拍的众包上报子步骤（墙钟 10min 门控）。
// 资格不具备时静默跳过且不推进到期标记——资格出现（用户开启 / 云服务恢复）后的下一拍
// 即到期。失败只留任务日志 WARN，永不致命到连接循环。
func cloudAgentCrowdTelemetryStep(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if next := crowdTelemetryNextDue.Load(); next != 0 && time.Now().UnixNano() < next {
		return
	}
	if !crowdTelemetryAdmitted() {
		return
	}
	if !crowdTelemetryRunning.CompareAndSwap(false, true) {
		return // 上一轮上报仍在途（异步收尾中）——不叠加并发外发
	}
	crowdTelemetryNextDue.Store(time.Now().Add(crowdTelemetryInterval).UnixNano())
	warned := &atomic.Bool{}
	watchdog := time.AfterFunc(crowdTelemetryTimeout, func() { crowdTelemetryStuck(warned) }) //scope-exempt: one-shot-deadline-callback —— 上报 watchdog 单次延迟留痕（Stop 收口，不跨调用自续）
	runCtx, cancel := context.WithTimeout(ctx, crowdTelemetryTimeout)
	crowdTelemetrySetCancel(cancel)
	go func() {
		defer func() {
			watchdog.Stop()
			cancel()
			crowdTelemetrySetCancel(nil)
			// 上报子步骤 panic 必须留痕后隔离：静默吞掉会让共享停摆无信号。
			if r := recover(); r != nil {
				TaskLogfWarn(CloudAgentTaskID, "crowd-report", "众包情报上报子步骤 panic（已隔离，连接循环继续）: %v", r)
			}
			crowdTelemetryRunning.Store(false)
		}()
		if err := crowdTelemetryReport(runCtx); err != nil && !errors.Is(err, taskengine.ErrTaskSkipped) &&
			!errors.Is(err, context.Canceled) && ctx.Err() == nil {
			// ErrTaskSkipped=本轮无可上报（常态，不留痕）；daemon 停止导致的取消不刷屏。
			TaskLogfWarn(CloudAgentTaskID, "crowd-report", "众包情报上报未完成（下个节拍自动重试）: %v", err)
			// 失败指数退避 + 随机抖动：10min→20min→40min→封顶 1h；凭据失效/同意撤回/吊销类
			// 不可重试拒绝固定拉长到 1h 复查，不再每 10 分钟盲目重刷同一坏请求。
			fails := crowdTelemetryFailStreak.Add(1)
			delay := crowdTelemetryInterval
			for step := int64(1); step < fails && delay < time.Hour; step++ {
				delay *= 2
			}
			if delay > time.Hour || errors.Is(err, errCrowdNonRetryable) {
				delay = time.Hour
			}
			jitter := time.Duration(time.Now().UnixNano() % int64(30*time.Second))
			crowdTelemetryNextDue.Store(time.Now().Add(delay + jitter).UnixNano())
		} else if err == nil {
			crowdTelemetryFailStreak.Store(0)
		}
	}()
}

// crowdTelemetryStuck 在途上报超过独立超时时的留痕（同一轮只留一行）。
func crowdTelemetryStuck(warned *atomic.Bool) {
	if crowdTelemetryRunning.Load() && warned.CompareAndSwap(false, true) {
		TaskLogfWarn(CloudAgentTaskID, "crowd-report", "众包情报上报子步骤超过 %s 未结束（在途自行收尾；单飞标记保持——清除会让卡住的上报与下一拍叠加）", crowdTelemetryTimeout)
	}
}

// crowdTelemetrySetCancel 登记在途上报的取消函数（nil=无在途轮）。
func crowdTelemetrySetCancel(cancel context.CancelFunc) {
	crowdTelemetryRunMu.Lock()
	crowdTelemetryRunCancel = cancel
	crowdTelemetryRunMu.Unlock()
}

// crowdTelemetryOptInChanged 威胁数据共享开关写入后对齐上报子步骤：开启 → 下一拍即到期
// 并唤醒 cloud-agent（原任务「开启即首轮」）；关闭 → 中止在途上报（撤回后不得再把观测
// 外发；原任务由 StopLoop 取消在途 Run 的等价形态）。
func crowdTelemetryOptInChanged(optIn bool) {
	if optIn {
		crowdTelemetryNextDue.Store(0)
		WakeCloudAgent()
		return
	}
	crowdTelemetryRunMu.Lock()
	cancel := crowdTelemetryRunCancel
	crowdTelemetryRunMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// crowdObservation 一条待归组的拦截观测。
type crowdObservation struct {
	id        int64
	clientIP  string
	eventType string
	ruleID    string
	eventTime string
}

// runCrowdTelemetryReport 众包上报工作体（cloud-agent 子步骤）：读水位之后已拦截的事件
// → 过滤脱敏 → 归组 → 上报 → 推进水位。云端失败时水位不动，下一轮补报。结论行写进
// 宿主任务日志（tasks/cloud-agent.log，阶段 crowd-report）。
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
	if len(observations) == 0 {
		TaskLogf(CloudAgentTaskID, "crowd-report", "没有可上报的新增拦截观测")
		return nil
	}
	// 按序列化字节预算（≤200 KiB，给云端 256 KiB 上限留裕量）在安全组边界内取前缀：
	// 切点保证切点前任何分组的所有行都包含在前缀内，切点后无同组行，因此水位推进到前缀
	// 最后一行既无跨批重复也不漏行；单次调用最多正常发送 1 个 POST。
	subEnd := selectCrowdBatchPrefixEnd(observations)
	subObs := observations[:subEnd]
	subMaxID := subObs[len(subObs)-1].id
	items, _ := groupCrowdObservations(subObs)
	if len(items) == 0 {
		// 单调推进：关→开重设水位基线后，在途旧轮收尾不得把水位写退到基线之前。
		if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET watermark=MAX(COALESCE(watermark,0),?) WHERE id=1`, subMaxID); err != nil {
			return err
		}
		TaskLogf(CloudAgentTaskID, "crowd-report", "没有可上报的新增拦截观测")
		return nil
	}
	consent := LazySoftCrowdConsent{TextVersion: state.Consent.Version, ConsentedAt: crowdConsentTimeRFC3339(state.Consent.ConsentedAt), Locale: state.Consent.Locale}
	if consent.TextVersion != CrowdConsentTextVersion {
		// 同意记录不是当前文本版本（没有记录，或文本升版后未重新确认）：旧同意
		// 不能消费新文本时代的观测——不上报、水位不动，等用户重新确认。这与
		// 全局云服务的 stale-consent 门同形：确认到当前版本后自动恢复。
		TaskLogf(CloudAgentTaskID, "crowd-report", "隐私授权记录不是当前文本版本，暂不上报：请重新确认授权")
		return nil
	}
	if consent.ConsentedAt == "" {
		return fmt.Errorf("%w: missing consent timestamp", errCrowdNonRetryable)
	}
	sent, err := sendCrowdItemsWithFallback(ctx, client, crowdReporterHash(entitlement.Fingerprint()), items, consent)
	if err != nil {
		return fmt.Errorf("上报众包情报失败: %w", err)
	}
	if db.DB == nil {
		return errors.New("数据库未初始化")
	}
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET watermark=MAX(COALESCE(watermark,0),?), last_report_at=?, last_accepted=?, last_skipped=?, region=COALESCE(NULLIF(?,''), region) WHERE id=1`,
		subMaxID, time.Now().UTC().Format(crsTimeLayout), sent.accepted, sent.skipped, sent.region); err != nil {
		return err
	}
	TaskLogf(CloudAgentTaskID, "crowd-report", "已上报 %d 组拦截观测（云端接收 %d，跳过 %d）", len(items), sent.accepted, sent.skipped)
	return nil
}

// crowdReportMaxBodyBytes 众包单包 JSON 字节预算（云端 MaxBytesReader 256 KiB 以内留足余量）。
const crowdReportMaxBodyBytes = 200 * 1024

// errCrowdNonRetryable 标记不可盲目重试的云端拒绝（401/403/409/410 或字段彻底非法），避免 10 分钟高频重刷。
var errCrowdNonRetryable = errors.New("crowd report non-retryable rejection")

// crowdConsentTimeRFC3339 把库存同意时间规范为云端强制校验的 RFC3339Nano（兼容历史 "2006-01-02 15:04:05" UTC 格式）。
func crowdConsentTimeRFC3339(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	if t, err := time.ParseInLocation(crsTimeLayout, s, time.UTC); err == nil {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return ""
}

// selectCrowdBatchPrefixEnd 在 observations 的安全组边界里选出序列化估算字节 ≤ 预算的最大前缀行数。
func selectCrowdBatchPrefixEnd(observations []crowdObservation) int {
	lastIdx := make(map[string]int, len(observations))
	keys := make([]string, len(observations))
	for i, ob := range observations {
		k := ob.clientIP + "\x00" + ob.ruleID
		keys[i] = k
		lastIdx[k] = i
	}
	runningLast := -1
	accBytes := 0
	chosenEnd := 0
	accItems := map[string]int{}
	for i := range observations {
		if lastIdx[keys[i]] > runningLast {
			runningLast = lastIdx[keys[i]]
		}
		itemKey := keys[i]
		if _, seen := accItems[itemKey]; !seen {
			accItems[itemKey] = 1
			accBytes += len(observations[i].clientIP) + 80
		}
		if runningLast == i {
			if chosenEnd == 0 || accBytes <= crowdReportMaxBodyBytes {
				chosenEnd = i + 1
			} else {
				break
			}
		}
	}
	if chosenEnd <= 0 {
		return 1
	}
	return chosenEnd
}

type crowdSendSummary struct {
	groups, accepted, skipped int
	region                    string
}

func mergeCrowdSendSummary(a, b crowdSendSummary) crowdSendSummary {
	region := a.region
	if region == "" {
		region = b.region
	}
	return crowdSendSummary{groups: a.groups + b.groups, accepted: a.accepted + b.accepted, skipped: a.skipped + b.skipped, region: region}
}

// sendCrowdItemsWithFallback 发送 items：遇 400 二分降批定位毒丸项，孤立无响应的毒丸项 WARN 留痕后隔离跳过；
// 401/403/409/410 立即返回 errCrowdNonRetryable 中止本轮；网络/5xx 返回原错误交由外层退避。
func sendCrowdItemsWithFallback(ctx context.Context, client *LazySoftCloudClient, reporter string, items []LazySoftCrowdReportItem, consent LazySoftCrowdConsent) (crowdSendSummary, error) {
	if len(items) == 0 {
		return crowdSendSummary{}, nil
	}
	summary, err := client.ReportCrowdConsented(ctx, reporter, items, consent)
	if err == nil {
		return crowdSendSummary{groups: len(items), accepted: summary.Accepted, skipped: summary.Skipped, region: summary.Region}, nil
	}
	var cloudErr *LazySoftCloudError
	isCloudErr := errors.As(err, &cloudErr)
	if isCloudErr && cloudErr.Status == 400 {
		if len(items) == 1 {
			TaskLogfWarn(CloudAgentTaskID, "crowd-report", "隔离单条云端拒收观测（IP=%s，HTTP 400）以解除后续批次阻塞", items[0].SourceIP)
			return crowdSendSummary{}, nil
		}
		mid := len(items) / 2
		lres, lerr := sendCrowdItemsWithFallback(ctx, client, reporter, items[:mid], consent)
		if lerr != nil {
			return lres, lerr
		}
		rres, rerr := sendCrowdItemsWithFallback(ctx, client, reporter, items[mid:], consent)
		return mergeCrowdSendSummary(lres, rres), rerr
	}
	if isCloudErr && (cloudErr.Status == 401 || cloudErr.Status == 403 || cloudErr.Status == 409 || cloudErr.Status == 410) {
		return crowdSendSummary{}, fmt.Errorf("%w: %w", errCrowdNonRetryable, err)
	}
	return crowdSendSummary{}, err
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
		item := LazySoftCrowdReportItem{SourceIP: source, Category: SecurityEventPolicyCategoryKey(observation.ruleID), RuleID: strings.TrimSpace(observation.ruleID), HitCount: 1}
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

// SecurityEventPolicyCategoryKey 上报策略类型单源键（与事件日志策略分类下拉 8 类一一对应，
// 后端只下发稳定英文键，界面文案由前端词条渲染）：
// crawler_bot / geo_block / ip_acl / trust_list / body_anomaly / waf_crs / waf_custom / cc_protect。
func SecurityEventPolicyCategoryKey(ruleTriggered string) string {
	s := strings.TrimSpace(ruleTriggered)
	if strings.HasPrefix(s, "human_") || strings.HasPrefix(s, "cc_") {
		return "cc_protect"
	}
	n := 0
	neg := false
	if s == "" {
		return "other"
	}
	start := 0
	if s[0] == '-' {
		neg = true
		start = 1
	}
	if start >= len(s) {
		return "other"
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "other"
		}
		n = n*10 + int(s[i]-'0')
	}
	if neg || n < 0 {
		return "other"
	}
	switch PrecheckRuleFamilyOf(n) {
	case PrecheckRuleFamilyGeoIP:
		return "geo_block"
	case PrecheckRuleFamilyCrawlerExempt, PrecheckRuleFamilyCrawlerSpoof:
		return "crawler_bot"
	case PrecheckRuleFamilyACLDeny, PrecheckRuleFamilyBlacklist:
		return "ip_acl"
	}
	if n >= GeoIPPrecheckSegmentLimit && n < SyntheticCustomRuleIDBase {
		return "waf_crs"
	}
	if (n >= 10000 && n < GeoIPPrecheckSegmentBase) || n >= SyntheticCustomRuleIDBase {
		return "waf_custom"
	}
	switch n {
	case 2, 4, 7, 14:
		return "ip_acl"
	case 3, 5, 12:
		return "trust_list"
	case 8:
		return "geo_block"
	case 11:
		return "body_anomaly"
	case 429:
		return "cc_protect"
	}
	return "other"
}

// crowdReporterHash 上报者身份：机器指纹的 SHA-256 散列——云端据此区分独立
// 上报者，原始指纹不出节点。
func crowdReporterHash(fingerprint string) string {
	sum := sha256.Sum256([]byte("lazysoft-node:" + strings.TrimSpace(fingerprint)))
	return hex.EncodeToString(sum[:])
}
