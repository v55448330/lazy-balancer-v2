package services

// taskengine_wire_lazysoft.go —— LazySoft 云端任务族的注册与装配（专业版）。
//
// 任务族身份与职责：
//   - cloud-agent（常驻，任意角色）：与云端保持一条出向长连接——心跳上报节点
//     状态、执行云端下发的管理指令并回执。连接与协议实现属于专业版模块，经
//     SetCloudAgentRun 注入；这里只管生命周期：未激活或授权不含该特性时空闲
//     等待，激活/清除/opt-in 后经 WakeCloudAgent 重新评估。每日规则命中汇总
//     （原 rule-stats-report 任务，2026-12-23 并入）作为墙钟门控子步骤随循环
//     执行，汇总结果随心跳上报（见 lazysoft_rulestats.go）。
//   - rule-pack-update（定时：星期 + 时间，主节点）：唯一托管防护内容更新任务，
//     协调规则包与 IP 情报；排程与其它规则库同一形态，逐源自动更新开关全关时
//     不调度；安装或激活本身不开启调度。
//   - crowd-telemetry-report（循环 10min，主节点）：用户自愿的众包情报上报；
//     调度由业务开关（自愿 + 授权）驱动，任务页开关只读。
//
// 【由 InitTaskEngine 调用】registerLazySoftTasks(te, taskLoopPrefs)，插入点在
// registerRuntimeLifecycleTasks 之后、applyTaskLoopPrefs 之前（同一份偏好快照）。

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// 任务 ID 与节拍。
const (
	CloudAgentTaskID     = "cloud-agent"
	RulePackUpdateTaskID = "rule-pack-update"

	lazySoftContentInterval = 6 * time.Hour
	cloudAgentMaxBackoff    = 30 * time.Second
)

// cloud-agent 的两个节拍（变量仅供测试收紧）：空闲时的兜底复查间隔，以及
// 连接期间复核资格的间隔。
var (
	cloudAgentRecheckDelay    = 30 * time.Second
	cloudAgentEligibilityTick = 10 * time.Second
)

// ---- 跨包钩子（main / 专业版叠加层装配；测试注入假实现）----

// CloudCommandHost 云端指令需要宿主完成的动作与只读快照（handlers 实现）。
type CloudCommandHost interface {
	// ReloadConfig 重新生成并下发 Caddy 配置（与面板「重载配置」同一动作）。
	ReloadConfig() error
	// RestartService 请求进程重启（与面板「重启服务」同一动作）；operator 记入审计与通知。
	RestartService(operator string)
	// Snapshot 宿主侧只读快照。
	Snapshot() CloudHostSnapshot
	// SyncIPLists 把云端下发的黑白名单落到本节点的内置名单：走面板同一个写入口，
	// 校验、审计、配置下发与面板操作完全一致。
	SyncIPLists(payload json.RawMessage) (any, error)
	// SyncPolicy 按名称新增或更新一条策略模板，走面板同一个写入口。
	SyncPolicy(payload json.RawMessage) (any, error)
}

// CloudHostSnapshot 宿主侧节点快照。
type CloudHostSnapshot struct {
	Version    string  `json:"version"`
	NodeName   string  `json:"node_name"`
	UptimeSec  int64   `json:"uptime_seconds"`
	CPUPercent float64 `json:"cpu_percent"`
}

// CloudNodeMetrics 心跳携带的节点指标（字段与云端纳管协议逐一对应）。
// CloudSlaveNode 心跳里的一台已审批从节点。
type CloudSlaveNode struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// CloudHeartbeatNode 是主节点权威拓扑中的一台真实节点。Health 原样携带
// 现有 health_json 快照；State 来自集群节点状态判据，离线节点绝不伪造成在线。
type CloudHeartbeatNode struct {
	NodeKey   string          `json:"node_key"`
	Name      string          `json:"name"`
	Role      string          `json:"role"`
	State     string          `json:"state"`
	LastSeen  string          `json:"last_seen"`
	LBVersion string          `json:"lb_version"`
	Health    json.RawMessage `json:"health,omitempty"`
	IPAddress string          `json:"ip_address,omitempty"`
}

type CloudNodeMetrics struct {
	ClusterID       string               `json:"cluster_id"`
	NodeKey         string               `json:"node_key"`
	Nodes           []CloudHeartbeatNode `json:"nodes"`
	SlaveCount      int                  `json:"slave_count"`
	RulePackVersion string               `json:"rule_pack_version"`
	// RulePacks 是启用策略实际选择的商业包 ID；nil=旧版/未知，[]=已知但未选用。
	RulePacks      []string         `json:"rule_packs"`
	IPFeedVersion  string           `json:"ip_feed_version"`
	Blocked24h     int64            `json:"blocked_24h"`
	Requests24h    int64            `json:"requests_24h"`
	ActiveRules    int              `json:"active_rules"`
	CPUPercent     float64          `json:"cpu_percent"`
	SlaveNodes     []CloudSlaveNode `json:"slave_nodes"`
	RuleHits       []CloudRuleHit   `json:"rule_hits"`
	CrowdOptIn     bool             `json:"crowd_opt_in"`
	ConsentVersion string           `json:"consent_version,omitempty"`
	BackupLastAt   string           `json:"backup_last_at,omitempty"`

	// CloudBackupPlan 产品端本机云备份开关与本地定时计划（云控只读展示，不由云端触发）。
	CloudBackupPlan *CloudBackupPlanHeartbeat `json:"cloud_backup_plan,omitempty"`

	MemoryPercent float64                 `json:"memory_percent,omitempty"`
	Hostname      string                  `json:"hostname,omitempty"`
	OSVersion     string                  `json:"os_version,omitempty"`
	CaddyVersion  string                  `json:"caddy_version,omitempty"`
	LocalIPs      []string                `json:"local_ips,omitempty"`
	Arch          string                  `json:"arch,omitempty"`
	CPUCores      int                     `json:"cpu_cores,omitempty"`
	IPLists       []CloudIPListSummary    `json:"ip_lists,omitempty"`
	CertSummary   map[string]int          `json:"cert_summary,omitempty"`
	Certs         []CloudCertSummaryItem  `json:"certs,omitempty"`
	ProxySummary  map[string]int          `json:"proxy_summary,omitempty"`
	ProxyRules    []CloudProxyRuleSummary `json:"proxy_rules,omitempty"`

	// 拓扑扩展运行与同步指标（供云控拓扑卡片展示连接数、流量、请求速率与集群同步状态）。
	ActiveConnections int64   `json:"active_connections"`
	RPS               float64 `json:"rps"`
	BytesIn           uint64  `json:"bytes_in"`
	BytesOut          uint64  `json:"bytes_out"`
	SyncStatus        string  `json:"sync_status,omitempty"`
	LastSyncAt        string  `json:"last_sync_at,omitempty"`
	AppliedVersion    int64   `json:"applied_version,omitempty"`
	ClusterVersion    int64   `json:"cluster_version,omitempty"`
}

var (
	cloudAgentRun    atomic.Pointer[func(context.Context) error]
	cloudCommandHost atomic.Pointer[CloudCommandHost]
	lazySoftReloader atomic.Pointer[func() error]
	cloudAgentWake   = make(chan struct{}, 1)
)

// SetCloudAgentRun 注入专业版代理的运行体（阻塞到 ctx 取消）；nil=清除。
func SetCloudAgentRun(run func(context.Context) error) {
	cloudAgentRun.Store(&run)
}

// SetCloudCommandHost 注入宿主（main 在引擎装配前调用）；nil=清除。
func SetCloudCommandHost(host CloudCommandHost) {
	cloudCommandHost.Store(&host)
}

// SetLazySoftReloader 注入规则包更新后的配置重下发（main 传 caddyReloader）；nil=清除。
func SetLazySoftReloader(reload func() error) {
	lazySoftReloader.Store(&reload)
}

// WakeCloudAgent 激活、导入离线授权或清除授权后唤醒代理任务重新评估连接条件。
func WakeCloudAgent() {
	select {
	case cloudAgentWake <- struct{}{}:
	default:
	}
}

func currentCloudAgentRun() func(context.Context) error {
	if run := cloudAgentRun.Load(); run != nil {
		return *run
	}
	return nil
}

func currentCloudCommandHost() CloudCommandHost {
	if host := cloudCommandHost.Load(); host != nil {
		return *host
	}
	return nil
}

func currentLazySoftReloader() func() error {
	if reload := lazySoftReloader.Load(); reload != nil {
		return *reload
	}
	return nil
}

// cloudAgentEligible 代理可连接的条件：本节点云服务已开启，且有注入的运行体、授权含
// 云端纳管、有凭据。
func cloudAgentEligible() bool {
	return CloudMgmtLinkEnabled() && cloudAgentCredentialsReady()
}

// cloudCredentialsPresent 本节点是否持有云端凭据（代理令牌，或集群注册凭据）：持有即是
// 在线节点，云服务开关对它才有意义。
func cloudCredentialsPresent() bool {
	return strings.TrimSpace(entitlement.AgentToken()) != "" ||
		(strings.TrimSpace(entitlement.ClusterID()) != "" && strings.TrimSpace(entitlement.EnrollmentToken()) != "")
}

// cloudAgentCredentialsReady 不看云服务开关的连接条件：有注入的运行体、授权含云端
// 纳管、有凭据。准入错误据此区分「授权/凭据不足」与「云服务已关闭」。
func cloudAgentCredentialsReady() bool {
	return currentCloudAgentRun() != nil &&
		entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) && cloudCredentialsPresent()
}

// cloudAgentIneligibleReason 不满足连接条件的第一道闸门（写进任务日志的可读原因）；
// 判定顺序：授权 → 云服务开关 → 凭据 → 代理运行体。
func cloudAgentIneligibleReason() string {
	switch {
	case !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt):
		return "未获云端纳管授权"
	case !CloudMgmtLinkEnabled():
		return "云服务未开启"
	case !cloudCredentialsPresent():
		return "缺少云端凭据"
	default:
		return "当前安装不含云端代理"
	}
}

// cloudAgentNodeQualified 节点侧的连接条件（授权、云服务开关、凭据）是否满足——不含
// 代理运行体是否已注入：运行体由专业版叠加层注入，循环体会在体内等到它。
func cloudAgentNodeQualified() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) && CloudMgmtLinkEnabled() && cloudCredentialsPresent()
}

var (
	// cloudAgentHeartbeatInterval 云端集中纳管的心跳间隔：连接只在断开时留痕，健康
	// 节点上任务日志只有启停行；运行期间每小时一条心跳行给出连接状态。
	cloudAgentHeartbeatInterval = time.Hour
	// cloudAgentHeartbeatNextDue 下一条心跳到期 UnixNano（0=未对齐：首次调用对齐）。
	cloudAgentHeartbeatNextDue atomic.Int64
)

// cloudAgentHeartbeat 云端集中纳管的心跳：连接期间由资格复核节拍驱动、等待条件期间
// 由循环体驱动；未到期立即返回，到期按代理回报的实测状态写一行。
func cloudAgentHeartbeat(now time.Time) {
	if cloudAgentHeartbeatNextDue.Load() == 0 {
		cloudAgentHeartbeatNextDue.Store(now.Add(cloudAgentHeartbeatInterval).UnixNano())
		return
	}
	if now.UnixNano() < cloudAgentHeartbeatNextDue.Load() {
		return
	}
	cloudAgentHeartbeatNextDue.Store(now.Add(cloudAgentHeartbeatInterval).UnixNano())
	conn := CloudConnection()
	if conn.Connected {
		TaskLogf(CloudAgentTaskID, "heartbeat", "云端心跳：已连接（最近心跳 %s）", cloudHeartbeatClockText(conn.LastHeartbeatAt))
		return
	}
	TaskLogf(CloudAgentTaskID, "heartbeat", "云端心跳：未连接（%s）", cloudConnectionStateText(conn.State))
}

// cloudHeartbeatClockText 代理最近心跳时刻（RFC3339，UTC）转面板时区的时分秒；解析不了
// 时返回原值。
func cloudHeartbeatClockText(rfc3339 string) string {
	at, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return rfc3339
	}
	return at.In(CurrentLocation()).Format("15:04:05")
}

// cloudConnectionStateText 连接状态键的中文说明（任务日志是中文母本；界面展示走前端
// 词条，不取这里的文本）。未登记的键原样返回。
func cloudConnectionStateText(state string) string {
	switch state {
	case "online":
		return "已连接"
	case "connecting":
		return "连接中"
	case "not_configured":
		return "未配置"
	case "unauthorized":
		return "未授权"
	case "disabled":
		return "已关闭"
	default:
		return state
	}
}

// ---- 云端管理指令（11 条，随云端控制台指令目录同步，清单见 CloudCommandCapabilities）----

// cloudObjectPayload 云端写指令的载荷必须是 JSON 对象（空载荷按 {} 处理）。
func cloudObjectPayload(payload json.RawMessage) bool {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return true
	}
	return trimmed[0] == '{' && json.Valid(trimmed)
}

// ExecuteCloudCommand 执行一条云端下发的管理指令。第二个返回值是「回执送达后
// 再执行」的动作：重启服务必须先回执再重启，否则回执随进程一起消失，云端
// 永远等不到这条指令的结果。
func ExecuteCloudCommand(ctx context.Context, commandType string, payload json.RawMessage) (any, func(), error) {
	switch commandType {
	case "reload_config":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		host := currentCloudCommandHost()
		if host == nil {
			return nil, nil, errors.New("当前装配不支持重载配置")
		}
		if err := host.ReloadConfig(); err != nil {
			return nil, nil, fmt.Errorf("重载配置失败: %w", err)
		}
		return map[string]any{"reloaded": true}, nil, nil
	case "update_rule_packs", "update_ip_feed":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		// 保留既有云端指令与 edge 下载契约；节点侧统一经同一内容协调工作体。
		result, err := SyncLazySoftContent(ctx)
		return result, nil, err
	case "collect_diagnostics":
		return collectCloudDiagnostics(), nil, nil
	case "restart_service":
		host := currentCloudCommandHost()
		if host == nil {
			return nil, nil, errors.New("当前装配不支持重启服务")
		}
		return map[string]any{"restarting": true}, func() { host.RestartService("cloud") }, nil
	case "sync_ip_lists", "sync_policy":
		if err := requireCloudMasterWrite(); err != nil {
			return nil, nil, err
		}
		host := currentCloudCommandHost()
		if host == nil {
			return nil, nil, errors.New("当前装配不支持云端下发名单与策略")
		}
		if !cloudObjectPayload(payload) {
			return nil, nil, fmt.Errorf("%s 的载荷必须是 JSON 对象", commandType)
		}
		if len(bytes.TrimSpace(payload)) == 0 {
			payload = json.RawMessage(`{}`)
		}
		var result any
		var err error
		if commandType == "sync_ip_lists" {
			result, err = host.SyncIPLists(payload)
		} else {
			result, err = host.SyncPolicy(payload)
		}
		return result, nil, err
	}
	switch commandType {
	case "service_control":
		return executeServiceControlCommand(ctx, payload)
	case "app_upgrade":
		return executeAppUpgradeCommand(ctx, payload)
	case "sync_settings":
		return executeSyncSettingsCommand(ctx, payload)
	case "forget_cluster_pins":
		return executeForgetClusterPinsCommand(ctx, payload)
	case "run_local_backup":
		return executeLocalBackupCommand(ctx, payload)
	case "sync_ip_list", "precheck_security_policy", "apply_security_policy",
		"proxy_rule_action", "cert_action", "run_cloud_backup", "preview_cloud_backup":
		return executeCloudOpsCommand(commandType, payload)
	}
	return nil, nil, fmt.Errorf("不支持的云端指令 %q", commandType)
}

// collectCloudDiagnostics 诊断快照：只收集本机真实状态，不做任何探测或外发。
func collectCloudDiagnostics() map[string]any {
	var snapshot CloudHostSnapshot
	if host := currentCloudCommandHost(); host != nil {
		snapshot = host.Snapshot()
	}
	mode := "unknown"
	if master, known := updateRunRole(); known {
		mode = "slave"
		if master {
			mode = "master"
		}
	}
	status := entitlement.CurrentStatus()
	feed, _ := CommercialIPFeedState()
	out := map[string]any{
		"version":        snapshot.Version,
		"node_name":      snapshot.NodeName,
		"uptime_seconds": snapshot.UptimeSec,
		"node_mode":      mode,
		"edition":        status.Edition,
		"features":       status.Features,
		"license_active": status.Active,
		"rule_packs":     rulePackVersionsInstalled(),
		"ip_feed": map[string]any{
			"version": feed.Version, "generated_at": feed.GeneratedAt,
			"tier1_count": feed.Tier1Count, "tier2_count": feed.Tier2Count, "synced_at": feed.SyncedAt,
		},
		"metrics":      CloudHeartbeatMetrics(),
		"tasks":        taskHealthSummary(),
		"command_caps": CloudCommandCapabilities(),
	}
	extra := cloudRuntimeDiagnosticsFields(mode)
	return map[string]any{
		"version":        out["version"],
		"node_name":      out["node_name"],
		"uptime_seconds": out["uptime_seconds"],
		"node_mode":      out["node_mode"],
		"edition":        out["edition"],
		"features":       out["features"],
		"license_active": out["license_active"],
		"rule_packs":     out["rule_packs"],
		"ip_feed":        out["ip_feed"],
		"metrics":        out["metrics"],
		"tasks":          out["tasks"],
		"command_caps":   out["command_caps"],
		"go_version":     extra["go_version"],
		"goroutines":     extra["goroutines"],
		"mem_alloc_mb":   extra["mem_alloc_mb"],
		"load_avg":       extra["load_avg"],
		"disk_free_mb":   extra["disk_free_mb"],
		"caddy_version":  extra["caddy_version"],
		"cluster_sync":   extra["cluster_sync"],
		"cloud_link":     extra["cloud_link"],
		"cert_summary":   extra["cert_summary"],
		"recent_errors":  extra["recent_errors"],
	}
}

// cloudRuntimeDiagnosticsFields 诊断补充维度：Go 运行时、系统负载与磁盘、Caddy 与主从/云连接状态、证书到期与近期异常标识。
// 只返回语言无关的数值、枚举标识与错误码，不含口令/令牌/IP/域名，查询失败降级为零值不影响指令回执。
func cloudRuntimeDiagnosticsFields(mode string) map[string]any {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	load1 := 0.0
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(raw)); len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				load1 = math.Round(v*100) / 100
			}
		}
	}
	diskFreeMb := 0
	var st syscallStatfs
	if statfsFill("/", &st) == nil {
		freeBytes := st.freeBytes()
		if freeBytes > 0 {
			diskFreeMb = int(freeBytes / (1024 * 1024))
		}
	}

	caddyVersion := ""
	if host := currentCloudCommandHost(); host != nil {
		if ops, ok := host.(CloudOpsHost); ok && ops != nil {
			caddyVersion = ops.CloudHostInventory().CaddyVersion
		}
	}

	cloudConnectionRuntime.RLock()
	connected := cloudConnectionRuntime.connected
	lastErrKey := cloudConnectionRuntime.lastErrorKey
	lastHeartbeat := cloudConnectionRuntime.lastHeartbeat
	cloudConnectionRuntime.RUnlock()
	lastHeartbeatText := ""
	if !lastHeartbeat.IsZero() {
		lastHeartbeatText = lastHeartbeat.UTC().Format(time.RFC3339)
	}
	cloudLink := map[string]any{"connected": connected, "last_error": lastErrKey, "last_heartbeat_at": lastHeartbeatText}

	database := db.GetDB()
	certSummary := map[string]any{"total": 0, "expiring_14d": 0, "expired": 0}
	clusterSync := map[string]any{"status": mode, "last_sync_at": "", "slaves": 0}
	slaveTotal := 0
	if database != nil {
		var total, exp14, expired int
		if err := database.QueryRow(`SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN COALESCE(expires_at,'') <> '' AND datetime(expires_at) > datetime('now') AND datetime(expires_at) <= datetime('now','+14 days') THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN COALESCE(expires_at,'') <> '' AND datetime(expires_at) <= datetime('now') THEN 1 ELSE 0 END),0)
			FROM cert_jobs`).Scan(&total, &exp14, &expired); err == nil {
			certSummary["total"], certSummary["expiring_14d"], certSummary["expired"] = total, exp14, expired
		}
		var lastSync sql.NullString
		if err := database.QueryRow(`SELECT COUNT(*), MAX(last_sync_at) FROM nodes WHERE COALESCE(is_approved,0)=1`).Scan(&slaveTotal, &lastSync); err == nil {
			if lastSync.Valid {
				clusterSync["last_sync_at"] = lastSync.String
			}
		}
	}
	clusterSync["slaves"] = slaveTotal

	recentErrors := make([]string, 0, 6)
	if lastErrKey != "" {
		recentErrors = append(recentErrors, clipDiagnosticText("cloud:"+lastErrKey, 140))
	}
	if database != nil {
		rows, err := database.Query(`SELECT COALESCE(id,0), COALESCE(last_error_code,'') FROM cert_jobs WHERE status='failed' ORDER BY id DESC LIMIT 5`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var jobID int64
				var code string
				if rows.Scan(&jobID, &code) == nil {
					item := "cert_job:" + strconv.FormatInt(jobID, 10)
					if code != "" {
						item += " " + code
					}
					recentErrors = append(recentErrors, clipDiagnosticText(item, 140))
				}
			}
		}
	}
	return map[string]any{
		"go_version":    runtime.Version(),
		"goroutines":    runtime.NumGoroutine(),
		"mem_alloc_mb":  math.Round(float64(ms.Alloc)/(1024*1024)*10) / 10,
		"load_avg":      load1,
		"disk_free_mb":  diskFreeMb,
		"caddy_version": caddyVersion,
		"cluster_sync":  clusterSync,
		"cloud_link":    cloudLink,
		"cert_summary":  certSummary,
		"recent_errors": recentErrors,
	}
}

func clipDiagnosticText(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes])
}

// taskHealthSummary 任务面健康摘要：总数、运行中、被引擎停调的任务及其原因。
func taskHealthSummary() map[string]any {
	summary := map[string]any{"total": 0, "running": 0, "stopped_by_engine": map[string]string{}}
	engine := TaskEngine()
	if engine == nil {
		return summary
	}
	metas := engine.DescribeAll()
	stopped := map[string]string{}
	running := 0
	for _, meta := range metas {
		if meta.Running {
			running++
		}
		if meta.ScheduleStoppedReason != "" {
			stopped[meta.ID] = meta.ScheduleStoppedReason
		}
	}
	summary["total"], summary["running"], summary["stopped_by_engine"] = len(metas), running, stopped
	return summary
}

// CloudHeartbeatMetrics 心跳指标：全部来自本机库与宿主快照。
func CloudHeartbeatMetrics() CloudNodeMetrics {
	var metrics CloudNodeMetrics
	if host := currentCloudCommandHost(); host != nil {
		metrics.CPUPercent = host.Snapshot().CPUPercent
	}
	if database := db.GetDB(); database != nil {
		_ = database.QueryRow(`SELECT COUNT(*) FROM nodes WHERE COALESCE(is_approved,0)=1`).Scan(&metrics.SlaveCount)
		_ = database.QueryRow(`SELECT COUNT(*) FROM lb_rules WHERE enabled=1`).Scan(&metrics.ActiveRules)
	}
	metrics.RulePackVersion = describeRulePackVersions()
	metrics.RulePacks = selectedCommercialRulePackIDs()
	if feed, err := CommercialIPFeedState(); err == nil {
		metrics.IPFeedVersion = feed.Version
	}
	metrics.SlaveNodes = approvedSlaveNodes()
	metrics.RuleHits = ruleHitsForHeartbeat(time.Now())
	applyCloudOpsHeartbeatMetrics(&metrics)
	if crowd := CrowdTelemetryStatus(); crowd.OptIn {
		metrics.CrowdOptIn = true
		metrics.ConsentVersion = crowd.Consent.Version
	}
	metrics.BackupLastAt = cloudBackupLastRunAt()
	if cbEnabled, cbPlan, cbErr := CloudBackupSettings(); cbErr == nil {
		sections := []string{}
		if strings.TrimSpace(cbPlan.Sections) != "" {
			_ = json.Unmarshal([]byte(cbPlan.Sections), &sections)
		}
		metrics.CloudBackupPlan = &CloudBackupPlanHeartbeat{
			Enabled: cbEnabled, Frequency: cbPlan.Frequency, Time: cbPlan.Time,
			Day: cbPlan.Day, Keep: cbPlan.Keep, Sections: sections,
		}
	}
	fillCloudSyncHeartbeat(&metrics, db.GetDB())
	metrics.ClusterID = entitlement.ClusterID()
	metrics.NodeKey = entitlement.NodeKey()
	metrics.Nodes = cloudHeartbeatTopology()
	if db.MetricsDB != nil {
		_ = db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE action='blocked' AND event_time >= datetime('now','-1 day')`).Scan(&metrics.Blocked24h)
		metrics.Requests24h = requestsLast24h()
	}
	return metrics
}

// CloudBackupPlanHeartbeat 心跳携带的云备份计划快照（非敏感配置摘要）。
type CloudBackupPlanHeartbeat struct {
	Enabled   bool     `json:"enabled"`
	Frequency string   `json:"frequency"`
	Time      string   `json:"time"`
	Day       int      `json:"day"`
	Keep      int      `json:"keep"`
	Sections  []string `json:"sections"`
}

// fillCloudSyncHeartbeat 填写节点自身的集群同步状态稳定语义键与同步时间/版本（文案由前端按语言渲染）。
func fillCloudSyncHeartbeat(metrics *CloudNodeMetrics, database *sql.DB) {
	if database == nil {
		return
	}
	var isMaster bool
	var applied, clusterVer int64
	var lastSync sql.NullTime
	var syncErr string
	if err := database.QueryRow(`SELECT COALESCE(is_master,1), COALESCE(applied_version,0), COALESCE(cluster_version,0), last_sync, COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&isMaster, &applied, &clusterVer, &lastSync, &syncErr); err != nil {
		return
	}
	if isMaster {
		metrics.SyncStatus = "master"
		return
	}
	metrics.AppliedVersion = applied
	metrics.ClusterVersion = clusterVer
	if lastSync.Valid {
		metrics.LastSyncAt = lastSync.Time.UTC().Format(time.RFC3339)
	}
	if strings.TrimSpace(syncErr) != "" {
		metrics.SyncStatus = "error"
	} else if clusterVer > 0 && applied < clusterVer {
		metrics.SyncStatus = "syncing"
	} else {
		metrics.SyncStatus = "synced"
	}
}

// cloudHeartbeatTopology 主节点返回本机+完整 nodes 表；从节点不返回拓扑。
// 从节点自身状态由已认证的 agent 连接直接上报，不能走主节点拓扑写入口。
// 直接查询只取心跳所需列，避免 Nodes() 的分区哈希聚合在每次心跳重复计算。
func cloudHeartbeatTopology() []CloudHeartbeatNode {
	identity := CurrentCloudAgentIdentity()
	self := CloudHeartbeatNode{
		NodeKey: entitlement.NodeKey(), Name: identity.NodeName, Role: identity.ClusterRole,
		State: "online", LastSeen: time.Now().UTC().Format(time.RFC3339), LBVersion: identity.LBVersion,
	}
	if self.NodeKey == "" {
		self.NodeKey = identity.ClusterRole
	}
	if identity.ClusterRole != "master" {
		return nil
	}
	out := []CloudHeartbeatNode{self}
	database := db.GetDB()
	if database == nil {
		return out
	}
	var syncInterval int
	if err := database.QueryRow(`SELECT COALESCE(sync_interval,?) FROM global_config WHERE id=1`, db.DefaultSyncInterval).Scan(&syncInterval); err != nil {
		return out
	}
	rows, err := database.Query(`SELECT id, COALESCE(name,''), COALESCE(is_approved,0), COALESCE(health_json,''), last_seen, COALESCE(ip_address,'') FROM nodes ORDER BY id`)
	if err != nil {
		return out
	}
	defer rows.Close()
	now := time.Now().UTC()
	for rows.Next() {
		var id int
		var approved bool
		var lastSeen sql.NullTime
		var healthText string
		node := CloudHeartbeatNode{Role: "slave"}
		if err := rows.Scan(&id, &node.Name, &approved, &healthText, &lastSeen, &node.IPAddress); err != nil {
			continue
		}
		node.NodeKey = fmt.Sprintf("slave-%d", id)
		if health, err := DecodeClusterHealth(healthText); err == nil && health != nil {
			if health.NodeKey != "" {
				node.NodeKey = health.NodeKey
			}
			node.LBVersion = health.LBVersion
		}
		if node.LBVersion == "" && healthText != "" {
			var legacy struct {
				Version   string `json:"version"`
				LBVersion string `json:"lb_version"`
			}
			if json.Unmarshal([]byte(healthText), &legacy) == nil {
				node.LBVersion = legacy.LBVersion
				if node.LBVersion == "" {
					node.LBVersion = legacy.Version
				}
			}
		}
		node.State = ComputeNodeStatus(approved, lastSeen.Time, syncInterval, now)
		if lastSeen.Valid {
			node.LastSeen = lastSeen.Time.UTC().Format(time.RFC3339)
		}
		if json.Valid([]byte(healthText)) && healthText != "" {
			node.Health = json.RawMessage(healthText)
		}
		out = append(out, node)
	}
	return out
}

// approvedSlaveNodes 已审批从节点的名称与版本（版本取健康快照里的 version / lb_version）。
func approvedSlaveNodes() []CloudSlaveNode {
	database := db.GetDB()
	if database == nil {
		return []CloudSlaveNode{}
	}
	rows, err := database.Query(`SELECT COALESCE(name,''), COALESCE(health_json,'') FROM nodes WHERE COALESCE(is_approved,0)=1 ORDER BY id`)
	if err != nil {
		return []CloudSlaveNode{}
	}
	defer rows.Close()
	out := []CloudSlaveNode{}
	for rows.Next() {
		var node CloudSlaveNode
		var health string
		if err := rows.Scan(&node.Name, &health); err != nil {
			continue
		}
		var snapshot struct {
			Version   string `json:"version"`
			LBVersion string `json:"lb_version"`
		}
		if json.Unmarshal([]byte(health), &snapshot) == nil {
			node.Version = snapshot.Version
			if node.Version == "" {
				node.Version = snapshot.LBVersion
			}
		}
		out = append(out, node)
	}
	return out
}

// CloudAgentIdentity 云端代理上报的节点身份：与面板自身同一读取源——宿主快照里的
// 节点名与有效版本（品牌化之后的那个，不是 APP_VERSION 环境变量）、本机库里的集群
// 角色。专业版叠加层经此取值，不各自解析环境变量。
type CloudAgentIdentity struct {
	NodeName    string `json:"node_name"`
	LBVersion   string `json:"lb_version"`
	ClusterRole string `json:"cluster_role"`
}

// defaultCloudNodeName 宿主尚未装配时的节点名，与 config 的出厂值一致。
const defaultCloudNodeName = "node-1"

// CurrentCloudAgentIdentity 返回当前节点身份。集群角色不可判定时留空（云端保留既有值）。
func CurrentCloudAgentIdentity() CloudAgentIdentity {
	var id CloudAgentIdentity
	if host := currentCloudCommandHost(); host != nil {
		snapshot := host.Snapshot()
		id.NodeName, id.LBVersion = snapshot.NodeName, snapshot.Version
	}
	if id.NodeName == "" {
		id.NodeName = defaultCloudNodeName
	}
	if id.LBVersion == "" {
		id.LBVersion = "unknown"
	}
	if database := db.GetDB(); database != nil {
		if isMaster, err := RoleOf(context.Background(), database); err == nil {
			if isMaster {
				id.ClusterRole = "master"
			} else {
				id.ClusterRole = "slave"
			}
		}
	}
	return id
}

// requestsLast24h 近 24 小时请求量：全局累计计数在「现在」与「一天前最近样本」
// 之间的差。没有一天前的样本时以最早样本为基线；计数器归零（重载/重启）后
// 当前累计全部视为新增。
func requestsLast24h() int64 {
	var latest, baseline int64
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(requests_total,0) FROM metrics_history WHERE rule_id IS NULL ORDER BY timestamp DESC, id DESC LIMIT 1`).Scan(&latest); err != nil {
		return 0
	}
	err := db.MetricsDB.QueryRow(`SELECT COALESCE(requests_total,0) FROM metrics_history WHERE rule_id IS NULL AND timestamp <= datetime('now','-1 day') ORDER BY timestamp DESC, id DESC LIMIT 1`).Scan(&baseline)
	if errors.Is(err, sql.ErrNoRows) {
		err = db.MetricsDB.QueryRow(`SELECT COALESCE(requests_total,0) FROM metrics_history WHERE rule_id IS NULL ORDER BY timestamp ASC, id ASC LIMIT 1`).Scan(&baseline)
	}
	if err != nil || latest < baseline {
		return latest
	}
	return latest - baseline
}

// describeRulePackVersions 已安装规则包的版本串（"包@版本" 逗号分隔）。
func describeRulePackVersions() string {
	versions := rulePackVersionsInstalled()
	parts := make([]string, 0, len(versions))
	for packID, version := range versions {
		parts = append(parts, packID+"@"+version)
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// selectedCommercialRulePackIDs 汇总启用策略的 rule_pack_refs；不使用版本串反推覆盖。
func selectedCommercialRulePackIDs() []string {
	database := db.GetDB()
	if database == nil {
		return nil
	}
	rows, err := database.Query(`SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE COALESCE(enabled,1)=1`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil
		}
		selections, err := ParseRulePackSelections(raw)
		if err != nil {
			continue
		}
		for _, selection := range selections {
			seen[selection.PackID] = true
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ---- cloud-agent 任务体 ----

// runCloudAgentLoop cloud-agent 任务体：条件满足时运行注入的代理（阻塞直到连接
// 结束或 ctx 取消），条件不满足时空闲等待；每轮结束后按退避重连。
func runCloudAgentLoop(ctx context.Context) error {
	//scope-exempt: daemon-run-body-loop —— §0.2 形态②：Run 体自管理阻塞循环（ctx 取消即退）
	backoff := time.Second
	for ctx.Err() == nil {
		// 每日规则命中汇总子步骤（原 rule-stats-report 任务并入）：墙钟 24h 门控、
		// 异步收尾——卡住的汇总不拖住连接/资格复核/唤醒处理，失败只留任务日志。
		cloudAgentRuleStatsStep(ctx)
		// 众包情报上报子步骤（原 crowd-telemetry-report 任务并入）：同形——墙钟 10min
		// 门控、资格门、异步收尾；用户撤回同意后资格门恒关，不再外发。
		cloudAgentCrowdTelemetryStep(ctx)
		cloudAgentHeartbeat(time.Now())
		run := currentCloudAgentRun()
		if run == nil || !cloudAgentEligible() {
			select {
			case <-ctx.Done():
				return nil
			case <-cloudAgentWake:
			case <-time.After(cloudAgentRecheckDelay):
			}
			continue
		}
		agentCtx, cancel := context.WithCancel(ctx)
		stopWatch := watchCloudAgentEligibility(agentCtx, cancel)
		err := run(agentCtx)
		cancel()
		<-stopWatch
		if ctx.Err() != nil {
			return nil
		}
		if !cloudAgentEligible() || errors.Is(err, context.Canceled) {
			// 关闭云服务或资格失效导致子 ctx 取消属预期断开：不记连接失败告警、不累加退避。
			backoff = time.Second
			continue
		}
		if err != nil {
			// 单轮连接失败由常驻任务循环统一归口写本任务日志（同错误键去重），不写系统运行日志。
			errKey := cloudAgentLastReportedErrorKey()
			if errKey == "" {
				if strings.Contains(err.Error(), "status 401") || strings.Contains(err.Error(), "status 403") {
					errKey = "credential_rejected"
				} else {
					errKey = "connect_error"
				}
			}
			ReportCloudAgentConnectionEvent(ctx, false, errKey, err.Error())
			select {
			case <-ctx.Done():
				return nil
			case <-cloudAgentWake:
			case <-time.After(backoff):
			}
			if backoff < cloudAgentMaxBackoff {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		select {
		case <-ctx.Done():
			return nil
		case <-cloudAgentWake:
		case <-time.After(time.Second):
		}
	}
	return nil
}

// watchCloudAgentEligibility 代理运行期间定期复核资格（清除授权或授权失效即
// 断开连接）。返回结束信号：调用方取消 ctx 后必须等到它再返回（不遗留协程）。
func watchCloudAgentEligibility(ctx context.Context, cancel context.CancelFunc) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(cloudAgentEligibilityTick) //scope-exempt: daemon-run-body-loop —— 代理运行期资格复核，随 agentCtx 取消即退
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// 连接可能存续超过 24h——循环顶部的汇总调用点只在连接间隙执行，
				// 资格复核节拍顺带推进（墙钟门控 + 单飞保证不叠加）。
				cloudAgentRuleStatsStep(ctx)
				cloudAgentCrowdTelemetryStep(ctx)
				cloudAgentHeartbeat(time.Now())
				if !cloudAgentEligible() {
					cancel()
					return
				}
			}
		}
	}()
	return done
}

// ---- 循环任务体 ----

// 专业版任务族不挂业务文本 StatusFn（状态镜像=执行态词表，业务事实的展示
// 走任务监控的业务摘要通道，见 taskmonitor.go 的 TaskBusinessDetail）。

func lazySoftContentEnabled(feature string) bool {
	return cloudCredentialsPresent() && entitlement.FeatureEnabled(feature) && !lazySoftContentFrozen() && strings.TrimSpace(entitlement.AgentToken()) != ""
}

// lazySoftContentFrozen 内容冻结：永久授权的更新服务已到期——功能保留，但不再
// 下发新的规则包、情报库与版本。
func lazySoftContentFrozen() bool {
	status := entitlement.CurrentStatus()
	return status.TermType == "perpetual" && status.UpdateServiceExpired
}

func runRulePackUpdateTask(rc taskengine.RunContext) error {
	result, err := syncLazySoftContent(rc.Ctx, rc.Trigger == "auto")
	if result.RulePacksSkipped {
		TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "Lazy 规则库自动更新已关闭，本轮跳过")
	} else if len(result.RulePacks.Installed) > 0 {
		TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "已安装/更新托管防护规则包: %s", strings.Join(result.RulePacks.Installed, ", "))
	} else {
		TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "托管防护规则包已是最新（%d 个包无变化）", len(result.RulePacks.Unchanged))
	}
	if result.IPFeedSkipped {
		TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "Lazy 地址库自动更新已关闭，本轮跳过")
	} else if result.IPFeed.Version != "" {
		TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "托管 IP 情报版本 %s（一级 %d 条、二级 %d 条，变化=%t）", result.IPFeed.Version, result.IPFeed.Tier1Count, result.IPFeed.Tier2Count, result.IPFeed.Changed)
	}
	if err != nil {
		TaskLogfWarnContext(rc.Ctx, RulePackUpdateTaskID, "sync", "Lazy 威胁库同步失败（各类内容保留 last-known-good）: %v", err)
		return err
	}
	return nil
}

// rulePackUpdateAutoUpdateEnabled 是 rule-pack-update 的调度门：至少一个
// 「已获授权且逐源自动更新开启」的内容源才调度。两个开关都关闭（或开关
// 表不可读——fail-closed）时引擎整支跳过，任务不空转也不落运行记录；显式
// 「立即更新」不经此门。
func rulePackUpdateAutoUpdateEnabled() bool {
	// 调度资格只由授权与逐源开关表达，不看云服务开关与当前连接性（2026-12-31 裁定）；
	// 离线无凭据节点由执行面准入拒绝出站。
	rulePacksAuto, ipFeedAuto, err := managedDefenseAutoUpdateFlags()
	if err != nil {
		return false
	}
	waf := entitlement.FeatureEnabled(entitlement.FeatureCommercialWAF) && rulePacksAuto
	ip := entitlement.FeatureEnabled(entitlement.FeatureCommercialIP) && ipFeedAuto
	return waf || ip
}

// lazySoftNextUpdateSlot 按排程（星期集 + HH:MM）给出下一槽；调度门关闭时
// 返回零值（引擎据此永不到期）。与 crawlerbot-update 同形态：每次求值直读
// 排程，保存排程后下一槽随即跟随，无需重算缓存。
func lazySoftNextUpdateSlot() time.Time {
	if !rulePackUpdateAutoUpdateEnabled() {
		return time.Time{}
	}
	days, hhmm := LazySoftSchedule()
	if len(days) == 0 || !ValidScheduleHHMM(hhmm) {
		return time.Time{}
	}
	return NextScheduledSlot(time.Now().UTC(), days, hhmm, CurrentLocation())
}

// ---- 装配 ----

// registerLazySoftTasks 注册云端任务族，并按默认启动清单拉起（用户显式停止的
// 按偏好保持停止）。
func registerLazySoftTasks(te *taskengine.Engine, taskLoopPrefs map[string]bool) {
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          CloudAgentTaskID,
		Family:      "cloud",
		Name:        "云端集中纳管",
		Description: "专业版：本节点明确开启云端服务后与 LazySoft 云端保持一条出向长连接（enroll、心跳、执行云端指令并回执），每日汇总一次规则命中统计随心跳上报；用户开启威胁数据共享后每 10 分钟把已拦截的公网来源 IP 脱敏后上报（只含来源 IP、攻击类别、规则号、命中数与时间，不含域名、URI 与请求内容）；未开启、未激活或授权不含该特性时空闲等待",
		Category:    "云服务",
		Kind:        taskengine.KindDaemon,
		RunsOn:      taskengine.RoleAny,
		Run: func(rc taskengine.RunContext) error {
			return runCloudAgentLoop(rc.Ctx)
		},
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          RulePackUpdateTaskID,
		Family:      "cloud",
		Name:        "专业版威胁库更新",
		Description: "专业版：按定时更新排程（星期 + 时间，与其它规则库一致）依逐源自动更新开关协调威胁规则库与威胁地址库；两个开关都关闭时不调度。逐类保留稳定版本、错误与 last-known-good，规则包变化后只重下发一次配置",
		Category:    "云服务",
		Kind:        taskengine.KindScheduled,
		RunsOn:      taskengine.RoleMasterOnly,
		NextSlotFn:  lazySoftNextUpdateSlot,
		EnabledFn:   rulePackUpdateAutoUpdateEnabled,
		Run:         withEntitlementTaskAdmission(RulePackUpdateTaskID, runRulePackUpdateTask),
	})

	// 众包情报上报已并入 cloud-agent 常驻循环的墙钟子步骤（2026-12-24 约定任务
	// 聚合；原 crowd-telemetry-report 任务退役，无兼容别名——它是业务驱动任务，不写
	// 调度偏好，旧行按注册表外残行清理；开关写入经 crowdTelemetryOptInChanged 对齐
	// 子步骤）。
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          CloudBackupTaskID,
		Family:      "cloud",
		Name:        "云备份",
		Description: "按备份计划（每天 / 每周 / 每月 + 备份时间）把所选范围的配置备份加密后上传到 LazySoft 云端（专业版）；云端无法解密，恢复时在本节点或凭恢复密钥还原",
		Category:    "云服务",
		Kind:        taskengine.KindScheduled,
		RunsOn:      taskengine.RoleMasterOnly,
		NextSlotFn: func() time.Time {
			if at, ok := nextCloudBackupSlot(time.Now()); ok {
				return at
			}
			return time.Time{}
		},
		EnabledFn: func() bool { on, _ := CloudBackupEnabledState(); return on },
		Run:       runCloudBackupTask,
	})

	// 授权到期检查是运行态巡检的小时级子步骤（任意角色；提醒去重在发布侧 24h
	// 窗）：工作体 runLicenseExpiryCheckTask 不变。强制安全属性（用户不可停止）与
	// 失权收敛随宿主迁移——IsMandatorySafetyTask 单源改指运行态巡检。运行态巡检
	// 不在授权驱动清单（失权收敛必须越过授权门执行），由 taskengine_runtime.go
	// 默认清单启动（强制安全任务不吃偏好停止态）。

	// 每日规则命中统计已并入 cloud-agent 常驻循环的墙钟子步骤（2026-12-23 用户
	// 约定任务聚合；原 rule-stats-report 任务退役，无兼容别名——旧调度偏好行由
	// applyTaskLoopPrefs 按注册表外残行清理，不折算停止态）。

	// rule-pack-update 刻意不在默认启动清单：只有用户明确开启才周期执行。
	for _, id := range []string{CloudAgentTaskID, CloudBackupTaskID} {
		if enabled, found := taskLoopPrefs[id]; found && !enabled {
			continue
		}
		if id == CloudAgentTaskID && !cloudAgentNodeQualified() {
			// 未授权 / 未开启云服务 / 缺凭据的节点不启动（未授权即关闭）。装配段不
			// 往任务日志写原因——该任务此刻并未运行，写它的日志会让开关关闭的
			// 任务出现新行；「为什么没启动」由授权对账在停止一个在跑的循环时留痕，
			// 以及任务视图的业务摘要承担。
			continue
		}
		te.StartLoop(id)
	}
}
