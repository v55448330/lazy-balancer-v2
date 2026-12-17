package services

// taskengine_wire_lazysoft.go —— LazySoft 云端任务族的注册与装配（专业版）。
//
// 五个任务，各自独立的身份与职责：
//   - cloud-agent（常驻，任意角色）：与云端保持一条出向长连接——心跳上报节点
//     状态、执行云端下发的管理指令并回执。连接与协议实现属于专业版模块，经
//     SetCloudAgentRun 注入；这里只管生命周期：未激活或授权不含该特性时空闲
//     等待，激活/清除/opt-in 后经 WakeCloudAgent 重新评估。
//   - commercial-ip-feed（循环 6h，主节点）：拉取签名的商业 IP 情报库并落名单。
//   - rule-pack-update（循环 6h，主节点）：同步商业规则包。
//   - crowd-telemetry-report（循环 10min，主节点）：用户自愿的众包情报上报；
//     调度由业务开关（自愿 + 授权）驱动，任务页开关只读。
//   - release-check（循环 6h，任意角色）：核对当前通道的最新版本清单。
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
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// 任务 ID 与节拍。
const (
	CloudAgentTaskID       = "cloud-agent"
	CommercialIPFeedTaskID = "commercial-ip-feed"
	RulePackUpdateTaskID   = "rule-pack-update"
	CrowdTelemetryTaskID   = "crowd-telemetry-report"
	ReleaseCheckTaskID     = "release-check"

	lazySoftContentInterval = 6 * time.Hour
	crowdTelemetryInterval  = 10 * time.Minute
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

// cloudAgentEligible 代理可连接的条件：有注入的运行体、授权含云端纳管、有凭据。
func cloudAgentEligible() bool {
	hasCredentials := strings.TrimSpace(entitlement.AgentToken()) != "" ||
		(strings.TrimSpace(entitlement.ClusterID()) != "" && strings.TrimSpace(entitlement.EnrollmentToken()) != "")
	return currentCloudAgentRun() != nil && CloudOptIn() &&
		entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) && hasCredentials
}

// ---- 云端管理指令（目录=云端控制台 commandCatalog，九条）----

// cloudObjectPayload 云端写指令的载荷必须是 JSON 对象（空载荷按 {} 处理）。
func cloudObjectPayload(payload json.RawMessage) bool {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return true
	}
	return trimmed[0] == '{' && json.Valid(trimmed)
}

// ErrCloudUpgradeUnsupported 本节点不支持在线升级：镜像部署的节点在宿主机更新镜像。
var ErrCloudUpgradeUnsupported = errors.New("本节点不支持在线升级：请在宿主机更新镜像后重建容器")

// ExecuteCloudCommand 执行一条云端下发的管理指令。第二个返回值是「回执送达后
// 再执行」的动作：重启服务必须先回执再重启，否则回执随进程一起消失，云端
// 永远等不到这条指令的结果。
func ExecuteCloudCommand(ctx context.Context, commandType string, payload json.RawMessage) (any, func(), error) {
	switch commandType {
	case "reload_config":
		host := currentCloudCommandHost()
		if host == nil {
			return nil, nil, errors.New("当前装配不支持重载配置")
		}
		if err := host.ReloadConfig(); err != nil {
			return nil, nil, fmt.Errorf("重载配置失败: %w", err)
		}
		return map[string]any{"reloaded": true}, nil, nil
	case "update_rule_packs":
		result, err := syncRulePacks(ctx)
		if err != nil {
			return nil, nil, err
		}
		if len(result.Installed) > 0 {
			if reload := currentLazySoftReloader(); reload != nil {
				if err := reload(); err != nil {
					return result, nil, fmt.Errorf("规则包已更新但配置重下发失败: %w", err)
				}
			}
		}
		return result, nil, nil
	case "update_ip_feed":
		result, err := syncCommercialIPFeed(ctx)
		return result, nil, err
	case "collect_diagnostics":
		return collectCloudDiagnostics(), nil, nil
	case "upgrade":
		return nil, nil, ErrCloudUpgradeUnsupported
	case "restart_service":
		host := currentCloudCommandHost()
		if host == nil {
			return nil, nil, errors.New("当前装配不支持重启服务")
		}
		return map[string]any{"restarting": true}, func() { host.RestartService("cloud") }, nil
	case "sync_ip_lists", "sync_policy":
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
	case "check_update":
		host := currentCloudCommandHost()
		if host == nil {
			return nil, nil, errors.New("当前装配不支持更新检查")
		}
		info, err := checkLatestRelease(ctx, host.Snapshot().Version)
		return info, nil, err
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
	release := LatestReleaseInfo()
	return map[string]any{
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
		"metrics": CloudHeartbeatMetrics(),
		"release": map[string]any{
			"channel": release.Channel, "latest_version": release.LatestVersion,
			"update_available": release.UpdateAvailable, "last_check_ok": release.CheckErrorKey == "",
		},
		"tasks": taskHealthSummary(),
	}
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
	metrics.RuleHits = recentRuleHits(ruleHitRetentionDays)
	if crowd := CrowdTelemetryStatus(); crowd.OptIn {
		metrics.CrowdOptIn = true
		metrics.ConsentVersion = crowd.Consent.Version
	}
	metrics.BackupLastAt = cloudBackupLastRunAt()
	metrics.ClusterID = entitlement.ClusterID()
	metrics.NodeKey = entitlement.NodeKey()
	metrics.Nodes = cloudHeartbeatTopology()
	if db.MetricsDB != nil {
		_ = db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE action='blocked' AND event_time >= datetime('now','-1 day')`).Scan(&metrics.Blocked24h)
		metrics.Requests24h = requestsLast24h()
	}
	return metrics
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
	rows, err := database.Query(`SELECT id, COALESCE(name,''), COALESCE(is_approved,0), COALESCE(health_json,''), last_seen FROM nodes ORDER BY id`)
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
		if err := rows.Scan(&id, &node.Name, &approved, &healthText, &lastSeen); err != nil {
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
		if err != nil {
			TaskLogfWarnContext(ctx, CloudAgentTaskID, "connect", "云端纳管连接断开: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-cloudAgentWake:
		case <-time.After(backoff):
			if backoff < cloudAgentMaxBackoff {
				backoff *= 2
			}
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

func lazySoftContentEnabled(feature string) bool {
	return entitlement.FeatureEnabled(feature) && !lazySoftContentFrozen() && strings.TrimSpace(entitlement.AgentToken()) != ""
}

// lazySoftContentFrozen 内容冻结：永久授权的更新服务已到期——功能保留，但不再
// 下发新的规则包、情报库与版本。
func lazySoftContentFrozen() bool {
	status := entitlement.CurrentStatus()
	return status.TermType == "perpetual" && status.UpdateServiceExpired
}

func runCommercialIPFeedTask(rc taskengine.RunContext) error {
	result, err := syncCommercialIPFeed(rc.Ctx)
	if err != nil {
		TaskLogfWarnContext(rc.Ctx, CommercialIPFeedTaskID, "sync", "商业情报库同步失败: %v", err)
		return err
	}
	if result.Changed {
		TaskLogfContext(rc.Ctx, CommercialIPFeedTaskID, "sync", "商业情报库已更新到 %s（一级 %d 条、二级 %d 条）", result.Version, result.Tier1Count, result.Tier2Count)
	} else {
		TaskLogfContext(rc.Ctx, CommercialIPFeedTaskID, "sync", "商业情报库 %s 内容未变化（一级 %d 条、二级 %d 条）", result.Version, result.Tier1Count, result.Tier2Count)
	}
	return nil
}

func commercialFeedStatusText() string {
	state, err := CommercialIPFeedState()
	if err != nil || state.SyncedAt == "" {
		return ""
	}
	return fmt.Sprintf("%s · 一级 %d 条 / 二级 %d 条", state.Version, state.Tier1Count, state.Tier2Count)
}

func runRulePackUpdateTask(rc taskengine.RunContext) error {
	result, err := syncRulePacks(rc.Ctx)
	if err != nil {
		TaskLogfWarnContext(rc.Ctx, RulePackUpdateTaskID, "sync", "商业规则包同步失败: %v", err)
		return err
	}
	if len(result.Installed) == 0 {
		TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "商业规则包已是最新（%d 个包无变化）", len(result.Unchanged))
		return nil
	}
	if reload := currentLazySoftReloader(); reload != nil {
		if err := reload(); err != nil {
			TaskLogfWarnContext(rc.Ctx, RulePackUpdateTaskID, "reload", "规则包已更新但配置重下发失败: %v", err)
			return err
		}
	}
	TaskLogfContext(rc.Ctx, RulePackUpdateTaskID, "sync", "已安装/更新商业规则包: %s", strings.Join(result.Installed, ", "))
	return nil
}

func rulePackStatusText() string {
	versions := describeRulePackVersions()
	if versions == "" {
		return ""
	}
	return versions
}

func runCrowdTelemetryTask(rc taskengine.RunContext) error {
	if err := runCrowdTelemetryReport(rc.Ctx); err != nil {
		if !errors.Is(err, taskengine.ErrTaskSkipped) {
			TaskLogfWarnContext(rc.Ctx, CrowdTelemetryTaskID, "report", "众包情报上报失败: %v", err)
		}
		return err
	}
	return nil
}

func crowdTelemetryStatusText() string {
	state := CrowdTelemetryStatus()
	if state.LastReportAt == "" {
		return ""
	}
	return fmt.Sprintf("上次上报 %s（云端接收 %d）", state.LastReportAt, state.LastAccepted)
}

func runReleaseCheckTask(rc taskengine.RunContext) error {
	version := ""
	if host := currentCloudCommandHost(); host != nil {
		version = host.Snapshot().Version
	}
	if lazySoftContentFrozen() {
		// 内容冻结：保留上一次已验证的版本信息，但不再提示更新。
		info := LatestReleaseInfo()
		info.UpdateAvailable = false
		info.CheckErrorKey = ReleaseCheckErrorFrozen
		latestReleaseInfo.Store(&info)
		TaskLogfContext(rc.Ctx, ReleaseCheckTaskID, "check", "更新服务已到期：功能保留，不再提示新版本")
		return nil
	}
	info, err := checkLatestRelease(rc.Ctx, version)
	if err != nil {
		if errors.Is(err, ErrLazySoftNoRelease) {
			// 通道暂无版本是检查结果而不是故障：不按任务失败处理。
			TaskLogfContext(rc.Ctx, ReleaseCheckTaskID, "check", "当前通道暂无发布版本")
			return nil
		}
		if errors.Is(err, ErrLazySoftManifestKeyMissing) {
			TaskLogfWarnContext(rc.Ctx, ReleaseCheckTaskID, "check", "版本检查未配置签名公钥: %v", err)
			return err
		}
		if !errors.Is(err, ErrLazySoftReleaseSignatureInvalid) {
			// 云端不可达是检查结果而不是故障：保留上一次已验证的结论，不按任务失败处理。
			TaskLogfWarnContext(rc.Ctx, ReleaseCheckTaskID, "check", "云端暂不可达: %v", err)
			return nil
		}
		TaskLogfWarnContext(rc.Ctx, ReleaseCheckTaskID, "check", "版本检查失败: %v", err)
		return err
	}
	if info.UpdateAvailable {
		TaskLogfContext(rc.Ctx, ReleaseCheckTaskID, "check", "发现新版本 %s（当前 %s，通道 %s）", info.LatestVersion, info.CurrentVersion, info.Channel)
	} else {
		TaskLogfContext(rc.Ctx, ReleaseCheckTaskID, "check", "当前已是最新（%s，通道 %s）", info.CurrentVersion, info.Channel)
	}
	return nil
}

func releaseStatusText() string {
	info := LatestReleaseInfo()
	switch {
	case info.CheckedAt == "":
		return ""
	case info.CheckErrorKey != "":
		return fmt.Sprintf("上次检查失败（%s）", info.CheckErrorKey)
	case info.UpdateAvailable:
		return fmt.Sprintf("有新版本 %s", info.LatestVersion)
	default:
		return "已是最新"
	}
}

// ---- 装配 ----

// registerLazySoftTasks 注册云端任务族，并按默认启动清单拉起（用户显式停止的
// 按偏好保持停止；众包上报是业务驱动任务，由 SyncBusinessTaskDrivers 对齐）。
func registerLazySoftTasks(te *taskengine.Engine, taskLoopPrefs map[string]bool) {
	mustRegisterTask(te, taskengine.Descriptor{
		ID:          CloudAgentTaskID,
		Family:      "cloud",
		Name:        "云端集中纳管",
		Description: "专业版：本节点明确开启云端服务后与 LazySoft 云端保持一条出向长连接（enroll、心跳、执行云端指令并回执）；未开启、未激活或授权不含该特性时空闲等待",
		Category:    "系统",
		Kind:        taskengine.KindDaemon,
		RunsOn:      taskengine.RoleAny,
		Run: func(rc taskengine.RunContext) error {
			return runCloudAgentLoop(rc.Ctx)
		},
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          CommercialIPFeedTaskID,
		Family:      "cloud",
		Name:        "商业情报库更新",
		Description: "专业版：每 6 小时从 LazySoft 云端拉取签名的商业 IP 情报库，验签后写入一级/二级内置名单（从节点经集群同步获得名单文件）",
		Category:    "安全防护",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleMasterOnly,
		IntervalFn:  func() time.Duration { return lazySoftContentInterval },
		StatusFn:    commercialFeedStatusText,
		Run:         withEntitlementTaskAdmission(CommercialIPFeedTaskID, runCommercialIPFeedTask),
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          RulePackUpdateTaskID,
		Family:      "cloud",
		Name:        "商业规则包更新",
		Description: "专业版：每 6 小时同步 LazySoft 云端发布的商业 WAF 规则包（CVE 虚拟补丁等），版本变化的包下载并安装后重新下发配置",
		Category:    "安全防护",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleMasterOnly,
		IntervalFn:  func() time.Duration { return lazySoftContentInterval },
		StatusFn:    rulePackStatusText,
		Run:         withEntitlementTaskAdmission(RulePackUpdateTaskID, runRulePackUpdateTask),
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          CrowdTelemetryTaskID,
		Family:      "cloud",
		Name:        "众包情报上报",
		Description: "专业版（需在本节点自愿开启）：每 10 分钟把已拦截的公网来源 IP 脱敏后报给 LazySoft 云端——只含来源 IP、攻击类别、规则号、命中数与时间，不含域名、URI 与请求内容",
		Category:    "安全防护",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleMasterOnly,
		IntervalFn:  func() time.Duration { return crowdTelemetryInterval },
		StatusFn:    crowdTelemetryStatusText,
		Run:         runCrowdTelemetryTask,
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          CloudBackupTaskID,
		Family:      "cloud",
		Name:        "云备份",
		Description: "把配置备份加密后上传到 LazySoft 云端（专业版）；云端无法解密，恢复时在本节点或凭恢复密钥还原",
		Category:    "系统",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleMasterOnly,
		IntervalFn:  cloudBackupInterval,
		EnabledFn:   func() bool { on, _ := CloudBackupEnabledState(); return on },
		StatusFn:    cloudBackupStatusText,
		Run:         runCloudBackupTask,
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          LicenseExpiryCheckTaskID,
		Family:      "cloud",
		Name:        "授权到期检查",
		Description: "每天检查授权有效期、提醒续期并执行失权收敛；这是不可停止的强制安全任务",
		Category:    "系统",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleAny,
		IntervalFn:  func() time.Duration { return 24 * time.Hour },
		StatusFn:    licenseExpiryStatusText,
		Run:         withEntitlementTaskAdmission(LicenseExpiryCheckTaskID, runLicenseExpiryCheckTask),
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          RuleStatsReportTaskID,
		Family:      "cloud",
		Name:        "规则命中统计",
		Description: "每天汇总商业规则的命中次数与误报反馈（不含 IP、域名与 URI）报给云端，用于规则评审",
		Category:    "安全防护",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleMasterOnly,
		IntervalFn:  func() time.Duration { return 24 * time.Hour },
		StatusFn:    ruleStatsStatusText,
		Run:         withEntitlementTaskAdmission(RuleStatsReportTaskID, runRuleStatsReportTask),
	})

	mustRegisterTask(te, taskengine.Descriptor{
		ID:          ReleaseCheckTaskID,
		Family:      "cloud",
		Name:        "版本更新检查",
		Description: "每 6 小时按当前版本的更新通道向 LazySoft 云端核对最新版本清单，验签通过后才在面板提示有新版本",
		Category:    "系统",
		Kind:        taskengine.KindPeriodic,
		RunsOn:      taskengine.RoleAny,
		IntervalFn:  func() time.Duration { return lazySoftContentInterval },
		StatusFn:    releaseStatusText,
		Run:         withEntitlementTaskAdmission(ReleaseCheckTaskID, runReleaseCheckTask),
	})

	for _, id := range []string{CloudAgentTaskID, CommercialIPFeedTaskID, RulePackUpdateTaskID, ReleaseCheckTaskID, RuleStatsReportTaskID, CloudBackupTaskID, LicenseExpiryCheckTaskID} {
		if !IsMandatorySafetyTask(id) {
			if enabled, found := taskLoopPrefs[id]; found && !enabled {
				continue
			}
		}
		te.StartLoop(id)
	}
}
