package services

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

// ErrCloudOptInUnavailable 当前授权不含云端纳管能力。
var ErrCloudOptInUnavailable = errors.New("cloud management is not licensed")

// ErrCloudServicesDisabled 本节点的云服务已关闭：一切依赖云端的功能（内容同步与引用、
// 云备份、威胁数据共享、统计上报、版本检查、在线升级）都以这一个稳定错误拒绝。
var ErrCloudServicesDisabled = errors.New("cloud services are disabled on this node")

// ErrCloudConsentRequired 开启云服务前必须确认当前版本的隐私文本。
var ErrCloudConsentRequired = errors.New("cloud privacy consent is required")

// CloudConsentTextVersion 当前云服务隐私确认文本版本；实质性变更时递增。
// v2：心跳字段明细与真实线上格式对齐（补列 node_name / cluster_role / lb_version / cluster_id /
// node_key，删去并不上报的 uptime_seconds / node_mode / tasks），属多披露，已同意 v1 的节点需重新确认。
// v3：补列云端诊断指令（collect_diagnostics）回执的完整字段清单（uptime_seconds / version /
// node_mode / tasks 及其子项 / metrics / ip_feed 及其子项）——回执是真实存在的传输路径，
// 披露必须逐字覆盖，属多披露，已同意 v2 的节点需重新确认。
const CloudConsentTextVersion = "v3"

// CloudConsentRecord 记录一次明确确认；关闭后保留该历史记录，但不据此自动重开。
type CloudConsentRecord struct {
	Version     string `json:"version"`
	ConsentedAt string `json:"consented_at"`
	Locale      string `json:"locale"`
}

// CloudConsentView 当前文本版本与本机最近一次确认（没有则为 nil）。
type CloudConsentView struct {
	TextVersion string              `json:"text_version"`
	Consented   *CloudConsentRecord `json:"consented"`
}

// CloudConsentStatus 读取节点本地的云服务隐私确认状态。
func CloudConsentStatus() CloudConsentView {
	view := CloudConsentView{TextVersion: CloudConsentTextVersion}
	database := db.GetDB()
	if database == nil {
		return view
	}
	var record CloudConsentRecord
	if err := database.QueryRow(`SELECT COALESCE(cloud_consent_version,''), COALESCE(cloud_consented_at,''), COALESCE(cloud_consent_locale,'') FROM lazysoft_crowd_state WHERE id=1`).
		Scan(&record.Version, &record.ConsentedAt, &record.Locale); err == nil && (record.Version != "" || record.ConsentedAt != "") {
		view.Consented = &record
	}
	return view
}

// CloudConnectionState 是 GET /license 的稳定云端连接投影。云端地址刻意不在
// 此结构内；last_heartbeat_at 只由真实云端 ack 更新。
type CloudConnectionState struct {
	State           string `json:"state"`
	Connected       bool   `json:"connected"`
	LastHeartbeatAt string `json:"last_heartbeat_at"`
	LastErrorKey    string `json:"last_error_key"`
}

var cloudConnectionRuntime struct {
	sync.RWMutex
	state         string
	connected     bool
	lastHeartbeat time.Time
	lastErrorKey  string
}

// cloudOptInState 读取云服务开关与最近一次隐私确认的文本版本（同一条记录）。
func cloudOptInState() (enabled bool, consentVersion string) {
	database := db.GetDB()
	if database == nil {
		return false, ""
	}
	var flag int
	var version string
	if err := database.QueryRow(`SELECT COALESCE(cloud_opt_in,0), COALESCE(cloud_consent_version,'') FROM lazysoft_crowd_state WHERE id=1`).Scan(&flag, &version); err != nil {
		return false, ""
	}
	return flag == 1, strings.TrimSpace(version)
}

// CloudOptInSwitch 开关记录本身（用户确实开着），不看确认版本；只用于界面如实展示开关状态。
func CloudOptInSwitch() bool {
	enabled, _ := cloudOptInState()
	return enabled
}

// CloudOptIn 本节点此刻是否启用了云服务：开关记录与此刻有效的隐私确认的合取。该列位于节点
// 本地状态表，不进集群快照或配置备份；读失败按关闭处理，绝不隐式外连。
// 确认记录落后于当前隐私文本版本时按关闭处理：文本实质性变更后旧确认不覆盖新文本，
// 云服务暂停外发，直到管理员重新确认（见 CloudConsentStale）。开关记录与依赖项偏好都保留，
// 重新确认后自动恢复——这不是一次「关闭云服务」，不会把云备份、共享等依赖项的偏好关掉。
func CloudOptIn() bool {
	enabled, consentVersion := cloudOptInState()
	return enabled && consentVersion == CloudConsentTextVersion
}

// CloudMgmtLinkEnabled 云端管理连接（WS agent 心跳/指令/云端通知通道）是否允许建立。
// 与众包匿名遥测同意严格分离：本机已开 CloudOptIn 即可；从节点只要具备 cloud_mgmt
// 授权与集群注册身份（ClusterID + EnrollmentToken）且云端源已配置，即可直连云控
// 上报本机统计并执行服务操作类指令——绝不因此打开从节点的众包 opt_in 或 cloud_opt_in。
func CloudMgmtLinkEnabled() bool {
	if CloudOptIn() {
		return true
	}
	database := db.GetDB()
	if database == nil || !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) {
		return false
	}
	isMaster, err := RoleOf(context.Background(), database)
	if err != nil || isMaster {
		return false
	}
	if strings.TrimSpace(entitlement.ClusterID()) == "" || strings.TrimSpace(entitlement.EnrollmentToken()) == "" {
		return false
	}
	return strings.TrimSpace(LazySoftCloudURL()) != ""
}

// CloudConsentStale 开关开着，但确认记录落后于当前隐私文本版本：界面据此引导重新确认。
func CloudConsentStale() bool {
	enabled, consentVersion := cloudOptInState()
	return enabled && consentVersion != CloudConsentTextVersion
}

// ConsentCloudOptIn 在一次数据库写入中持久化当前文本确认与开启状态，
// 避免确认记录写失败却留下已开启的云连接。
func ConsentCloudOptIn(consentVersion, locale string) error {
	// 残留开启收敛（幂等，条件不满足即零操作）：节点当前不具备云服务条件时，
	// 旧版本允许保存的 cloud_opt_in=1 不得滞留——它会让界面恒「待重新确认」。
	normalizeUnusableCloudOptIn()
	if strings.TrimSpace(consentVersion) != CloudConsentTextVersion {
		return ErrCloudConsentRequired
	}
	if !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) {
		return ErrCloudOptInUnavailable
	}
	// 离线授权节点（已激活、无任何云端凭据）没有可用的云服务开关：出站门恒关，
	// 保存开启只会得到「已开启/未配置」的自相矛盾状态——拒绝且不写开关与确认
	// 记录。持有代理令牌或集群注册身份的在线形态照常可用。
	if !CloudOptInAvailable() {
		return ErrCloudOptInUnavailable
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("database is not initialized")
	}
	renderableBefore := lazyContentRenderable()
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=?, cloud_consented_at=?, cloud_consent_locale=? WHERE id=1`,
		CloudConsentTextVersion, time.Now().UTC().Format(crsTimeLayout), strings.TrimSpace(locale)); err != nil {
		return err
	}
	cloudOptInChanged()
	convergeCloudDependentConfig(renderableBefore)
	return nil
}

// WithdrawCloudOptIn 关闭云服务：云备份、威胁数据共享与两类 Lazy 自动更新一并关闭
// （间隔、份数与同意记录保留，重新开启后逐项重开）。历史确认记录保留用于展示与审计。
func WithdrawCloudOptIn() error { return disableCloudServices() }

// CloudDependentsOn 返回此刻开着的依赖开关（云备份、威胁数据共享、Lazy 规则库自动更新、
// Lazy 地址库自动更新）。关闭云服务会把它们一并收拢；审计详情与确认弹框据此列出受影响项。
func CloudDependentsOn() []string {
	var on []string
	if enabled, _, err := CloudBackupSettings(); err == nil && enabled {
		on = append(on, "云备份")
	}
	if CrowdTelemetryStatus().OptIn {
		on = append(on, "威胁数据共享")
	}
	if rulePacksAuto, ipFeedAuto, err := managedDefenseAutoUpdateFlags(); err == nil {
		if rulePacksAuto {
			on = append(on, "Lazy 规则库自动更新")
		}
		if ipFeedAuto {
			on = append(on, "Lazy 地址库自动更新")
		}
	}
	return on
}

// DisableCloudServicesOnDeactivate 在清除授权后关闭本机云服务开关（cloud_opt_in=0）与云同步自动任务，
// 防止后续换绑新授权后自动重连云控违背用户预期。
func DisableCloudServicesOnDeactivate() {
	if err := disableCloudServices(); err != nil {
		Logf("warn", "清除授权时关闭云服务开关失败: %v", err)
		if database := db.GetDB(); database != nil {
			_, _ = database.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0, opt_in=0 WHERE id=1`)
		}
	}
	WakeCloudAgent()
}

// disableCloudServices 在一笔写入里关闭云服务与三个依赖开关：任一写入失败则整体不生效，
// 不会出现「开关已关、云备份仍开着」或反过来的半截状态。
func disableCloudServices() error {
	database := db.GetDB()
	if database == nil {
		return errors.New("database is not initialized")
	}
	renderableBefore := lazyContentRenderable()
	tx, err := database.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, query := range []string{
		`UPDATE lazysoft_crowd_state SET cloud_opt_in=0, opt_in=0 WHERE id=1`,
		`UPDATE global_config SET cloud_backup_enabled=0 WHERE id=1`,
		`UPDATE global_config SET lazysoft_rule_packs_auto_update=0, lazysoft_ip_feed_auto_update=0 WHERE id=1`,
	} {
		if _, err := tx.Exec(query); err != nil {
			return err
		}
	}
	// Lazy 威胁库的定时更新开关同属「自动更新」：随云服务一并关闭并落为用户偏好，
	// 重新开启云服务后不自动恢复（逐项重开）。
	if err := upsertTaskLoopPref(tx, RulePackUpdateTaskID, false); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	scheduled := cloudTasksScheduleOn()
	cloudOptInChanged()
	for _, id := range scheduled {
		if id == CloudAgentTaskID {
			TaskLogf(id, "cloud", "云服务已关闭，云端连接已停止")
			continue
		}
		TaskLogf(id, "cloud", "云服务已关闭，任务已停止")
	}
	convergeCloudDependentConfig(renderableBefore)
	return nil
}

// cloudOptInChanged 云服务开关变化后的统一收敛：连接运行态复位；云端任务族按新状态对齐
// 调度（自动类任务随开关恢复与停止，不写用户偏好）；代理任务重新评估连接条件。
func cloudOptInChanged() {
	cloudConnectionRuntime.Lock()
	cloudConnectionRuntime.state = ""
	cloudConnectionRuntime.connected = false
	cloudConnectionRuntime.lastErrorKey = ""
	cloudConnectionRuntime.Unlock()
	SyncEntitlementTaskDrivers()
	SyncBusinessTaskDrivers()
	WakeCloudAgent()
}

// cloudRenderReloadPending 云服务开关改变了受保护内容的渲染面，但配置重下发尚未成功；
// 下一次授权运行态对齐（任务监控状态读取、授权到期检查）时重试。
var cloudRenderReloadPending atomic.Bool

// cloudServicesUsable 离线授权包里的内容此刻是否生效、以及在线节点的云端功能是否未被开关
// 关住。在线节点（持有云端凭据）以本节点的开关为准：关闭后内容同步与引用、云备份、威胁
// 数据共享、统计上报一律停用。离线授权节点没有云端凭据，也没有可用的云服务开关——离线
// 授权包里的规则与地址照常生效（内容在本机，不需要云端）。
func cloudServicesUsable() bool {
	return CloudOptIn() || !cloudCredentialsPresent()
}

// cloudOutboundAllowed 本节点此刻是否可以向云端发起请求：必须是持有云端凭据的在线节点，
// 且云服务开关已开。离线授权节点恒为 false——离线部署的节点不与云端通信，版本清单这
// 类「公开端点」也不例外（界面侧的版本检查回退到官网静态清单）。
func cloudOutboundAllowed() bool {
	return cloudCredentialsPresent() && CloudOptIn()
}

// CloudOutboundAllowed 本节点此刻是否可以向云端发起请求（接口层据此区分「云服务已关闭」
// 与「离线授权没有云端通道」）。
func CloudOutboundAllowed() bool { return cloudOutboundAllowed() }

// normalizeUnusableCloudOptIn 把残留的云服务开启值收敛为关闭并级联收拢依赖项：
// 节点当前不具备云服务条件（授权不含 cloud_mgmt，或已激活却没有任何云端凭据）
// 时，旧版本允许保存的 cloud_opt_in=1 会让升版后的「待重新确认」状态无法恢复。
// 收敛与「关闭云服务」同一路径（disableCloudServices 事务内级联），历史确认记录
// 保留供展示与审计。幂等：条件满足或本就关闭时零操作。读失败按关闭处理时
// cloudOptInState 也给 false，天然跳过。
func normalizeUnusableCloudOptIn() {
	enabled, _ := cloudOptInState()
	if !enabled {
		return
	}
	if entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) && cloudCredentialsPresent() {
		return
	}
	if err := disableCloudServices(); err != nil {
		Logf("warn", "收敛不可用的云服务开关失败: %v", err)
	}
}

// NormalizeUnusableCloudOptIn 面板读取授权状态时的同一判定收敛入口（幂等），
// GET /license 据此在无需用户操作的情况下收敛残留开启值。
func NormalizeUnusableCloudOptIn() { normalizeUnusableCloudOptIn() }

// CloudOptInAvailable 本节点此刻能否操作云服务开关：授权含 cloud_mgmt 且节点持有
// 云端凭据（代理令牌，或集群注册身份）。这是开关可操作性的稳定投影，供界面置灰
// 离线授权节点的开关；与 cloud_services_usable 语义不同——离线节点为了使用本地
// 授权内容，后者可以为 true。
func CloudOptInAvailable() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) && cloudCredentialsPresent()
}

// CloudManagementLicensed 当前授权是否包含云端纳管能力——只看授权本身，不看本节点的
// 云服务开关与凭据。接口层据此排序拒绝原因：未激活或授权不含该能力的节点应得到各自的
// 原因键，「云服务已关闭」只说明给授权含该能力、却没开云服务的节点。
func CloudManagementLicensed() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt)
}

// CloudServicesUsable 依赖云端的功能此刻是否不受云服务开关阻拦（接口层的稳定键据此区分
// 「云服务已关闭」与「授权不含该能力」）。
func CloudServicesUsable() bool { return cloudServicesUsable() }

// lazyContentRenderable 受保护内容此刻是否真的进入策略渲染（规则包或地址库任一可渲染）。
func lazyContentRenderable() bool {
	return RulePackFeatureEnabled() || commercialReferenceRenderable()
}

// takeCloudRenderReloadPending 取走「待重下发」标记。
func takeCloudRenderReloadPending() bool { return cloudRenderReloadPending.CompareAndSwap(true, false) }

// convergeCloudDependentConfig 云服务开关改变了渲染面时重下发配置：关闭后运行中的配置不得
// 继续含 Lazy 规则与地址，重新开启后也不得等到下一次策略保存才恢复。失败不吞——标记后
// 由对齐入口重试。
func convergeCloudDependentConfig(renderableBefore bool) {
	if renderableBefore == lazyContentRenderable() {
		return
	}
	reload := currentLazySoftReloader()
	if reload == nil {
		return
	}
	err := reload()
	recordSystemReloadAudit("cloud_services", err)
	if err != nil {
		cloudRenderReloadPending.Store(true)
	}
}

// SetCloudAgentConnectionState 接收专业版代理的真实状态回调。它只更新运行态，
// 不改用户 opt-in，也不创建任何调度器。
func SetCloudAgentConnectionState(state string, connected bool, lastHeartbeatAt time.Time, lastErrorKey string) {
	cloudConnectionRuntime.Lock()
	defer cloudConnectionRuntime.Unlock()
	cloudConnectionRuntime.state = strings.TrimSpace(state)
	cloudConnectionRuntime.connected = connected
	cloudConnectionRuntime.lastHeartbeat = lastHeartbeatAt.UTC()
	cloudConnectionRuntime.lastErrorKey = strings.TrimSpace(lastErrorKey)
}

// CloudConnection 合并用户选择与代理实测状态。opt-out 优先于可能迟到的旧回调；
// 尚未有代理回报时按配置形态给 connecting/not_configured，而非伪造 online。
func CloudConnection() CloudConnectionState {
	cloudConnectionRuntime.RLock()
	state, connected := cloudConnectionRuntime.state, cloudConnectionRuntime.connected
	heartbeat, errorKey := cloudConnectionRuntime.lastHeartbeat, cloudConnectionRuntime.lastErrorKey
	cloudConnectionRuntime.RUnlock()
	if !CloudOptIn() {
		state, connected, errorKey = "disabled", false, ""
	} else if !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) {
		state, connected = "unauthorized", false
	} else if state == "" {
		connected = false
		if strings.TrimSpace(entitlement.AgentToken()) == "" &&
			(strings.TrimSpace(entitlement.ClusterID()) == "" || strings.TrimSpace(entitlement.EnrollmentToken()) == "") {
			state = "not_configured"
		} else {
			state = "connecting"
		}
	}
	out := CloudConnectionState{State: state, Connected: connected, LastErrorKey: errorKey}
	if !heartbeat.IsZero() {
		out.LastHeartbeatAt = heartbeat.Format(time.RFC3339)
	}
	return out
}
