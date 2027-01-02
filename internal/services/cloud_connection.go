package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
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
const CloudConsentTextVersion = "v4"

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

// cloudOptInEnabledFrom 在给定数据库句柄/事务视图上读取云服务有效开关（与快照同事务视图一致，
// 避免多库形态下快照构建误读进程全局 DB 句柄）。
func cloudOptInEnabledFrom(ctx context.Context, dbh interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) bool {
	if dbh == nil {
		return false
	}
	var flag int
	var version string
	if err := dbh.QueryRowContext(ctx, `SELECT COALESCE(cloud_opt_in,0), COALESCE(cloud_consent_version,'') FROM lazysoft_crowd_state WHERE id=1`).Scan(&flag, &version); err != nil {
		return false
	}
	return flag == 1 && version == CloudConsentTextVersion
}

// CloudOptIn 本节点此刻是否启用了云服务：开关记录与此刻有效的隐私确认的合取。该列位于节点
// 本地状态表，其有效开关布尔经 MasterSyncSwitches.CloudServices 只读下发给从节点做跟随收敛
// （确认时间/语言/众包共享状态不进快照）；读失败按关闭处理，绝不隐式外连。
// 确认记录落后于当前隐私文本版本时按关闭处理：文本实质性变更后旧确认不覆盖新文本，
// 云服务暂停外发，直到管理员重新确认（见 CloudConsentStale）。开关记录与依赖项偏好都保留，
// 重新确认后自动恢复——这不是一次「关闭云服务」，不会把云备份、共享等依赖项的偏好关掉。
func CloudOptIn() bool {
	enabled, consentVersion := cloudOptInState()
	return enabled && consentVersion == CloudConsentTextVersion
}

// CloudMgmtLinkEnabled 云端管理连接（WS agent 心跳/指令/云端通知通道）是否允许建立。
// 集群级云服务跟随裁定：任何节点（含从节点）向云控建立管理连接、上报心跳与指标，都必须
// 以本节点云服务有效开启（CloudOptIn）为前提——从节点不再凭集群注册身份绕过本机云服务开关直连；
// 众包匿名遥测同意仍独立控制（由心跳内 CrowdOptIn 字段与上报门控制）。
func CloudMgmtLinkEnabled() bool {
	return CloudOptIn()
}

// resumeCloudServicesByMaster 主节点重新开启云服务时，恢复此前因主节点关闭而被联动暂停的
// 从节点本机云服务（沿用当前隐私文本版本确认与既有同意时间偏好，不改动众包遥测 opt_in）。
func resumeCloudServicesByMaster() error {
	database := db.GetDB()
	if database == nil {
		return errors.New("database is not initialized")
	}
	if !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) || !CloudOptInAvailable() {
		return ErrCloudOptInUnavailable
	}
	renderableBefore := lazyContentRenderable()
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=?, cloud_consented_at=?, cloud_consent_locale=COALESCE(NULLIF(cloud_consent_locale,''),'zh-CN') WHERE id=1`,
		CloudConsentTextVersion, time.Now().UTC().Format(crsTimeLayout)); err != nil {
		return err
	}
	cloudOptInChanged()
	convergeCloudDependentConfig(renderableBefore)
	return nil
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

// WithdrawCloudOptIn 关闭云服务：云备份与威胁数据共享一并关闭
// （间隔、份数与同意记录保留，重新开启后逐项重开；两类 Lazy 自动更新偏好保留）。
// 历史确认记录保留用于展示与审计。
func WithdrawCloudOptIn() error { return disableCloudServices() }

// CloudDependentsOn 返回此刻开着、且关闭云服务时会一并收拢的依赖开关（云备份、威胁数据共享）。
// 两类 Lazy 自动更新不随云服务关闭，不在此列出；审计详情与确认弹框据此列出受影响项。
func CloudDependentsOn() []string {
	var on []string
	if enabled, _, err := CloudBackupSettings(); err == nil && enabled {
		on = append(on, "云备份")
	}
	if CrowdTelemetryStatus().OptIn {
		on = append(on, "威胁数据共享")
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
	// 本地管理员显式关闭（WithdrawCloudOptIn）必须先清掉「主节点联动暂停」标记：否则标记仍为 1 时
	// 主节点后续重新开启会误把本机已显式关闭的云服务擅自重开。标记写失败则不落关闭事务并如实返回错误。
	if err := saveMasterCloudPausedByFollow(false); err != nil {
		return fmt.Errorf("clear master cloud follow pause marker: %w", err)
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
	} {
		if _, err := tx.Exec(query); err != nil {
			return err
		}
	}
	// 专业版规则库与威胁地址库的自动更新偏好与任务开关保持用户选择，不随云服务关闭改写
	//（2026-12-31 用户裁定：数据外发与远控关闭，付费内容更新不受影响）。
	if err := tx.Commit(); err != nil {
		return err
	}
	scheduled := cloudTasksScheduleOn()
	cloudOptInChanged()
	for _, id := range scheduled {
		if id == RulePackUpdateTaskID {
			continue
		}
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

// ---- 主从云服务开关跟随与被动失权级联关停 ----

var (
	clusterSnapshotApplying       atomic.Int32
	pendingUnlicensedCloudCascade atomic.Bool
)

const masterCloudPausedStateFileName = "cloud-master-follow-state.json"

func masterCloudPausedStatePath() string {
	dir := db.DataDir()
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	return filepath.Join(dir, masterCloudPausedStateFileName)
}

func loadMasterCloudPausedByFollow() bool {
	p := masterCloudPausedStatePath()
	if p == "" {
		return false
	}
	b, err := os.ReadFile(p)
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func saveMasterCloudPausedByFollow(paused bool) error {
	p := masterCloudPausedStatePath()
	if p == "" {
		return nil
	}
	content := "0\n"
	if paused {
		content = "1\n"
	}
	return writeFileAtomicSynced(p, []byte(content), 0o600)
}

// convergeSlaveCloudServicesFromHeader 解析 304 响应头携带的主节点云服务有效开关并复用同一幂等收敛。
// 头缺失或非 0/1（旧版本主节点）不动作。
func convergeSlaveCloudServicesFromHeader(raw string) {
	var on bool
	switch strings.TrimSpace(raw) {
	case "1":
		on = true
	case "0":
		on = false
	default:
		return
	}
	convergeSlaveCloudServicesWithMaster(&models.ClusterSyncSwitchesPayload{CloudServices: &on})
}

// convergeSlaveCloudServicesWithMaster 在从节点快照事务提交后调用：按主节点下发的云服务
// 有效开关同步收敛本机云服务（含云备份/自动更新等依赖项级联关停、WS 断连与任务停启）。
// 旧主节点未下发 CloudServices 字段时保持本机现状；从节点本机被用户显式关闭的不会被擅自打开。
func convergeSlaveCloudServicesWithMaster(sw *models.ClusterSyncSwitchesPayload) {
	if sw == nil || sw.CloudServices == nil {
		return
	}
	database := db.GetDB()
	if database == nil {
		return
	}
	isMaster, err := RoleOf(context.Background(), database)
	if err != nil || isMaster {
		return
	}
	if *sw.CloudServices {
		if loadMasterCloudPausedByFollow() {
			if err := resumeCloudServicesByMaster(); err != nil {
				Logf("warn", "从节点跟随主节点恢复云服务失败: %v", err)
				return
			}
			if err := saveMasterCloudPausedByFollow(false); err != nil {
				Logf("warn", "从节点云服务恢复后清除联动暂停标记失败（保留下轮收敛重试）: %v", err)
			}
		}
		return
	}
	// 主节点云服务已关闭：关闭本机本地列 cloud_opt_in 并联动停任务/断连（不改动 global_config 中的
	// 主从同步列，那些列由快照镜像保持与主节点一致；出站统一被 CloudOptIn 门控切断），记录联动暂停标记。
	if CloudOptInSwitch() {
		if err := disableLocalCloudOptInSwitch(); err != nil {
			Logf("warn", "从节点跟随主节点关闭云服务失败: %v", err)
			return
		}
		if err := saveMasterCloudPausedByFollow(true); err != nil {
			Logf("warn", "记录从节点主节点联动暂停标记失败: %v", err)
		}
	}
}

// disableLocalCloudOptInSwitch 仅关闭节点本地隐私列 cloud_opt_in 并收敛云任务与连接，
// 不改写 global_config 中随主从快照同步的列（云备份/自动更新存储列以主节点镜像为准，出站由 CloudOptIn 门控）。
func disableLocalCloudOptInSwitch() error {
	database := db.GetDB()
	if database == nil {
		return errors.New("database is not initialized")
	}
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=0 WHERE id=1`); err != nil {
		return err
	}
	cloudOptInChanged()
	return nil
}

// requestUnlicensedCloudCascade 由 EntitlementChanged 在未激活（社区版）状态下调用：
// 快照事务进行中只登记待办（避免在持有快照写锁时另开事务写 global_config 触发 SQLITE_BUSY），
// 事务结束或不在快照事务内时立即执行 DisableCloudServicesOnDeactivate 级联关停。
func requestUnlicensedCloudCascade() {
	if clusterSnapshotApplying.Load() > 0 {
		pendingUnlicensedCloudCascade.Store(true)
		return
	}
	convergePendingUnlicensedCloudCascade()
}

func convergePendingUnlicensedCloudCascade() {
	if db.GetDB() == nil || entitlement.Current().Status().Active {
		return
	}
	if !pendingUnlicensedCloudCascade.Load() && !CloudOptInSwitch() {
		return
	}
	pendingUnlicensedCloudCascade.Store(false)
	// 从节点被动失权（同步到空授权 / 云端吊销收回）：关闭本机云服务开关并停云任务断 WS，
	// 不改动快照同步列；从节点本机 local opt_in 开关不再残留开启。主节点面板清除授权路径另由
	// LicenseDeactivate 调用 DisableCloudServicesOnDeactivate 收拢本机 global_config 列并随快照下发。
	isMaster, roleErr := RoleOf(context.Background(), db.GetDB())
	if roleErr == nil && !isMaster {
		if err := disableLocalCloudOptInSwitch(); err != nil {
			Logf("warn", "从节点失权关闭云服务开关失败: %v", err)
		}
		WakeCloudAgent()
		return
	}
	DisableCloudServicesOnDeactivate()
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
