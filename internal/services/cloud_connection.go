package services

import (
	"errors"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

// ErrCloudOptInUnavailable 当前授权不含云端纳管能力。
var ErrCloudOptInUnavailable = errors.New("cloud management is not licensed")

// ErrCloudConsentRequired 开启云服务前必须确认当前版本的隐私文本。
var ErrCloudConsentRequired = errors.New("cloud privacy consent is required")

// CloudConsentTextVersion 当前云服务隐私确认文本版本；实质性变更时递增。
const CloudConsentTextVersion = "v1"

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

// CloudOptIn 读取本节点的云端服务自愿开关。该列位于节点本地状态表，
// 不进集群快照或配置备份；读失败按关闭处理，绝不隐式外连。
func CloudOptIn() bool {
	database := db.GetDB()
	if database == nil {
		return false
	}
	var enabled int
	if err := database.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&enabled); err != nil {
		return false
	}
	return enabled == 1
}

// SetCloudOptIn 持久化本节点云端服务选择并唤醒既有 cloud-agent。开启只要求
// 当前授权含 cloud_mgmt；尚无 agent token 的节点会由同一代理走 enroll。
func SetCloudOptIn(enabled bool) error {
	if enabled && !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) {
		return ErrCloudOptInUnavailable
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("database is not initialized")
	}
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=? WHERE id=1`, boolToInt(enabled)); err != nil {
		return err
	}
	cloudOptInChanged()
	return nil
}

// ConsentCloudOptIn 在一次数据库写入中持久化当前文本确认与开启状态，
// 避免确认记录写失败却留下已开启的云连接。
func ConsentCloudOptIn(consentVersion, locale string) error {
	if strings.TrimSpace(consentVersion) != CloudConsentTextVersion {
		return ErrCloudConsentRequired
	}
	if !entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) {
		return ErrCloudOptInUnavailable
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("database is not initialized")
	}
	if _, err := database.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version=?, cloud_consented_at=?, cloud_consent_locale=? WHERE id=1`,
		CloudConsentTextVersion, time.Now().UTC().Format(crsTimeLayout), strings.TrimSpace(locale)); err != nil {
		return err
	}
	cloudOptInChanged()
	return nil
}

// WithdrawCloudOptIn 立即停止云服务；历史确认记录保留用于展示与审计。
func WithdrawCloudOptIn() error { return SetCloudOptIn(false) }

func cloudOptInChanged() {
	cloudConnectionRuntime.Lock()
	cloudConnectionRuntime.state = ""
	cloudConnectionRuntime.connected = false
	cloudConnectionRuntime.lastErrorKey = ""
	cloudConnectionRuntime.Unlock()
	SyncCloudAgentTaskDriver()
	WakeCloudAgent()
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
