package services

// cloud_command_caps.go —— 云端下发扩展控制指令的能力清单、可选宿主接口与执行分支。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"syscall"
)

// syscallStatfs 封装跨平台磁盘可用空间统计（避免业务函数直接依赖平台 struct 字段细节）。
type syscallStatfs struct {
	raw syscall.Statfs_t
}

func statfsFill(path string, s *syscallStatfs) error {
	return syscall.Statfs(path, &s.raw)
}

func (s *syscallStatfs) freeBytes() uint64 {
	return uint64(s.raw.Bavail) * uint64(s.raw.Bsize)
}

// cloudMasterCapabilityList 主节点支持的全部云端指令（固定顺序）。
var cloudMasterCapabilityList = []string{
	"reload_config", "update_rule_packs", "update_ip_feed", "collect_diagnostics",
	"restart_service", "service_control", "app_upgrade", "forget_cluster_pins",
	"sync_settings", "sync_ip_lists", "sync_policy",
	"sync_ip_list", "apply_security_policy", "proxy_rule_action", "cert_action",
	"run_cloud_backup", "run_local_backup", "precheck_security_policy",
	"preview_cloud_backup",
}

// cloudSlaveCapabilityList 从节点只执行本机服务运维与只读诊断指令（规则与配置变更只许主节点执行后同步）。
var cloudSlaveCapabilityList = []string{
	"collect_diagnostics", "restart_service", "service_control", "app_upgrade",
}

// CloudCommandCapabilities 返回角色过滤后的云端指令能力列表（每次返回独立切片）：
// 主节点返回全部支持指令；从节点（含角色不可判定）只返回服务操作类指令。
func CloudCommandCapabilities() []string {
	src := cloudSlaveCapabilityList
	if cloudNodeIsMaster() {
		src = cloudMasterCapabilityList
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// 四个扩展指令的可选宿主能力子接口：宿主（handlers 的 cloudCommandHost）按需实现；
// 旧 mock 或未实现对应接口的宿主在这些指令上明确报错而不影响既有指令。

// CloudCaddyController 单独控制本机 Caddy 进程（不影响管理面板主进程）。
type CloudCaddyController interface {
	CloudControlCaddy(action string) (state string, err error)
}

// CloudAppUpgradeTrigger 从官网签名目录解析清单并完成升级前准备，返回目标版本与回执后触发动作。
type CloudAppUpgradeTrigger interface {
	CloudPrepareAppUpgrade(ctx context.Context, channel, version string) (targetVersion string, afterTrigger func(), err error)
}

// CloudSyncSettingsController 读写集群同步开关并按本地角色能力触发立即同步。
type CloudSyncSettingsController interface {
	CloudApplySyncSettings(ctx context.Context, syncRules, syncSecurity *bool, syncNow bool) (rulesNow, securityNow bool, started bool, err error)
}

// CloudLocalBackupTrigger 立即触发一次节点本地完整备份（仅主节点可执行，文件落在节点备份目录）。
type CloudLocalBackupTrigger interface {
	CloudRunLocalBackup(ctx context.Context) (map[string]any, error)
}

func executeLocalBackupCommand(ctx context.Context, payload json.RawMessage) (any, func(), error) {
	var req map[string]json.RawMessage
	if err := decodeCloudCommandObject(payload, &req); err != nil {
		return nil, nil, fmt.Errorf("run_local_backup: %w", err)
	}
	if len(req) != 0 {
		return nil, nil, errors.New("run_local_backup: payload must be an empty JSON object")
	}
	if err := requireCloudMasterWrite(); err != nil {
		return nil, nil, err
	}
	host := currentCloudCommandHost()
	if host == nil {
		return nil, nil, errors.New("run_local_backup: host is not configured")
	}
	trigger, ok := host.(CloudLocalBackupTrigger)
	if !ok {
		return nil, nil, errors.New("run_local_backup: not supported by this host")
	}
	out, err := trigger.CloudRunLocalBackup(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("run_local_backup: %w", err)
	}
	return out, nil, nil
}

// CloudClusterPinsForgetter 清除 TOFU 证书指纹钉（self=本节点的主节点钉，all_nodes=主节点侧全部从节点钉）。
type CloudClusterPinsForgetter interface {
	CloudForgetClusterPins(ctx context.Context, scope string) (cleared int, err error)
}

var cloudAppUpgradeVersionRE = regexp.MustCompile(`^v\d+\.\d+\.\d+(-beta)?$`)

func decodeCloudCommandObject(payload json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		trimmed = []byte(`{}`)
	}
	if !cloudObjectPayload(trimmed) {
		return errors.New("payload must be a JSON object")
	}
	return json.Unmarshal(trimmed, dst)
}

func executeServiceControlCommand(_ context.Context, payload json.RawMessage) (any, func(), error) {
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeCloudCommandObject(payload, &req); err != nil {
		return nil, nil, fmt.Errorf("service_control: %w", err)
	}
	switch req.Action {
	case "start_caddy", "stop_caddy", "restart_caddy":
	default:
		return nil, nil, errors.New("service_control: unsupported action")
	}
	host := currentCloudCommandHost()
	if host == nil {
		return nil, nil, errors.New("service_control: host is not configured")
	}
	ctrl, ok := host.(CloudCaddyController)
	if !ok {
		return nil, nil, errors.New("service_control: not supported by this host")
	}
	state, err := ctrl.CloudControlCaddy(req.Action)
	if err != nil {
		return nil, nil, fmt.Errorf("service_control: %w", err)
	}
	out := map[string]any{"action": req.Action, "ok": true}
	if state != "" {
		out["state"] = state
	}
	return out, nil, nil
}

func executeAppUpgradeCommand(ctx context.Context, payload json.RawMessage) (any, func(), error) {
	var req struct {
		Channel string `json:"channel"`
		Version string `json:"version"`
	}
	if err := decodeCloudCommandObject(payload, &req); err != nil {
		return nil, nil, fmt.Errorf("app_upgrade: %w", err)
	}
	channel := req.Channel
	if channel == "" {
		channel = "stable"
	}
	if channel != "stable" && channel != "beta" {
		return nil, nil, errors.New("app_upgrade: unsupported channel")
	}
	if req.Version != "" && !cloudAppUpgradeVersionRE.MatchString(req.Version) {
		return nil, nil, errors.New("app_upgrade: invalid version format")
	}
	host := currentCloudCommandHost()
	if host == nil {
		return nil, nil, errors.New("app_upgrade: host is not configured")
	}
	upgrader, ok := host.(CloudAppUpgradeTrigger)
	if !ok {
		return nil, nil, errors.New("app_upgrade: not supported by this host")
	}
	targetVersion, afterTrigger, err := upgrader.CloudPrepareAppUpgrade(ctx, channel, req.Version)
	if err != nil {
		return nil, nil, fmt.Errorf("app_upgrade: %w", err)
	}
	return map[string]any{"started": true, "channel": channel, "version": targetVersion}, afterTrigger, nil
}

func executeSyncSettingsCommand(ctx context.Context, payload json.RawMessage) (any, func(), error) {
	var req struct {
		SyncRules    *bool `json:"sync_rules"`
		SyncSecurity *bool `json:"sync_security"`
		SyncNow      *bool `json:"sync_now"`
	}
	if err := decodeCloudCommandObject(payload, &req); err != nil {
		return nil, nil, fmt.Errorf("sync_settings: %w", err)
	}
	if req.SyncRules == nil && req.SyncSecurity == nil && req.SyncNow == nil {
		return nil, nil, errors.New("sync_settings: empty settings payload")
	}
	syncNow := req.SyncNow != nil && *req.SyncNow
	host := currentCloudCommandHost()
	if host == nil {
		return nil, nil, errors.New("sync_settings: host is not configured")
	}
	mgr, ok := host.(CloudSyncSettingsController)
	if !ok {
		return nil, nil, errors.New("sync_settings: not supported by this host")
	}
	rules, security, started, err := mgr.CloudApplySyncSettings(ctx, req.SyncRules, req.SyncSecurity, syncNow)
	if err != nil {
		return nil, nil, fmt.Errorf("sync_settings: %w", err)
	}
	return map[string]any{"sync_rules": rules, "sync_security": security, "sync_started": started}, nil, nil
}

func executeForgetClusterPinsCommand(ctx context.Context, payload json.RawMessage) (any, func(), error) {
	var req struct {
		Scope string `json:"scope"`
	}
	if err := decodeCloudCommandObject(payload, &req); err != nil {
		return nil, nil, fmt.Errorf("forget_cluster_pins: %w", err)
	}
	if req.Scope != "self" && req.Scope != "all_nodes" {
		return nil, nil, errors.New("forget_cluster_pins: invalid scope")
	}
	host := currentCloudCommandHost()
	if host == nil {
		return nil, nil, errors.New("forget_cluster_pins: host is not configured")
	}
	forgetter, ok := host.(CloudClusterPinsForgetter)
	if !ok {
		return nil, nil, errors.New("forget_cluster_pins: not supported by this host")
	}
	cleared, err := forgetter.CloudForgetClusterPins(ctx, req.Scope)
	if err != nil {
		return nil, nil, fmt.Errorf("forget_cluster_pins: %w", err)
	}
	return map[string]any{"scope": req.Scope, "cleared": cleared}, nil, nil
}
