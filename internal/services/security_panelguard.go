package services

// 面板管理端口守卫（后台保护场景的落地物）：允许地址之外的面板请求在应用层
// 被拒——面板 8000 由 Go 直服（cmd/server net.Listen），不经 Caddy/Coraza 管线，
// 场景策略行表达不了它（先例=autoban 的非策略行产出）。
//
// 状态零新表：从已同步数据推导——enabled = 意图 enabled.adminProtect 且托管名单
// 「管理后台允许地址」条目非空；entries = 该名单条目；observe = 每场景档位
// （mode_overrides.adminProtect ?? 全局 mode）== detection（只记日志放行）。
// 不做进程内缓存：面板流量是管理面量级，两条本地 SQLite 读远低于面板请求的
// 其它成本；免缓存即免失效钩子（意图/名单/换库三条路径天然零滞后）。
// 回环地址恒放行（healthcheck 与本机运维通道不受守卫影响）。

import (
	"encoding/json"
	"net"
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// PanelGuardSnapshot 面板守卫的运行态判定输入。
type PanelGuardSnapshot struct {
	Enabled bool
	Observe bool
	Entries []string
}

// CurrentPanelGuardSnapshot 取守卫判定输入（fail-closed 于「收紧」的反面：
// 读意图/名单失败 = 不启用——守卫是访问收紧面，推导失败时放行并由场景页的
// 冲突提示暴露，不锁死面板）。
func CurrentPanelGuardSnapshot() PanelGuardSnapshot {
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return PanelGuardSnapshot{}
	}
	entries := panelGuardManagedEntries()
	if !intent.Enabled[models.SecurityScenarioAdminProtect] || len(entries) == 0 {
		return PanelGuardSnapshot{}
	}
	return PanelGuardSnapshot{
		Enabled: true,
		Observe: scenarioObservationModeFor(intent.Normalized(), models.SecurityScenarioAdminProtect),
		Entries: entries,
	}
}

// InvalidatePanelGuardCache 兼容钩子：守卫无缓存，保留空实现让调用点不必区分
// 有无缓存形态（失效点语义=下一次判定即读最新状态，恒成立）。
func InvalidatePanelGuardCache() {}

// panelGuardManagedEntries 托管名单「管理后台允许地址」的条目值（空=未配置）。
func panelGuardManagedEntries() []string {
	var raw string
	err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE scenario_key=? ORDER BY id ASC LIMIT 1`,
		models.SecurityScenarioAdminProtect).Scan(&raw)
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var entries []models.IPListEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if value := strings.TrimSpace(entry.Value); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// PanelGuardAllows 判定客户端地址是否放行：回环恒放行；未启用恒放行；
// 观察档放行（调用方记日志）；条目逐个按 IP 相等或 CIDR 包含匹配。
func PanelGuardAllows(snapshot PanelGuardSnapshot, remoteAddr string) bool {
	if !snapshot.Enabled {
		return true
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return true
	}
	if snapshot.Observe {
		return true
	}
	if ip == nil {
		return false
	}
	for _, entry := range snapshot.Entries {
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if allowed := net.ParseIP(entry); allowed != nil && allowed.Equal(ip) {
			return true
		}
	}
	return false
}
