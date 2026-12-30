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

// CurrentPanelGuardSnapshot 取守卫判定输入：只读 security_policies 策略行与绑定事实，
// 不读场景意图。行启用且有站点绑定才开启；放行地址取策略行 custom_rules 的
// client_ip 条件内联值与引用名单条目；mode == detection 为观察档。
func CurrentPanelGuardSnapshot() PanelGuardSnapshot {
	if db.DB == nil {
		return PanelGuardSnapshot{}
	}
	var rowID int64
	var mode, customRules string
	err := db.DB.QueryRow(`SELECT id, COALESCE(mode,''), COALESCE(custom_rules,'[]') FROM security_policies WHERE COALESCE(scenario_key,'')=? AND enabled=1 ORDER BY id LIMIT 1`,
		models.SecurityScenarioAdminProtect).Scan(&rowID, &mode, &customRules)
	if err != nil {
		return PanelGuardSnapshot{}
	}
	var bindCnt int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, rowID).Scan(&bindCnt); err != nil || bindCnt == 0 {
		return PanelGuardSnapshot{}
	}
	seen := map[string]bool{}
	entries := make([]string, 0, 8)
	addEntry := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			entries = append(entries, v)
		}
	}
	listIDs := map[int64]bool{}
	var rules []models.CustomRule
	if err := json.Unmarshal([]byte(customRules), &rules); err == nil {
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			for _, cond := range r.Conditions {
				if cond.Target != "client_ip" {
					continue
				}
				for _, part := range strings.Split(cond.Pattern, ",") {
					addEntry(part)
				}
				for _, lid := range cond.IPListIDs {
					if lid > 0 {
						listIDs[lid] = true
					}
				}
			}
		}
	}
	for lid := range listIDs {
		var raw string
		if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?`, lid).Scan(&raw); err != nil {
			continue
		}
		var items []models.IPListEntry
		if json.Unmarshal([]byte(raw), &items) == nil {
			for _, item := range items {
				addEntry(item.Value)
			}
		}
	}
	if len(entries) == 0 {
		return PanelGuardSnapshot{}
	}
	return PanelGuardSnapshot{
		Enabled: true,
		Observe: mode == scenarioModeDetection,
		Entries: entries,
	}
}

// InvalidatePanelGuardCache 兼容钩子：守卫无缓存，保留空实现让调用点不必区分
// 有无缓存形态（失效点语义=下一次判定即读最新状态，恒成立）。
func InvalidatePanelGuardCache() {}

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
