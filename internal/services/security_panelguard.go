package services

// 面板管理端口守卫（后台保护场景的落地物）：允许地址之外的面板请求在应用层
// 被拒——面板 8000 由 Go 直服（cmd/server net.Listen），不经 Caddy/Coraza 管线，
// 场景策略行表达不了它（先例=autoban 的非策略行产出）。
//
// 状态零新表：从意图直接推导——enabled = 意图 enabled.adminProtect 且参数
// allowed_addresses 非空；entries = 参数 allowed_addresses；observe = 每场景档位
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

// CurrentPanelGuardSnapshot 取守卫判定输入：后台保护是平台自身安全功能（不经 Caddy），
// 直接读场景意图总开关 enabled.adminProtect 与参数 allowed_addresses（零缓存，本地 SQLite
// 单行读取）；开关开启且允许地址非空时守卫生效；观察档取场景处置档位（mode_overrides 或全局 mode）。
func CurrentPanelGuardSnapshot() PanelGuardSnapshot {
	if db.DB == nil {
		return PanelGuardSnapshot{}
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return PanelGuardSnapshot{}
	}
	entries := panelGuardAllowedAddressesFromIntent(intent)
	enabled := scenarioEffectiveEnabled(intent)[models.SecurityScenarioAdminProtect]
	return PanelGuardSnapshot{
		Enabled: enabled && len(entries) > 0,
		Observe: scenarioObservationModeFor(intent, models.SecurityScenarioAdminProtect),
		Entries: entries,
	}
}

// panelGuardAllowedAddressesFromIntent 解析意图里的面板允许地址（去空白、去重）。
func panelGuardAllowedAddressesFromIntent(intent models.SecurityScenarioIntent) []string {
	seen := map[string]bool{}
	entries := make([]string, 0, 8)
	addEntry := func(v string) {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part != "" && !seen[part] {
				seen[part] = true
				entries = append(entries, part)
			}
		}
	}
	if raw, ok := intent.Params[models.SecurityScenarioAdminProtect]; ok && len(raw) > 0 {
		var p struct {
			AllowedAddresses []string `json:"allowed_addresses"`
		}
		if json.Unmarshal(raw, &p) == nil {
			for _, a := range p.AllowedAddresses {
				addEntry(a)
			}
		}
	}
	return entries
}

// panelGuardEnabledForIntent 面板守卫真实生效开关（与 CurrentPanelGuardSnapshot.Enabled 同一谓词）：
// 场景意图开关开启且允许地址非空。卡片 enabled 直接复用该谓词，杜绝守卫已撤而卡片报启用。
func panelGuardEnabledForIntent(intent models.SecurityScenarioIntent) bool {
	return scenarioEffectiveEnabled(intent)[models.SecurityScenarioAdminProtect] &&
		len(panelGuardAllowedAddressesFromIntent(intent)) > 0
}

// InvalidatePanelGuardCache 兼容钩子：守卫无缓存，保留空实现让调用点不必区分
// 有无缓存形态（失效点语义=下一次判定即读最新状态，恒成立）。
func InvalidatePanelGuardCache() {}

// PanelGuardAllows 判定客户端地址是否在允许名单内（纯名单成员判定，不含观察档放行分支——
// 观察档只记日志放行由调用方中间件处理，避免把已放行请求误记为越权）：回环恒放行；
// 未启用恒放行；条目逐个按 IP 相等或 CIDR 包含匹配。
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
