package services

import (
	"encoding/json"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// ScenarioThreatListOption 威胁情报场景可引用的一项内置名单（视图下发，前端按 key 查词条）。
// ListID 是 security_ip_lists 的数字主键（写进策略 refs）；Reason 为语言无关原因码
// （"" = 可选；"unlicensed" / "cloud_services_off" / "ram_disk_missing" / "not_installed"）。
type ScenarioThreatListOption struct {
	Source     string `json:"source"`
	NameKey    string `json:"name_key"`
	ListID     int64  `json:"list_id"`
	EntryCount int    `json:"entry_count"`
	Lazy       bool   `json:"lazy"`
	Selectable bool   `json:"selectable"`
	Reason     string `json:"reason"`
}

// ScenarioThreatIntelListOptions 返回威胁情报「引用哪些名单」的固定六行：
// 4 个社区威胁名单（内置只读）+ 2 个 Lazy 地址库（专业版，未授权/未同步/存储不可用灰显）。
func ScenarioThreatIntelListOptions() []ScenarioThreatListOption {
	community := db.ThreatSystemLists()
	lazyLists := db.CommercialSystemLists()
	out := make([]ScenarioThreatListOption, 0, len(community)+len(lazyLists))

	communityCounts := map[string]int{}
	if db.DB != nil {
		if rows, err := db.DB.Query(`SELECT name, COALESCE(entry_count,0) FROM security_threat_sources`); err == nil {
			for rows.Next() {
				var name string
				var count int
				if rows.Scan(&name, &count) == nil {
					communityCounts[name] = count
				}
			}
			rows.Close()
		}
	}
	for _, sl := range community {
		id := lookupIPListIDByName(sl.Name)
		out = append(out, ScenarioThreatListOption{
			Source:     sl.Source,
			NameKey:    models.DefaultCatalogPresetKey(sl.Name),
			ListID:     id,
			EntryCount: communityCounts[sl.Source],
			Lazy:       false,
			Selectable: id > 0,
		})
	}

	licensed, installed, blockedReason := CommercialIPListAvailability()
	lazyCounts := CommercialTierEntryCounts()
	for _, sl := range lazyLists {
		id := lookupIPListIDByName(sl.Name)
		reason := ""
		switch {
		case !licensed:
			reason = "unlicensed"
		case blockedReason != "":
			reason = blockedReason
		case !installed || id <= 0:
			reason = "not_installed"
		}
		out = append(out, ScenarioThreatListOption{
			Source:     sl.Source,
			NameKey:    models.DefaultCatalogPresetKey(sl.Name),
			ListID:     id,
			EntryCount: lazyCounts[sl.Name],
			Lazy:       true,
			Selectable: reason == "",
			Reason:     reason,
		})
	}
	return out
}

// threatAllowRefsNonEmpty 判定 allow（仅放行名单内）模式的最终引用是否至少能放行一个地址：
// 直接查库内条目（用户/场景名单）、威胁源同步条数与 Lazy 同步条数，不读 .iplist 磁盘文件
// ——文件未同步或读取失败不该让预览/应用整批报错。
func threatAllowRefsNonEmpty(ids []int64) bool {
	if db.DB == nil || len(ids) == 0 {
		return false
	}
	threatSources := map[string]string{} // 名单名 -> 威胁源稳定码
	for _, sl := range db.ThreatSystemLists() {
		threatSources[sl.Name] = sl.Source
	}
	lazyNames := map[string]bool{}
	for _, sl := range db.CommercialSystemLists() {
		lazyNames[sl.Name] = true
	}
	lazyCounts := CommercialTierEntryCounts()
	for _, id := range ids {
		var raw, name string
		var system int
		if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]'), COALESCE(system,0), COALESCE(name,'') FROM security_ip_lists WHERE id=?`, id).Scan(&raw, &system, &name); err != nil {
			continue
		}
		var entries []models.IPListEntry
		if json.Unmarshal([]byte(raw), &entries) == nil && len(entries) > 0 {
			return true
		}
		if source, ok := threatSources[name]; ok && system == 1 {
			var count int
			if err := db.DB.QueryRow(`SELECT COALESCE(entry_count,0) FROM security_threat_sources WHERE name=?`, source).Scan(&count); err == nil && count > 0 {
				return true
			}
		}
		if lazyNames[name] && lazyCounts[name] > 0 {
			return true
		}
	}
	return false
}
