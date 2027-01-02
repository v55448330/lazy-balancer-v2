package services

// 地址库更新后的地域策略对账（约定：库更新后，已配置的地域规则必须照常生效，
// 失效必须可见）。库更新可能改名 / 剔除国家、省份或城市——策略仍引用时请求期匹配
// 恒不命中（「仅允许」模式下更危险：原本放行的地域更新后被拦）。更新成功后对账
// 一次，把「策略引用了、但新库里已不存在」的条目写进 IP 库更新日志。

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"lazy-balancer-v2/internal/db"
)

// StaleGeoIPEntry 一条已不在当前地址库里的地域条目，及引用它的策略名（升序）。
type StaleGeoIPEntry struct {
	Entry    string   `json:"entry"`
	Policies []string `json:"policies"`
}

// geoPolicyRef 一条启用地域策略的引用行；按行收集而非以 name 为 map 键，
// 避免同名策略后一行覆盖前一行导致漏报。
type geoPolicyRef struct {
	name    string
	entries []string
}

// reconcileGeoIPEntriesWithCities 纯函数对账：refs = 策略名 → 其 geoip_countries
// 条目；known = 当前库的国家与省份集；cities = 省 → 城市集。条目按保存校验同一
// 口径裁剪空白、去重；「海外」是解析失败的兜底哨兵，恒视为存在。返回按条目名
// 升序，便于日志稳定。
func reconcileGeoIPEntriesWithCities(refs map[string][]string, known map[string]bool, cities map[string]map[string]bool) []StaleGeoIPEntry {
	list := make([]geoPolicyRef, 0, len(refs))
	for name, entries := range refs {
		list = append(list, geoPolicyRef{name: name, entries: entries})
	}
	return reconcileGeoIPRefsWithCities(list, known, cities)
}

// reconcileGeoIPRefsWithCities 按策略行对账，相同失效条目合并并汇总全部来源策略名。
func reconcileGeoIPRefsWithCities(refs []geoPolicyRef, known map[string]bool, cities map[string]map[string]bool) []StaleGeoIPEntry {
	if len(refs) == 0 {
		return nil
	}
	// entry → 策略名集合（去重）。
	byEntry := map[string]map[string]bool{}
	for _, ref := range refs {
		for _, raw := range ref.entries {
			entry := strings.TrimSpace(raw)
			if entry == "" || entry == "海外" {
				continue
			}
			if !entryMissing(entry, known, cities) {
				continue
			}
			if byEntry[entry] == nil {
				byEntry[entry] = map[string]bool{}
			}
			byEntry[entry][ref.name] = true
		}
	}
	if len(byEntry) == 0 {
		return nil
	}
	out := make([]StaleGeoIPEntry, 0, len(byEntry))
	for entry, policies := range byEntry {
		names := make([]string, 0, len(policies))
		for name := range policies {
			names = append(names, name)
		}
		sort.Strings(names)
		out = append(out, StaleGeoIPEntry{Entry: entry, Policies: names})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Entry < out[j].Entry })
	return out
}

// entryMissing 判定一个条目是否已不在当前库：国家 / 省份查 known；「省/市」双形态
// 要求省已知且市仍在其城市集（与 ValidateGeoIPCountries 同口径）。
func entryMissing(entry string, known map[string]bool, cities map[string]map[string]bool) bool {
	if province, city, found := strings.Cut(entry, "/"); found {
		return !known[province] || !cities[province][city]
	}
	return !known[entry]
}

// reconcileGeoIPEntries 无城市集的重载（国家 / 省份条目；城市集为空时所有「省/市」
// 条目按其省是否已知判定不了——调用方若有城市集请用 WithCities）。
func reconcileGeoIPEntries(refs map[string][]string, known map[string]bool) []StaleGeoIPEntry {
	return reconcileGeoIPEntriesWithCities(refs, known, map[string]map[string]bool{})
}

// geoIPRefsFromPolicies 逐行读出启用了地域控制的策略及其条目（不按策略名去重或覆盖）。
// 只读、容错——单条策略的条目解析失败按「无条目」跳过（对账不得让更新失败）。
func geoIPRefsFromPolicies() []geoPolicyRef {
	if db.DB == nil {
		return nil
	}
	rows, err := db.DB.Query(`SELECT name, geoip_mode, geoip_countries FROM security_policies WHERE enabled=1`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var refs []geoPolicyRef
	for rows.Next() {
		var name, mode, raw string
		if err := rows.Scan(&name, &mode, &raw); err != nil {
			continue
		}
		if mode == "" || mode == "off" {
			continue
		}
		var entries []string
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			continue
		}
		if len(entries) > 0 {
			refs = append(refs, geoPolicyRef{name: name, entries: entries})
		}
	}
	return refs
}

// knownGeoSetsFromTree 由当前地址树构造对账用的 known 集与城市集（与保存校验同源）。
func knownGeoSetsFromTree(tree *IP2RegionRegionTree) (map[string]bool, map[string]map[string]bool) {
	known := map[string]bool{}
	cities := map[string]map[string]bool{}
	if tree == nil {
		return known, cities
	}
	for _, p := range tree.Provinces {
		known[p] = true
	}
	for _, c := range tree.Countries {
		known[c] = true
	}
	for prov, list := range tree.Cities {
		set := make(map[string]bool, len(list))
		for _, city := range list {
			set[city] = true
		}
		cities[prov] = set
	}
	return known, cities
}

// reconcileGeoAfterIP2RegionUpdate 地址库更新成功的收口（两个成功点各调一次）：用
// 刚生效的地址树对账已配置的地域规则。只在更新成功后调用——启动期种子同步与
// 崩溃恢复时库未变化，重复上报同一批条目是噪音。
func reconcileGeoAfterIP2RegionUpdate() {
	LogStaleGeoIPEntriesAfterUpdate(GetIP2RegionRegionTree())
}

// LogStaleGeoIPEntriesAfterUpdate 地址库更新成功后调用：对账已配置的地域规则，
// 把新库里已不存在的条目写进 IP 库更新日志（WARN）。无失效时不写行——健康更新
// 保持零噪音。
func LogStaleGeoIPEntriesAfterUpdate(tree *IP2RegionRegionTree) {
	known, cities := knownGeoSetsFromTree(tree)
	stale := reconcileGeoIPRefsWithCities(geoIPRefsFromPolicies(), known, cities)
	if len(stale) == 0 {
		return
	}
	for _, e := range stale {
		WriteIP2RegionUpdateLog("warn", "reconcile", fmt.Sprintf("地域规则引用的条目已不在当前地址库（该条目不再匹配，请在安全策略中重新选择）：%s（策略：%s）",
			e.Entry, strings.Join(e.Policies, "、")))
	}
}

// StaleGeoReferences 地址库失效引用的结构化对账（只读、不写日志）：与
// LogStaleGeoIPEntriesAfterUpdate 同口径。无失效返回空切片（JSON 为 []）。
func StaleGeoReferences(tree *IP2RegionRegionTree) []StaleGeoIPEntry {
	out := []StaleGeoIPEntry{}
	if tree == nil || db.DB == nil {
		return out
	}
	known, cities := knownGeoSetsFromTree(tree)
	return append(out, reconcileGeoIPRefsWithCities(geoIPRefsFromPolicies(), known, cities)...)
}
