package services

// CRS 更新后的策略对账（约定：库更新后已配置的策略仍正常生效，失效必须可见）。
// CRS 更新可能改名 / 剔除规则组或规则——策略仍引用时，所选部分保护静默失效，排除
// 的规则则恢复拦截。更新成功后对账一次，把失效条目按策略写进 CRS 更新日志。

import (
	"encoding/json"
	"fmt"
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// StaleCRSTargets 一条策略里已不在当前规则索引中的条目，分所选与排除两组。
type StaleCRSTargets struct {
	Groups   []string // 已消失的所选组号 / 规则 ID
	Excluded []string // 已消失的排除目标
}

// StaleCRSTargetsFor 计算一条策略的失效条目（判定口径与 CRSStaleSelections 同源）。
func StaleCRSTargetsFor(groupsRaw json.RawMessage, excludedRaw string, index *CRSRuleIndex) StaleCRSTargets {
	var out StaleCRSTargets
	if index == nil {
		return out
	}
	var groups []string
	if err := json.Unmarshal(groupsRaw, &groups); err == nil {
		seen := map[string]bool{}
		for _, g := range groups {
			trimmed := strings.TrimSpace(g)
			if !crsTargetMissing(trimmed, index) || seen[trimmed] {
				continue
			}
			seen[trimmed] = true
			out.Groups = append(out.Groups, trimmed)
		}
	}
	seen := map[string]bool{}
	for _, entry := range ParseCRSExcludedRules(excludedRaw) {
		trimmed := strings.TrimSpace(entry.Target)
		if !crsTargetMissing(trimmed, index) || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out.Excluded = append(out.Excluded, trimmed)
	}
	return out
}

// reconcileCRSAfterUpdate CRS 更新成功的收口：用刚生效的规则索引对账已配置的策略。
// 只在更新成功后调用——「已是最新」分支库未变化，重复上报同一批条目是噪音。
func reconcileCRSAfterUpdate() {
	LogStaleCRSSelectionsAfterUpdate(GetCRSRuleIndex())
}

// LogStaleCRSSelectionsAfterUpdate CRS 更新成功后调用：对账启用的策略，把已不在当前
// 规则索引中的所选 / 排除条目按策略各写一行 WARN 到 CRS 更新日志。无失效时不写行。
// 只读、容错——对账不得让更新失败。
func LogStaleCRSSelectionsAfterUpdate(index *CRSRuleIndex) {
	if index == nil || db.DB == nil {
		return
	}
	rows, err := db.DB.Query(`SELECT name, crs_rule_groups, crs_excluded_rules FROM security_policies WHERE enabled=1 AND mode != 'off'`)
	if err != nil {
		return
	}
	defer rows.Close()
	type ref struct {
		name             string
		groups, excluded string
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.name, &r.groups, &r.excluded); err != nil {
			continue
		}
		refs = append(refs, r)
	}
	for _, r := range refs {
		stale := StaleCRSTargetsFor(json.RawMessage(r.groups), r.excluded, index)
		if len(stale.Groups) == 0 && len(stale.Excluded) == 0 {
			continue
		}
		var parts []string
		if len(stale.Groups) > 0 {
			parts = append(parts, fmt.Sprintf("所选：%s", strings.Join(stale.Groups, "、")))
		}
		if len(stale.Excluded) > 0 {
			parts = append(parts, fmt.Sprintf("排除：%s", strings.Join(stale.Excluded, "、")))
		}
		WriteCRSUpdateLog("warn", "reconcile", fmt.Sprintf("策略「%s」引用的条目已不在当前规则库（该部分保护不再生效，排除的规则恢复拦截），请重新选择：%s",
			r.name, strings.Join(parts, "；")))
	}
	logStaleScenarioIntentExclusions(index)
}

// logStaleScenarioIntentExclusions 对账的第二类引用方：场景意图。已启用场景的
// 单条排除（excluded_rule_ids）里已不在当前规则索引的 ID 按场景写一行 WARN。
// 场景以稳定键入日志（场景名是界面文案，归前端词条）；意图损坏或读取失败时静默——
// 对账不得让更新失败。
func logStaleScenarioIntentExclusions(index *CRSRuleIndex) {
	for _, s := range staleScenarioIntentExclusions(index) {
		WriteCRSUpdateLog("warn", "reconcile", fmt.Sprintf("场景 %s 排除的规则已不在当前规则库（这些规则恢复拦截），请重新选择：%s",
			s.key, strings.Join(s.stale, "、")))
	}
}

// StaleCRSReference 一处失效引用（结构化对账结果的一条）：引用方（策略名 / 场景键）
// 与它已不在当前规则库的条目。Source ∈ policy / scenario。
type StaleCRSReference struct {
	Source string   `json:"source"`
	Name   string   `json:"name"`
	Stale  []string `json:"stale"`
}

// StaleCRSReferences 规则库失效引用的结构化对账（只读、不写日志）：策略的所选 /
// 排除 + 已启用场景意图的单条排除。无失效返回空切片（JSON 为 []，前端直接 .length）。
// 与 LogStaleCRSSelectionsAfterUpdate 同口径——日志行与界面入口指向同一批条目。
func StaleCRSReferences(index *CRSRuleIndex) []StaleCRSReference {
	out := []StaleCRSReference{}
	if index == nil || db.DB == nil {
		return out
	}
	rows, err := db.DB.Query(`SELECT name, crs_rule_groups, crs_excluded_rules FROM security_policies WHERE enabled=1 AND mode != 'off'`)
	if err != nil {
		return out
	}
	defer rows.Close()
	type ref struct {
		name             string
		groups, excluded string
	}
	var refs []ref
	for rows.Next() {
		var r ref
		if err := rows.Scan(&r.name, &r.groups, &r.excluded); err != nil {
			continue
		}
		refs = append(refs, r)
	}
	for _, r := range refs {
		stale := StaleCRSTargetsFor(json.RawMessage(r.groups), r.excluded, index)
		if len(stale.Groups) == 0 && len(stale.Excluded) == 0 {
			continue
		}
		out = append(out, StaleCRSReference{Source: "policy", Name: r.name, Stale: append(append([]string{}, stale.Groups...), stale.Excluded...)})
	}
	for _, s := range staleScenarioIntentExclusions(index) {
		out = append(out, StaleCRSReference{Source: "scenario", Name: s.key, Stale: s.stale})
	}
	return out
}

// staleScenarioIntentExclusions 已启用场景意图里已不在当前规则索引的单条排除。
func staleScenarioIntentExclusions(index *CRSRuleIndex) []struct {
	key   string
	stale []string
} {
	var out []struct {
		key   string
		stale []string
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return out
	}
	for _, key := range []string{models.SecurityScenarioWebAttack} {
		if !intent.Enabled[key] {
			continue
		}
		raw, ok := intent.Params[key]
		if !ok || len(raw) == 0 {
			continue
		}
		var params struct {
			ExcludedRuleIDs []string `json:"excluded_rule_ids"`
		}
		if json.Unmarshal(raw, &params) != nil {
			continue
		}
		seen := map[string]bool{}
		var stale []string
		for _, id := range params.ExcludedRuleIDs {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] || !crsTargetMissing(id, index) {
				continue
			}
			seen[id] = true
			stale = append(stale, id)
		}
		if len(stale) > 0 {
			out = append(out, struct {
				key   string
				stale []string
			}{key, stale})
		}
	}
	return out
}
