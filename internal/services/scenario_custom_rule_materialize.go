package services

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"lazy-balancer-v2/internal/db"
	"strings"

	"lazy-balancer-v2/internal/models"
)

const scenarioRuleNameSensitiveFiles = "scenario" + ".sensitivefiles"
const scenarioRuleNameAdminProtectPrefix = "scenario" + ".adminProtect"

// scenarioCustomRuleSubKey 按模板内嵌规则稳定名推导真实场景键（不使用中文文案当键）。
func scenarioCustomRuleSubKey(name, fallback string) string {
	switch {
	case name == scenarioRuleNameHotlink:
		return models.SecurityScenarioHotlink
	case name == scenarioRuleNameCSRF:
		return models.SecurityScenarioCSRF
	case name == scenarioRuleNameSensitiveFiles:
		return models.SecurityScenarioSensitiveFiles
	case strings.HasPrefix(name, scenarioRuleNameAdminProtectPrefix):
		return models.SecurityScenarioAdminProtect
	}
	return fallback
}

// materializeScenarioCustomRulesTx 把场景模板生成的内嵌规则对象数组落为 security_custom_rules
// 表中的真实规则行（写入 scenario_key 与 owner_policy_id），并返回库表 ID 数组 JSON 供策略引用。
// 已是 ID 数组或空数组时原样返回。幂等：优先按 (owner_policy_id, name) 匹配，找不到时回退匹配
// 该策略当前已引用的同名托管规则行（兼容备份还原/导入导致的策略或规则 id 重映射）。
func materializeScenarioCustomRulesTx(tx *sql.Tx, ownerScenarioKey string, policyID int64, raw json.RawMessage, priorRaw string, updatedBy int64) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "[]" {
		return json.RawMessage("[]"), nil
	}
	var specs []models.CustomRule
	if err := json.Unmarshal(raw, &specs); err != nil {
		// 非对象数组（例如已是数字 ID 数组）原样透传。
		return raw, nil
	}
	if len(specs) == 0 {
		return json.RawMessage("[]"), nil
	}

	// priorRaw 为写库前的旧 custom_rules 原文，用于回退匹配该策略已引用的规则行。
	var currentRefIDs []int64
	if s := strings.TrimSpace(priorRaw); s != "" && !strings.HasPrefix(s, "[{") {
		var ids []int64
		if json.Unmarshal([]byte(s), &ids) == nil {
			currentRefIDs = ids
		}
	}

	// fail-closed 预收集策略引用关系：任何读取异常直接返回错误中止事务。
	refsByPolicy, err := collectPolicyCustomRuleRefs(tx)
	if err != nil {
		return nil, err
	}
	referenced := mergePolicyCustomRuleRefs(refsByPolicy)

	outIDs := make([]int, 0, len(specs))
	keep := make([]int64, 0, len(specs))
	for _, spec := range specs {
		condJSON, err := json.Marshal(spec.Conditions)
		if err != nil {
			return nil, fmt.Errorf("序列化场景自定义规则条件: %w", err)
		}
		logic := spec.ConditionLogic
		if logic == "" {
			logic = "and"
		}
		action := spec.Action
		if action == "" {
			action = "block"
		}
		score := spec.Score
		if score == 0 {
			score = 5
		}
		sk := scenarioCustomRuleSubKey(spec.Name, ownerScenarioKey)
		enabled := 0
		if spec.Enabled {
			enabled = 1
		}

		var ruleID int64
		err = tx.QueryRow(`SELECT id FROM security_custom_rules WHERE COALESCE(scenario_key,'') != '' AND owner_policy_id=? AND name=? ORDER BY id LIMIT 1`, policyID, spec.Name).Scan(&ruleID)
		if err == sql.ErrNoRows && len(currentRefIDs) > 0 {
			placeholders := strings.TrimSuffix(strings.Repeat("?,", len(currentRefIDs)), ",")
			args := make([]any, 0, len(currentRefIDs)+2)
			args = append(args, spec.Name, sk)
			for _, id := range currentRefIDs {
				args = append(args, id)
			}
			q := `SELECT id FROM security_custom_rules WHERE name=? AND COALESCE(scenario_key,'')=? AND id IN (` + placeholders + `) ORDER BY id LIMIT 1`
			err = tx.QueryRow(q, args...).Scan(&ruleID)
		}
		if err != nil && err != sql.ErrNoRows {
			return nil, fmt.Errorf("查询场景自定义规则行: %w", err)
		}
		if err == sql.ErrNoRows {
			res, insErr := tx.Exec(`INSERT INTO security_custom_rules (name, description, conditions, condition_logic, action, score, enabled, updated_by, scenario_key, owner_policy_id)
				VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, ?)`,
				spec.Name, string(condJSON), logic, action, score, enabled, updatedBy, sk, policyID)
			if insErr != nil {
				return nil, fmt.Errorf("写入场景自定义规则行: %w", insErr)
			}
			rid, idErr := res.LastInsertId()
			if idErr != nil {
				return nil, fmt.Errorf("读取场景自定义规则行 id: %w", idErr)
			}
			ruleID = rid
		} else if referencedByOtherPolicy(refsByPolicy, ruleID, policyID) {
			// copy-on-write：该行仍被其它策略（如用户复制的自建策略）引用时另建新行，
			// 不原地改写，确保其它策略引用的规则内容与 ID 完全不被场景应用篡改。
			res, insErr := tx.Exec(`INSERT INTO security_custom_rules (name, description, conditions, condition_logic, action, score, enabled, updated_by, scenario_key, owner_policy_id)
				VALUES (?, '', ?, ?, ?, ?, ?, ?, ?, ?)`,
				spec.Name, string(condJSON), logic, action, score, enabled, updatedBy, sk, policyID)
			if insErr != nil {
				return nil, fmt.Errorf("写入场景自定义规则行(copy-on-write): %w", insErr)
			}
			rid, idErr := res.LastInsertId()
			if idErr != nil {
				return nil, fmt.Errorf("读取场景自定义规则行 id: %w", idErr)
			}
			ruleID = rid
		} else {
			if _, uErr := tx.Exec(`UPDATE security_custom_rules SET conditions=?, condition_logic=?, action=?, score=?, enabled=?, updated_by=?, scenario_key=?, owner_policy_id=?, updated_at=datetime('now') WHERE id=?`,
				string(condJSON), logic, action, score, enabled, updatedBy, sk, policyID, ruleID); uErr != nil {
				return nil, fmt.Errorf("更新场景自定义规则行 #%d: %w", ruleID, uErr)
			}
		}
		outIDs = append(outIDs, int(ruleID))
		keep = append(keep, ruleID)
	}

	// 清理本策略名下不再属于当前模板的旧托管规则行（未被其它策略引用时）。
	keepSet := make(map[int64]bool, len(keep))
	for _, id := range keep {
		keepSet[id] = true
	}
	staleRows, err := tx.Query(`SELECT id FROM security_custom_rules WHERE owner_policy_id=? AND COALESCE(scenario_key,'') != ''`, policyID)
	if err != nil {
		return nil, fmt.Errorf("查询策略名下陈旧托管规则: %w", err)
	}
	var staleIDs []int64
	for staleRows.Next() {
		var sid int64
		if sErr := staleRows.Scan(&sid); sErr != nil {
			staleRows.Close()
			return nil, fmt.Errorf("扫描策略名下陈旧托管规则: %w", sErr)
		}
		staleIDs = append(staleIDs, sid)
	}
	if rErr := staleRows.Err(); rErr != nil {
		staleRows.Close()
		return nil, fmt.Errorf("迭代策略名下陈旧托管规则: %w", rErr)
	}
	staleRows.Close()
	for _, sid := range staleIDs {
		if !keepSet[sid] && !referenced[sid] {
			if _, dErr := tx.Exec(`DELETE FROM security_custom_rules WHERE id=? AND COALESCE(scenario_key,'') != ''`, sid); dErr != nil {
				return nil, fmt.Errorf("清理陈旧场景自定义规则行 #%d: %w", sid, dErr)
			}
		}
	}

	out, err := json.Marshal(outIDs)
	if err != nil {
		return nil, err
	}
	return out, nil
}

type customRuleQueryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// collectPolicyCustomRuleRefs 收集每条策略 custom_rules ID 数组引用的规则 ID 集合（fail-closed）。
func collectPolicyCustomRuleRefs(q customRuleQueryer) (map[int64]map[int64]bool, error) {
	refsByPolicy := map[int64]map[int64]bool{}
	rows, err := q.Query(`SELECT id, COALESCE(custom_rules,'[]') FROM security_policies`)
	if err != nil {
		return nil, fmt.Errorf("读取策略自定义规则引用: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var pid int64
		var raw string
		if sErr := rows.Scan(&pid, &raw); sErr != nil {
			return nil, fmt.Errorf("扫描策略自定义规则引用: %w", sErr)
		}
		trim := strings.TrimSpace(raw)
		if trim == "" || trim == "[]" || trim == "null" || strings.HasPrefix(trim, "[{") {
			continue
		}
		var ids []int64
		if uErr := json.Unmarshal([]byte(trim), &ids); uErr != nil {
			return nil, fmt.Errorf("解析策略 #%d 自定义规则引用失败: %w", pid, uErr)
		}
		if len(ids) == 0 {
			continue
		}
		set := refsByPolicy[pid]
		if set == nil {
			set = map[int64]bool{}
			refsByPolicy[pid] = set
		}
		for _, id := range ids {
			set[id] = true
		}
	}
	if rErr := rows.Err(); rErr != nil {
		return nil, fmt.Errorf("迭代策略自定义规则引用: %w", rErr)
	}
	return refsByPolicy, nil
}

func mergePolicyCustomRuleRefs(refsByPolicy map[int64]map[int64]bool) map[int64]bool {
	refs := map[int64]bool{}
	for _, set := range refsByPolicy {
		for id := range set {
			refs[id] = true
		}
	}
	return refs
}

func referencedByOtherPolicy(refsByPolicy map[int64]map[int64]bool, ruleID, selfPolicyID int64) bool {
	for pid, set := range refsByPolicy {
		if pid != selfPolicyID && set[ruleID] {
			return true
		}
	}
	return false
}

// cleanupOrphanScenarioCustomRulesTx 删除场景拥有但已不被任何策略行引用的库表自定义规则。
// 用户自建规则 scenario_key 恒为 ”，绝不在清理范围内；读取引用失败直接返回错误绝不删行。
func cleanupOrphanScenarioCustomRulesTx(tx *sql.Tx) error {
	refsByPolicy, err := collectPolicyCustomRuleRefs(tx)
	if err != nil {
		return err
	}
	referenced := mergePolicyCustomRuleRefs(refsByPolicy)
	rows, err := tx.Query(`SELECT id FROM security_custom_rules WHERE COALESCE(scenario_key,'') != ''`)
	if err != nil {
		return fmt.Errorf("查询场景自定义规则用于孤儿清理: %w", err)
	}
	var orphanIDs []int64
	for rows.Next() {
		var id int64
		if sErr := rows.Scan(&id); sErr != nil {
			rows.Close()
			return fmt.Errorf("扫描场景自定义规则行: %w", sErr)
		}
		if !referenced[id] {
			orphanIDs = append(orphanIDs, id)
		}
	}
	if rErr := rows.Err(); rErr != nil {
		rows.Close()
		return fmt.Errorf("迭代场景自定义规则行: %w", rErr)
	}
	rows.Close()
	for _, id := range orphanIDs {
		if _, err := tx.Exec(`DELETE FROM security_custom_rules WHERE id=? AND COALESCE(scenario_key,'') != ''`, id); err != nil {
			return fmt.Errorf("删除无引用场景自定义规则 #%d: %w", id, err)
		}
	}
	return nil
}

// releaseClosedScenarioCustomRulesTx 从场景托管策略行的 custom_rules 中移除属于已关闭子场景的
// 场景规则引用（例如 siteRule 行仍引用已关闭的 csrf 规则），使这些规则成为孤儿并被清理，避免永久残留。
// 只改场景托管行（scenario_key 非空），用户自建策略行的 custom_rules 绝不触碰。
func releaseClosedScenarioCustomRulesTx(tx *sql.Tx, enabled map[string]bool) error {
	ruleRows, err := tx.Query(`SELECT id, COALESCE(scenario_key,'') FROM security_custom_rules WHERE COALESCE(scenario_key,'') != ''`)
	if err != nil {
		return fmt.Errorf("查询场景规则场景归属: %w", err)
	}
	ruleScenario := map[int64]string{}
	for ruleRows.Next() {
		var id int64
		var sk string
		if sErr := ruleRows.Scan(&id, &sk); sErr != nil {
			ruleRows.Close()
			return sErr
		}
		ruleScenario[id] = sk
	}
	if rErr := ruleRows.Err(); rErr != nil {
		ruleRows.Close()
		return rErr
	}
	ruleRows.Close()

	pRows, err := tx.Query(`SELECT id, COALESCE(scenario_key,''), COALESCE(custom_rules,'[]') FROM security_policies WHERE COALESCE(scenario_key,'') != ''`)
	if err != nil {
		return fmt.Errorf("查询场景托管策略引用: %w", err)
	}
	type editRow struct {
		id        int64
		sk        string
		filtered  []int64
		origCount int
	}
	var edits []editRow
	for pRows.Next() {
		var id int64
		var sk, raw string
		if sErr := pRows.Scan(&id, &sk, &raw); sErr != nil {
			pRows.Close()
			return sErr
		}
		trim := strings.TrimSpace(raw)
		if trim == "" || trim == "[]" || strings.HasPrefix(trim, "[{") {
			continue
		}
		var ids []int64
		if uErr := json.Unmarshal([]byte(trim), &ids); uErr != nil {
			pRows.Close()
			return fmt.Errorf("解析场景托管策略 #%d 自定义规则引用: %w", id, uErr)
		}
		out := make([]int64, 0, len(ids))
		for _, rid := range ids {
			if rsk, ok := ruleScenario[rid]; ok && rsk != "" && !enabled[rsk] {
				continue
			}
			out = append(out, rid)
		}
		if len(out) != len(ids) {
			edits = append(edits, editRow{id: id, sk: sk, filtered: out, origCount: len(ids)})
		}
	}
	if rErr := pRows.Err(); rErr != nil {
		pRows.Close()
		return rErr
	}
	pRows.Close()

	for _, e := range edits {
		b, mErr := json.Marshal(e.filtered)
		if mErr != nil {
			return mErr
		}
		if _, uErr := tx.Exec(`UPDATE security_policies SET custom_rules=? WHERE id=?`, string(b), e.id); uErr != nil {
			return uErr
		}
		if hErr := recomputeScenarioManagedHashTx(tx, e.id, e.sk); hErr != nil {
			return hErr
		}
	}
	return nil
}

// recomputeScenarioManagedHashTx 在事务内读取当前策略行（store=tx 读未提交库表规则）重算托管哈希。
func recomputeScenarioManagedHashTx(tx *sql.Tx, policyID int64, scenarioKey string) error {
	p, err := scanSecurityPolicyRow(tx.QueryRow(`SELECT `+securityPolicyRowColumns+` FROM security_policies WHERE id=?`, int(policyID)))
	if err != nil {
		return fmt.Errorf("重算哈希前读取策略 #%d: %w", policyID, err)
	}
	hash := securityScenarioManagedHashWithStore(scenarioKey, *p, tx)
	if _, err := tx.Exec(`UPDATE security_policies SET managed_hash=? WHERE id=?`, hash, policyID); err != nil {
		return fmt.Errorf("写回策略 #%d 托管哈希: %w", policyID, err)
	}
	return nil
}

// materializeInlineScenarioCustomRulesForExistingRows 启动迁移：把存量托管策略行里已存在的
// 内嵌自定义规则对象数组物化为库表行并把策略 custom_rules 改为 ID 数组，同时按新公式重算托管哈希。
func materializeInlineScenarioCustomRulesForExistingRows(tx *sql.Tx) (int, error) {
	rows, err := tx.Query(`SELECT id, COALESCE(scenario_key,''), COALESCE(custom_rules,'[]'), COALESCE(updated_by,0)
		FROM security_policies WHERE COALESCE(scenario_key,'') != '' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	type pendingRow struct {
		id        int64
		sk        string
		raw       string
		updatedBy int64
	}
	var list []pendingRow
	for rows.Next() {
		var r pendingRow
		if err := rows.Scan(&r.id, &r.sk, &r.raw, &r.updatedBy); err != nil {
			rows.Close()
			return 0, err
		}
		t := strings.TrimSpace(r.raw)
		if strings.HasPrefix(t, "[{") {
			list = append(list, r)
		}
	}
	if rErr := rows.Err(); rErr != nil {
		rows.Close()
		return 0, rErr
	}
	rows.Close()

	for _, r := range list {
		idsJSON, err := materializeScenarioCustomRulesTx(tx, r.sk, r.id, json.RawMessage(r.raw), r.raw, r.updatedBy)
		if err != nil {
			return 0, fmt.Errorf("物化策略 #%d 内嵌自定义规则: %w", r.id, err)
		}
		if _, err := tx.Exec(`UPDATE security_policies SET custom_rules=? WHERE id=?`, string(idsJSON), r.id); err != nil {
			return 0, fmt.Errorf("更新策略 #%d custom_rules 为库表 ID 引用: %w", r.id, err)
		}

	}
	return len(list), nil
}

// cleanupUnboundSiteRuleRowsTx 删除已没有任何站点绑定的 siteRule 私有策略行本体。
// siteRule 行每行专属一个站点：该站防盗链与 CSRF 均不再生效后解绑循环使其 0 绑定，
// 留着会继续占住 custom_rules 引用使名下规则无法被孤儿清理删除；调用方随后执行
// cleanupOrphanScenarioCustomRulesTx 即可一并清掉名下不再被引用的物化规则。
// 共享行（CC 家族等）不走这里——只解绑站点，策略行本体保留供其它站点共享。
// 零命中时不产生任何写操作；返回删除的策略行数。
func cleanupUnboundSiteRuleRowsTx(tx *sql.Tx) (int, error) {
	rows, err := tx.Query(`SELECT p.id FROM security_policies p
		WHERE COALESCE(p.scenario_key,'')='siteRule'
		  AND NOT EXISTS (SELECT 1 FROM security_policy_bindings b WHERE b.policy_id = p.id)
		ORDER BY p.id`)
	if err != nil {
		return 0, fmt.Errorf("查询无绑定站点规则策略行: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if sErr := rows.Scan(&id); sErr != nil {
			rows.Close()
			return 0, fmt.Errorf("读取无绑定站点规则策略行 ID: %w", sErr)
		}
		ids = append(ids, id)
	}
	if cErr := rows.Close(); cErr != nil {
		return 0, cErr
	}
	if len(ids) == 0 {
		return 0, nil
	}
	for _, id := range ids {
		if _, dErr := tx.Exec(`DELETE FROM security_policies WHERE id=? AND COALESCE(scenario_key,'')='siteRule'`, id); dErr != nil {
			return 0, fmt.Errorf("删除无绑定站点规则策略行 #%d: %w", id, dErr)
		}
	}
	return len(ids), nil
}

// syncScenarioSiteRuleDescriptionsTx 把站点私有策略（siteRule）名下的托管自定义规则
// description 同步为站点域名（纯数据、不含界面文案）：前端规则集据此显示「场景名 · 域名」，
// 避免多个站点的同名场景规则在列表里全部同名、描述为空。只在值不一致时 UPDATE，保证幂等零写。
func syncScenarioSiteRuleDescriptionsTx(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT id, COALESCE(name,'') FROM security_policies WHERE COALESCE(scenario_key,'')='siteRule' ORDER BY id`)
	if err != nil {
		return fmt.Errorf("查询站点规则策略行用于同步描述: %w", err)
	}
	type rowItem struct {
		id     int64
		domain string
	}
	var items []rowItem
	for rows.Next() {
		var id int64
		var name string
		if sErr := rows.Scan(&id, &name); sErr != nil {
			rows.Close()
			return sErr
		}
		domain := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), db.SecurityScenarioPolicyNameSiteRulePrefix+" "))
		if domain != "" {
			items = append(items, rowItem{id: id, domain: domain})
		}
	}
	if rErr := rows.Err(); rErr != nil {
		rows.Close()
		return rErr
	}
	rows.Close()
	for _, it := range items {
		if _, uErr := tx.Exec(`UPDATE security_custom_rules SET description=? WHERE owner_policy_id=? AND COALESCE(scenario_key,'')<>'' AND COALESCE(description,'')<>?`, it.domain, it.id, it.domain); uErr != nil {
			return fmt.Errorf("同步站点规则描述 #%d: %w", it.id, uErr)
		}
	}
	return nil
}
