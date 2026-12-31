package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// EnsureScenarioPolicyCarriersMigrated 存量升级启动回填（幂等、仅主节点执行）：
// 旧版本里后台保护（面板守卫）、受信代理与自动封禁曾以意图/全局配置为开关载体而不建
// 标准策略行；归一到 security_policies 后，若老库上述开关处于开启态且尚无策略行，
// 启动时按当前已保存配置补齐策略行与范围内绑定，避免升级后开关与守卫状态漂移。
// 只补齐缺失行，不改写用户保存的场景意图（saveIntent=nil），从节点由集群同步获得行与绑定。
func EnsureScenarioPolicyCarriersMigrated(ctx context.Context) error {
	if db.DB == nil {
		return nil
	}
	isMaster, err := RoleOf(ctx, db.DB)
	if err != nil || !isMaster {
		return err
	}
	// 先认领归并存量未标 scenario_key 的预置默认行（消除同名重复与单选槽占用），
	// 再把历史内嵌自定义规则物化为 security_custom_rules 库表行并更新策略 ID 引用，
	// 最后清理不再被任何策略引用的孤儿场景规则。仅主节点执行，从节点由集群快照同步。
	if err := runScenarioStartupDataMigration(); err != nil {
		return err
	}
	state, err := loadScenarioCurrentState()
	if err != nil {
		return fmt.Errorf("读取场景现状失败: %w", err)
	}
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		return fmt.Errorf("读取场景意图失败: %w", err)
	}

	plan := &scenarioPlan{bindKeys: map[string]bool{}}
	changed := false

	// 1. 后台保护：意图开启、允许地址非空、但无「启用且已绑定」的策略行 → 补齐标准行与绑定。
	if intent.Enabled[models.SecurityScenarioAdminProtect] && !hasEnabledBoundRow(state, models.SecurityScenarioAdminProtect) {
		hasAddr := adminProtectHasAllowedAddresses(intent)
		if hasAddr {
			listID, err := plan.planAdminProtectIPList(intent)
			if err != nil {
				return fmt.Errorf("规划后台保护托管名单失败: %w", err)
			}
			tpls, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioAdminProtect, intent)
			if err != nil {
				return fmt.Errorf("生成后台保护模板失败: %w", err)
			}
			for _, t := range tpls {
				plan.planAdminProtectWrite(models.SecurityScenarioAdminProtect, t, state, listID)
			}
			queueScenarioRowBindings(plan, state, intent, models.SecurityScenarioAdminProtect)
			changed = true
		}
	}

	// 2. 受信代理：尚无策略行且全局开关开启 → 落为启用策略行（0 站点绑定，服务器级生效）。
	if len(state.rowsByScenario(models.SecurityScenarioTrustedProxy)) == 0 && state.trustedProxy.Enabled {
		tp := state.trustedProxy
		plan.trustedProxy = &tp
		changed = true
	}

	// 3. 自动封禁：尚无策略行且引擎开关开启 → 建标准黑名单行并绑定，与引擎开关同步。
	if len(state.rowsByScenario(models.SecurityScenarioAutoban)) == 0 && state.autoban.Enabled {
		tpl := scenarioAutobanPolicyTemplate(intent)
		refs, _ := mergeNumericListRefs(tpl.IPACLListRefs, lookupIPListIDByName(db.AutobanPresetListName))
		tpl.IPACLListRefs = refs
		plan.planScenarioPolicyWrites(models.SecurityScenarioAutoban, []models.SecurityPolicy{tpl}, state.rowsByScenario(models.SecurityScenarioAutoban))
		queueScenarioRowBindings(plan, state, intent, models.SecurityScenarioAutoban)
		cfg := state.autoban
		plan.autoban = &cfg
		changed = true
	}

	// 4. 防盗链 / CSRF 跨站共用全局策略行收敛：旧 siteRule 已在前置数据迁移清理，
	// 若场景存在开启站点但尚无启用的场景全局策略行，按模板补齐并绑定到有效开启的站点集合。
	eff := scenarioEffectiveEnabled(intent)
	for _, key := range []string{models.SecurityScenarioHotlink, models.SecurityScenarioCSRF} {
		wantedByAny := false
		for i := range state.sites {
			site := &state.sites[i]
			if scenarioSiteIsTCP(site) || !state.inScope(*site, intent) {
				continue
			}
			if scenarioSiteEnabledFor(intent, site.CaddyID, eff)[key] {
				wantedByAny = true
				break
			}
		}
		if !wantedByAny {
			continue
		}
		tpls, err := SecurityScenarioPolicyTemplates(key, intent)
		if err != nil || len(tpls) == 0 {
			continue
		}
		if len(state.rowsByScenario(key)) == 0 {
			plan.planScenarioPolicyWrites(key, tpls, nil)
			changed = true
		}
		for i := range state.sites {
			site := &state.sites[i]
			if scenarioSiteIsTCP(site) || !state.inScope(*site, intent) || !scenarioSiteEnabledFor(intent, site.CaddyID, eff)[key] {
				continue
			}
			already := false
			for _, b := range state.bindings[site.CaddyID] {
				if b.ScenarioKey == key {
					already = true
					break
				}
			}
			if already {
				continue
			}
			op := &scenarioPlanBindingOp{op: ScenarioActionBind, scenario: key, siteID: site.ID, caddyID: site.CaddyID, name: tpls[0].Name}
			for _, w := range plan.policyWrites {
				if w.scenarioKey == key {
					op.write = w
					break
				}
			}
			if op.write == nil {
				for _, row := range state.rowsByScenario(key) {
					if row != nil && row.Enabled {
						op.policyID = int64(row.ID)
						break
					}
				}
			}
			if op.policyID != 0 || op.write != nil {
				plan.queueBinding(op)
				changed = true
			}
		}
	}

	if !changed {
		return nil
	}
	CaddyOpLock.Lock()
	defer CaddyOpLock.Unlock()
	tx, err := db.DB.Begin()
	if err != nil {
		return fmt.Errorf("开启场景策略载体回填事务失败: %w", err)
	}
	if err := executeScenarioPlan(tx, plan, 0); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("执行场景策略载体回填失败: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交场景策略载体回填失败: %w", err)
	}
	Logf("info", "场景策略载体启动回填完成：已把存量已开启但未落策略行的场景补齐到 security_policies")
	return nil
}

// runScenarioStartupDataMigration 在启动单事务内完成历史内嵌规则物化、关闭场景残留引用释放与孤儿清理。
// 幂等：无变更行的收敛库零写。绝不删除策略行、绝不给未接管默认行回填 scenario_key。
func runScenarioStartupDataMigration() error {
	CaddyOpLock.Lock()
	defer CaddyOpLock.Unlock()
	tx, err := db.DB.Begin()
	if err != nil {
		return fmt.Errorf("开启场景启动数据迁移事务失败: %w", err)
	}
	defer tx.Rollback()
	materialized, err := materializeInlineScenarioCustomRulesForExistingRows(tx)
	if err != nil {
		return fmt.Errorf("物化存量内嵌自定义规则失败: %w", err)
	}
	if curIntent, iErr := loadScenarioIntentTx(tx); iErr == nil && curIntent != nil {
		enabledMap, mErr := scenarioRulesRetainedEnabledMap(tx, *curIntent)
		if mErr != nil {
			return fmt.Errorf("计算启动迁移场景规则保留开关失败: %w", mErr)
		}
		if err := releaseClosedScenarioCustomRulesTx(tx, enabledMap); err != nil {
			return err
		}
	}
	if _, err := purgeLegacySiteRulePoliciesTx(tx); err != nil {
		return err
	}
	if err := cleanupOrphanScenarioCustomRulesTx(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交场景启动数据迁移事务失败: %w", err)
	}
	if materialized > 0 {
		Logf("info", "场景启动数据迁移：物化存量内嵌自定义规则策略 %d 条", materialized)
	}
	return nil
}

// loadScenarioIntentTx 在事务内读取当前场景意图（未写入过时返回空 intent）。
func loadScenarioIntentTx(tx *sql.Tx) (*models.SecurityScenarioIntent, error) {
	var raw string
	err := tx.QueryRow(`SELECT COALESCE(state,'') FROM security_scenario_state WHERE id=1`).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var out models.SecurityScenarioIntent
	if raw != "" {
		if uErr := json.Unmarshal([]byte(raw), &out); uErr != nil {
			return nil, uErr
		}
	}
	if out.Enabled == nil {
		out.Enabled = map[string]bool{}
	}
	return &out, nil
}

func hasEnabledBoundRow(state *scenarioCurrentState, key string) bool {
	rows := state.rowsByScenario(key)
	for _, row := range rows {
		if row == nil || !row.Enabled {
			continue
		}
		for i := range state.sites {
			for _, b := range state.bindings[state.sites[i].CaddyID] {
				if int64(b.PolicyID) == int64(row.ID) {
					return true
				}
			}
		}
	}
	return false
}

func adminProtectHasAllowedAddresses(intent models.SecurityScenarioIntent) bool {
	if raw, ok := intent.Params[models.SecurityScenarioAdminProtect]; ok && len(raw) > 0 {
		var p struct {
			Allowed []string `json:"allowed_addresses"`
		}
		if json.Unmarshal(raw, &p) == nil {
			for _, a := range p.Allowed {
				if len(a) > 0 {
					return true
				}
			}
		}
	}
	var entries string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE scenario_key=? ORDER BY id LIMIT 1`, models.SecurityScenarioAdminProtect).Scan(&entries); err == nil {
		var list []models.IPListEntry
		if json.Unmarshal([]byte(entries), &list) == nil {
			for _, item := range list {
				if item.Value != "" {
					return true
				}
			}
		}
	}
	return false
}

func queueScenarioRowBindings(plan *scenarioPlan, state *scenarioCurrentState, intent models.SecurityScenarioIntent, key string) {
	for i := range state.sites {
		site := state.sites[i]
		if scenarioSiteIsTCP(&site) || !state.inScope(site, intent) {
			continue
		}
		var targetWrite *scenarioPlanPolicyWrite
		for _, w := range plan.policyWrites {
			if w.scenarioKey == key {
				targetWrite = w
				break
			}
		}
		var targetRow *models.SecurityPolicy
		if targetWrite == nil {
			for _, row := range state.rowsByScenario(key) {
				if row != nil && row.Enabled {
					targetRow = row
					break
				}
			}
		}
		if targetWrite == nil && targetRow == nil {
			continue
		}
		op := &scenarioPlanBindingOp{op: ScenarioActionBind, scenario: key, siteID: site.ID, caddyID: site.CaddyID}
		if targetWrite != nil {
			op.write = targetWrite
			op.name = targetWrite.policy.Name
		} else {
			op.policyID = int64(targetRow.ID)
			op.name = targetRow.Name
		}
		plan.queueBinding(op)
	}
}
