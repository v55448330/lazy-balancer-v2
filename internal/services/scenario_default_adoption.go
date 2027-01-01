package services

import (
	"database/sql"
	"fmt"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 预置默认行让位（安全契约）：
// 不删除任何策略行、不修改任何策略行的 scenario_key / enabled / refs，避免把用户原有可管理的
// 默认策略锁成托管行、误启用被禁用策略或跨 policy_type 错并配置。
// 仅当用户主动「应用」场景、场景策略行已写入目标站点绑定后，在同一事务内解绑「同 policy_type
// 且启用中的系统预置默认行（is_default_policy=1 且 scenario_key=''）」在该站点的对应职责绑定，
// 由场景托管行承接防护；用户自建策略行（is_default_policy=0）绝不触碰。

func isYieldablePresetDefaultRow(b scenarioBindingRow, policyType string) bool {
	return b.IsDefaultPolicy && b.ScenarioKey == "" && b.Enabled && b.PolicyType == policyType
}

func yieldDefaultMatchesScenario(ownerKey, name string) bool {
	seedSK := db.DefaultPolicyScenarioKey(name)
	if seedSK == "" {
		return false
	}
	switch ownerKey {
	case models.SecurityScenarioCC, models.SecurityScenarioWaitingRoom, models.SecurityScenarioPathRateLimit, models.SecurityScenarioErrorRateLimit:
		// CC 家族 stage2 场景共同承接预置 CC 默认行（仅放行种子归属为 cc 的默认行）。
		return seedSK == models.SecurityScenarioCC
	case models.SecurityScenarioListLinkage:
		// 名单联动只让位手动黑名单主种子行；自动封禁联动由自动封禁场景行承接让位。
		return seedSK == models.SecurityScenarioListLinkage && name != db.SecurityScenarioPolicyNameAutobanLinkage
	case models.SecurityScenarioAutoban:
		// 自动封禁策略行承接时，历史预置默认「自动封禁联动」行让位解绑（行本身保留不删不改字段）。
		return name == db.SecurityScenarioPolicyNameAutobanLinkage || seedSK == models.SecurityScenarioAutoban
	case models.SecurityScenarioResponseHeaders:
		// 历史预置「基础响应安全头」种子归属 dataLeak，但 response_headers 单选槽由
		// responseHeaders 场景承接（scenario_key='' 存量默认行按名称归位让位）。
		return name == db.SecurityScenarioPolicyNameDataLeakHeaders
	default:
		return seedSK == ownerKey
	}
}

// releaseYieldablePresetBindingsTx 解绑站点 caddyID 上占用同阶段槽位的可让位预置默认行绑定，
// 返回解绑条数；绝不删除 security_policies 行或修改其字段。
func releaseYieldablePresetBindingsTx(tx *sql.Tx, caddyID, policyType string, targetPolicyID int64) (int, error) {
	if caddyID == "" || policyType == "" || targetPolicyID == 0 {
		return 0, nil
	}
	// 目标必须是场景托管行，且场景本身归属键非空；普通策略绑定调用直接忽略。
	var targetSK, targetName string
	if err := tx.QueryRow(`SELECT COALESCE(scenario_key,''), COALESCE(name,'') FROM security_policies WHERE id=?`, targetPolicyID).Scan(&targetSK, &targetName); err != nil {
		return 0, fmt.Errorf("核对目标策略托管身份 #%d: %w", targetPolicyID, err)
	}
	if targetSK == "" {
		return 0, nil
	}
	ownerKey := scenarioRowOwner(targetSK, targetName, policyType)
	if ownerKey == models.SecurityScenarioSiteRule || ownerKey == models.SecurityScenarioTrustedProxy || ownerKey == models.SecurityScenarioTrustSources {
		// 站点规则/受信代理/信任来源不占普通预置默认行同槽职责，不做默认行解绑。
		return 0, nil
	}

	rows, err := tx.Query(`SELECT p.id, COALESCE(p.name,'') FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id
		WHERE b.rule_caddy_id=? AND p.policy_type=? AND p.id<>?
		  AND COALESCE(p.scenario_key,'')='' AND COALESCE(p.is_default_policy,0)=1 AND COALESCE(p.enabled,1)=1
		ORDER BY p.id`, caddyID, policyType, targetPolicyID)
	if err != nil {
		return 0, fmt.Errorf("查询待让位的预置默认行绑定: %w", err)
	}
	type cand struct {
		id   int64
		name string
	}
	var list []cand
	for rows.Next() {
		var c cand
		if sErr := rows.Scan(&c.id, &c.name); sErr != nil {
			rows.Close()
			return 0, fmt.Errorf("扫描待让位默认行: %w", sErr)
		}
		list = append(list, c)
	}
	if rErr := rows.Err(); rErr != nil {
		rows.Close()
		return 0, fmt.Errorf("迭代待让位默认行: %w", rErr)
	}
	rows.Close()

	released := 0
	for _, c := range list {
		if !yieldDefaultMatchesScenario(ownerKey, c.name) {
			continue
		}
		if _, dErr := tx.Exec(`DELETE FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, caddyID, c.id); dErr != nil {
			return released, fmt.Errorf("解绑让位预置默认行 #%d: %w", c.id, dErr)
		}
		released++
		Logf("info", "场景绑定让位：站点 %s 的阶段策略已改由场景策略 #%d 承接，解绑预置默认行 #%d 绑定（策略行保留、未锁定）", caddyID, targetPolicyID, c.id)
	}
	return released, nil
}
