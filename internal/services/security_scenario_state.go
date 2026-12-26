package services

// 场景防护意图读写（计划第 2 节）：security_scenario_state 单行表的唯一读写
// 口。零值语义在此收敛（读出补默认），调用方拿到即完整意图。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// LoadSecurityScenarioIntent 读取场景防护用户意图：无行（行被清空/未播种）
// 返回默认意图；JSON 损坏记 WARN 并回落默认意图（不得 panic——意图损坏只应
// 表现为「回到标准档」，不能抬走安全页）；库级错误原样上抛。
func LoadSecurityScenarioIntent() (models.SecurityScenarioIntent, error) {
	var raw string
	err := db.DB.QueryRow(`SELECT state FROM security_scenario_state WHERE id=1`).Scan(&raw)
	switch {
	case err == sql.ErrNoRows:
		return models.DefaultSecurityScenarioIntent(), nil
	case err != nil:
		return models.SecurityScenarioIntent{}, fmt.Errorf("读取场景防护意图: %w", err)
	}
	var intent models.SecurityScenarioIntent
	if jsonErr := json.Unmarshal([]byte(raw), &intent); jsonErr != nil {
		log.Printf("WARN: 场景防护意图 JSON 损坏，回落默认意图: %v", jsonErr)
		return models.DefaultSecurityScenarioIntent(), nil
	}
	return intent.Normalized(), nil
}

// SaveSecurityScenarioIntent 单行 upsert（事务内）：id=1 恒单行。写入侧不做
// 业务语义校验（强度/模式取值门归场景应用层），本层只负责原子落库与审计列
// （updated_by/updated_at 同语句重写，单行表写即 bump 集群版本）。
func SaveSecurityScenarioIntent(intent models.SecurityScenarioIntent, updatedBy int64) error {
	payload, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("序列化场景防护意图: %w", err)
	}
	tx, err := db.DB.Begin()
	if err != nil {
		return fmt.Errorf("开启场景防护意图事务: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.Exec(`INSERT INTO security_scenario_state (id,state,updated_by,updated_at) VALUES (1,?,?,datetime('now'))
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		string(payload), updatedBy); err != nil {
		return fmt.Errorf("写入场景防护意图: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交场景防护意图事务: %w", err)
	}
	committed = true
	return nil
}
