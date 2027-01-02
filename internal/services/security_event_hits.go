package services

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"lazy-balancer-v2/internal/models"
)

// upsertSecurityEventHitsTx 在同一事务内幂等写入或合并某事件的规则命中明细。
// 同 hit_count 重放结果不变（MAX 幂等），不随重放翻倍。
func upsertSecurityEventHitsTx(tx *sql.Tx, eventID int64, hits []models.SecurityEventHit) error {
	if tx == nil || eventID == 0 || len(hits) == 0 {
		return nil
	}
	stmt, err := tx.Prepare(`INSERT INTO security_event_hits (event_id, rule_id, rule_msg, sample_data, hit_count, first_seen_order)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(event_id, rule_id) DO UPDATE SET
			hit_count=MAX(security_event_hits.hit_count, excluded.hit_count),
			first_seen_order=MIN(security_event_hits.first_seen_order, excluded.first_seen_order)`)
	if err != nil {
		return fmt.Errorf("security events: prepare hits upsert: %w", err)
	}
	defer stmt.Close()
	for i, h := range hits {
		if h.RuleID == "" {
			continue
		}
		hc := h.HitCount
		if hc <= 0 {
			hc = 1
		}
		if _, err := stmt.Exec(eventID, h.RuleID, h.RuleMsg, h.SampleData, hc, i); err != nil {
			return fmt.Errorf("security events: upsert hit: %w", err)
		}
	}
	return nil
}

// mergeSecurityEventHitsByTransaction 把后到事务的命中明细并入已有同 transaction_id 事件。
// 行不存在（已被保留期清理）时不报错跳过，避免重放阻断批次。
func mergeSecurityEventHitsByTransaction(tx *sql.Tx, transactionID string, hits []models.SecurityEventHit) error {
	if transactionID == "" || len(hits) == 0 {
		return nil
	}
	var eventID int64
	err := tx.QueryRow(`SELECT id FROM security_events WHERE transaction_id=?`, transactionID).Scan(&eventID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("security events: lookup event id for hits merge: %w", err)
	}
	return upsertSecurityEventHitsTx(tx, eventID, hits)
}

// AttachSecurityEventHits 用一条 IN 查询批量填充本页事件的 Hits（不做 JOIN，不改变分页/总数）。
func AttachSecurityEventHits(database *sql.DB, events []models.SecurityEvent) error {
	if database == nil || len(events) == 0 {
		return nil
	}
	indexByID := make(map[int64][]int, len(events))
	ids := make([]int64, 0, len(events))
	for i := range events {
		id := int64(events[i].ID)
		if id <= 0 {
			continue
		}
		if _, seen := indexByID[id]; !seen {
			ids = append(ids, id)
		}
		indexByID[id] = append(indexByID[id], i)
	}
	if len(ids) == 0 {
		return nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := database.Query(`SELECT event_id, rule_id, rule_msg, sample_data, hit_count
		FROM security_event_hits WHERE event_id IN (`+placeholders+`)
		ORDER BY event_id, first_seen_order, rule_id`, args...)
	if err != nil {
		return fmt.Errorf("security events: query hits: %w", err)
	}
	grouped := make(map[int64][]models.SecurityEventHit)
	for rows.Next() {
		var eventID int64
		var h models.SecurityEventHit
		if err := rows.Scan(&eventID, &h.RuleID, &h.RuleMsg, &h.SampleData, &h.HitCount); err != nil {
			rows.Close()
			return fmt.Errorf("security events: scan hit: %w", err)
		}
		grouped[eventID] = append(grouped[eventID], h)
	}
	rowsErr := rows.Err()
	rows.Close()
	if rowsErr != nil {
		return fmt.Errorf("security events: iterate hits: %w", rowsErr)
	}
	for id, idxs := range indexByID {
		if list := grouped[id]; len(list) > 0 {
			for _, i := range idxs {
				events[i].Hits = list
			}
		}
	}
	return nil
}
