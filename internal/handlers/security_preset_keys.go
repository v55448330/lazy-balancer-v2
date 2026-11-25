package handlers

import (
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 预置内容的显示键派生（只下发，不接受提交）。
//
// 身份判据必须用库内标志/名字来源，不能只看名字：
//   - 默认策略：is_default_policy=1。同名用户自建策略（apply 前用户先建了
//     「信任名单」）不得被当成预置内容翻译——那是用户内容。
//   - IP 名单：名字本身是身份（名单名全局唯一且 apply 按名复用），命中单源
//     即该预置名单（含威胁情报库三源与自动封禁预置名单）。
func defaultPresetPolicyKey(isDefault bool, name string) string {
	if !isDefault {
		return ""
	}
	return models.DefaultCatalogPresetKey(name)
}

// loadDefaultPresetPolicyNameKeys 批量返回默认策略（is_default_policy=1）的
// id→显示键；未登记在单源里的名字不出现在返回值（前端按原文渲染）。
func loadDefaultPresetPolicyNameKeys(ids []int) (map[int]string, error) {
	keys := make(map[int]string, len(ids))
	if len(ids) == 0 {
		return keys, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := db.DB.Query(`SELECT id, name FROM security_policies WHERE is_default_policy=1 AND id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if key := models.DefaultCatalogPresetKey(name); key != "" {
			keys[id] = key
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// defaultPresetIPListKey 名单显示键：名字命中单源即返回键，用户自建名返回空串。
func defaultPresetIPListKey(name string) string {
	return models.DefaultCatalogPresetKey(name)
}
