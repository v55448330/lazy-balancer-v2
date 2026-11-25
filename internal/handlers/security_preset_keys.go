package handlers

import (
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 预置内容的显示键派生（只下发，不接受提交）。
//
// 身份判据必须用库内标志/名字来源，不能只看名字：
//   - 默认策略：is_default_policy=1。同名用户自建策略（apply 前用户先建了
//     「信任名单」）不得被当成预置内容翻译——那是用户内容。
//   - IP 名单：名字本身是身份（名单名全局唯一且 apply 按名复用），命中单源
//     即该预置名单（含威胁情报库三源与自动封禁预置名单）。
//   - 规则库内置源：按源注册名（security_*_sources.name）判身份，展示名经
//     种子单源取——库内 display_name 允许被存量库拖旧，带外未知名行也不得
//     被当成内置源翻译（用户/带外数据不是产品内容）。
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

// threatSourceDisplayKey 威胁情报源展示名显示键：按源注册名取种子里的
// canonical 展示名再查单源。未知名（带外 INSERT 行）返回空串——不翻译。
func threatSourceDisplayKey(source string) string {
	seed, ok := db.CanonicalThreatSource(source)
	if !ok {
		return ""
	}
	return models.DefaultCatalogPresetKey(seed.DisplayName)
}

// crawlerSourceDisplayKey 爬虫地址库源展示名显示键：展示名与内置名单名同一
// 事实源（services.CrawlerIPListName）。未知名返回空串——不翻译。
func crawlerSourceDisplayKey(source string) string {
	if _, _, ok := services.CanonicalCrawlerSource(source); !ok {
		return ""
	}
	return models.DefaultCatalogPresetKey(services.CrawlerIPListName(source))
}
