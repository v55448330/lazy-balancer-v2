package handlers

// 内置名单的用户可读类别按名单名分流：内置爬虫名单不得误称「内置威胁情报
// 名单」（重名冲突 409 与引用拒绝文案共用本分流）。类别判断纯函数、无 DB。

import (
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func TestBuiltinIPListLabel_classifiesCrawlerAndThreatLists(t *testing.T) {
	if got := builtinIPListLabel(services.AutobanPresetListName); got != "内置自动封禁名单" {
		t.Fatalf("自动封禁预置名单 label=%q, want 内置自动封禁名单", got)
	}
	crawlerNames := services.CrawlerSystemListNames()
	if len(crawlerNames) == 0 {
		t.Fatal("内置爬虫名单注册表为空——分类测试失去被测对象")
	}
	for _, name := range crawlerNames {
		if got := builtinIPListLabel(name); got != "内置爬虫名单" {
			t.Fatalf("内置爬虫名单 %q label=%q, want 内置爬虫名单（不得误称威胁情报）", name, got)
		}
	}
	for _, list := range db.ThreatSystemLists() {
		if got := builtinIPListLabel(list.Name); got != "内置威胁情报名单" {
			t.Fatalf("内置威胁名单 %q label=%q, want 内置威胁情报名单", list.Name, got)
		}
	}
}
