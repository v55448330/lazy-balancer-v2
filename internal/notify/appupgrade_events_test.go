package notify

import "testing"

// 应用升级事件（三条）：目录条目、级别/默认订阅、模板参数序（发布封装的
// Fields "1","2",… 序=目录模板 %s 出现序，契约见 catalog.go 头注）。

func TestAppUpgradeCatalogEntries(t *testing.T) {
	cases := []struct {
		id     string
		level  Level
		defSub bool
		title  string
		body   string
	}{
		{EvtUpgradeSucceeded, LevelInfo, true, "应用升级成功", "节点 %s 已从 %s 升级到 %s"},
		{EvtUpgradeFailed, LevelWarn, true, "应用升级失败", "节点 %s 升级到 %s 失败：%s"},
		{EvtUpgradeAvailable, LevelInfo, false, "发现新版本", "节点 %s 可升级：%s"},
	}
	for _, tc := range cases {
		e := mustCatalog(t, tc.id)
		if e.Level != tc.level || e.DefaultSub != tc.defSub || e.TitleFormat != tc.title || e.BodyFormat != tc.body {
			t.Fatalf("%s 目录条目不符: %+v, want level=%s defSub=%v title=%q body=%q", tc.id, e, tc.level, tc.defSub, tc.title, tc.body)
		}
	}
}

func TestAppUpgradeEventFieldOrder(t *testing.T) {
	render := func(id string, evt Event) (string, string) {
		e := mustCatalog(t, id)
		return renderTitle(e, evt), renderBody(e, evt)
	}
	title, body := render(EvtUpgradeSucceeded, AppUpgradeSucceededEvent("node-a", "v2.4.6", "v2.5.0"))
	if title != "应用升级成功" || body != "节点 node-a 已从 v2.4.6 升级到 v2.5.0" {
		t.Fatalf("succeeded 标题/正文=%q/%q", title, body)
	}
	title, body = render(EvtUpgradeFailed, AppUpgradeFailedEvent("node-a", "v2.5.0", "健康门禁失败；已回滚到原版本"))
	if title != "应用升级失败" || body != "节点 node-a 升级到 v2.5.0 失败：健康门禁失败；已回滚到原版本" {
		t.Fatalf("failed 标题/正文=%q/%q", title, body)
	}
	title, body = render(EvtUpgradeAvailable, AppUpgradeAvailableEvent("node-a", "正式版 v2.5.0；测试版 v2.5.1-beta"))
	if title != "发现新版本" || body != "节点 node-a 可升级：正式版 v2.5.0；测试版 v2.5.1-beta" {
		t.Fatalf("available 标题/正文=%q/%q", title, body)
	}
}

func TestAppUpgradeEventLevels(t *testing.T) {
	if got := AppUpgradeSucceededEvent("n", "a", "b").Level; got != LevelInfo {
		t.Fatalf("succeeded level=%s, want info", got)
	}
	if got := AppUpgradeFailedEvent("n", "b", "原因").Level; got != LevelWarn {
		t.Fatalf("failed level=%s, want warn", got)
	}
	if got := AppUpgradeAvailableEvent("n", "列表").Level; got != LevelInfo {
		t.Fatalf("available level=%s, want info", got)
	}
}

// AppUpgradeAvailableOptions 版本列表：正式版在前、测试版在后，没有的不列。
func TestAppUpgradeAvailableOptionsSummary(t *testing.T) {
	if got := AppUpgradeAvailableOptions("v2.5.0", "v2.5.1-beta"); got != "正式版 v2.5.0；测试版 v2.5.1-beta" {
		t.Fatalf("双版本=%q", got)
	}
	if got := AppUpgradeAvailableOptions("", "v2.5.1-beta"); got != "测试版 v2.5.1-beta" {
		t.Fatalf("仅测试版=%q", got)
	}
	if got := AppUpgradeAvailableOptions("v2.5.0", ""); got != "正式版 v2.5.0" {
		t.Fatalf("仅正式版=%q", got)
	}
	if got := AppUpgradeAvailableOptions("", ""); got != "" {
		t.Fatalf("空列表=%q, want 空串", got)
	}
}
