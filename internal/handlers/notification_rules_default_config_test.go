package handlers

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/notify"
)

// 默认配置（2026-12-26 用户裁定）：没有显式订阅行的组，目录默认订阅的事件就是「已勾选」——
// 聚合视图按这份配置原样返回（开关开、事件勾选、逐事件级别=目录级别），规则页正常渲染即可，
// 不另加「默认订阅中」之类的解释性标识。默认没有通知通道，所以不会真的投递；
// 显式停用（组开关关）是用户意志，回到关 + 空选。
func TestGetNotificationRules_zeroRowGroupRendersDefaultConfigAsChecked(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newRulesTestRouter(h, 7, "admin")
	if n := countUserSubRows(t, 7); n != 0 {
		t.Fatalf("前提：用户 7 的订阅表应为零行，实际 %d 行", n)
	}

	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("GET rules status=%d", status)
	}
	data := out["data"].(map[string]any)

	groups := map[string][]notify.CatalogItem{}
	for _, e := range notify.CatalogExport() {
		groups[e.Group] = append(groups[e.Group], e)
	}
	sampleGid := ""
	for group, entries := range groups {
		rule := findRule(t, data, "group:"+group)
		want := []string{}
		wantLevels := map[string]string{}
		for _, e := range entries {
			if e.DefaultSubscribed {
				want = append(want, e.ID)
				wantLevels[e.ID] = string(e.Level)
			}
		}
		sort.Strings(want)
		got := []string{}
		for _, raw := range rule["events"].([]any) {
			got = append(got, raw.(string))
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("组 %s 勾选集=%v, want 目录默认订阅事件 %v（零行组的默认配置就是已勾选）", group, got, want)
		}
		if rule["enabled"] != (len(want) > 0) {
			t.Errorf("组 %s enabled=%v, want %v（默认配置带默认订阅事件即启用）", group, rule["enabled"], len(want) > 0)
		}
		levels, _ := rule["event_min_levels"].(map[string]any)
		for ev, level := range wantLevels {
			if levels[ev] != level {
				t.Errorf("组 %s 事件 %s 的订阅下限=%v, want 目录级别 %q", group, ev, levels[ev], level)
			}
		}
		if rule["channel_ids"] != nil {
			t.Errorf("组 %s channel_ids=%v, want 缺省（nil=全部启用通道）", group, rule["channel_ids"])
		}
		if sampleGid == "" && len(want) > 0 {
			sampleGid = "group:" + group
		}
	}
	if sampleGid == "" {
		t.Fatal("目录里没有任何默认订阅事件，无法覆盖停用回归")
	}

	postRuleChange(t, r, "/notification/rules/"+sampleGid, `{"enabled":false}`)
	status, out = doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("停用后 GET rules status=%d", status)
	}
	rule := findRule(t, out["data"].(map[string]any), sampleGid)
	if rule["enabled"] != false || len(rule["events"].([]any)) != 0 {
		t.Fatalf("显式停用后 %s 应为关 + 空选，实际 enabled=%v events=%v", sampleGid, rule["enabled"], rule["events"])
	}
}
