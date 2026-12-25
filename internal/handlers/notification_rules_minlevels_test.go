package handlers

// 规则聚合视图逐事件级别（event_min_levels）与顶层三档阈值（attack_thresholds）
// 契约：GET 每条规则带回组内各已启用订阅行的 min_level（空回落目录级别）；
// 顶层 attack_thresholds 对所有登录用户可读。POST /notification/rules/:id 接受
// 可选 event_min_levels 逐事件覆盖（含修改已有行级别），键必须属于本组事件、
// 值过级别白名单，非法 400 不落库。

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// rulesRowFrom 取 /notification/rules 响应里指定规则卡的解码行。
func rulesRowFrom(t *testing.T, out map[string]any, ruleID string) map[string]any {
	t.Helper()
	rules, _ := out["data"].(map[string]any)["rules"].([]any)
	for _, raw := range rules {
		row, _ := raw.(map[string]any)
		if row["id"] == ruleID {
			return row
		}
	}
	t.Fatalf("rules 缺少 %s 行", ruleID)
	return nil
}

func TestNotificationRules_eventMinLevelsReadAndWrite(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newRulesTestRouter(h, 7, "user")
	const gid = "group:安全"

	// 未配置时：安全组的 event_min_levels 恰为默认配置（目录默认订阅事件→目录级别，
	// 非默认事件不带；2026-12-26 用户裁定），顶层仍带三档阈值
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("GET status=%d", status)
	}
	row := rulesRowFrom(t, out, gid)
	lv, _ := row["event_min_levels"].(map[string]any)
	for _, ev := range groupEvents(t, gid[len("group:"):]) {
		defaultSub, level := catalogDefault(t, ev)
		got, has := lv[ev]
		if defaultSub && (!has || got != level) {
			t.Fatalf("未配置时默认订阅事件 %s 的 event_min_levels=%v, want 目录级别 %q", ev, got, level)
		}
		if !defaultSub && has {
			t.Fatalf("未配置时非默认订阅事件 %s 不该带回 event_min_levels: %v", ev, lv)
		}
	}
	th, _ := out["data"].(map[string]any)["attack_thresholds"].(map[string]any)
	if th == nil || th["info_at"].(float64) != 10 || th["warn_at"].(float64) != 50 || th["critical_at"].(float64) != 200 {
		t.Fatalf("attack_thresholds=%v, want info_at=10 warn_at=50 critical_at=200", out["data"].(map[string]any)["attack_thresholds"])
	}

	// 启用订阅：组级 min_level 作为新订阅行起始级别
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"enabled":true,"min_level":"warn"}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("启用订阅 status=%d body=%v", status, out)
	}

	// GET：已启用行逐事件带回 min_level（起始 warn；空级别行回落目录级别）
	status, out = doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("GET after enable status=%d", status)
	}
	row = rulesRowFrom(t, out, gid)
	lv, _ = row["event_min_levels"].(map[string]any)
	if lv == nil || lv["sec.blocked_aggregate"] != "warn" {
		t.Fatalf("event_min_levels=%v, want sec.blocked_aggregate=warn（起始门槛）", row["event_min_levels"])
	}

	// 逐事件覆盖：修改已有行级别 warn→critical
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"event_min_levels":{"sec.blocked_aggregate":"critical"}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("event_min_levels 覆盖 status=%d body=%v", status, out)
	}
	var level string
	if err := db.DB.QueryRow(`SELECT min_level FROM notification_subscriptions WHERE user_id=7 AND event_type='sec.blocked_aggregate'`).Scan(&level); err != nil || level != "critical" {
		t.Fatalf("覆盖后 min_level=%q err=%v, want critical（已有行级别可修改）", level, err)
	}
	status, out = doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	row = rulesRowFrom(t, out, gid)
	if lv, _ := row["event_min_levels"].(map[string]any); lv == nil || lv["sec.blocked_aggregate"] != "critical" {
		t.Fatalf("GET 回读 event_min_levels=%v, want critical", row["event_min_levels"])
	}

	// 非法值 400 不落库
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"event_min_levels":{"sec.blocked_aggregate":"urgent"}}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.invalidSubscriptionLevel" {
		t.Fatalf("非法级别 status=%d body=%v, want 400 notify.invalidSubscriptionLevel", status, out)
	}
	// 键不属于本组事件 400
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"event_min_levels":{"cert.failed":"warn"}}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.subscriptionEventNotInCatalog" {
		t.Fatalf("组外键 status=%d body=%v, want 400 notify.subscriptionEventNotInCatalog", status, out)
	}
	if err := db.DB.QueryRow(`SELECT min_level FROM notification_subscriptions WHERE user_id=7 AND event_type='sec.blocked_aggregate'`).Scan(&level); err != nil || level != "critical" {
		t.Fatalf("非法请求不得改库：min_level=%q err=%v, want critical", level, err)
	}

	// 不传 event_min_levels：完全保留既有行为（缺省键不动级别）
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"body_template":"{{title}}"}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("模板保存 status=%d body=%v", status, out)
	}
	var tpl string
	if err := db.DB.QueryRow(`SELECT min_level, COALESCE(body_template,'') FROM notification_subscriptions WHERE user_id=7 AND event_type='sec.blocked_aggregate'`).Scan(&level, &tpl); err != nil {
		t.Fatalf("回读订阅: %v", err)
	}
	if level != "critical" {
		t.Fatalf("缺省键保存后 min_level=%q, want critical（既有行为不变）", level)
	}
	if tpl != "{{title}}" {
		t.Fatalf("缺省键保存后 body_template=%q, want 模板落库", tpl)
	}
}

// 空级别行回落目录级别：历史数据 min_level=” 的启用行按目录级别回显，
// 前端配色不缺档（不落成空串键值）。
func TestNotificationRules_eventMinLevelsFallbackToCatalogLevel(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newRulesTestRouter(h, 9, "user")
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled) VALUES (9, 'sec.blocked_aggregate', '', 1)`); err != nil {
		t.Fatal(err)
	}
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("GET status=%d", status)
	}
	row := rulesRowFrom(t, out, "group:安全")
	if lv, _ := row["event_min_levels"].(map[string]any); lv == nil || lv["sec.blocked_aggregate"] != "info" {
		t.Fatalf("空级别行 event_min_levels=%v, want 回落目录级别 info", row["event_min_levels"])
	}
}

// event_min_levels 不得启用未勾选事件：级别不是订阅——零行组只带级别不建行；
// 与 events 同提交但该事件未勾选时保持停用（订阅态只归属 events 选中集合）。
func TestNotificationRules_eventMinLevelsDoNotEnableUnselectedEvents(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newRulesTestRouter(h, 11, "user")
	const gid = "group:安全"

	// 零行组只带级别：不建行
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"event_min_levels":{"sec.blocked_aggregate":"warn"}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("只带级别的保存 status=%d body=%v", status, out)
	}
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_subscriptions WHERE user_id=11 AND event_type='sec.blocked_aggregate'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("只带级别的保存建了订阅行 n=%d err=%v, want 0", n, err)
	}

	// 只订阅同组另一事件，同时带上未勾选的聚合事件级别：该事件保持停用
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid,
		`{"events":["sec.cc_triggered"],"event_min_levels":{"sec.blocked_aggregate":"warn"}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("带未勾选事件级别的保存 status=%d body=%v", status, out)
	}
	var enabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,1) FROM notification_subscriptions WHERE user_id=11 AND event_type='sec.cc_triggered'`).Scan(&enabled); err != nil || enabled != 1 {
		t.Fatalf("勾选的 sec.cc_triggered enabled=%d err=%v, want 1", enabled, err)
	}
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,1) FROM notification_subscriptions WHERE user_id=11 AND event_type='sec.blocked_aggregate'`).Scan(&enabled); err != nil || enabled != 0 {
		t.Fatalf("未勾选的 sec.blocked_aggregate enabled=%d err=%v, want 0（级别不得构成订阅）", enabled, err)
	}
}
