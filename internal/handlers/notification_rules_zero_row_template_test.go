package handlers

// 通知规则「零订阅行事件组 × 仅模板保存」契约：
// 用户对组内全部事件都没有订阅行时，请求只带 channel_templates/body_template
// （不带 enabled=true、不带 events 选择）——必须为组内每个事件落一行并保存
// 传入模板，响应 200，且**有效订阅态前后一致**：目录默认订阅（DefaultSub，
// critical+warn）的事件物化为 enabled=1、min_level=目录级别的显式行（零行时
// 靠默认兜底在收，显式行按同级别评估=投递面不变；落 enabled=0 会把用户静默
// 退订默认订阅）；非默认事件落 enabled=0、min_level 空串（零行时本就不收）。
// 之后 {"enabled":true} 全组启用时已存模板保留；GET /notification/rules 聚合
// 视图能看到模板与启用子集。无模板键的零行组请求保持现状（不建行）。
// 显式停用行的组，同一仅模板请求照常落库且仍 enabled=0（停用=用户显式退订）。

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

// groupEvents 从目录取事件组内全部事件键（订阅行按事件键逐行落库）。
func groupEvents(t *testing.T, group string) []string {
	t.Helper()
	var ids []string
	for _, e := range notify.CatalogExport() {
		if e.Group == group {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) == 0 {
		t.Fatalf("目录缺少事件组 %s", group)
	}
	return ids
}

// subRowState 读单个订阅行的落库终态（无行=仅模板保存未落库，契约违反）。
func subRowState(t *testing.T, uid int64, event string) (enabled int, minLevel string, tpls map[string]string) {
	t.Helper()
	var level, tplsJSON string
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,1), COALESCE(min_level,''), COALESCE(channel_templates,'')
		FROM notification_subscriptions WHERE user_id=? AND event_type=?`, uid, event).Scan(&enabled, &level, &tplsJSON); err != nil {
		t.Fatalf("仅模板保存后订阅行未落库（user=%d event=%s）——零行组仅模板请求必须为每个事件建行（物化有效订阅态）: %v", uid, event, err)
	}
	tpls = map[string]string{}
	if tplsJSON != "" {
		if err := json.Unmarshal([]byte(tplsJSON), &tpls); err != nil {
			t.Fatalf("channel_templates 非法 JSON %q: %v", tplsJSON, err)
		}
	}
	return enabled, level, tpls
}

// countUserSubRows 统计用户订阅总行数（零行组前提/不建行断言用）。
func countUserSubRows(t *testing.T, uid int64) int {
	t.Helper()
	var n int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_subscriptions WHERE user_id=?`, uid).Scan(&n); err != nil {
		t.Fatalf("count subscriptions user=%d: %v", uid, err)
	}
	return n
}

// catalogDefault 取事件的目录默认订阅位与级别（物化口径的唯一事实源）。
func catalogDefault(t *testing.T, event string) (defaultSub bool, level string) {
	t.Helper()
	for _, e := range notify.CatalogExport() {
		if e.ID == event {
			return e.DefaultSubscribed, e.Level
		}
	}
	t.Fatalf("目录缺少事件 %s", event)
	return false, ""
}

// assertEffectiveRowsWithTemplate 校验组内每个事件都有一行且承载模板，且行的
// 启用态/级别=零行时的有效订阅态（默认订阅事件 1+目录级别，其余 0+空串）。
func assertEffectiveRowsWithTemplate(t *testing.T, uid int64, group, channelKey, wantTpl string) {
	t.Helper()
	for _, ev := range groupEvents(t, group) {
		defaultSub, level := catalogDefault(t, ev)
		enabled, gotLevel, tpls := subRowState(t, uid, ev)
		wantEnabled := 0
		wantLevel := ""
		if defaultSub {
			wantEnabled, wantLevel = 1, level
		}
		if enabled != wantEnabled {
			t.Errorf("事件 %s 落库 enabled=%d, want %d（仅模板保存不得改变有效订阅态：默认订阅=%v）", ev, enabled, wantEnabled, defaultSub)
		}
		if gotLevel != wantLevel {
			t.Errorf("事件 %s 落库 min_level=%q, want %q（默认订阅事件按目录级别评估=与默认兜底同口径）", ev, gotLevel, wantLevel)
		}
		if got := tpls[channelKey]; got != wantTpl {
			t.Errorf("事件 %s 模板[%s]=%q, want %q", ev, channelKey, got, wantTpl)
		}
	}
}

// 目标：零订阅行组 + 仅模板保存 → 每事件一行、模板落库、有效订阅态不变
// （默认订阅事件物化为启用行，非默认事件为 opt-out 行）；之后 {"enabled":true}
// 全组启用保留模板；聚合视图能看到模板与启用子集。
func TestNotificationRule_zeroRowGroupTemplateOnlySavesTemplatesKeepsEffectiveSubscription(t *testing.T) {
	h := newBackupTestHandlers(t)
	// Given：用户 7 有启用通道、订阅表零行（=新用户从未动过该组的常态；
	// 默认订阅事件此时靠默认兜底在投递）。
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (42, 7, 'qq', 'q42', '{"openid":"x"}', 1)`); err != nil {
		t.Fatal(err)
	}
	gid := certGroupID(t)
	r := newRulesTestRouter(h, 7, "user")
	if n := countUserSubRows(t, 7); n != 0 {
		t.Fatalf("前置：user 7 订阅行=%d, want 0", n)
	}
	tpl := "自定义模板 {{title}}"

	// When：仅模板保存（前端 saveTemplate 形态，不带 enabled/events）。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid,
		`{"channel_templates":{"42":"`+tpl+`"}}`)
	// Then：200 且每个事件落行：模板已保存、有效订阅态不变。
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("仅模板保存 status=%d body=%v, want 200/code=0", status, out)
	}
	assertEffectiveRowsWithTemplate(t, 7, gid[6:], "42", tpl)

	// Then：聚合视图如实反映有效态——启用子集=组内默认订阅事件集合（不多不少：
	// 非默认事件未被静默启用，默认事件未被静默退订），且能看到模板
	//（重开弹框的数据源，不得出现「保存成功但回显为空」）。
	status, out = doNotifyRequest(t, r, http.MethodGet, "/notification/rules", "")
	if status != http.StatusOK {
		t.Fatalf("GET rules status=%d", status)
	}
	rule := findRule(t, out["data"].(map[string]any), gid)
	assertEnabledSubsetIsDefaultSet(t, rule, gid[6:])
	viewTpls, _ := rule["channel_templates"].(map[string]any)
	if viewTpls == nil || viewTpls["42"] != tpl {
		t.Fatalf("聚合视图 channel_templates=%v, want 含 %q", rule["channel_templates"], tpl)
	}

	// When/Then：之后全组启用 → 全部事件 enabled=1，已存模板保留（不得被默认模板覆盖）。
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"enabled":true}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("启用 status=%d body=%v", status, out)
	}
	for _, ev := range groupEvents(t, gid[6:]) {
		enabled, _, tpls := subRowState(t, 7, ev)
		if enabled != 1 {
			t.Errorf("启用后事件 %s enabled=%d, want 1", ev, enabled)
		}
		if got := tpls["42"]; got != tpl {
			t.Errorf("启用后事件 %s 模板=%q, want 保留 %q", ev, got, tpl)
		}
	}
}

// assertEnabledSubsetIsDefaultSet 校验聚合视图的启用事件子集=组内目录默认订阅事件集合。
func assertEnabledSubsetIsDefaultSet(t *testing.T, rule map[string]any, group string) {
	t.Helper()
	if rule["enabled"] != true {
		t.Fatalf("聚合视图 enabled=%v, want true（组含默认订阅事件，物化后如实显示已启用）", rule["enabled"])
	}
	got := map[string]bool{}
	for _, raw := range rule["events"].([]any) {
		got[raw.(string)] = true
	}
	for _, ev := range groupEvents(t, group) {
		defaultSub, _ := catalogDefault(t, ev)
		if got[ev] != defaultSub {
			t.Errorf("聚合视图启用子集含 %s=%v, want %v（默认订阅位）", ev, got[ev], defaultSub)
		}
	}
}

// 回归：组内已有显式停用行（enabled:false 建 opt-out 行）的用户，同一仅模板
// 请求照常落库，且行仍为 enabled=0（订阅语义不变）。
func TestNotificationRule_disabledRowGroupTemplateOnlyKeepsOptOut(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (43, 8, 'qq', 'q43', '{"openid":"y"}', 1)`); err != nil {
		t.Fatal(err)
	}
	gid := certGroupID(t)
	r := newRulesTestRouter(h, 8, "user")

	// Given：显式停用建 opt-out 行。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"enabled":false}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("停用 status=%d body=%v", status, out)
	}
	if n := countUserSubRows(t, 8); n == 0 {
		t.Fatal("前置失败：停用未建行")
	}

	// When：同一仅模板保存。
	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid,
		`{"channel_templates":{"43":"停用组模板 {{title}}"}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("模板保存 status=%d body=%v", status, out)
	}

	// Then：模板落库且行仍 enabled=0。
	for _, ev := range groupEvents(t, gid[6:]) {
		enabled, _, tpls := subRowState(t, 8, ev)
		if enabled != 0 {
			t.Errorf("事件 %s enabled=%d, want 0（仅模板保存不得改变停用态）", ev, enabled)
		}
		if got := tpls["43"]; got != "停用组模板 {{title}}" {
			t.Errorf("事件 %s 模板=%q, want 落库", ev, got)
		}
	}
}

// 回归：无模板键的零行组请求保持现状——不建行（缺省键=不动既有值）。
func TestNotificationRule_zeroRowGroupWithoutTemplatesCreatesNoRows(t *testing.T) {
	h := newBackupTestHandlers(t)
	gid := certGroupID(t)
	r := newRulesTestRouter(h, 9, "user")

	// When：只带 min_level（无 channel_templates/body_template）。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid, `{"min_level":"warn"}`)
	// Then：200 且零行。
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("无模板键保存 status=%d body=%v", status, out)
	}
	if n := countUserSubRows(t, 9); n != 0 {
		t.Fatalf("无模板键的零行组请求建了 %d 行, want 0（保持现状不建行）", n)
	}
}

// 边界：channel_templates 传空值键被剔除——混合空/非空值保存后，
// 落库 JSON 只含非空键，空值键不进入模板。
func TestNotificationRule_templateOnlySaveStripsEmptyTemplateValues(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (44, 10, 'qq', 'q44', '{"openid":"z"}', 1)`); err != nil {
		t.Fatal(err)
	}
	gid := certGroupID(t)
	r := newRulesTestRouter(h, 10, "user")

	// When：零行组仅模板保存，模板值一空一非空。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid,
		`{"channel_templates":{"44":"模板B {{title}}","45":""}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("仅模板保存 status=%d body=%v", status, out)
	}

	// Then：行已落库（零行组+模板键），且空值键被剔除。
	for _, ev := range groupEvents(t, gid[6:]) {
		_, _, tpls := subRowState(t, 10, ev)
		if got := tpls["44"]; !strings.Contains(got, "模板B") {
			t.Errorf("事件 %s 模板[44]=%q, want 保留非空值", ev, got)
		}
		if _, exists := tpls["45"]; exists {
			t.Errorf("事件 %s 模板含空值键 45=%q, want 剔除", ev, tpls["45"])
		}
	}
}

// 同族边角：零订阅行组 + 显式停用（enabled:false）+ 模板键——停用行建好后
// 模板仍必须落库（此前该分支建停用行后直接 continue，模板被静默丢弃，
// 与「仅模板保存」是同一缺陷形态，仅 API 直调可达）。组保持停用。
func TestNotificationRule_zeroRowGroupDisableWithTemplatesKeepsTemplates(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (46, 11, 'qq', 'q46', '{"openid":"w"}', 1)`); err != nil {
		t.Fatal(err)
	}
	gid := certGroupID(t)
	r := newRulesTestRouter(h, 11, "user")
	tpl := "停用时保存的模板 {{title}}"

	// When：零行组一次请求同时显式停用并携带模板。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid,
		`{"enabled":false,"channel_templates":{"46":"`+tpl+`"}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("停用+模板保存 status=%d body=%v, want 200/code=0", status, out)
	}

	// Then：每个事件都是停用行（enabled=0），且模板已保存。
	for _, ev := range groupEvents(t, gid[6:]) {
		enabled, _, tpls := subRowState(t, 11, ev)
		if enabled != 0 {
			t.Errorf("事件 %s enabled=%d, want 0（显式停用不得被模板保存改写）", ev, enabled)
		}
		if got := tpls["46"]; got != tpl {
			t.Errorf("事件 %s 模板[46]=%q, want %q（停用分支不得丢弃模板）", ev, got, tpl)
		}
	}
}

// 同族边角 C1c：零行组 + events 内联选择（只选部分事件）+ 模板键——选中事件
// 启用并保存模板；未选中事件落停用行（显式退订）且模板同样落库（此前该分支
// 建停用行后直接 continue，模板被丢弃，与显式停用分支同形；仅 API 直调可达）。
func TestNotificationRule_zeroRowGroupUnselectedEventsWithTemplatesKeepsTemplates(t *testing.T) {
	h := newBackupTestHandlers(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (47, 12, 'qq', 'q47', '{"openid":"v"}', 1)`); err != nil {
		t.Fatal(err)
	}
	gid := certGroupID(t)
	events := groupEvents(t, gid[6:])
	selected, unselected := events[0], events[1:]
	r := newRulesTestRouter(h, 12, "user")
	tpl := "内联选择模板 {{title}}"

	// When：零行组一次请求同时内联选择部分事件并携带模板。
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+gid,
		`{"events":["`+selected+`"],"channel_templates":{"47":"`+tpl+`"}}`)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("内联选择+模板保存 status=%d body=%v, want 200/code=0", status, out)
	}

	// Then：选中事件启用；未选中事件为停用行；全部事件模板已保存。
	enabled, _, tpls := subRowState(t, 12, selected)
	if enabled != 1 || tpls["47"] != tpl {
		t.Errorf("选中事件 %s enabled=%d 模板=%q, want 1/%q", selected, enabled, tpls["47"], tpl)
	}
	for _, ev := range unselected {
		enabled, _, tpls := subRowState(t, 12, ev)
		if enabled != 0 {
			t.Errorf("未选中事件 %s enabled=%d, want 0（未选=显式退订）", ev, enabled)
		}
		if got := tpls["47"]; got != tpl {
			t.Errorf("未选中事件 %s 模板[47]=%q, want %q（未选中分支不得丢弃模板）", ev, got, tpl)
		}
	}
}
