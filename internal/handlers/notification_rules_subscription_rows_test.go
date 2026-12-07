package handlers

// 事件规则保存后的订阅行状态契约（界面「事件规则」表格的保存形态回放）。
// 投递侧按「行级别放行事件目录级别」评估；界面显示「已订阅」的行必须可投递。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

// seedNotifyChannelForRule 给用户种一条启用通道（通知规则只对「有启用通道」的用户投递）。
func seedNotifyChannelForRule(t *testing.T, id, uid int64) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (?, ?, 'qq', ?, '{"openid":"x"}', 1)`, id, uid, fmt.Sprintf("q%d", id)); err != nil {
		t.Fatal(err)
	}
}

// subscriptionRowState 读一行订阅（enabled, min_level）。
func subscriptionRowState(t *testing.T, uid int64, ev string) (enabled int, level string) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,1), COALESCE(min_level,'') FROM notification_subscriptions WHERE user_id=? AND event_type=?`, uid, ev).Scan(&enabled, &level); err != nil {
		t.Fatalf("读订阅行 user=%d event=%s: %v", uid, ev, err)
	}
	return enabled, level
}

// postRuleChange 以界面保存形态 POST 规则部分更新，必须 200/code=0。
func postRuleChange(t *testing.T, r *gin.Engine, path, body string) {
	t.Helper()
	status, out := doNotifyRequest(t, r, http.MethodPost, path, body)
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("POST %s body=%s → status=%d body=%v", path, body, status, out)
	}
}

// assertRowsSubscribedAndDeliverable：给定事件的行都必须「启用，且行级别放行该
// 事件的目录级别」——界面把事件显示为已订阅时，行被级别门槛过滤就是
// 「显示已订阅、实际不投递」。
func assertRowsSubscribedAndDeliverable(t *testing.T, uid int64, events ...string) {
	t.Helper()
	levels := map[string]string{}
	for _, e := range notify.CatalogExport() {
		levels[e.ID] = e.Level
	}
	for _, ev := range events {
		en, lvl := subscriptionRowState(t, uid, ev)
		if en != 1 {
			t.Fatalf("%s 行 enabled=%d, want 1（界面显示已订阅）", ev, en)
		}
		if !notify.AtLeast(notify.Level(levels[ev]), notify.Level(lvl)) {
			t.Fatalf("%s（目录级别 %s）的行级别 %q 把该事件过滤掉了：界面显示已订阅但不会投递", ev, levels[ev], lvl)
		}
	}
}

// assertGroupRowsSubscribedAndDeliverable：整组启用形态（组开关打开）下组内每个
// 事件都必须可投递。
func assertGroupRowsSubscribedAndDeliverable(t *testing.T, uid int64, group string) {
	t.Helper()
	assertRowsSubscribedAndDeliverable(t, uid, groupEvents(t, group)...)
}

// 只勾部分事件保存 → 组开关关 → 开：整组启用后每个事件都必须可投递。
// 未勾选事件保存时落「停用 + 空级别」行，开关重开只带 enabled:true，空级别
// 原样沿用——空级别必须按「未设门槛」放行，不得被当成未知下限按最严格评估。
func TestUpdateNotificationRule_reenabledGroupRowsStayDeliverable(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyChannelForRule(t, 72, 7)
	gid := certGroupID(t)
	group := strings.TrimPrefix(gid, "group:")
	r := newRulesTestRouter(h, 7, "user")

	// Given 只勾「证书签发失败」保存（其余事件落停用行）
	postRuleChange(t, r, "/notification/rules/"+gid, `{"events":["cert.failed"],"channel_ids":[72]}`)
	for _, ev := range groupEvents(t, group) {
		if en, _ := subscriptionRowState(t, 7, ev); (ev == "cert.failed") != (en == 1) {
			t.Fatalf("前提：部分保存后 %s enabled=%d（应只有 cert.failed 启用）", ev, en)
		}
	}
	// When 组开关关再开（界面 toggleRule 形态只带 enabled）
	postRuleChange(t, r, "/notification/rules/"+gid, `{"enabled":false}`)
	postRuleChange(t, r, "/notification/rules/"+gid, `{"enabled":true}`)

	// Then 界面显示整组已订阅，每个事件都可投递
	assertGroupRowsSubscribedAndDeliverable(t, 7, group)
}

// 零行事件组先做过仅模板保存（默认订阅事件物化为启用行、其余为空级别停用行）
// → 组开关关再开：同样整组可投递。
func TestUpdateNotificationRule_reenabledGroupAfterTemplateOnlySaveStaysDeliverable(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyChannelForRule(t, 92, 9)
	gid := certGroupID(t)
	group := strings.TrimPrefix(gid, "group:")
	r := newRulesTestRouter(h, 9, "user")

	// Given 仅模板保存（界面「编辑模板」形态只带 channel_templates）
	postRuleChange(t, r, "/notification/rules/"+gid, `{"channel_templates":{"92":"模板 {{title}}"}}`)
	var emptyLevelRows int
	for _, ev := range groupEvents(t, group) {
		if en, lvl := subscriptionRowState(t, 9, ev); en == 0 && lvl == "" {
			emptyLevelRows++
		}
	}
	if emptyLevelRows == 0 {
		t.Fatalf("前提：仅模板保存后组内应有空级别停用行，got 0（%s）", strings.Join(groupEvents(t, group), ","))
	}
	// When 组开关关再开
	postRuleChange(t, r, "/notification/rules/"+gid, `{"enabled":false}`)
	postRuleChange(t, r, "/notification/rules/"+gid, `{"enabled":true}`)

	// Then
	assertGroupRowsSubscribedAndDeliverable(t, 9, group)
}

// 基线钉（非 RED）：保存请求不带 min_level 时，已有行的逐事件级别不被改写——
// 前端据此不再回传组聚合级别（聚合级别=目录序最后一条启用行的级别，回传会让
// 新勾选的 info 级事件继承 warn/critical 门槛而永不投递）。首次「只勾部分」保存
// 时未勾选事件已落空级别停用行，再次勾选保存=这些行启用且保留空级别（未设门槛）。
func TestUpdateNotificationRule_saveWithoutMinLevelKeepsExistingLevels(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedNotifyChannelForRule(t, 52, 5)
	gid := certGroupID(t)
	r := newRulesTestRouter(h, 5, "user")

	// Given 「证书签发失败」显式订阅为 critical 门槛，其余事件落空级别停用行
	postRuleChange(t, r, "/notification/rules/"+gid, `{"events":["cert.failed"],"channel_ids":[52],"min_level":"critical"}`)
	if en, lvl := subscriptionRowState(t, 5, "cert.failed"); en != 1 || lvl != "critical" {
		t.Fatalf("前提：cert.failed 行 enabled=%d level=%q, want 1/critical", en, lvl)
	}
	// When 再勾选两个事件保存，请求不带 min_level
	postRuleChange(t, r, "/notification/rules/"+gid, `{"events":["cert.failed","cert.expiry_warning","cert.issued"],"channel_ids":[52]}`)

	// Then 已有行的级别不被改写；新勾选的事件行启用且可投递
	if _, lvl := subscriptionRowState(t, 5, "cert.failed"); lvl != "critical" {
		t.Fatalf("已有行 cert.failed 级别=%q 被改写, want critical", lvl)
	}
	assertRowsSubscribedAndDeliverable(t, 5, "cert.failed", "cert.expiry_warning", "cert.issued")
	// 回归形状：本次未勾选的事件保持停用行
	if en, _ := subscriptionRowState(t, 5, "cert.config_changed"); en != 0 {
		t.Fatalf("未勾选事件 cert.config_changed enabled=%d, want 0", en)
	}
}
