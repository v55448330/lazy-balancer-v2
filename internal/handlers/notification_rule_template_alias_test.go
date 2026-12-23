package handlers

// 规则级「事件×通道模板」保存门的同数值别名键契约："1"/"01"/"001" 经数值
// 归一指向同一通道。保存校验与派发渲染都写以 int64 为键的表——若允许别名
// 键并存，哪份值通过校验/被派发取决于 map 遍历序（后写覆盖先写），非法
// webhook 载荷能在保存 200 后进入真实投递。归一后重复的通道 ID 一律 400，
// 合法/非法两个方向都必须稳定拒绝，且零订阅行落库。

import (
	"net/http"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

func TestUpdateNotificationRule_duplicateChannelIDAliasesRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newNotificationChannelsRouter(h, 7, "user")
	r.POST("/notification/rules/:id", h.UpdateNotificationRule)
	catalog := notify.CatalogExport()
	path := "/notification/rules/group:" + catalog[0].Group

	hookID := seedScopeChannel(t, `{}`)
	hookKey := strconv.FormatInt(hookID, 10)
	aliasKey, alias2Key := "0"+hookKey, "00"+hookKey // 同数值别名（前导零写法）
	const validTpl = `{"ev": {{event}}}`

	subscriptionRows := func(t *testing.T) int {
		t.Helper()
		var rows int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_subscriptions WHERE user_id=7`).Scan(&rows); err != nil {
			t.Fatalf("count subscriptions: %v", err)
		}
		return rows
	}

	// 保存 20 次：别名键的写入覆盖序不定——任何一次放过（200）都判红。
	assertStable400 := func(t *testing.T, tpls string) {
		t.Helper()
		for range 20 {
			status, out := doNotifyRequest(t, r, http.MethodPost, path, `{"enabled":true,"channel_templates":`+tpls+`}`)
			if status != http.StatusBadRequest || out["message_key"] != "notify.ruleTemplateDuplicateChannel" {
				t.Fatalf("同数值别名必须稳定 400 notify.ruleTemplateDuplicateChannel，got status=%d out=%v", status, out)
			}
		}
		if rows := subscriptionRows(t); rows != 0 {
			t.Fatalf("校验失败不得落任何订阅行，got %d 行", rows)
		}
	}

	// 真值表（R-6 交叉积：规范键/别名 × 合法/非法，双向都必须稳定 400）——
	t.Run("规范键合法+别名非法", func(t *testing.T) {
		assertStable400(t, `{"`+hookKey+`":`+strconv.Quote(validTpl)+`,"`+aliasKey+`":"not json"}`)
	})
	t.Run("规范键非法+别名合法", func(t *testing.T) {
		assertStable400(t, `{"`+hookKey+`":"not json","`+aliasKey+`":`+strconv.Quote(validTpl)+`}`)
	})
	t.Run("多个别名皆合法也拒绝（合法模板间不得随机选一）", func(t *testing.T) {
		assertStable400(t, `{"`+hookKey+`":`+strconv.Quote(validTpl)+`,"`+aliasKey+`":"{\"a\": {{event}}}","`+alias2Key+`":"{\"b\": {{event}}}"}`)
	})

	// 回归形状：仅规范键合法 → 照常放行落库（别名门不得误伤正常保存）。
	status, out := doNotifyRequest(t, r, http.MethodPost, path, `{"enabled":true,"channel_templates":{"`+hookKey+`":`+strconv.Quote(validTpl)+`}}`)
	if status != http.StatusOK {
		t.Fatalf("仅规范键 status=%d out=%v, want 200", status, out)
	}
	if rows := subscriptionRows(t); rows == 0 {
		t.Fatalf("合法保存应落订阅行")
	}
}
