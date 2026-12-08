package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// 禁用规则撞上放锁窗口内的并发删除（audit167 A167-H08-P3-01）：失败留痕与响应
// 必须是「禁用」口径。abortIfRuleDeleted 被 UpdateRule 与 DisableRule 复用，此前
// 两个入口都写「更新失败 / 本次更新已中止」——按「禁用失败」检索找不到这次尝试。
func TestDisableRule_deletedInLockWindowUsesDisableWording(t *testing.T) {
	withIsolatedGlobal(t)
	handler, _, _ := newAuditRuleHandlers(t, 0)
	seedAuditRule(t, "lb_dis_wording", "diswording", "diswording.example.test", 18311, true, "acme_dns", true)
	seedAuditUpstream(t, "lb_dis_wording")
	startRuleLockWindowQueue(t)
	disableRuleLockWindowHook = func(caddyID string) {
		if _, err := db.DB.Exec("DELETE FROM lb_rules WHERE caddy_id = ?", caddyID); err != nil {
			t.Errorf("delete rule in lock window: %v", err)
		}
	}
	t.Cleanup(func() { disableRuleLockWindowHook = nil })
	router := gin.New()
	router.POST("/rules/:caddy_id/disable", handler.DisableRule)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/rules/lb_dis_wording/disable", nil))

	var body struct {
		MessageKey string `json:"message_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	var action, detail string
	if err := db.AuditDB.QueryRow(`SELECT action, COALESCE(detail,'') FROM audit_log
		WHERE detail LIKE '%lb_dis_wording%' AND action LIKE '%失败%' ORDER BY id DESC LIMIT 1`).Scan(&action, &detail); err != nil {
		t.Fatalf("read failure audit row: %v (response=%s)", err, rec.Body.String())
	}
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d, want 409", rec.Code)
	}
	if action != "禁用失败" || body.MessageKey != "rule.deletedOrConcurrentlyModified" {
		t.Fatalf("禁用撞上并发删除的口径: action=%q message_key=%q, want 禁用失败 / rule.deletedOrConcurrentlyModified", action, body.MessageKey)
	}
}
