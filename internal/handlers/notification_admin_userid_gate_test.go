package handlers

// 管理端通知接口 ?user_id 畸形值契约：六个管理端点（通道列表/规则视图/
// 规则保存/规则测试/通知概览/投递趋势）以管理员身份请求时，?user_id 存在且
// 非空但不是正整数（7x/0/-3）→ 400 且 message_key=common.malformedRequest，
// 写端点零落库；?user_id= 空串或缺省 → 行为不变（200）。
// 现状：畸形值被静默忽略（读=全量视图、写=落到管理员本人名下）——管理员
// 在筛选器里手滑多敲一个字符，看到的是全平台数据还以为已经筛选成功；
// 写侧更会把配置静默写进错误账号名下。

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

// newAdminUserGateRouter 六端点管理员路由（uid=1）。
func newAdminUserGateRouter(h *Handlers) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", int64(1))
		c.Set("role", "admin")
		c.Set("username", "tester")
		c.Next()
	})
	r.GET("/notification/channels", h.ListNotificationChannels)
	r.GET("/notification/rules", h.GetNotificationRules)
	r.POST("/notification/rules/:id", h.UpdateNotificationRule)
	r.POST("/notification/rules/:id/test", h.TestNotificationRule)
	r.GET("/notification/admin/overview", h.GetAdminNotificationOverview)
	r.GET("/notification/delivery-trend", h.GetDeliveryTrend)
	return r
}

// malformedUserIDCases 畸形 user_id 值：存在且非空但非正整数。
var malformedUserIDCases = []string{"7x", "0", "-3"}

// adminUserGateEndpoints 六端点的畸形值请求形态（写端点带合法 JSON 体）。
func adminUserGateEndpoints(gid string) []struct {
	name   string
	method string
	path   string
	body   string
} {
	return []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"通道列表", http.MethodGet, "/notification/channels", ""},
		{"规则视图", http.MethodGet, "/notification/rules", ""},
		{"规则保存", http.MethodPost, "/notification/rules/" + gid, `{"enabled":true}`},
		{"规则测试", http.MethodPost, "/notification/rules/" + gid + "/test", ""},
		{"通知概览", http.MethodGet, "/notification/admin/overview", ""},
		{"投递趋势", http.MethodGet, "/notification/delivery-trend", ""},
	}
}

// 目标：六端点 × 畸形 user_id → 400 + common.malformedRequest；
// 写端点零落库（规则保存不写订阅行、规则测试不落投递行）。
func TestNotificationAdminEndpoints_malformedUserIDRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	// Given：管理员 1 与普通用户 7 各有一条启用通道（规则测试 200 形态需要
	// 启用通道；同时让「收窄 vs 全量」差异可观测）；user 7 预置一条订阅行。
	gid := certGroupID(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(51, 1, 'webhook', 'admin-hook', '{"url":"https://example.com/admin"}', 1),
		(52, 7, 'webhook', 'user7-hook', '{"url":"https://example.com/u7"}', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, min_level, enabled, updated_at, updated_by)
		VALUES (7, ?, 'warn', 1, datetime('now'), 7)`, firstGroupEvent(t, gid)); err != nil {
		t.Fatal(err)
	}
	r := newAdminUserGateRouter(h)

	for _, ep := range adminUserGateEndpoints(gid) {
		for _, bad := range malformedUserIDCases {
			t.Run(ep.name+"/user_id="+bad, func(t *testing.T) {
				// Given：写端点记录写前水位（订阅行 ×2 账号、投递行）。
				subsBefore := countUserSubRows(t, 1) + countUserSubRows(t, 7)
				var deliveriesBefore int
				if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries`).Scan(&deliveriesBefore); err != nil {
					t.Fatal(err)
				}

				// When：带畸形 user_id 请求。
				status, out := doNotifyRequest(t, r, ep.method, ep.path+"?user_id="+bad, ep.body)

				// Then：400 + 稳定键，写端点零落库。
				if status != http.StatusBadRequest {
					t.Fatalf("%s ?user_id=%s status=%d body=%v, want 400", ep.name, bad, status, out)
				}
				if out["message_key"] != "common.malformedRequest" {
					t.Fatalf("%s ?user_id=%s message_key=%v, want common.malformedRequest", ep.name, bad, out["message_key"])
				}
				if subsBefore != countUserSubRows(t, 1)+countUserSubRows(t, 7) {
					t.Fatalf("%s ?user_id=%s 写端点落了订阅行（before=%d）", ep.name, bad, subsBefore)
				}
				var deliveriesAfter int
				if err := db.DB.QueryRow(`SELECT COUNT(*) FROM notification_deliveries`).Scan(&deliveriesAfter); err != nil {
					t.Fatal(err)
				}
				if deliveriesBefore != deliveriesAfter {
					t.Fatalf("%s ?user_id=%s 写端点落了投递行（before=%d after=%d）", ep.name, bad, deliveriesBefore, deliveriesAfter)
				}
			})
		}
	}
}

// 对照：?user_id= 空串或缺省 → 行为不变（六端点均 200）。
func TestNotificationAdminEndpoints_emptyOrAbsentUserIDStillOK(t *testing.T) {
	h := newBackupTestHandlers(t)
	gid := certGroupID(t)
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (53, 1, 'webhook', 'admin-hook2', '{"url":"https://example.com/admin"}', 1)`); err != nil {
		t.Fatal(err)
	}
	r := newAdminUserGateRouter(h)

	for _, ep := range adminUserGateEndpoints(gid) {
		for _, suffix := range []string{"", "?user_id="} {
			status, out := doNotifyRequest(t, r, ep.method, ep.path+suffix, ep.body)
			if status != http.StatusOK {
				t.Fatalf("%s path=%q status=%d body=%v, want 200（user_id 空串/缺省行为不变）", ep.name, ep.path+suffix, status, out)
			}
		}
	}
}

// firstGroupEvent 取事件组内首个事件键（预置订阅行定位用）。
func firstGroupEvent(t *testing.T, gid string) string {
	t.Helper()
	events := groupEvents(t, gid[6:])
	return events[0]
}
