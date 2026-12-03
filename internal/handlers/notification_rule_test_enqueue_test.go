package handlers

// 规则「测试」入队的读失败口径：
//   - 订阅/通道查询的数据库读错误不得经 `%s` 参数把原始错误（表名、SQLITE 错误码）
//     直送客户端——改为稳定键 500，原始原因只进运行日志；
//   - 用户可见的入队拒绝原因（如「规则未选择接收通道」）仍走 502 + 原因参数
//     （既有契约不得被读失败口径吞掉）；
//   - 两种失败都留「测试 / 通知规则 / 结果：失败」审计行（测试必须留痕）。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/notify"
)

func TestNotificationRuleTest_storeReadFailureReturnsKeyed500(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newNotificationSemanticsRouter(h, 7, "admin")

	// Given 订阅表不可读（真实失败机制：整表删除，SQLite 无 SELECT 触发器）。
	if _, err := db.DB.Exec(`DROP TABLE notification_subscriptions`); err != nil {
		t.Fatal(err)
	}

	// When
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+certGroupID(t)+"/test", "")

	// Then 稳定键 500，且响应任何字段都不含数据库原始错误。
	if status != http.StatusInternalServerError {
		t.Fatalf("读失败 status=%d body=%v, want 500", status, out)
	}
	if got, _ := out["message_key"].(string); got != "notify.channelListQueryFailed" {
		t.Fatalf("message_key=%q, want notify.channelListQueryFailed（body=%v）", got, out)
	}
	if rendered := fmt.Sprint(out); strings.Contains(rendered, "no such table") || strings.Contains(rendered, "SQLITE") {
		t.Fatalf("响应不得回传数据库原始错误: %s", rendered)
	}
	// 测试动作必须留痕：一条「测试 / 通知规则」失败审计。
	details := auditRows(t, "测试", "通知规则")
	if len(details) != 1 || !strings.Contains(details[0], "结果：失败") {
		t.Fatalf("读失败审计=%v, want 单条含「结果：失败」", details)
	}
}

func TestNotificationRuleTest_explicitEmptySelectionStill502WithReason(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newNotificationSemanticsRouter(h, 7, "admin")

	// Given 用户对测试消息事件显式「全不选」（channel_ids='[]'）。测试消息事件=组内
	// 首个目录事件（与 handler 选法一致），订阅行必须落在该事件上。
	eventType := ""
	for _, e := range notify.CatalogExport() {
		if "group:"+e.Group == certGroupID(t) {
			eventType = e.ID
			break
		}
	}
	if eventType == "" {
		t.Fatal("目录缺少 cert 组")
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_subscriptions (user_id, event_type, channel_ids) VALUES (7, ?, '[]')`, eventType); err != nil {
		t.Fatal(err)
	}

	// When
	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/rules/"+certGroupID(t)+"/test", "")

	// Then 用户可见的拒绝原因仍走 502 + 原因参数（不得被读失败口径改写成 500）。
	if status != http.StatusBadGateway {
		t.Fatalf("显式空选 status=%d body=%v, want 502", status, out)
	}
	if got, _ := out["message_key"].(string); got != "notify.testMessageEnqueueFailed" {
		t.Fatalf("message_key=%q, want notify.testMessageEnqueueFailed", got)
	}
	if rendered := fmt.Sprint(out["message_params"]); !strings.Contains(rendered, "规则未选择接收通道") {
		t.Fatalf("message_params=%v, want 含「规则未选择接收通道」", out["message_params"])
	}
	if details := auditRows(t, "测试", "通知规则"); len(details) != 1 || !strings.Contains(details[0], "结果：失败") {
		t.Fatalf("显式空选审计=%v, want 单条含「结果：失败」", details)
	}
}
