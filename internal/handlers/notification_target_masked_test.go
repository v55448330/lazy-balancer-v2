package handlers

// 通道列表脱敏契约（管理员跨属主视角）：非属主行 target 保持脱敏，
// 并显式标记 target_masked=true——前端据此禁止把展示值回写 target
// （此前前端无法区分「真值」与「掩码串」，管理员保存即损坏目标）。

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func newNotificationChannelsRouter(h *Handlers, uid int64, role string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", uid)
		c.Set("role", role)
		c.Set("username", "tester")
		c.Next()
	})
	r.GET("/notification/channels", h.ListNotificationChannels)
	r.PUT("/notification/channels/:id", h.UpdateNotificationChannel)
	return r
}

func channelByID(t *testing.T, out map[string]any, id float64) map[string]any {
	t.Helper()
	data, _ := out["data"].(map[string]any)
	channels, _ := data["channels"].([]any)
	for _, raw := range channels {
		row, _ := raw.(map[string]any)
		if row["id"] == id {
			return row
		}
	}
	t.Fatalf("通道 id=%v 未出现在列表 %v", id, channels)
	return nil
}

func TestListNotificationChannels_marksMaskedTargetsForNonOwner(t *testing.T) {
	h := newBackupTestHandlers(t)
	// id=1 属 user 7（管理员视角=非属主，必须脱敏）；id=2 属管理员 1（原值）。
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled) VALUES
		(1, 7, 'webhook', '运维群', '{"url":"https://hooks.example.com/secret-token"}', 1),
		(2, 1, 'webhook', '我的', '{"url":"https://mine.example.com/plain"}', 1)`); err != nil {
		t.Fatalf("seed channels: %v", err)
	}

	admin := newNotificationChannelsRouter(h, 1, "admin")
	status, out := doNotifyRequest(t, admin, http.MethodGet, "/notification/channels", "")
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("admin list status=%d body=%v", status, out)
	}
	other := channelByID(t, out, 1)
	if masked, _ := other["target_masked"].(bool); !masked {
		t.Fatalf("非属主通道 target_masked=%v, want true（%v）", other["target_masked"], other)
	}
	maskedTarget, _ := other["target"].(string)
	if maskedTarget == `{"url":"https://hooks.example.com/secret-token"}` {
		t.Fatalf("非属主 target 未脱敏: %q", maskedTarget)
	}
	if !strings.Contains(maskedTarget, "***") {
		t.Fatalf("非属主 target 不含掩码标记: %q", maskedTarget)
	}
	own := channelByID(t, out, 2)
	if masked, _ := own["target_masked"].(bool); masked {
		t.Fatalf("属主通道 target_masked=true, want false（%v）", own)
	}
	if own["target"] != `{"url":"https://mine.example.com/plain"}` {
		t.Fatalf("属主 target=%v, want 原值", own["target"])
	}

	// 属主自看：原值 + target_masked=false
	owner := newNotificationChannelsRouter(h, 7, "user")
	status, out = doNotifyRequest(t, owner, http.MethodGet, "/notification/channels", "")
	if status != http.StatusOK || out["code"].(float64) != 0 {
		t.Fatalf("owner list status=%d body=%v", status, out)
	}
	row := channelByID(t, out, 1)
	if row["target"] != `{"url":"https://hooks.example.com/secret-token"}` {
		t.Fatalf("属主列表 target=%v, want 原值", row["target"])
	}
	if masked, _ := row["target_masked"].(bool); masked {
		t.Fatalf("属主列表 target_masked=true, want false")
	}
}

func TestUpdateNotificationChannel_maskedTargetWriteBackIsIgnored(t *testing.T) {
	h := newBackupTestHandlers(t)
	const original = `{"openid":"abc123def456"}`
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (id, user_id, type, name, target, enabled)
		VALUES (1, 7, 'qq', 'bot-x', ?, 1)`, original); err != nil {
		t.Fatalf("seed channel: %v", err)
	}
	admin := newNotificationChannelsRouter(h, 1, "admin")
	_, out := doNotifyRequest(t, admin, http.MethodGet, "/notification/channels?user_id=7", "")
	masked := channelByID(t, out, 1)["target"].(string)

	// 旧前端行为：把列表里的脱敏串当作 openid 回写。
	body := `{"target":` + mustJSONString(t, `{"openid":`+mustJSONString(t, masked)+`}`) + `}`
	status, resp := doNotifyRequest(t, admin, http.MethodPut, "/notification/channels/1", body)
	if status != http.StatusOK || resp["code"].(float64) != 0 {
		t.Fatalf("masked write-back status=%d body=%v，want 200（按未变更处理）", status, resp)
	}
	var stored string
	if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE id=1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != original {
		t.Fatalf("目标被掩码串覆盖: stored=%q, want %q", stored, original)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// 邮件通道 target 落库为 JSON {"email":...}：非属主视角脱敏必须解析内层邮箱——
// 此前按裸邮箱取首字符/首个 @，产出 {***@corp.example.com"} 残渣（非法 JSON、
// 泄露完整收件域名，且该分支零测试）。口径与 qq/webhook 分支一致：首尾各留 3 字符。
func TestMaskChannelTarget_emailJSONMasksInnerAddress(t *testing.T) {
	// Given 邮件通道 JSON 目标
	got := maskChannelTarget(channelTypeEmail, `{"email":"alice@corp.example.com"}`)
	// Then 结果仍是合法 JSON 对象
	if !json.Valid([]byte(got)) {
		t.Fatalf("脱敏结果不是合法 JSON: %q", got)
	}
	var parsed map[string]string
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("脱敏结果解析失败: %v (%q)", err, got)
	}
	masked := parsed["email"]
	if !strings.Contains(masked, "***") {
		t.Fatalf("内层邮箱未脱敏: %q", got)
	}
	if strings.Contains(got, "corp.example.com") || strings.Contains(got, "alice") {
		t.Fatalf("脱敏泄露收件人/完整域名: %q", got)
	}

	// 回归形状：裸邮箱（JSON 化之前的存量行）同口径
	if raw := maskChannelTarget(channelTypeEmail, "bob@example.org"); !strings.Contains(raw, "***") || strings.Contains(raw, "example.org") {
		t.Fatalf("裸邮箱脱敏口径应与 JSON 分支一致: %q", raw)
	}
	// 回归形状：缺 email 键/畸形 JSON 走通用首尾掩码，不 panic
	if fallback := maskChannelTarget(channelTypeEmail, `{"foo":"bar"}`); fallback == "" {
		t.Fatal("缺 email 键的 JSON 回落掩码为空")
	}
	if fallback := maskChannelTarget(channelTypeEmail, `not-json`); fallback == "" {
		t.Fatal("畸形 JSON 回落掩码为空")
	}
	// 回归形状：其它类型不受影响（webhook 首尾各 3 字符）
	if hook := maskChannelTarget(channelTypeWebhook, `{"url":"https://hooks.example.com/x"}`); !strings.HasPrefix(hook, `{"u`) || !strings.HasSuffix(hook, `x"}`) {
		t.Fatalf("webhook 分支口径被改动: %q", hook)
	}
}
