package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// Webhook 自定义请求头白名单：保存侧是唯一一道门
// （发送器按保存值原样下发）。禁 Host/Cookie/Set-Cookie/Transfer-Encoding 等
// 可致请求走私或会话泄漏的头——此前全仓没有任何用例提交过白名单外的头，
// 把它改成恒放行测试照样全绿。HTTP 层同时钉：被拒的头不落库。

func TestValidateChannelStyle_webhookHeaderAllowlist(t *testing.T) {
	cases := []struct {
		name    string
		hdr     map[string]string
		wantErr bool
	}{
		{"Authorization", map[string]string{"Authorization": "Bearer x"}, false},
		{"X-Custom-Token", map[string]string{"X-Custom-Token": "abc"}, false},
		{"lower-case x-trace-id", map[string]string{"x-trace-id": "1"}, false},
		{"Content-Type", map[string]string{"Content-Type": "application/json"}, false},
		{"Host", map[string]string{"Host": "evil.example"}, true},
		{"host（大小写变体）", map[string]string{"hOsT": "evil.example"}, true},
		{"Cookie", map[string]string{"Cookie": "session=1"}, true},
		{"Set-Cookie", map[string]string{"Set-Cookie": "a=b"}, true},
		{"Transfer-Encoding", map[string]string{"Transfer-Encoding": "chunked"}, true},
		{"X- 名长 64（上界，放行）", map[string]string{"X-" + strings.Repeat("a", 62): "v"}, false},
		{"X- 名长 65（越界）", map[string]string{"X-" + strings.Repeat("a", 63): "v"}, true},
		{"下划线变体 Transfer_Encoding", map[string]string{"Transfer_Encoding": "chunked"}, true},
		{"下划线变体 Content_Length", map[string]string{"Content_Length": "1"}, true},
		{"下划线变体 x_forwarded_for", map[string]string{"x_forwarded_for": "1.2.3.4"}, true},
		{"前导空白", map[string]string{" Host": "evil.example"}, true},
		{"X- 超长名", map[string]string{"X-" + strings.Repeat("a", 64): "v"}, true},
		// 头名必须满足 HTTP token 语法（RFC 9110 tchar）：回车换行、花括号、空格
		// 一律拒绝，不依赖发送侧 net/http 兜底。
		{"头名含回车换行（请求拆分形态）", map[string]string{"X-A\r\nHost: x": "v"}, true},
		{"头名含花括号", map[string]string{"X-{v}": "v"}, true},
		{"头名含空格", map[string]string{"X Good": "v"}, true},
		{"合法 X- 名（字母数字连字符）", map[string]string{"X-Trace-Id-2": "v"}, false},
		// RFC 9110 tchar（下划线/点等）是合法头名：既有的这类通道再次保存不得被新门误拒
		{"合法 tchar 名 X-Custom_Key", map[string]string{"X-Custom_Key": "v"}, false},
		{"合法 tchar 名 X-Sign.V1", map[string]string{"X-Sign.V1": "v"}, false},
	}
	for _, tc := range cases {
		raw, _ := json.Marshal(map[string]any{"headers": tc.hdr})
		_, err := validateChannelStyle("webhook", raw)
		if tc.wantErr && err == nil {
			t.Errorf("%s: headers=%v 被放行（期望拒绝）", tc.name, tc.hdr)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: headers=%v 被拒: %v", tc.name, tc.hdr, err)
		}
	}
}

// Given 管理员建 webhook 通道；When 自定义头里带 Host；Then 400，通道不落库。
// 回归形状：白名单内的头照常保存。
func TestCreateNotificationChannel_rejectsForbiddenWebhookHeader(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedHardeningUsers(t)
	r := newChannelHardeningRouter(h, hardeningAdminID, "admin")
	target, _ := json.Marshal(map[string]string{"url": "https://hooks.example.com/x"})
	build := func(headers string) string {
		b, _ := json.Marshal(map[string]any{
			"type": "webhook", "name": "hook", "target": string(target),
			"style_config": json.RawMessage(`{"headers":` + headers + `}`),
		})
		return string(b)
	}

	status, out := doNotifyRequest(t, r, http.MethodPost, "/notification/channels", build(`{"Host":"evil.example"}`))
	if status != http.StatusBadRequest {
		t.Fatalf("带 Host 头建通道 status=%d body=%v, want 400", status, out)
	}
	if n := channelCountForUser(t, hardeningAdminID); n != 0 {
		t.Fatalf("被拒的头随通道落库了（通道数=%d）", n)
	}

	status, out = doNotifyRequest(t, r, http.MethodPost, "/notification/channels", build(`{"X-Trace-Id":"abc"}`))
	if status != http.StatusOK {
		t.Fatalf("白名单内的头被拒 status=%d body=%v", status, out)
	}
	var stored string
	if err := db.DB.QueryRow(`SELECT COALESCE(style_config,'') FROM notification_channels WHERE user_id=?`, hardeningAdminID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stored, "X-Trace-Id") {
		t.Fatalf("白名单内的头没有落库: %s", stored)
	}
}
