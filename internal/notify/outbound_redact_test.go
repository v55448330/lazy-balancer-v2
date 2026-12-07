package notify

// 受限属主（属主不是管理员）的机器人通道：属主能读到的错误原文里不得带出凭据键。
// 独立安全复审 D6：微信发送器的端点来自凭据键 baseurl，会经 url.Error 原样回显。

import (
	"context"
	"errors"
	"testing"
)

func TestRedactBotEndpoint_masksHostOnly(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"url.Error 里的主机端口与拨号地址",
			`Post "http://bot.internal:8443/ilink/bot/getupdates": dial tcp 10.1.2.3:8443: connect: connection refused`,
			`Post "http://***/ilink/bot/getupdates": dial tcp ***: connect: connection refused`},
		{"https 同样", `Get "https://wx.example.com/x?token=T": context deadline exceeded`,
			`Get "https://***/x?token=T": context deadline exceeded`},
		{"IPv6 字面量主机", `Post "http://[fd00::1]:9/x": x`, `Post "http://***/x": x`},
		{"只有拨号地址没有 URL", `dial tcp [fd00::1]:9: connect: refused`, `dial tcp ***: connect: refused`},
		{"没有地址的文本原样", `微信会话失效，请重新扫码`, `微信会话失效，请重新扫码`},
	}
	for _, tc := range cases {
		if got := redactBotEndpoint(tc.in); got != tc.want {
			t.Errorf("%s: redactBotEndpoint=%q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRestrictedBotSendError_onlyWxAndOnlyRestricted(t *testing.T) {
	const in = `Post "http://bot.internal/x": dial tcp 10.0.0.1:443: refused`
	const masked = `Post "http://***/x": dial tcp ***: refused`
	cases := []struct {
		name       string
		restricted bool
		typ        string
		want       string
	}{
		{"受限属主的微信通道：打码", true, "wx_clawbot", masked},
		{"管理员属主的微信通道：原文", false, "wx_clawbot", in},
		{"受限属主的 QQ 通道：原文（端点固定，不含凭据）", true, "qq", in},
		{"受限属主的 webhook：原文（URL 是属主自己填的，裁定属主可见）", true, "webhook", in},
	}
	for _, tc := range cases {
		if got := restrictedBotSendError(tc.restricted, tc.typ, in); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

// stubSender 测试用发送器：发送与测试一律回固定错误。
type stubSender struct{ err error }

func (s stubSender) Send(context.Context, string, Message) error { return s.err }
func (s stubSender) Test(context.Context, string) error          { return s.err }

func TestChannel_restrictedWxOwnerGetsMaskedEndpoint(t *testing.T) {
	// Given 微信发送器回的错误带着端点（url.Error 形态；baseurl 是凭据键）
	const raw = `Post "http://bot.internal/x": dial tcp 10.0.0.1:443: refused`
	RegisterSenderForTest(t, "wx_clawbot", stubSender{err: errors.New(raw)})
	const target = `{"receiver":"r9","token":"tk","baseurl":"http://bot.internal"}`

	// When/Then 属主不是管理员 → 回执里端点被打码
	err := TestChannel(context.Background(), "wx_clawbot", target, true)
	if err == nil || err.Error() != `Post "http://***/x": dial tcp ***: refused` {
		t.Fatalf("受限属主的回执 err=%v, want 端点打码", err)
	}
	// 回归形状：管理员属主 → 原文（裁定：管理员排障看原文）
	err = TestChannel(context.Background(), "wx_clawbot", target, false)
	if err == nil || err.Error() != raw {
		t.Fatalf("管理员属主的回执 err=%v, want 原文", err)
	}
}
