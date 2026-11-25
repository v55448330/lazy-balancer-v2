package handlers

import (
	"strings"
	"testing"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
)

// 启停成功但配置应用未生效：500 响应必须带稳定键 + 失败原文参数（英文界面按
// 词条渲染，不再拼中文动作词），且配置应用失败只出现一次（note 已含统一后缀，
// 调用方不得再拼同义句首）。
//
// 键在调用点以字面量给出（apimsg 槽数对账只认字面量键）；本测用与调用点同形的
// 字面量重放两侧响应，并单独钉 caddyApplyFailureNote 的前缀剥离口径。
func TestCaddyLifecycleApplyFailureResponse_keyedAndReportsFailureOnce(t *testing.T) {
	note := "；但 Caddy 配置应用失败：dial tcp: connection refused"
	reason := "dial tcp: connection refused"
	if got := caddyApplyFailureNote(note); got != reason {
		t.Fatalf("caddyApplyFailureNote=%q, want %q（前缀必须剥离且只保留失败原文）", got, reason)
	}
	for _, tc := range []struct {
		key, action string
		make        func() models.APIResponse
	}{
		{"caddy.applyFailedAfterStart", "Caddy 已启动", func() models.APIResponse {
			return apimsg.Envelope(500, "caddy.applyFailedAfterStart", caddyApplyFailureNote(note))
		}},
		{"caddy.applyFailedAfterRestart", "Caddy 已重启", func() models.APIResponse {
			return apimsg.Envelope(500, "caddy.applyFailedAfterRestart", caddyApplyFailureNote(note))
		}},
	} {
		response := tc.make()
		if response.Code != 500 {
			t.Fatalf("%s code=%d, want 500", tc.action, response.Code)
		}
		if response.MessageKey != tc.key {
			t.Fatalf("%s message_key=%q, want %q", tc.action, response.MessageKey, tc.key)
		}
		if len(response.MessageParams) != 1 || response.MessageParams[0] != reason {
			t.Fatalf("%s message_params=%q, want [%q]", tc.action, response.MessageParams, reason)
		}
		message := response.Message
		if got := strings.Count(message, "Caddy 配置应用失败"); got != 1 {
			t.Fatalf("%s message=%q, 配置应用失败出现 %d 次, want 1", tc.action, message, got)
		}
		if !strings.HasPrefix(message, tc.action+"；但 Caddy 配置应用失败：") {
			t.Fatalf("message=%q, want 动作句首+统一失败后缀", message)
		}
	}
}
