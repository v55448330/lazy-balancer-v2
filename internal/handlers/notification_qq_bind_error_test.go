package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/notify"
)

// QQ 扫码绑定的建码与轮询会外呼 QQ：失败时响应只回稳定键，传输层错误原文（可能含
// 代理地址、内网地址）只进运行日志——任何登录用户都能调这两个接口。
func TestQQBind_transportErrorsAreKeyedWithoutRawDetail(t *testing.T) {
	r := newQQBindRouter(t, 1)
	oldTask, oldPoll := notify.BindTaskURL, notify.BindPollURL
	notify.BindTaskURL = "http://127.0.0.1:1/a167-closed-port"
	notify.BindPollURL = "http://127.0.0.1:1/a167-closed-port"
	t.Cleanup(func() { notify.BindTaskURL, notify.BindPollURL = oldTask, oldPoll })

	createStatus, create := doNotifyRequest(t, r, http.MethodPost, "/notification/qq/bind-code", ``)
	if createStatus != http.StatusBadGateway {
		t.Fatalf("create status=%d body=%v, want 502（外呼失败）", createStatus, create)
	}
	if create["message_key"] != "notify.qqBindTaskCreateFailed" {
		t.Fatalf("create message_key=%v, want notify.qqBindTaskCreateFailed", create["message_key"])
	}
	// 轮询：没有进行中的任务时在到达外呼之前就返回；用一个进行中的任务走到外呼失败分支。
	// 轮询：先登记一个进行中的任务才会走到外呼失败分支（无任务时在到达外呼之前就返回）。
	qqTaskByUser[1] = &notify.BindTask{TaskID: "transport-error", CreatedAt: time.Now()}
	t.Cleanup(func() { delete(qqTaskByUser, 1) })
	pollStatus, poll := doNotifyRequest(t, r, http.MethodGet, "/notification/qq/bind-code", ``)
	if pollStatus != http.StatusBadGateway || poll["message_key"] != "notify.qqBindPollFailed" {
		t.Fatalf("poll status=%d key=%v, want 502 notify.qqBindPollFailed（外呼失败）", pollStatus, poll["message_key"])
	}
	for name, out := range map[string]map[string]any{"create": create, "poll": poll} {
		body := fmt.Sprint(out)
		if strings.Contains(body, "127.0.0.1") || strings.Contains(body, "dial tcp") {
			t.Fatalf("%s 响应回显了传输层错误原文: %v", name, out)
		}
		if params, _ := out["message_params"].([]any); len(params) != 0 {
			t.Fatalf("%s 响应不应带词条参数: %v", name, out["message_params"])
		}
	}
	if msg, _ := poll["message"].(string); !strings.Contains(msg, "稍后重试") || strings.Contains(msg, "%!") {
		t.Fatalf("poll 文案形态不对: %q", msg)
	}
}
