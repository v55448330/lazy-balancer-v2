package notify

// QQ 通道「测试」与正式投递格式对齐：Test 与 Send 同走 msg_type=2 markdown
// 载荷，让「测试」真正预检机器人的 markdown 权限——权限缺失在测试阶段暴露，
// 而不是测试通过后正式投递才失败。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// captureQQREST 本机桩：鉴权发 token，消息端点捕获最新出站载荷。
func captureQQREST(t *testing.T) func() map[string]any {
	t.Helper()
	var mu sync.Mutex
	var payload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app/getAppAccessToken" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"stub","expires_in":"7200"}`))
			return
		}
		// 每次请求整体替换并在锁内写入：往旧 map 上解码会原地合并——上一条请求
		// 残留的 markdown 字段会让「漏发 markdown」的回归假绿。
		var decoded map[string]any
		_ = json.NewDecoder(r.Body).Decode(&decoded)
		mu.Lock()
		payload = decoded
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	oldToken, oldAPI := qqTokenURL, qqAPIBase
	qqTokenURL, qqAPIBase = srv.URL+"/app/getAppAccessToken", srv.URL
	t.Cleanup(func() {
		qqTokenURL, qqAPIBase = oldToken, oldAPI
		qqTokens.invalidate()
		srv.Close()
	})
	return func() map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return payload
	}
}

func TestQQSenderTest_sendsMarkdownPayload(t *testing.T) {
	newNotifyConnectorDB(t)
	lastPayload := captureQQREST(t)
	// 发送闸门=调度器运行态探针：测试直驱放行（链接态不在本契约范围）。
	SetTaskRunningProbe(func(string) bool { return true })
	t.Cleanup(func() { SetTaskRunningProbe(nil) })

	if err := (qqSender{}).Test(context.Background(), `{"openid":"o1","appid":"APP_MD","secret":"SEC_MD"}`); err != nil {
		t.Fatalf("通道测试发送失败: %v", err)
	}
	payload := lastPayload()
	if payload == nil {
		t.Fatal("通道测试未发出任何 REST 载荷")
	}
	if mt, _ := payload["msg_type"].(float64); mt != 2 {
		t.Fatalf("通道测试载荷 msg_type=%v, want 2（markdown 形态，与正式投递一致）", payload["msg_type"])
	}
	md, _ := payload["markdown"].(map[string]any)
	if md == nil || md["content"] == "" {
		t.Fatalf("通道测试载荷缺 markdown.content: %v", payload)
	}

	// 对照形状：正式投递（缺省样式）同样 msg_type=2——测试与正式同形态。
	if err := (qqSender{}).Send(context.Background(), `{"openid":"o1","appid":"APP_MD","secret":"SEC_MD"}`, Message{Title: "t", Body: "b"}); err != nil {
		t.Fatalf("正式投递发送失败: %v", err)
	}
	payload = lastPayload()
	if mt, _ := payload["msg_type"].(float64); mt != 2 {
		t.Fatalf("正式投递载荷 msg_type=%v, want 2", payload["msg_type"])
	}
	if md, _ := payload["markdown"].(map[string]any); md == nil || md["content"] == "" {
		t.Fatalf("正式投递载荷缺 markdown.content: %v", payload)
	}
}

// 显式 text 样式的通道：测试与正式投递同走纯文本（msg_type=0）——「测试」
// 预检的是该通道正式投递真正使用的消息形态，而不是一律 markdown。
func TestQQSenderTest_explicitTextStyleSendsTextPayload(t *testing.T) {
	newNotifyConnectorDB(t)
	lastPayload := captureQQREST(t)
	SetTaskRunningProbe(func(string) bool { return true })
	t.Cleanup(func() { SetTaskRunningProbe(nil) })
	const target = `{"openid":"o1","appid":"APP_TX","secret":"SEC_TX","msg_type":"text"}`

	if err := (qqSender{}).Test(context.Background(), target); err != nil {
		t.Fatalf("text 样式通道测试发送失败: %v", err)
	}
	payload := lastPayload()
	if mt, _ := payload["msg_type"].(float64); mt != 0 {
		t.Fatalf("text 样式通道测试载荷 msg_type=%v, want 0（纯文本，与正式投递一致）", payload["msg_type"])
	}
	if md, _ := payload["markdown"].(map[string]any); md != nil {
		t.Fatalf("text 样式通道测试不得携带 markdown 载荷: %v", payload)
	}

	// 对照形状：正式投递（显式 text 样式）同为纯文本。
	if err := (qqSender{}).Send(context.Background(), target, Message{Title: "t", Body: "b"}); err != nil {
		t.Fatalf("text 样式正式投递发送失败: %v", err)
	}
	payload = lastPayload()
	if mt, _ := payload["msg_type"].(float64); mt != 0 {
		t.Fatalf("text 样式正式投递载荷 msg_type=%v, want 0", payload["msg_type"])
	}
}
