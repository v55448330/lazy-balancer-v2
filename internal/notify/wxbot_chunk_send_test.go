package notify

// 微信分片发送三层重试语义回归门：
//   ① 片内重试 1 次：复用该片同一 client_id（幂等键——首个请求若已被服务端
//      接收，重试不会造成重复）；
//   ② 部分送达不整信重发：已有 ≥1 片送达后剩余片仍失败 → 上抛包装
//      errWxChunksPartiallySent 的错误（文本含「第 k/n 片发送失败（前 k-1 片
//      已送达）」），sendOneChannel 据此跳过整信重试——旧实现整信重发会把
//      已送达的前 k-1 片重复发给接收方；
//   ③ 整信重试保留：第 1 片（含其片内重试）就失败 → 普通错误（非哨兵），
//      sendOneChannel 的「失败重试 1 次」照常生效。
// 失败注入（R-14）：httptest 假 iLink /ilink/bot/sendmessage，记录每次请求的
// client_id 与分片文本，按脚本逐请求返回状态码。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// wxChunkRequest 假 iLink 记录的单次请求。
type wxChunkRequest struct {
	clientID string
	text     string
}

// fakeIlinkServer 假 iLink /ilink/bot/sendmessage：按 codes 序列逐请求返回
// 状态码（超出序列后重复最后一个），记录每次请求的 client_id 与首片文本。
type fakeIlinkServer struct {
	srv   *httptest.Server
	mu    sync.Mutex
	reqs  []wxChunkRequest
	codes []int
}

func newFakeIlinkServer(t *testing.T, codes ...int) *fakeIlinkServer {
	t.Helper()
	f := &fakeIlinkServer{codes: codes}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Msg struct {
				ClientID string `json:"client_id"`
				ItemList []struct {
					TextItem struct {
						Text string `json:"text"`
					} `json:"text_item"`
				} `json:"item_list"`
			} `json:"msg"`
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		_ = json.Unmarshal(raw, &body)
		text := ""
		if len(body.Msg.ItemList) > 0 {
			text = body.Msg.ItemList[0].TextItem.Text
		}
		f.mu.Lock()
		idx := len(f.reqs)
		code := f.codes[len(f.codes)-1]
		if idx < len(f.codes) {
			code = f.codes[idx]
		}
		f.reqs = append(f.reqs, wxChunkRequest{clientID: body.Msg.ClientID, text: text})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if code/100 == 2 {
			_, _ = w.Write([]byte(`{"ret":0,"errmsg":"ok"}`))
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIlinkServer) requests() []wxChunkRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]wxChunkRequest(nil), f.reqs...)
}

// sendWxTextChunks 直连 sendWxMessage（绕过通道注册表与会话就绪门）。
func sendWxTextChunks(t *testing.T, f *fakeIlinkServer, text string) error {
	t.Helper()
	cred := wxBotCred{Token: "T", BaseURL: f.srv.URL, AccountID: "B"}
	return sendWxMessage(context.Background(), cred, "user1", text, "ctx-token")
}

// twoChunkText 经 splitWxText（软边界 \n\n）切成恰两片。
func twoChunkText() string {
	return strings.Repeat("a", 1500) + "\n\n" + strings.Repeat("b", 1500)
}

// threeChunkText 经 splitWxText 切成恰三片。
func threeChunkText() string {
	return strings.Repeat("a", 1500) + "\n\n" + strings.Repeat("b", 1500) + "\n\n" + strings.Repeat("c", 1500)
}

// stubChunkSender 可脚本化错误的通道发送器（计数）。
type stubChunkSender struct {
	calls int
	send  func() error
}

func (s *stubChunkSender) Send(context.Context, string, Message) error {
	s.calls++
	return s.send()
}

func (s *stubChunkSender) Test(context.Context, string) error { return nil }

// wxRoutingSender 把通道 Send 路由到真 sendWxMessage（假 iLink 端点）——
// 走 sendOneChannel 的整信重试全路径。
type wxRoutingSender struct {
	srv   *fakeIlinkServer
	calls int
	body  string
}

func (s *wxRoutingSender) Send(_ context.Context, _ string, _ Message) error {
	s.calls++
	cred := wxBotCred{Token: "T", BaseURL: s.srv.srv.URL, AccountID: "B"}
	return sendWxMessage(context.Background(), cred, "user1", s.body, "ctx-token")
}

func (s *wxRoutingSender) Test(context.Context, string) error { return nil }

// ---- A：片内重试复用同一 client_id，两片各送达恰一次 ----------------------

func TestSendWxMessage_chunkRetryReusesClientID(t *testing.T) {
	// 片1 200；片2 首次 500、重试 200。
	f := newFakeIlinkServer(t, 200, 500, 200)
	if err := sendWxTextChunks(t, f, twoChunkText()); err != nil {
		t.Fatalf("片内重试应恢复成功, got %v", err)
	}
	reqs := f.requests()
	if len(reqs) != 3 {
		t.Fatalf("服务端应收到 3 次请求（片1、片2(500)、片2重试）, got %d", len(reqs))
	}
	if reqs[0].text == reqs[1].text {
		t.Fatal("第 1、2 次请求应为不同片")
	}
	if reqs[1].clientID != reqs[2].clientID {
		t.Fatal("片内重试必须复用同一 client_id（幂等键，服务端已接收则不重复）")
	}
	if reqs[0].clientID == reqs[1].clientID {
		t.Fatal("不同片不得共用 client_id")
	}
	if reqs[2].text != reqs[1].text {
		t.Fatal("片内重试应携带同一片文本")
	}
}

// ---- B：部分送达上抛哨兵，整信不重发 --------------------------------------

func TestSendWxMessage_partialSentSentinelNoWholeResend(t *testing.T) {
	// 片1 200；片2 首次+重试均 500。
	f := newFakeIlinkServer(t, 200, 500, 500)
	err := sendWxTextChunks(t, f, twoChunkText())
	if err == nil || !errors.Is(err, errWxChunksPartiallySent) {
		t.Fatalf("部分送达必须上抛 errWxChunksPartiallySent 哨兵, got %v", err)
	}
	if !strings.Contains(err.Error(), "第 2/2 片发送失败（前 1 片已送达）") {
		t.Fatalf("错误文本必须含「第 2/2 片发送失败（前 1 片已送达）」: %v", err)
	}
	reqs := f.requests()
	if len(reqs) != 3 {
		t.Fatalf("片1 恰一次 + 片2 两次失败应 3 次请求, got %d", len(reqs))
	}
	if reqs[0].text == reqs[1].text {
		t.Fatal("第 1 次请求应为片1（已送达）")
	}

	// 经 sendOneChannel：已部分送达的错误不得触发整信重发（sender 恰调 1 次）。
	stub := &stubChunkSender{send: func() error { return fmt.Errorf("微信分片: %w", err) }}
	RegisterSenderForTest(t, "wx-chunk-partial", stub)
	res := sendOneChannel(context.Background(),
		deliveryTarget{ChannelID: 1, Type: "wx-chunk-partial", Target: "{}"}, "", "",
		Message{EventType: "cert.failed", Level: "critical", Title: "T", Body: "B"})
	if stub.calls != 1 {
		t.Fatalf("部分送达后整信重发被调用 %d 次, want 1（不重发）", stub.calls)
	}
	if res.sent || res.errMsg == "" {
		t.Fatalf("部分送达必须失败留痕: %+v", res)
	}
}

// ---- C：单片消息片内重试恢复成功，无整信第二轮 ----------------------------

func TestSendWxMessage_singleChunkRetryRecovers(t *testing.T) {
	// 单片：首次 500、片内重试 200 → 成功；sendOneChannel 无第二轮。
	f := newFakeIlinkServer(t, 500, 200)
	sender := &wxRoutingSender{srv: f, body: strings.Repeat("x", 50)}
	RegisterSenderForTest(t, "wx-chunk-route1", sender)
	res := sendOneChannel(context.Background(),
		deliveryTarget{ChannelID: 1, Type: "wx-chunk-route1", Target: "{}"}, "", "",
		Message{EventType: "cert.failed", Level: "critical", Title: "T", Body: "B"})
	if !res.sent {
		t.Fatalf("片内重试后应成功: %+v", res)
	}
	if sender.calls != 1 {
		t.Fatalf("成功后不得整信重试（sender 调用 %d 次）, want 1", sender.calls)
	}
	reqs := f.requests()
	if len(reqs) != 2 {
		t.Fatalf("应恰 2 次调用（首次 500 + 片内重试 200）, got %d", len(reqs))
	}
	if reqs[0].clientID != reqs[1].clientID {
		t.Fatal("单片重试必须复用同一 client_id（幂等键；client_id 不同=整信重发形态）")
	}
}

// ---- D：第 1 片即失败 → 普通错误，整信重试照常 ----------------------------

func TestSendWxMessage_firstChunkFailureNormalErrorWholeRetryHappens(t *testing.T) {
	// 直接调 sendWxMessage：三片，第 1 片两次失败 → 普通错误（非哨兵）、零送达。
	f := newFakeIlinkServer(t, 500, 500)
	err := sendWxTextChunks(t, f, threeChunkText())
	if err == nil || errors.Is(err, errWxChunksPartiallySent) {
		t.Fatalf("第 1 片失败必须是普通错误（非部分送达哨兵）, got %v", err)
	}
	reqs := f.requests()
	if len(reqs) != 2 {
		t.Fatalf("第 1 片失败含片内重试应恰 2 次请求, got %d", len(reqs))
	}
	if reqs[0].clientID != reqs[1].clientID {
		t.Fatal("片内重试复用同一 client_id")
	}
	firstChunk := strings.Repeat("a", 1500)
	for i, r := range reqs {
		if r.text != firstChunk {
			t.Fatalf("零送达：第 %d 次请求应只是第 1 片, got %q…", i+1, r.text[:20])
		}
	}

	// 经 sendOneChannel：普通错误 → 整信重试发生（2 轮）；每轮内部片内重试。
	f2 := newFakeIlinkServer(t, 500, 500) // 序列尽头重复 500
	sender := &wxRoutingSender{srv: f2, body: threeChunkText()}
	RegisterSenderForTest(t, "wx-chunk-route2", sender)
	res := sendOneChannel(context.Background(),
		deliveryTarget{ChannelID: 1, Type: "wx-chunk-route2", Target: "{}"}, "", "",
		Message{EventType: "cert.failed", Level: "critical", Title: "T", Body: "B"})
	if res.sent || res.errMsg == "" {
		t.Fatalf("两轮全败必须失败留痕: %+v", res)
	}
	if sender.calls != 2 {
		t.Fatalf("整信重试应发生（sender 2 次调用）, got %d", sender.calls)
	}
	reqs2 := f2.requests()
	if len(reqs2) != 4 {
		t.Fatalf("2 轮 ×（首试+片内重试）应 4 次请求, got %d", len(reqs2))
	}
	if reqs2[0].clientID != reqs2[1].clientID || reqs2[2].clientID != reqs2[3].clientID {
		t.Fatal("每轮片内重试复用同一 client_id")
	}
	if reqs2[0].clientID == reqs2[2].clientID {
		t.Fatal("两轮必须换新 client_id（整信重试形态）")
	}
}
